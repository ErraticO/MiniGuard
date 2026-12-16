"""Zero-plaintext diagnostic telemetry and shared audit-file primitives."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlsplit

from miniguard.domain.models import Mode, RequestState, RuleHitSummary

_DEFAULT_SETTINGS = {"max_bytes": 10 * 1024 * 1024, "backup_count": 5, "retention_days": 30}
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")


def _token(value: object) -> str | None:
    return value if isinstance(value, str) and _TOKEN.fullmatch(value) else None


def safe_destination(value: object) -> str:
    """Keep only a host and optional port, never userinfo, URL paths or queries."""
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return ""
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        host = parsed.hostname
        if not host or not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
            return ""
        port = parsed.port
        return (f"[{host}]" if ":" in host else host) + (f":{port}" if port is not None else "")
    except ValueError:
        return ""


def _summaries(value: object, *, actions: bool = False) -> list[dict[str, object]] | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise ValueError("audit summaries must be a list or tuple")
    result = []
    for item in value:
        if isinstance(item, RuleHitSummary):
            item = asdict(item)
        if not isinstance(item, dict):
            raise ValueError("invalid audit summary")
        keys = ("rule_id", "category", "action") if actions else ("rule_id", "category")
        row = {key: _token(item.get(key)) for key in keys}
        count = item.get("count")
        if any(v is None for v in row.values()) or type(count) is not int or count < 0:
            raise ValueError("invalid audit summary fields")
        if actions and row["action"] not in {"allow", "tokenize", "mask", "review", "block"}:
            raise ValueError("invalid audit action")
        row["count"] = count
        result.append(row)
    return result


@contextmanager
def audit_file_lock(path: Path):
    """Serialize threads and processes using a stable sibling lock, including rotations."""
    path = path.resolve()
    key = os.path.normcase(str(path))
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(key, threading.RLock())
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.with_name(path.name + ".lock").open("a+b") as handle:
            handle.seek(0, 2)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                deadline = time.monotonic() + 30
                while True:
                    try:
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("audit lock timeout") from None
                        time.sleep(0.01)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _settings_path(path: Path) -> Path:
    return path.with_name(path.name + ".settings.json")


def _validate_settings(settings: dict) -> dict[str, int]:
    if set(settings) != set(_DEFAULT_SETTINGS):
        raise ValueError("unknown or missing audit setting")
    for key, value in settings.items():
        if type(value) is not int or value < (256 if key == "max_bytes" else 0):
            raise ValueError(f"invalid audit setting: {key}")
    return dict(settings)


def _read_settings(path: Path) -> dict[str, int]:
    settings_path = _settings_path(path)
    if not settings_path.exists():
        return dict(_DEFAULT_SETTINGS)
    return _validate_settings(json.loads(settings_path.read_text(encoding="utf-8")))


def _log_files(path: Path) -> list[Path]:
    backups = []
    for candidate in path.parent.glob(path.name + ".*"):
        suffix = candidate.name[len(path.name) + 1:]
        if suffix.isdigit() and candidate.is_file():
            backups.append((int(suffix), candidate))
    return [p for _, p in sorted(backups, reverse=True)] + ([path] if path.is_file() else [])


def _prune_events(path: Path, retention_days: int) -> dict:
    """Drop only provably expired events; preserve and report malformed evidence."""
    cutoff = datetime.now(timezone.utc).timestamp() - retention_days * 86400
    deleted_records = 0
    issues = []
    for file in _log_files(path):
        kept = []
        changed = False
        with file.open("rb") as handle:
            for number, line in enumerate(handle, 1):
                code = None
                if not line.endswith(b"\n"):
                    code = "incomplete_line"
                else:
                    try:
                        event = json.loads(line)
                        stamp = event.get("timestamp") if isinstance(event, dict) else None
                        if not isinstance(stamp, str):
                            raise ValueError("missing timestamp")
                        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                        if parsed.tzinfo is None:
                            raise ValueError("missing timezone")
                        if parsed.timestamp() < cutoff:
                            deleted_records += 1
                            changed = True
                            continue
                    except (ValueError, TypeError, OverflowError, RecursionError, OSError):
                        code = "invalid_timestamp_or_record"
                if code:
                    issues.append({"file": file.name, "line": number, "code": code})
                kept.append(line)
        if changed:
            temporary = file.with_name(file.name + ".retention.tmp")
            try:
                with temporary.open("wb") as handle:
                    handle.writelines(kept)
                    handle.flush()
                    os.fsync(handle.fileno())
                temporary.replace(file)
            finally:
                temporary.unlink(missing_ok=True)
    return {"deleted_records": deleted_records, "issues": issues}


def _maintain(path: Path, settings: dict[str, int], incoming: int = 0,
              report: dict | None = None) -> int:
    removed = 0
    for file in _log_files(path):
        suffix = file.name[len(path.name) + 1:]
        excess = file != path and int(suffix) > settings["backup_count"]
        if excess:
            file.unlink()
            removed += 1
    if settings["retention_days"] > 0:
        retention = _prune_events(path, settings["retention_days"])
        if report is not None:
            report.update(retention)
    if path.exists() and path.stat().st_size + incoming > settings["max_bytes"]:
        oldest = path.with_name(f"{path.name}.{settings['backup_count']}")
        if settings["backup_count"] == 0 or oldest.exists():
            removed += 1
        for number in range(settings["backup_count"], 0, -1):
            source = path if number == 1 else path.with_name(f"{path.name}.{number - 1}")
            target = path.with_name(f"{path.name}.{number}")
            if source.exists():
                source.replace(target)
        if settings["backup_count"] == 0:
            path.unlink()
    return removed


@dataclass(frozen=True)
class AuditRecord:
    """Structured event; missing execution evidence stays unknown (null)."""

    timestamp: str
    request_id: str
    session_id_hash: str
    entry_type: str
    mode: str
    state: str
    destination: str
    rule_hits: tuple[dict[str, object], ...]
    latency_ms: float
    upstream_bytes_sent: int
    blocked_rule_id: str = ""
    policy_version: str | None = None
    actual_actions: list[dict[str, object]] | None = None
    processing_result: str | None = None
    delivery_status: str | None = None


class AuditLogger:
    """Thread/process-safe JSONL logger; no payload text or raw URLs are persisted."""

    def __init__(self, log_path: Path | None = None, *, memory_limit: int = 500) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self._lock = threading.Lock()
        self._recent: deque[AuditRecord] = deque(maxlen=memory_limit)

    @staticmethod
    def hash_session(session_id: str) -> str:
        return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:12]

    def record(
        self, *, request_id: str, session_id: str, entry_type: str, mode: Mode,
        state: RequestState, destination: str, rule_hits: tuple[RuleHitSummary, ...],
        latency_ms: float, upstream_bytes_sent: int, blocked_rule_id: str = "",
        policy_version: str | None = None, actual_actions: list[dict[str, object]] | None = None,
        processing_result: str | None = None, delivery_status: str | None = None,
    ) -> AuditRecord:
        event = AuditRecord(
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id=_token(request_id) or "", session_id_hash=self.hash_session(session_id),
            entry_type=_token(entry_type) or "", mode=mode.value, state=state.value,
            destination=safe_destination(destination), rule_hits=tuple(_summaries(rule_hits) or []),
            latency_ms=round(latency_ms, 2) if math.isfinite(latency_ms) else 0,
            upstream_bytes_sent=max(0, int(upstream_bytes_sent)),
            blocked_rule_id=_token(blocked_rule_id) or "", policy_version=_token(policy_version),
            actual_actions=_summaries(actual_actions, actions=True),
            processing_result=_token(processing_result), delivery_status=_token(delivery_status),
        )
        encoded = (json.dumps(asdict(event), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        with self._lock:
            if self.log_path is not None:
                with audit_file_lock(self.log_path):
                    settings = _read_settings(self.log_path)
                    if len(encoded) > settings["max_bytes"]:
                        raise ValueError("audit event exceeds max_bytes")
                    _maintain(self.log_path, settings, len(encoded))
                    with self.log_path.open("ab") as handle:
                        # Do not turn an interrupted previous write into an apparently valid row.
                        if handle.tell():
                            with self.log_path.open("rb") as reader:
                                reader.seek(-1, 2)
                                if reader.read(1) != b"\n":
                                    handle.write(b"\n")
                        handle.write(encoded)
                        handle.flush()
            self._recent.append(event)
        return event

    def recent(self) -> tuple[AuditRecord, ...]:
        with self._lock:
            return tuple(self._recent)
