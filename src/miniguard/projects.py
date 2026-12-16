"""Trusted project allowlists and bounded, read-only project preflight.

Only the caller's trusted workspace binds identity; repository configuration is
never imported. Public dictionaries contain neither raw values nor HMAC keys.
Snapshots are private, immutable inspection capabilities, not API responses.
"""
from __future__ import annotations

from bisect import bisect_left
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fnmatch
from functools import lru_cache
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
import time
from typing import Callable, Iterable
import uuid

from miniguard.configuration import ConfigConflictError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import ACTION_SEVERITY, Action, FieldSegment, Finding
from miniguard.vault.accounts import AccountListStore
from miniguard.vault.store import SecretStoreError, dpapi_protect, dpapi_unprotect

ProjectConflictError = ConfigConflictError
REASONS = frozenset({"test_data", "known_content"})
DEFAULT_IGNORE_PATTERNS = (
    ".git/", "node_modules/", ".venv/", "venv/", "__pycache__/",
    ".pytest_cache/", ".pytest_*/", ".mypy_cache/", ".ruff_cache/", "dist/", "build/",
    ".cache/", "coverage/", ".next/", ".nuxt/", "htmlcov/", "*.egg-info/",
)
_MAX_VALUE = 65536
_MAX_ENTRIES = 10000


def _canonical(path: Path | str) -> Path:
    resolved = Path(path).resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError("Workspace must be an existing directory")
    return resolved


def _identity(path: Path) -> str:
    return os.path.normcase(str(path))


def _fingerprint(key: bytes, project_id: str, value: str) -> str:
    return hmac.new(key, b"MiniGuard-project-v1\0" + project_id.encode("ascii")
                    + b"\0" + value.encode("utf-8"), hashlib.sha256).hexdigest()


def _validate_value(value: str) -> None:
    if not isinstance(value, str) or not value or len(value) > _MAX_VALUE:
        raise ValueError("An exact nonempty value of at most 65536 characters is required")
    value.encode("utf-8", errors="strict")


def _patterns(patterns: Iterable[str]) -> tuple[str, ...]:
    if isinstance(patterns, (str, bytes)):
        raise ValueError("Ignore patterns must be a collection")
    result = tuple(patterns)
    if len(result) > 200 or any(not isinstance(p, str) or not p or len(p) > 512
                              or "\\" in p or "\0" in p or ":" in p
                              or ".." in p.split("/") or p in {"!", "/", "!/"}
                              for p in result):
        raise ValueError("Invalid relative ignore patterns")
    return result


def is_ignored(relative_path: str, patterns: Iterable[str], *, is_dir: bool = False) -> bool:
    """Preview ordered ignores (last match wins; ! re-includes).

    Paths use '/', case-sensitive matching. Slashless patterns match any component;
    patterns containing '/' are root-relative. A trailing '/' matches directories
    and descendants. '*' and '?' do not cross '/', '**' can. Ignored directories
    are pruned, so re-including a child requires re-including its parents first.
    No .gitignore loading, comments, escapes or implicit whitespace trimming.
    """
    parts = relative_path.split("/")
    ignored = False
    for original in patterns:
        negate = original.startswith("!")
        pattern = original[1:] if negate else original
        directory = pattern.endswith("/")
        pattern = pattern.rstrip("/")
        anchored = pattern.startswith("/") or "/" in pattern
        pattern = pattern.lstrip("/")
        candidates = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)] if anchored else parts
        for index, candidate in enumerate(candidates):
            candidate_is_dir = index < len(parts) - 1 or is_dir
            if directory and not candidate_is_dir:
                continue
            # Segment-wise matching prevents '*' from silently crossing directories.
            @lru_cache(maxsize=None)
            def match(path_parts, pattern_parts):
                if not pattern_parts:
                    return not path_parts
                if pattern_parts[0] == "**":
                    return match(path_parts, pattern_parts[1:]) or bool(path_parts and match(path_parts[1:], pattern_parts))
                return bool(path_parts and fnmatch.fnmatchcase(path_parts[0], pattern_parts[0])
                            and match(path_parts[1:], pattern_parts[1:]))
            if match(tuple(candidate.split("/")), tuple(pattern.split("/"))):
                ignored = not negate
                break
    return ignored


def finding_value(finding: Finding, segments: Iterable[FieldSegment]) -> str | None:
    """Return exactly the reliable raw span, never canonical_key or decoded text.

    This is the automatic matcher: spans we cannot map faithfully (decoded or
    partial content) never match a stored value on their own. The user may still
    authorize one deliberately through the exact-value store after explicit
    confirmation; that path is separate and never loosens the automatic one.
    """
    if not finding.can_authorize or finding.rule_id.startswith("evasion."):
        return None
    matching = [s for s in segments if s.field_path == finding.field_path]
    if len(matching) != 1:
        return None
    text = matching[0].text
    if type(finding.start) is not int or type(finding.end) is not int:
        return None
    if not 0 <= finding.start < finding.end <= len(text):
        return None
    # A header-only private-key match is incomplete for automatic matching; it
    # can still be authorized deliberately with an explicit manual confirmation.
    if finding.rule_id == "secret.private_key":
        return None
    return text[finding.start:finding.end]


@dataclass(frozen=True)
class ProjectSnapshot:
    project_id: str
    version: int
    _key: bytes = field(repr=False)
    _fingerprints: frozenset[str] = field(repr=False)

    def matches(self, value: str) -> bool:
        _validate_value(value)
        return _fingerprint(self._key, self.project_id, value) in self._fingerprints

    def matches_finding(self, finding: Finding, segments: Iterable[FieldSegment]) -> bool:
        value = finding_value(finding, segments)
        return value is not None and len(value) <= _MAX_VALUE and self.matches(value)

    def manual_match(self, finding: Finding, segments: Iterable[FieldSegment]) -> bool:
        """Exact raw span match for explicitly user-authorized, weakly mapped spans.

        Only used after the user confirms a finding that automatic matching
        refuses. The stored value is still an exact literal, never decoded text.
        """
        matching = [s for s in segments if s.field_path == finding.field_path]
        if len(matching) != 1 or type(finding.start) is not int or type(finding.end) is not int:
            return False
        text = matching[0].text
        if not 0 <= finding.start < finding.end <= len(text):
            return False
        span = text[finding.start:finding.end]
        return 0 < len(span) <= _MAX_VALUE and self.matches(span)

    def allows(self, finding: Finding, segments: Iterable[FieldSegment]) -> bool:
        return self.matches_finding(finding, segments)

    def unapproved(self, findings: Iterable[Finding], segments: Iterable[FieldSegment]) -> tuple[Finding, ...]:
        segments = tuple(segments)
        return tuple(f for f in findings if not self.matches_finding(f, segments))


class ProjectStore:
    """One trusted canonical directory, atomically versioned under a stable lock.

    protected=False is solely for explicit test/development use. In production
    the entire document (including the per-project HMAC key) is DPAPI protected.
    Mutations return the same public shape as read(). Snapshot versions must be
    checked again by the gateway immediately before delivery.
    """

    def __init__(self, data_dir: Path | str, workspace: Path | str, protected: bool = True):
        self.workspace = _canonical(workspace)
        self._canonical_identity = _identity(self.workspace)
        info = self.workspace.stat()
        self._directory_identity = (info.st_dev, info.st_ino)
        root = Path(data_dir).resolve() / "projects"
        # Never place trusted authorizations in the scanned repository.
        if root.is_relative_to(self.workspace):
            raise ValueError("Project data directory must be outside the workspace")
        digest = hashlib.sha256(self._canonical_identity.encode("utf-8")).hexdigest()
        self.storage_path = root / (digest + (".dpapi" if protected else ".json"))
        self.protected = protected
        self._lock = AccountListStore(root / (digest + ".guard"))
        with self._lock._transaction():
            if not self.storage_path.exists():
                self._write({"format_version": 1, "project_id": uuid.uuid4().hex,
                             "workspace": self._canonical_identity,
                             "directory_identity": list(self._directory_identity),
                             "version": 0, "key": secrets.token_hex(32),
                             "ignore_patterns": list(DEFAULT_IGNORE_PATTERNS), "entries": []})
            self._read()

    def _check_workspace(self) -> None:
        current = _canonical(self.workspace)
        info = current.stat()
        if (_identity(current) != self._canonical_identity
                or (info.st_dev, info.st_ino) != self._directory_identity):
            raise SecretStoreError("Bound workspace identity changed")

    def _read(self) -> dict:
        self._check_workspace()
        data = self.storage_path.read_bytes()
        if self.protected:
            data = dpapi_unprotect(data)
        def require(condition):
            if not condition:
                raise ValueError("Invalid project document")

        try:
            doc = json.loads(data.decode("utf-8"))
            require(type(doc) is dict and doc["format_version"] == 1)
            require(doc["workspace"] == self._canonical_identity)
            require(doc["directory_identity"] == list(self._directory_identity))
            require(type(doc["version"]) is int and doc["version"] >= 0)
            require(isinstance(doc["project_id"], str) and len(bytes.fromhex(doc["project_id"])) == 16)
            require(len(bytes.fromhex(doc["key"])) == 32)
            _patterns(doc["ignore_patterns"])
            require(isinstance(doc["entries"], list) and len(doc["entries"]) <= _MAX_ENTRIES)
            ids, fingerprints = set(), set()
            for entry in doc["entries"]:
                require(set(entry) == {"id", "fingerprint", "reason", "created_at", "version", "high_risk_confirmed", "preview"})
                require(isinstance(entry["id"], str) and len(bytes.fromhex(entry["id"])) == 16)
                require(entry["id"] not in ids)
                ids.add(entry["id"])
                require(len(bytes.fromhex(entry["fingerprint"])) == 32)
                require(entry["fingerprint"] not in fingerprints)
                fingerprints.add(entry["fingerprint"])
                require(entry["reason"] in REASONS)
                import re
                require(isinstance(entry["preview"], str)
                        and re.fullmatch(r"\[redacted, [1-9][0-9]{0,4} chars\]", entry["preview"]) is not None)
                require(type(entry["version"]) is int and 0 < entry["version"] <= doc["version"])
                require(type(entry["high_risk_confirmed"]) is bool)
                require(datetime.fromisoformat(entry["created_at"]).tzinfo is not None)
            return doc
        except (ValueError, KeyError, TypeError, AssertionError) as exc:
            raise SecretStoreError("Invalid project authorization store") from exc

    def _write(self, doc: dict) -> None:
        data = json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if self.protected:
            data = dpapi_protect(data, description="MiniGuard Project Authorization")
        fd, name = tempfile.mkstemp(dir=self.storage_path.parent, prefix=".project_", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, self.storage_path)
        finally:
            Path(name).unlink(missing_ok=True)

    @staticmethod
    def _public(doc: dict) -> dict:
        return {"project_id": doc["project_id"], "workspace": doc["workspace"],
                "version": doc["version"], "ignore_patterns": list(doc["ignore_patterns"]),
                "entries": [{k: v for k, v in entry.items() if k != "fingerprint"}
                            for entry in doc["entries"]]}

    def read(self) -> dict:
        with self._lock._transaction():
            return self._public(self._read())

    @property
    def project_id(self) -> str:
        return self.read()["project_id"]

    def snapshot(self) -> ProjectSnapshot:
        with self._lock._transaction():
            doc = self._read()
            return ProjectSnapshot(doc["project_id"], doc["version"], bytes.fromhex(doc["key"]),
                                   frozenset(e["fingerprint"] for e in doc["entries"]))

    @staticmethod
    def _expect(doc: dict, expected_version: int) -> None:
        if type(expected_version) is not int or doc["version"] != expected_version:
            raise ProjectConflictError("Project authorization changed; reload before saving")

    def is_current(self, snapshot: ProjectSnapshot) -> bool:
        current = self.read()
        return current["project_id"] == snapshot.project_id and current["version"] == snapshot.version

    def add(self, value: str, reason: str, expected_version: int, confirm_high_risk: bool = False) -> dict:
        """Authorize an exact value; credentials require explicit per-value confirmation.

        Unknown custom rules can also classify a value as high risk: their caller
        must demand confirmation based on its finding metadata before invoking add.
        """
        _validate_value(value)
        if reason not in REASONS or type(confirm_high_risk) is not bool:
            raise ValueError("Invalid confirmation reason or high-risk confirmation")
        from miniguard.detection.password import PasswordFieldDetector
        from miniguard.detection.secrets import SecretDetector
        segment = FieldSegment("value", "project", value)
        high_risk = bool(SecretDetector().detect(segment) or PasswordFieldDetector().detect(segment))
        if high_risk and not confirm_high_risk:
            raise ValueError("Explicit high-risk confirmation required")
        with self._lock._transaction():
            doc = self._read()
            self._expect(doc, expected_version)
            fingerprint = _fingerprint(bytes.fromhex(doc["key"]), doc["project_id"], value)
            if any(e["fingerprint"] == fingerprint for e in doc["entries"]):
                return self._public(doc)
            if len(doc["entries"]) >= _MAX_ENTRIES:
                raise ValueError("Project allowlist limit reached")
            doc["version"] += 1
            doc["entries"].append({"id": uuid.uuid4().hex, "fingerprint": fingerprint,
                                   "preview": f"[redacted, {len(value)} chars]",
                                   "reason": reason, "created_at": datetime.now(timezone.utc).isoformat(),
                                   "version": doc["version"], "high_risk_confirmed": confirm_high_risk})
            self._write(doc)
            return self._public(doc)

    def remove(self, entry_id: str, expected_version: int) -> dict:
        with self._lock._transaction():
            doc = self._read()
            self._expect(doc, expected_version)
            updated = [e for e in doc["entries"] if e["id"] != entry_id]
            if len(updated) == len(doc["entries"]):
                raise KeyError("Unknown project allowlist entry")
            doc["entries"] = updated
            doc["version"] += 1
            self._write(doc)
            return self._public(doc)

    def set_ignores(self, patterns: Iterable[str], expected_version: int) -> dict:
        return self.set_ignore_patterns(patterns, expected_version)

    def set_ignore_patterns(self, patterns: Iterable[str], expected_version: int) -> dict:
        patterns = _patterns(patterns)
        with self._lock._transaction():
            doc = self._read()
            self._expect(doc, expected_version)
            doc["ignore_patterns"] = list(patterns)
            doc["version"] += 1
            self._write(doc)
            return self._public(doc)


@dataclass(frozen=True)
class ScanLimits:
    max_file_bytes: int = 1024 * 1024
    max_total_bytes: int = 32 * 1024 * 1024
    max_files: int = 10000
    max_findings: int = 10000
    max_occurrences: int = 50000
    max_rule_hits: int = 100000
    max_seconds: float = 30.0
    max_entries: int = 50000
    max_depth: int = 64
    details_ttl_seconds: float = 900.0

    def __post_init__(self):
        import math
        for name in ("max_file_bytes", "max_total_bytes", "max_files", "max_findings", "max_occurrences", "max_rule_hits", "max_entries", "max_depth"):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError("Scan budgets must be positive integers")
        for value in (self.max_seconds, self.details_ttl_seconds):
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError("Scan time budgets must be finite and positive")


@dataclass
class ScanResult:
    """Ephemeral details are deliberately excluded from repr and public output."""
    project_id: str
    rule_version: str
    allowlist_version: int
    status: str
    coverage: dict
    findings: list[dict]
    _values: dict[str, str] = field(repr=False)
    _expires_at: float = field(repr=False)

    def _expire(self) -> None:
        if time.monotonic() >= self._expires_at:
            self._values.clear()

    def value(self, finding_id: str) -> str:
        self._expire()
        if finding_id not in self._values:
            raise KeyError("Finding details expired or unknown; rescan required")
        return self._values[finding_id]

    def clear_details(self) -> None:
        self._values.clear()

    def public(self) -> dict:
        self._expire()
        return deepcopy({"project_id": self.project_id, "rule_version": self.rule_version,
                         "allowlist_version": self.allowlist_version, "status": self.status,
                         "coverage": self.coverage, "findings": self.findings,
                         "details_available": bool(self._values)})


class ProjectScanner:
    """Convenient bound scanner; each scan returns a fresh ephemeral result."""

    def __init__(self, store: ProjectStore, pipeline: DetectionPipeline | None = None, *,
                 rule_version: str = "default", limits: ScanLimits | None = None):
        self.store = store
        self.pipeline = pipeline
        self.rule_version = rule_version
        self.limits = limits

    def scan(self, *, cancelled: Callable[[], bool] | None = None) -> ScanResult:
        return scan_project(self.store, self.pipeline, rule_version=self.rule_version,
                            limits=self.limits, cancelled=cancelled)


def _reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _decode_project_text(raw: bytes) -> tuple[str, str]:
    """Decode common project encodings strictly; never discard invalid bytes."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        if len(raw) <= 2:
            raise ValueError("Empty UTF-16 payload")
        text, encoding = raw.decode("utf-16", errors="strict"), "utf-16"
    else:
        if b"\0" in raw:
            raise ValueError("Binary file")
        try:
            text, encoding = raw.decode("utf-8-sig", errors="strict"), "utf-8"
        except UnicodeDecodeError:
            text, encoding = raw.decode("gb18030", errors="strict"), "gb18030"
    if any(ord(c) < 32 and c not in "\t\r\n\f" for c in text):
        raise ValueError("Binary control characters")
    return text, encoding


def _scan_priority(entry: os.DirEntry) -> tuple:
    """Configuration first, then root files, then directories; stable within groups."""
    name = entry.name.lower()
    config = (name == ".env" or name.startswith(".env.")
              or Path(name).suffix in {".env", ".ini", ".cfg", ".conf", ".toml", ".yaml", ".yml", ".json"})
    return (2 if entry.is_dir(follow_symlinks=False) else 0 if config else 1, name, entry.name)


def scan_project(store: ProjectStore, pipeline: DetectionPipeline | None = None, *,
                 rule_version: str = "default", limits: ScanLimits | None = None,
                 cancelled: Callable[[], bool] | None = None) -> ScanResult:
    """Scan regular project text, without executing, writing or following links.

    Supply the same configured pipeline and rule version as the gateway. Budgets
    are cooperative between files/detectors; Python cannot preempt an arbitrary
    caller-supplied detector. All omissions remain visible coverage gaps.
    """
    limits = limits or ScanLimits()
    pipeline = pipeline if pipeline is not None else DetectionPipeline.default()
    # Take settings and matcher under the same per-project transaction.
    with store._lock._transaction():
        doc = store._read()
        snapshot = ProjectSnapshot(doc["project_id"], doc["version"], bytes.fromhex(doc["key"]),
                                   frozenset(e["fingerprint"] for e in doc["entries"]))
        patterns = tuple(doc["ignore_patterns"])
    start = time.monotonic()
    coverage = {"scanned": [], "ignored": [], "unsupported": [], "limited": [],
                "errors": [], "links": [], "bytes_read": 0, "files_read": 0,
                "entries_seen": 0, "stop_reason": None, "encodings": {},
                "unique_values": 0, "occurrences": 0, "rule_hits": 0, "diagnostics": []}
    merged: dict[str, dict] = {}
    values: dict[str, str] = {}
    occurrence_records: dict[tuple, dict] = {}
    stopped = False
    was_cancelled = False

    def stop(reason: str):
        nonlocal stopped, was_cancelled
        stopped = True
        was_cancelled = reason == "cancelled"
        coverage["stop_reason"] = reason

    def check() -> bool:
        if cancelled is not None and cancelled():
            stop("cancelled")
        elif time.monotonic() - start >= limits.max_seconds:
            stop("time_limit")
        return stopped

    def visit(directory: Path, depth: int):
        if check():
            return
        try:
            store._check_workspace()
            if directory.resolve(strict=True) != directory or _reparse(directory.lstat()):
                coverage["links"].append(directory.relative_to(store.workspace).as_posix())
                return
            pending = []
            with os.scandir(directory) as entries:
                for entry in entries:
                    if check():
                        return
                    coverage["entries_seen"] += 1
                    if coverage["entries_seen"] > limits.max_entries:
                        stop("entry_limit")
                        return
                    pending.append(entry)
            for entry in sorted(pending, key=_scan_priority):
                if check():
                    return
                path = Path(entry.path)
                relative = path.relative_to(store.workspace).as_posix()
                try:
                    # Windows DirEntry.stat may omit the file index; lstat
                    # supplies the same identity representation as fstat.
                    info = path.lstat()
                    if _reparse(info):
                        coverage["links"].append(relative)
                        continue
                    directory_entry = stat.S_ISDIR(info.st_mode)
                    if is_ignored(relative, patterns, is_dir=directory_entry):
                        coverage["ignored"].append(relative)
                        continue
                    if directory_entry:
                        if depth >= limits.max_depth:
                            coverage["limited"].append(relative)
                        else:
                            visit(path, depth + 1)
                        if stopped:
                            return
                        continue
                    if not stat.S_ISREG(info.st_mode):
                        coverage["unsupported"].append(relative)
                        continue
                    if coverage["files_read"] >= limits.max_files:
                        stop("file_limit")
                        return
                    if info.st_size > limits.max_file_bytes:
                        coverage["limited"].append(relative)
                        continue
                    remaining = limits.max_total_bytes - coverage["bytes_read"]
                    if info.st_size > remaining:
                        stop("byte_limit")
                        return
                    # Resolve immediately before opening and verify both path and
                    # handle identities. NOFOLLOW additionally closes final-link
                    # races on hosts providing it. Ancestor changes fail closed.
                    store._check_workspace()
                    if path.resolve(strict=True) != path or any(_reparse(p.lstat()) for p in [path, *path.parents]
                                                               if p == store.workspace or p.is_relative_to(store.workspace)):
                        coverage["links"].append(relative)
                        continue
                    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
                    with os.fdopen(fd, "rb") as handle:
                        opened = os.fstat(handle.fileno())
                        if (_reparse(opened) or not stat.S_ISREG(opened.st_mode)
                                or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
                            coverage["errors"].append({"path": relative, "reason": "identity_changed"})
                            continue
                        raw = handle.read(min(limits.max_file_bytes, remaining) + 1)
                        after = os.fstat(handle.fileno())
                    coverage["files_read"] += 1
                    coverage["bytes_read"] += len(raw)
                    if len(raw) > limits.max_file_bytes or len(raw) > remaining:
                        coverage["limited"].append(relative)
                        continue
                    if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                        coverage["errors"].append({"path": relative, "reason": "file_changed"})
                        continue
                    try:
                        text, encoding = _decode_project_text(raw)
                    except (UnicodeError, ValueError):
                        coverage["unsupported"].append(relative)
                        continue
                    coverage["encodings"][encoding] = coverage["encodings"].get(encoding, 0) + 1
                    segment = FieldSegment(relative, "project", text, mutable=False, content_hint=relative)
                    inspection_complete = True
                    try:
                        if hasattr(pipeline, "inspect_report"):
                            report = pipeline.inspect_report((segment,))
                            hits = report.findings
                            inspection_complete = report.complete
                            coverage["diagnostics"].extend(report.diagnostics)
                        else:
                            hits = pipeline.inspect_segments((segment,))
                    except Exception:
                        coverage["errors"].append({"path": relative, "reason": "detection_failed"})
                        continue
                    if check():
                        return
                    complete = inspection_complete
                    newline_offsets = [i for i, char in enumerate(text) if char == "\n"]
                    for hit in hits:
                        if coverage["rule_hits"] >= limits.max_rule_hits:
                            stop("rule_hit_limit")
                            complete = False
                            break
                        value = finding_value(hit, (segment,))
                        reliable = value is not None and len(value) <= _MAX_VALUE
                        # Unmapped/evasion findings remain visible and cannot
                        # be turned into an authorization via an inferred value.
                        if value is None:
                            if not (hit.field_path == relative and type(hit.start) is int and type(hit.end) is int
                                    and 0 <= hit.start < hit.end <= len(text)):
                                coverage["errors"].append({"path": relative, "reason": "invalid_finding_span"})
                                complete = False
                                continue
                            value = text[hit.start:hit.end]
                        key = value
                        if key not in merged and len(merged) >= limits.max_findings:
                            stop("finding_limit")
                            complete = False
                            break
                        occurrence_key = (relative, hit.start, hit.end)
                        new_occurrence = occurrence_key not in occurrence_records
                        if new_occurrence and coverage["occurrences"] >= limits.max_occurrences:
                            stop("occurrence_limit")
                            complete = False
                            break
                        if key not in merged:
                            finding_id = uuid.uuid4().hex
                            merged[key] = {"id": finding_id, "preview": "[redacted]", "rules": [],
                                           "categories": [], "evidence_levels": [], "reason_codes": [], "context_kinds": [],
                                           "risk": Action.ALLOW.value, "occurrences": [],
                                           "count": 0, "hit_count": 0, "allowlisted": True,
                                           # Weakly mapped spans stay authorizable, but only
                                           # through an explicit manual confirmation.
                                           "can_allowlist": True, "manual_confirm": not reliable}
                            values[finding_id] = value
                        item = merged[key]
                        item["hit_count"] += 1
                        coverage["rule_hits"] += 1
                        if new_occurrence:
                            item["count"] += 1
                            coverage["occurrences"] += 1
                            occurrence = {"path": relative, "line": bisect_left(newline_offsets, hit.start) + 1,
                                          "start": hit.start, "end": hit.end, "rule_id": hit.rule_id,
                                          "rules": [hit.rule_id], "evidence_levels": [], "reason_codes": [],
                                          "context_kinds": []}
                            occurrence_records[occurrence_key] = occurrence
                            item["occurrences"].append(occurrence)
                        else:
                            occurrence = occurrence_records[occurrence_key]
                            if hit.rule_id not in occurrence["rules"]:
                                occurrence["rules"].append(hit.rule_id)
                        for target in (item, occurrence):
                            for name, additions in (("evidence_levels", (hit.evidence_level,)),
                                                    ("reason_codes", hit.reason_codes),
                                                    ("context_kinds", (hit.context_kind,))):
                                for addition in additions:
                                    if addition not in target[name]:
                                        target[name].append(addition)
                        item["manual_confirm"] |= not reliable
                        item["allowlisted"] &= (snapshot.matches_finding(hit, (segment,))
                                                or snapshot.manual_match(hit, (segment,)))
                        for name, val in (("rules", hit.rule_id), ("categories", hit.category)):
                            if val not in item[name]:
                                item[name].append(val)
                        if ACTION_SEVERITY[hit.recommended_action] > ACTION_SEVERITY[Action(item["risk"])]:
                            item["risk"] = hit.recommended_action.value
                    if complete:
                        coverage["scanned"].append(relative)
                    else:
                        coverage["limited"].append(relative)
                    if stopped:
                        return
                except OSError:
                    coverage["errors"].append({"path": relative, "reason": "read_failed"})
        except OSError:
            coverage["errors"].append({"path": directory.relative_to(store.workspace).as_posix(), "reason": "directory_unreadable"})

    visit(store.workspace, 0)
    coverage["unique_values"] = len(merged)
    gaps = any(coverage[name] for name in ("unsupported", "limited", "errors", "links")) or stopped
    status = "cancelled" if was_cancelled else "partial" if gaps else "complete"
    if coverage["errors"] and not coverage["scanned"] and not merged and not was_cancelled:
        status = "failed"
    return ScanResult(snapshot.project_id, rule_version, snapshot.version, status, coverage,
                      list(merged.values()), values, time.monotonic() + limits.details_ttl_seconds)
