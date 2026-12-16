"""Locked, allowlisted audit queries and local maintenance (no HTTP authorization)."""

from __future__ import annotations

from dataclasses import fields
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path

from miniguard.audit.telemetry import (
    AuditRecord, _log_files, _maintain, _read_settings, _settings_path,
    _summaries, _token, _validate_settings, audit_file_lock, safe_destination,
)


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("time must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid ISO-8601 time") from None
    if parsed.tzinfo is None:
        raise ValueError("time must include a timezone")
    return parsed.astimezone(timezone.utc)


def _project(raw: dict) -> dict:
    """Never return arbitrary historical fields, payloads or URL credentials."""
    result = {field.name: None for field in fields(AuditRecord)}
    result["timestamp"] = _time(raw.get("timestamp")).isoformat()
    for key in ("request_id", "session_id_hash", "entry_type", "mode", "state",
                "blocked_rule_id", "policy_version", "processing_result", "delivery_status"):
        result[key] = _token(raw.get(key))
    result["destination"] = safe_destination(raw.get("destination"))
    for key in ("latency_ms", "upstream_bytes_sent"):
        value = raw.get(key)
        if type(value) in (int, float) and math.isfinite(value) and value >= 0:
            result[key] = value
    for key in ("rule_hits", "actual_actions"):
        result[key] = _summaries(raw.get(key), actions=key == "actual_actions")
    return result


def _filters(filters: dict | None) -> dict:
    if filters is None:
        return {}
    if not isinstance(filters, dict):
        raise ValueError("filters must be an object")
    allowed = {"start_time", "end_time", "entry_type", "rule_id", "processing_result",
               "delivery_status", "result", "mode", "state"}
    if set(filters) - allowed:
        raise ValueError("unknown audit filter")
    result = dict(filters)
    for key in ("start_time", "end_time"):
        if key in result and result[key] is not None:
            result[key] = _time(result[key])
    if result.get("start_time") and result.get("end_time") and result["start_time"] > result["end_time"]:
        raise ValueError("start_time must not exceed end_time")
    for key in allowed - {"start_time", "end_time"}:
        if key in result and result[key] is not None and _token(result[key]) is None:
            raise ValueError(f"invalid audit filter: {key}")
    return result


def _matches(row: dict, filters: dict) -> bool:
    timestamp = _time(row["timestamp"])
    if filters.get("start_time") and timestamp < filters["start_time"]:
        return False
    if filters.get("end_time") and timestamp > filters["end_time"]:
        return False
    for key in ("entry_type", "processing_result", "delivery_status", "mode", "state", "result"):
        field = "processing_result" if key == "result" else key
        if filters.get(key) is not None and row[field] != filters[key]:
            return False
    rule_id = filters.get("rule_id")
    if rule_id is not None:
        ids = {hit["rule_id"] for hit in (row["rule_hits"] or []) + (row["actual_actions"] or [])}
        if rule_id not in ids and row["blocked_rule_id"] != rule_id:
            return False
    return True


class AuditQuery:
    """Queries use oldest-first physical append order, stable for equal timestamps.

    Each call reads one locked snapshot. Concurrent retention/clear can change later
    snapshots; offset pagination is not a persistent snapshot cursor.
    """

    def __init__(self, log_path: Path | str) -> None:
        self.log_path = Path(log_path)

    def _read(self, filters: dict) -> tuple[list[dict], list[dict]]:
        items, issues = [], []
        for file in _log_files(self.log_path):
            with file.open("rb") as handle:
                for line_number, line in enumerate(handle, 1):
                    issue = {"file": file.name, "line": line_number}
                    if not line.endswith(b"\n"):
                        issues.append({**issue, "code": "incomplete_line"})
                        continue
                    try:
                        raw = json.loads(line)
                        if not isinstance(raw, dict):
                            raise ValueError("not an event object")
                        row = _project(raw)
                    except (ValueError, TypeError, OverflowError, RecursionError):
                        issues.append({**issue, "code": "invalid_record"})
                        continue
                    row["id"] = hashlib.sha256(line).hexdigest()[:24]
                    if _matches(row, filters):
                        items.append(row)
        return items, issues

    def query(self, filters: dict | None = None, offset: int = 0, limit: int = 50) -> dict:
        if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("offset must be nonnegative and limit must be between 1 and 1000")
        filters = _filters(filters)
        with audit_file_lock(self.log_path):
            items, issues = self._read(filters)
        return {"items": items[offset:offset + limit], "total": len(items),
                "offset": offset, "limit": limit, "issues": issues}

    def export(self, filters: dict | None = None) -> dict:
        filters = _filters(filters)
        with audit_file_lock(self.log_path):
            items, issues = self._read(filters)
        return {"items": items, "total": len(items), "issues": issues}

    def clear(self) -> dict:
        """Caller must authorize/confirm before invoking; preserve settings and lock."""
        with audit_file_lock(self.log_path):
            items, issues = self._read({})
            files = _log_files(self.log_path)
            for file in files:
                file.unlink()
        return {"deleted_files": len(files), "deleted_records": len(items), "issues": issues}

    def settings(self) -> dict:
        with audit_file_lock(self.log_path):
            return _read_settings(self.log_path)

    def update_settings(self, settings: dict | None = None, **changes: int) -> dict:
        """Persist validated local settings, without implicitly deleting any records."""
        if settings is not None and not isinstance(settings, dict):
            raise ValueError("settings must be an object")
        updates = {**(settings or {}), **changes}
        with audit_file_lock(self.log_path):
            result = _validate_settings({**_read_settings(self.log_path), **updates})
            target = _settings_path(self.log_path)
            temporary = target.with_name(target.name + ".tmp")
            temporary.write_text(json.dumps(result), encoding="utf-8")
            temporary.replace(target)
        return result

    def maintain(self) -> dict:
        """Apply retention/capacity settings; HTTP confirmation belongs to caller."""
        report = {"deleted_records": 0, "issues": []}
        with audit_file_lock(self.log_path):
            settings = _read_settings(self.log_path)
            removed = _maintain(self.log_path, settings, report=report)
        return {"removed_files": removed, **report, "settings": settings}
