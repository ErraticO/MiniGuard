"""Audit safety, historical compatibility, and locked file lifecycle tests."""

from dataclasses import asdict
import json
import multiprocessing
from pathlib import Path

import pytest

from miniguard.audit.query import AuditQuery
from miniguard.audit.telemetry import AuditLogger, safe_destination
from miniguard.domain.models import Mode, RequestState, RuleHitSummary


def _record(logger, number=0, **extra):
    return logger.record(
        request_id=f"req_{number}", session_id="secret-session", entry_type="gateway",
        mode=Mode.WATCH, state=RequestState.RELEASED,
        destination="https://user:secret@example.com:8443/private/path?token=secret",
        rule_hits=(RuleHitSummary("rule.email", "email", 1),), latency_ms=1.234,
        upstream_bytes_sent=0, **extra,
    )


def _writer(path, start, count):
    logger = AuditLogger(Path(path))
    for number in range(start, start + count):
        _record(logger, number)


def test_legacy_call_unknown_evidence_and_destination(tmp_path):
    path = tmp_path / "audit.jsonl"
    event = _record(AuditLogger(path))
    assert event.destination == "example.com:8443"
    assert event.policy_version is None
    assert event.actual_actions is None
    assert event.processing_result is None
    assert event.delivery_status is None
    text = path.read_text(encoding="utf-8")
    for secret in ("secret", "private", "?token", "user:"):
        assert secret not in text
    row = AuditQuery(path).query()["items"][0]
    assert row["actual_actions"] is None
    assert row["delivery_status"] is None
    assert len(row["id"]) == 24


@pytest.mark.parametrize(("value", "expected"), [
    ("api.example.com", "api.example.com"),
    ("https://a:b@example.com/p?q=s#secret", "example.com"),
    ("http://[::1]:8080/path", "[::1]:8080"),
    ("example.com:1234/path?key=secret", "example.com:1234"),
    ("https://example.com:bad", ""), ("not a URL", ""),
])
def test_destination_projection(value, expected):
    assert safe_destination(value) == expected


def test_actual_actions_allowlist(tmp_path):
    path = tmp_path / "audit.jsonl"
    actions = [{"rule_id": "rule.email", "category": "email", "action": "mask", "count": 1,
                "raw_text": "never persist this"}]
    event = _record(AuditLogger(path), actual_actions=actions, policy_version="1.2.3",
                    processing_result="sanitized", delivery_status="delivery_unknown")
    assert event.actual_actions == [{k: v for k, v in actions[0].items() if k != "raw_text"}]
    assert "never persist" not in path.read_text()
    with pytest.raises(ValueError):
        _record(AuditLogger(path), actual_actions=[{"rule_id": "r", "category": "email",
                                                  "action": "mask", "count": "raw text"}])


def test_historical_projection_filters_and_stable_pagination(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    for number in range(7):
        _record(logger, number, processing_result="sanitized" if number % 2 else None)
    query = AuditQuery(path)
    before = query.query(limit=3)
    _record(logger, 7)
    assert query.query(limit=3)["items"] == before["items"]
    assert [r["request_id"] for r in query.query(offset=3, limit=3)["items"]] == ["req_3", "req_4", "req_5"]
    assert query.query({"entry_type": "gateway", "rule_id": "rule.email", "result": "sanitized"})["total"] == 3
    assert query.query({"delivery_status": "delivered"})["total"] == 0
    assert query.query({"start_time": "2099-01-01T00:00:00Z"})["total"] == 0
    assert query.query({"end_time": "2000-01-01T00:00:00Z"})["total"] == 0
    raw = asdict(_record(AuditLogger()))
    for key in ("policy_version", "actual_actions", "processing_result", "delivery_status"):
        raw.pop(key)
    raw["payload"] = "sensitive original text"
    raw["destination"] = "https://user:password@example.com/private?q=secret"
    raw["rule_hits"][0]["raw_text"] = "sensitive original text"
    path.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    result = query.export()
    assert result["items"][0]["actual_actions"] is None
    assert "sensitive" not in json.dumps(result)
    assert "password" not in json.dumps(result)
    assert result["items"][0]["destination"] == "example.com"


def test_bad_lines_and_incomplete_tail_explicit_without_leaking(tmp_path):
    path = tmp_path / "audit.jsonl"
    _record(AuditLogger(path))
    with path.open("ab") as handle:
        handle.write(b'not-json-secret\n{"timestamp":"secret"}\n{"payload":"secret')
    result = AuditQuery(path).query()
    assert result["total"] == 1
    assert [x["code"] for x in result["issues"]] == ["invalid_record", "invalid_record", "incomplete_line"]
    assert "secret" not in json.dumps(result)
    _record(AuditLogger(path), 2)
    result = AuditQuery(path).export()
    assert result["total"] == 2
    assert len(result["issues"]) == 3


def test_settings_rotation_capacity_clear_and_retention(tmp_path):
    path = tmp_path / "audit.jsonl"
    query = AuditQuery(path)
    settings = query.update_settings(max_bytes=1100, backup_count=2, retention_days=1)
    assert settings == AuditQuery(path).settings()
    logger = AuditLogger(path)
    for number in range(10):
        _record(logger, number)
    files = [p for p in tmp_path.iterdir() if p.name == path.name or p.suffix[1:].isdigit()]
    assert len(files) <= 3
    assert all(p.stat().st_size <= settings["max_bytes"] for p in files)
    assert query.export()["total"] >= 1
    assert not query.export()["issues"]
    old = path.with_name(path.name + ".2")
    raw = asdict(_record(AuditLogger()))
    raw["timestamp"] = "2000-01-01T00:00:00+00:00"
    old.write_text(json.dumps(raw) + "\n", encoding="utf-8")
    assert query.maintain()["deleted_records"] >= 1
    assert old.read_bytes() == b""
    cleared = query.clear()
    assert cleared["deleted_records"] > 0
    assert query.export()["total"] == 0
    assert query.settings() == settings
    _record(logger, 99)
    assert query.query()["total"] == 1


@pytest.mark.parametrize("changes", [{"max_bytes": -1}, {"backup_count": -1},
                                       {"retention_days": True}, {"unknown": 1}])
def test_invalid_settings(tmp_path, changes):
    with pytest.raises(ValueError):
        AuditQuery(tmp_path / "audit.jsonl").update_settings(changes)


@pytest.mark.parametrize("kwargs", [{"offset": -1}, {"limit": 0}, {"limit": 1001},
                                     {"filters": {"unknown": "x"}},
                                     {"filters": {"start_time": "yesterday"}},
                                     {"filters": {"end_time": "2026-01-01"}}])
def test_invalid_queries(tmp_path, kwargs):
    with pytest.raises(ValueError):
        AuditQuery(tmp_path / "audit.jsonl").query(**kwargs)


def test_cross_process_writes_and_rotation(tmp_path):
    path = tmp_path / "audit.jsonl"
    query = AuditQuery(path)
    query.update_settings(max_bytes=3000, backup_count=100, retention_days=0)
    context = multiprocessing.get_context("spawn")
    processes = [context.Process(target=_writer, args=(str(path), i * 20, 20)) for i in range(3)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(30)
        if process.is_alive():
            process.terminate()
            pytest.fail("audit writer deadlocked")
        assert process.exitcode == 0
    result = query.export()
    assert result["total"] == 60
    assert len({row["request_id"] for row in result["items"]}) == 60
    assert not result["issues"]


def test_zero_backup_and_explicit_empty_actions(tmp_path):
    path = tmp_path / "audit.jsonl"
    query = AuditQuery(path)
    query.update_settings(max_bytes=800, backup_count=0)
    logger = AuditLogger(path)
    _record(logger, 1, actual_actions=[])
    assert query.query()["items"][0]["actual_actions"] == []
    _record(logger, 2)
    assert [row["request_id"] for row in query.export()["items"]] == ["req_2"]
    assert not path.with_name(path.name + ".1").exists()


def test_corrupt_settings_fail_closed_and_oversize_not_written(tmp_path):
    path = tmp_path / "audit.jsonl"
    settings = path.with_name(path.name + ".settings.json")
    settings.write_text("not JSON")
    with pytest.raises(ValueError):
        _record(AuditLogger(path))
    assert not path.exists()
    settings.unlink()
    query = AuditQuery(path)
    query.update_settings(max_bytes=256)
    with pytest.raises(ValueError, match="exceeds"):
        _record(AuditLogger(path))
    assert query.export()["total"] == 0


def test_retention_uses_event_time_preserves_invalid_and_reports(tmp_path):
    path = tmp_path / "audit.jsonl"
    raw = asdict(_record(AuditLogger()))
    expired = {**raw, "timestamp": "2000-01-01T00:00:00Z", "request_id": "expired"}
    invalid = {**raw, "timestamp": "private-invalid-value"}
    missing = {k: v for k, v in raw.items() if k != "timestamp"}
    future = {**raw, "timestamp": "2099-01-01T00:00:00Z", "request_id": "future"}
    lines = [json.dumps(row).encode() + b"\n" for row in (expired, raw, invalid, missing, future)]
    lines += [b'not-json-private\n', b'{"partial":"private']
    path.write_bytes(b"".join(lines))
    query = AuditQuery(path)
    query.update_settings(retention_days=1)
    result = query.maintain()
    assert result["deleted_records"] == 1
    assert len(result["issues"]) == 4
    assert result["issues"][-1]["code"] == "incomplete_line"
    assert "private" not in json.dumps(result)
    assert path.read_bytes() == b"".join(lines[1:])
    assert [row["request_id"] for row in query.export()["items"]] == ["req_0", "future"]
    assert query.maintain()["deleted_records"] == 0
    assert not list(tmp_path.glob("*.retention.tmp"))


@pytest.mark.parametrize("processing_result", ["applied", "not_applied", "draft_prepared"])
@pytest.mark.parametrize("delivery_status", ["delivered", "unknown", "not_sent", "awaiting_resubmit"])
def test_adapter_execution_evidence_roundtrips(tmp_path, processing_result, delivery_status):
    path = tmp_path / "audit.jsonl"
    _record(AuditLogger(path), processing_result=processing_result, delivery_status=delivery_status)
    query = AuditQuery(path)
    result = query.export({"processing_result": processing_result, "delivery_status": delivery_status})
    assert result["total"] == 1
    assert result["items"][0]["processing_result"] == processing_result
    assert result["items"][0]["delivery_status"] == delivery_status
