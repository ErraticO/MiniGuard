"""Project identity, authorization, concurrency and bounded preflight contracts."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import os
from pathlib import Path
import sys

import pytest

from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment, Finding
from miniguard.projects import (
    DEFAULT_IGNORE_PATTERNS, ProjectConflictError, ProjectScanner, ProjectStore,
    ScanLimits, finding_value, is_ignored, scan_project,
)
from miniguard.vault.store import SecretStoreError


@pytest.fixture
def store(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return ProjectStore(tmp_path / "data", workspace, protected=False)


def hit(value="Example@Test.invalid", **kwargs):
    return Finding("format.email", "email", "body", 0, len(value), "WRONG_CANONICAL", Action.BLOCK, **kwargs)


def test_identity_reload_and_project_isolation(store, tmp_path):
    initial = store.read()
    store.add("Example@Test.invalid", "test_data", 0)
    alias = ProjectStore(tmp_path / "data", store.workspace / ".", protected=False)
    assert alias.project_id == initial["project_id"]
    assert alias.snapshot().matches("Example@Test.invalid")
    other = tmp_path / "other"
    other.mkdir()
    second = ProjectStore(tmp_path / "data", other, protected=False)
    assert second.project_id != store.project_id
    assert not second.snapshot().matches("Example@Test.invalid")
    assert json.loads(store.storage_path.read_text())["key"] != json.loads(second.storage_path.read_text())["key"]


def test_public_and_disk_never_store_values(store):
    value = "Example@Test.invalid"
    result = store.add(value, "known_content", 0)
    assert value not in store.storage_path.read_text()
    assert value not in repr(result)
    assert "key" not in result and "fingerprint" not in repr(result)
    assert "_key" not in repr(store.snapshot())
    assert result["entries"][0]["reason"] == "known_content"
    assert result["entries"][0]["preview"] == f"[redacted, {len(value)} chars]"
    result["entries"].clear()
    assert len(store.read()["entries"]) == 1


def test_exact_raw_span_not_canonical_or_normalized(store):
    value = "Example@Test.invalid"
    store.add(value, "test_data", 0)
    snap = store.snapshot()
    segment = FieldSegment("body", "text", value)
    assert snap.allows(hit(), (segment,))
    assert finding_value(hit(), (segment,)) == value
    assert not snap.matches(value.lower())
    assert not snap.matches(" " + value)
    assert not snap.allows(hit(), (FieldSegment("body", "text", value.lower()),))
    assert not snap.allows(hit(), (segment, segment))
    assert not snap.allows(replace(hit(), start=-1), (segment,))
    assert not snap.allows(replace(hit(), end=len(value) + 1), (segment,))
    assert not snap.allows(replace(hit(), start=True), (segment,))
    assert not snap.allows(replace(hit(), field_path="elsewhere"), (segment,))
    assert not snap.allows(replace(hit(), rule_id="evasion.base64.secret.openai_key"), (segment,))
    assert not snap.allows(replace(hit(), rule_id="secret.private_key"), (segment,))
    assert not snap.allows(replace(hit(), end=len(value) + 4), (FieldSegment("body", "text", value + "more"),))
    assert snap.allows(replace(hit(), rule_id="custom.other", category="other"), (segment,))


def test_revocation_versions_duplicates_and_stale_writes(store):
    first = store.add("one", "test_data", 0)
    old = store.snapshot()
    assert store.add("one", "known_content", 1)["version"] == 1
    with pytest.raises(ProjectConflictError):
        store.add("two", "test_data", 0)
    with pytest.raises(ProjectConflictError):
        store.remove(first["entries"][0]["id"], True)
    store.remove(first["entries"][0]["id"], 1)
    assert old.matches("one")
    assert not store.is_current(old)
    assert not store.snapshot().matches("one")
    with pytest.raises(KeyError):
        store.remove("missing", 2)


def test_concurrent_writers_cannot_lose_updates(store, tmp_path):
    stores = [ProjectStore(tmp_path / "data", store.workspace, protected=False) for _ in range(8)]
    def add(pair):
        i, current = pair
        try:
            current.add(str(i), "test_data", 0)
            return True
        except ProjectConflictError:
            return False
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(add, enumerate(stores))) == 1
    assert store.read()["version"] == 1
    assert len(store.read()["entries"]) == 1


def test_invalid_values_reasons_and_credential_confirmation(store):
    for value in ("", None, "x" * 65537):
        with pytest.raises(ValueError):
            store.add(value, "test_data", 0)
    with pytest.raises(ValueError):
        store.add("example", "safe", 0)
    token = "sk-" + "A" * 24
    with pytest.raises(ValueError, match="high-risk"):
        store.add(token, "test_data", 0)
    result = store.add(token, "test_data", 0, True)
    assert result["entries"][0]["high_risk_confirmed"]
    assert store.snapshot().matches(token)


def test_deleted_corrupt_and_wrong_identity_fail_closed(store):
    raw = store.storage_path.read_bytes()
    store.storage_path.unlink()
    with pytest.raises(FileNotFoundError):
        store.snapshot()
    store.storage_path.write_bytes(b"not json")
    with pytest.raises(SecretStoreError):
        store.read()
    doc = json.loads(raw)
    doc["workspace"] += "other"
    store.storage_path.write_text(json.dumps(doc))
    with pytest.raises(SecretStoreError):
        store.read()


def test_atomic_save_failure_keeps_old_store(store, monkeypatch):
    original = store.storage_path.read_bytes()
    def fail(*args):
        raise OSError("replacement failed")
    monkeypatch.setattr("miniguard.projects.os.replace", fail)
    with pytest.raises(OSError):
        store.add("one", "test_data", 0)
    assert store.storage_path.read_bytes() == original
    assert store.read()["version"] == 0
    assert not list(store.storage_path.parent.glob(".project_*.tmp"))


def test_workspace_and_storage_boundaries(store):
    with pytest.raises(ValueError):
        ProjectStore(store.workspace / "data", store.workspace, protected=False)
    old = store.workspace.with_name("moved")
    store.workspace.rename(old)
    store.workspace.mkdir()
    with pytest.raises(SecretStoreError):
        store.read()


@pytest.mark.skipif(sys.platform != "win32", reason="DPAPI requires Windows")
def test_real_dpapi_protects_key_and_metadata(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    store = ProjectStore(tmp_path / "data", workspace)
    store.add("example@test.invalid", "test_data", 0)
    raw = store.storage_path.read_bytes()
    assert b"test_data" not in raw and b"key" not in raw
    assert ProjectStore(tmp_path / "data", workspace).snapshot().matches("example@test.invalid")


@pytest.mark.parametrize("path,patterns,is_dir,expected", [
    ("nested/node_modules", DEFAULT_IGNORE_PATTERNS, True, True),
    ("node_modules.txt", DEFAULT_IGNORE_PATTERNS, False, False),
    ("a/file.txt", ["*.txt", "!file.txt"], False, False),
    ("a/file.txt", ["/file.txt"], False, False),
    ("a/b/file.txt", ["a/*.txt"], False, False),
    ("a/b/file.txt", ["a/**/*.txt"], False, True),
    ("a/file.txt", ["a/"], False, True),
    ("a", ["a/"], False, False),
])
def test_ignore_preview(path, patterns, is_dir, expected):
    assert is_ignored(path, patterns, is_dir=is_dir) is expected


def test_ignore_validation_and_version(store):
    for patterns in (["../outside"], ["C:/outside"], ["a\\b"], "*.txt", ["!"]):
        with pytest.raises(ValueError):
            store.set_ignores(patterns, 0)
    result = store.set_ignores(["ignore.txt"], 0)
    assert result["version"] == 1
    assert result["ignore_patterns"] == ["ignore.txt"]
    assert store.snapshot().unapproved([], ()) == ()


def test_scan_env_gitignore_merge_readonly_and_confirm(store):
    root = store.workspace
    (root / ".gitignore").write_text(".env\n")
    (root / ".env").write_text("Example@Test.invalid\nExample@Test.invalid")
    (root / "second.txt").write_text("Example@Test.invalid")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "ignored.txt").write_text("outside@test.invalid")
    before = {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    scanner = ProjectScanner(store, rule_version="rules-7")
    result = scanner.scan()
    assert result.status == "complete"
    assert result.rule_version == "rules-7"
    assert len(result.findings) == 1
    item = result.findings[0]
    assert item["count"] == 3 and not item["allowlisted"]
    assert {o["line"] for o in item["occurrences"]} == {1, 2}
    value = result.value(item["id"])
    assert value == "Example@Test.invalid"
    assert value not in repr(result) and value not in json.dumps(result.public())
    store.add(value, "test_data", 0)
    assert scanner.scan().findings[0]["allowlisted"]
    assert before == {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    result.clear_details()
    with pytest.raises(KeyError, match="expired"):
        result.value(item["id"])


def test_merge_multirule_and_encoded_require_manual_confirmation(store):
    class Detector:
        def detect(self, segment):
            return [Finding(rule, "api_key", segment.field_path, 0, len(segment.text), "ignored", action)
                    for rule, action in [("custom.one", Action.MASK), ("custom.two", Action.BLOCK),
                                         ("evasion.base64.secret.openai_key", Action.BLOCK)]]
    (store.workspace / "one.txt").write_text("same-value")
    store.add("same-value", "test_data", 0)
    result = scan_project(store, DetectionPipeline([Detector()]))
    item = result.findings[0]
    assert item["count"] == 1
    assert item["hit_count"] == 3
    assert len(item["occurrences"]) == 1
    assert item["risk"] == "block"
    # Every finding can now be approved, but encoded/mixed evidence never counts
    # as a reliable automatic match and demands explicit manual confirmation.
    assert item["manual_confirm"]
    # The plain-rule hit is still matched automatically by the stored exact value.
    assert item["allowlisted"]
    entry = store.read()["entries"][0]
    store.remove(entry["id"], store.read()["version"])
    item = scan_project(store, DetectionPipeline([Detector()])).findings[0]
    assert item["manual_confirm"] and not item["allowlisted"]


def test_scan_coverage_binary_decode_oversize_and_ignores(store):
    (store.workspace / "binary").write_bytes(b"\0binary")
    (store.workspace / "bad-utf8").write_bytes(b"\xff\xfe")
    (store.workspace / "huge").write_bytes(b"x" * 32)
    (store.workspace / "skip.txt").write_text("not read")
    store.set_ignores(["skip.txt"], 0)
    result = scan_project(store, limits=ScanLimits(max_file_bytes=16))
    assert result.status == "partial"
    assert set(result.coverage["unsupported"]) == {"binary", "bad-utf8"}
    assert result.coverage["limited"] == ["huge"]
    assert result.coverage["ignored"] == ["skip.txt"]
    assert result.coverage["scanned"] == []


@pytest.mark.parametrize("limits,reason", [
    (ScanLimits(max_files=1), "file_limit"),
    (ScanLimits(max_total_bytes=2), "byte_limit"),
    (ScanLimits(max_entries=1), "entry_limit"),
    (ScanLimits(max_findings=1), "finding_limit"),
])
def test_scan_budgets(store, limits, reason):
    for name in ("one.txt", "two.txt"):
        (store.workspace / name).write_text("a@test.invalid b@test.invalid")
    result = scan_project(store, limits=limits)
    assert result.status == "partial"
    assert result.coverage["stop_reason"] == reason
    assert len(result.findings) <= limits.max_findings
    assert sum(item["count"] for item in result.findings) <= limits.max_occurrences


def test_scan_cancel_and_time_and_expiry(store, monkeypatch):
    (store.workspace / "file").write_text("a@test.invalid")
    assert scan_project(store, cancelled=lambda: True).status == "cancelled"
    result = scan_project(store)
    finding_id = result.findings[0]["id"]
    monkeypatch.setattr("miniguard.projects.time.monotonic", lambda: result._expires_at + 1)
    with pytest.raises(KeyError):
        result.value(finding_id)
    assert not result.public()["details_available"]


def test_detector_failure_never_reports_complete_or_leaks(store):
    class Broken:
        def detect(self, segment):
            raise RuntimeError(segment.text)
    (store.workspace / "file").write_text("SECRET-RAW-VALUE")
    result = scan_project(store, DetectionPipeline([Broken()]))
    assert result.status == "failed"
    assert "SECRET-RAW-VALUE" not in repr(result.public())
    assert result.coverage["errors"] == [{"path": "file", "reason": "detection_failed"}]


def test_scan_skips_symlink_and_junction(store, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("outside@test.invalid")
    link = store.workspace / "linked"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        if sys.platform != "win32":
            pytest.skip("Symlink creation unavailable")
        import subprocess
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    try:
        result = scan_project(store)
        assert result.status == "partial"
        assert result.coverage["links"] == ["linked"]
        assert not result.findings
    finally:
        if link.is_symlink():
            link.unlink()
        else:
            os.rmdir(link)


def test_time_budget_is_partial(store, monkeypatch):
    clock = iter([0.0, 2.0, 2.0])
    monkeypatch.setattr("miniguard.projects.time.monotonic", lambda: next(clock))
    result = scan_project(store, limits=ScanLimits(max_seconds=1))
    assert result.status == "partial"
    assert result.coverage["stop_reason"] == "time_limit"


def test_depth_limit_and_explicit_ignore_do_not_fix_findings(store):
    directory = store.workspace / "nested"
    directory.mkdir()
    child = directory / "deeper"
    child.mkdir()
    (child / "file").write_text("a@test.invalid")
    assert scan_project(store).findings
    limited = scan_project(store, limits=ScanLimits(max_depth=1))
    assert limited.status == "partial"
    assert limited.coverage["limited"] == ["nested/deeper"]
    store.set_ignores(["nested/"], 0)
    ignored = scan_project(store)
    assert ignored.coverage["ignored"] == ["nested"]
    assert "nested/deeper/file" not in ignored.coverage["scanned"]


def test_actual_encoded_secret_remains_blocked(store):
    import base64
    token = "sk-" + "A" * 24
    encoded = base64.b64encode(token.encode()).decode()
    store.add(token, "test_data", 0, True)
    segment = FieldSegment("body", "text", encoded)
    hits = DetectionPipeline.default().inspect_segments((segment,))
    assert hits and any(h.rule_id.startswith("evasion.") for h in hits)
    assert store.snapshot().unapproved(hits, (segment,))
    # Even approving the encoded wrapper must not authorize an unmapped hit.
    store.add(encoded, "test_data", 1, True)
    assert store.snapshot().unapproved(hits, (segment,))


def test_read_failure_coverage_is_explicit(store, monkeypatch):
    (store.workspace / "file").write_text("a@test.invalid")
    original = os.open
    def denied(path, *args, **kwargs):
        if Path(path) == store.workspace / "file":
            raise PermissionError("no access")
        return original(path, *args, **kwargs)
    monkeypatch.setattr("miniguard.projects.os.open", denied)
    result = scan_project(store)
    assert result.status == "failed"
    assert result.coverage["errors"] == [{"path": "file", "reason": "read_failed"}]


@pytest.mark.parametrize("kwargs", [{"max_files": 0}, {"max_seconds": float("nan")}, {"max_depth": True}])
def test_invalid_scan_limits(kwargs):
    with pytest.raises(ValueError):
        ScanLimits(**kwargs)
