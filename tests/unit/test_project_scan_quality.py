"""Regression coverage for project candidate quality and scan budgets."""
from pathlib import Path

import pytest

from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, Finding
from miniguard.projects import ProjectStore, ScanLimits, scan_project


@pytest.fixture
def project(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return ProjectStore(tmp_path / "data", workspace, protected=False)


def test_default_excludes_pytest_outputs_but_reads_env(project):
    (project.workspace / ".pytest_tmp_browser").mkdir()
    (project.workspace / ".pytest_tmp_browser" / "noise.txt").write_text("noise@example.invalid")
    (project.workspace / ".env").write_text("real@example.invalid")
    result = scan_project(project)
    assert ".pytest_tmp_browser" in result.coverage["ignored"]
    assert result.coverage["scanned"] == [".env"]
    assert len(result.findings) == 1


def test_repeated_value_does_not_exhaust_unique_budget(project):
    (project.workspace / "first.txt").write_text("a@example.invalid\n" * 20)
    (project.workspace / "second.txt").write_text("b@example.invalid")
    result = scan_project(project, limits=ScanLimits(max_findings=2))
    assert result.status == "complete"
    assert result.coverage["unique_values"] == 2
    assert result.coverage["occurrences"] == 21
    assert result.coverage["rule_hits"] == 21


def test_same_span_multiple_rules_is_one_occurrence(project):
    class Detector:
        def detect(self, segment):
            return [Finding("custom." + rule, "other", segment.field_path,
                            0, len(segment.text), "ignored", Action.MASK)
                    for rule in ("one", "two")]
    (project.workspace / "data.txt").write_text("same")
    result = scan_project(project, DetectionPipeline([Detector()]))
    item = result.findings[0]
    assert item["count"] == 1 and item["hit_count"] == 2
    assert item["occurrences"][0]["rules"] == ["custom.one", "custom.two"]


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "gb18030"])
def test_supported_project_encodings(project, encoding):
    (project.workspace / "legacy.txt").write_bytes("联系 demo@example.invalid".encode(encoding))
    result = scan_project(project)
    assert result.status == "complete"
    assert result.value(result.findings[0]["id"]) == "demo@example.invalid"
    assert sum(result.coverage["encodings"].values()) == 1


def test_config_files_before_generated_directories(project):
    (project.workspace / "aaa-generated").mkdir()
    (project.workspace / "aaa-generated" / "noise.txt").write_text("noise@example.invalid")
    (project.workspace / "z.env").write_text("real@example.invalid")
    result = scan_project(project, limits=ScanLimits(max_files=1))
    assert result.coverage["scanned"] == ["z.env"]
    assert result.coverage["stop_reason"] == "file_limit"


@pytest.mark.parametrize("limits,reason", [
    (ScanLimits(max_occurrences=2), "occurrence_limit"),
    (ScanLimits(max_rule_hits=2), "rule_hit_limit"),
])
def test_repeated_hits_still_have_resource_limits(project, limits, reason):
    (project.workspace / "file.txt").write_text("a@example.invalid\n" * 3)
    result = scan_project(project, limits=limits)
    assert result.status == "partial"
    assert result.coverage["stop_reason"] == reason
    assert result.coverage["limited"] == ["file.txt"]


def test_overlong_candidate_requires_manual_confirmation(project):
    class Detector:
        def detect(self, segment):
            return [Finding("custom.large", "other", segment.field_path,
                            0, len(segment.text), "ignored", Action.MASK)]
    (project.workspace / "file.txt").write_text("a" * 65537)
    result = scan_project(project, DetectionPipeline([Detector()]))
    # The stored value limit still applies, so this is manual-only.
    assert result.findings[0]["manual_confirm"]


def test_scan_preserves_evidence_without_plaintext(project):
    class Detector:
        def detect(self, segment):
            assert segment.content_hint == "sample.py"
            return [Finding("custom.evidence", "api_key", segment.field_path,
                            0, len(segment.text), "ignored", Action.BLOCK,
                            evidence_level=level, reason_codes=(reason,), context_kind="code")
                    for level, reason in (("strong_format", "known_prefix"),
                                          ("explicit_literal", "string_literal"))]
    (project.workspace / "sample.py").write_text("synthetic-value")
    result = scan_project(project, DetectionPipeline([Detector()], allow_evasion_decode=False))
    item = result.public()["findings"][0]
    assert item["evidence_levels"] == ["strong_format", "explicit_literal"]
    assert item["reason_codes"] == ["known_prefix", "string_literal"]
    assert item["context_kinds"] == ["code"]
    assert item["occurrences"][0]["evidence_levels"] == item["evidence_levels"]
    assert "synthetic-value" not in repr(result.public())
