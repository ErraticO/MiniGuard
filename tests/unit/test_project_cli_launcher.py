"""Explicit project launch binding and private local runtime notification tests."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
import json
import subprocess

from click.testing import CliRunner
import pytest

from miniguard import block_reporting, cli
from miniguard.domain.models import Action, FieldSegment, Finding
from miniguard.domain.policy import PolicySet
from miniguard.launcher import runner


@pytest.mark.parametrize("command", ["run", "watch", "serve"])
def test_project_commands_require_explicit_workspace(command):
    args = [command] + (["demo-tool"] if command != "serve" else [])
    result = CliRunner().invoke(cli.main, args)
    assert result.exit_code != 0
    assert "--workspace" in result.output


def test_launcher_binds_cwd_and_hides_management_capability(monkeypatch, tmp_path):
    gateway = Mock(policy=PolicySet())
    gateway.forwarder.destination_host.return_value = "example.invalid"
    gateway.start = AsyncMock(return_value=18001)
    gateway.stop = AsyncMock()
    factory = Mock(return_value=gateway)
    monkeypatch.setattr(runner, "LocalLLMGateway", factory)
    monkeypatch.setenv(block_reporting.REPORT_URL_ENV, "http://127.0.0.1:18790/internal/project-blocks")
    monkeypatch.setenv(block_reporting.REPORT_TOKEN_ENV, "private-capability-token")
    run = Mock(return_value=subprocess.CompletedProcess([], 0))
    monkeypatch.setattr(runner.subprocess, "run", run)
    store = SimpleNamespace(workspace=tmp_path)
    callback = Mock()
    assert runner.run_protected_command(["demo-tool"], upstream_base_url="https://example.invalid",
        upstream_api_key_provider=lambda _: None, project_store=store, on_block=callback,
        enable_egress_proxy=False) == 0
    assert factory.call_args.kwargs["project_store"] is store
    assert factory.call_args.kwargs["on_block"] is callback
    assert run.call_args.kwargs["cwd"] == tmp_path.resolve()
    assert block_reporting.REPORT_TOKEN_ENV not in run.call_args.kwargs["env"]
    assert block_reporting.REPORT_URL_ENV not in run.call_args.kwargs["env"]


@pytest.mark.parametrize("url", ["https://127.0.0.1:12/internal/project-blocks", "http://localhost:12/internal/project-blocks",
    "http://127.0.0.1:12/other", "http://127.0.0.1:12/internal/project-blocks?x=1",
    "http://user@127.0.0.1:12/internal/project-blocks", "http://127.0.0.1:12/internal/project-blocks#x"])
def test_report_url_rejects_other_destinations(monkeypatch, url):
    monkeypatch.setenv(block_reporting.REPORT_URL_ENV, url)
    monkeypatch.setenv(block_reporting.REPORT_TOKEN_ENV, "x" * 32)
    assert block_reporting.block_reporter_from_env() is None


def test_report_redirects_are_disabled():
    assert block_reporting._NoRedirect().redirect_request(None, None, 302, "", {},
        "http://example.invalid/") is None


def test_report_uses_exact_raw_slice_and_bounded_payload(monkeypatch):
    monkeypatch.setenv(block_reporting.REPORT_URL_ENV, "http://127.0.0.1:1234/internal/project-blocks")
    monkeypatch.setenv(block_reporting.REPORT_TOKEN_ENV, "x" * 32)
    opener = Mock()
    opener.open.return_value.__enter__ = Mock(return_value=Mock())
    opener.open.return_value.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(block_reporting, "build_opener", Mock(return_value=opener))
    report = block_reporting.block_reporter_from_env()
    segment = FieldSegment("text", "project", "secret@example.invalid")
    hit = Finding("format.email", "email", "text", 0, len(segment.text), "DO NOT REPORT CANONICAL", Action.TOKENIZE)
    report("req_1", [segment], [hit, replace(hit, rule_id="evasion.base64"), replace(hit, start=-1)])
    request = opener.open.call_args.args[0]
    payload = json.loads(request.data)
    assert payload["request_id"] == "req_1"
    assert len(payload["items"]) == 2
    normal, encoded = payload["items"]
    assert normal == {"value": segment.text, "rule_id": "format.email", "category": "email",
                      "high_risk": False, "can_allowlist": True, "manual_confirm": False,
                      "evidence_levels": ["explicit_literal"], "reason_codes": [], "context_kinds": ["unknown"]}
    assert encoded["value"] == segment.text
    assert encoded["rule_id"] == "evasion.base64"
    assert encoded["can_allowlist"] is True and encoded["manual_confirm"] is True
    assert "DO NOT REPORT CANONICAL" not in request.data.decode()
    assert opener.open.call_args.kwargs["timeout"] <= 1
    assert request.get_header("Authorization") == "Bearer " + "x" * 32
    assert len(request.data) < 256 * 1024


def _fake_preflight(monkeypatch, tmp_path, *, findings=(), status="complete"):
    result = Mock()
    result.public.return_value = {"coverage": {"scanned": [], "errors": []}, "status": status,
        "allowlist_version": 0, "findings": list(findings)}
    result.value.return_value = "RAW SECRET NEVER PRINTED"
    store = Mock(workspace=tmp_path)
    store.read.return_value = {"version": 0, "ignore_patterns": []}
    monkeypatch.setattr(cli, "ProjectStore", Mock(return_value=store))
    monkeypatch.setattr(cli, "ProjectScanner", Mock(return_value=Mock(scan=Mock(return_value=result))))
    active = SimpleNamespace(version="rules-v1", disabled_builtin_rules=())
    monkeypatch.setattr(cli, "SharedConfiguration", Mock(return_value=Mock(snapshot=Mock(return_value=(active, Mock())))))
    return store, result


@pytest.mark.parametrize("status,findings", [("partial", []), ("complete", [{"id": "item", "allowlisted": False}])])
def test_noninteractive_preflight_cannot_silently_accept_risk(monkeypatch, tmp_path, status, findings):
    store, result = _fake_preflight(monkeypatch, tmp_path, findings=findings, status=status)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    with pytest.raises(cli.click.ClickException):
        cli._project_preflight(tmp_path.parent, tmp_path, False, PolicySet(), Mock(), Mock())
    result.clear_details.assert_called_once()
    store.add.assert_not_called()


def test_explicit_skip_does_not_scan(monkeypatch, tmp_path):
    store, result = _fake_preflight(monkeypatch, tmp_path)
    assert cli._project_preflight(tmp_path.parent, tmp_path, True, PolicySet(), Mock(), Mock()) is store
    cli.ProjectScanner.assert_not_called()


def test_interactive_high_risk_needs_separate_confirmation(monkeypatch, tmp_path, capsys):
    item = {"id": "id1", "allowlisted": False, "risk": "block", "count": 1, "can_allowlist": True}
    store, result = _fake_preflight(monkeypatch, tmp_path, findings=[item])
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stderr, "isatty", lambda: True)
    monkeypatch.setattr(cli.click, "prompt", Mock(return_value="test_data"))
    confirm = Mock(return_value=True)
    monkeypatch.setattr(cli.click, "confirm", confirm)
    cli._project_preflight(tmp_path.parent, tmp_path, False, PolicySet(), Mock(), Mock())
    assert confirm.call_count == 1
    store.add.assert_called_once_with("RAW SECRET NEVER PRINTED", "test_data", 0, confirm_high_risk=True)
    assert "RAW SECRET NEVER PRINTED" not in capsys.readouterr().err
    result.clear_details.assert_called_once()
