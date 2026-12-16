"""Git identity collection uses mocked subprocesses, never the user's Git config."""

from __future__ import annotations

import subprocess
from unittest.mock import AsyncMock, Mock

import pytest

from miniguard.domain.policy import PolicySet
from miniguard.launcher import runner


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected"),
    [
        (0, "demo@example.invalid\n", "demo@example.invalid"),
        (0, "  demo@example.invalid\r\n", "demo@example.invalid"),
        (0, "\n", ""),
        (1, "", ""),
        (128, "demo@example.invalid\n", ""),
    ],
)
@pytest.mark.parametrize("bound_workspace", [False, True])
def test_git_email_query(monkeypatch, tmp_path, capsys, returncode, stdout, expected, bound_workspace):
    run = Mock(return_value=subprocess.CompletedProcess([], returncode, stdout, ""))
    monkeypatch.setattr(runner.subprocess, "run", run)
    monkeypatch.chdir(tmp_path)

    workspace = tmp_path if bound_workspace else None
    assert runner._git_email(workspace) == expected

    run.assert_called_once_with(
        ["git", "config", "--get", "user.email"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=2.0,
        check=False,
        **({"cwd": workspace} if workspace is not None else {}),
    )
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError("git unavailable"),
        PermissionError("git unavailable"),
        subprocess.TimeoutExpired(["git"], 2.0, output=b"demo@example.invalid"),
        subprocess.SubprocessError("query failed"),
        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte"),
    ],
)
def test_git_email_failure_is_silent(monkeypatch, capsys, error):
    run = Mock(side_effect=error)
    monkeypatch.setattr(runner.subprocess, "run", run)

    assert runner._git_email() == ""
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("git_result", ["email", "missing", "timeout", "unset"])
def test_launcher_passes_git_email_to_proxy(monkeypatch, tmp_path, capsys, git_result):
    gateway = Mock()
    gateway.policy = PolicySet()
    gateway.forwarder.destination_host.return_value = "example.invalid"
    gateway.start = AsyncMock(return_value=18001)
    gateway.stop = AsyncMock()
    monkeypatch.setattr(runner, "LocalLLMGateway", Mock(return_value=gateway))
    proxy = Mock()
    proxy.start = AsyncMock(return_value=18002)
    proxy.stop = AsyncMock()
    proxy_factory = Mock(return_value=proxy)
    monkeypatch.setattr(runner, "ToolEgressProxy", proxy_factory)
    monkeypatch.setenv("USERNAME", "demo_user")

    def run(command, **kwargs):
        assert kwargs["cwd"] == tmp_path.resolve()
        if command == ["git", "config", "--get", "user.email"]:
            if git_result == "missing":
                raise FileNotFoundError("git unavailable")
            if git_result == "timeout":
                raise subprocess.TimeoutExpired(command, 2.0)
            if git_result == "unset":
                return subprocess.CompletedProcess(command, 1, "", "")
            return subprocess.CompletedProcess(command, 0, "demo@example.invalid\n", "")
        assert command == ["demo-agent"]
        assert kwargs["env"]["HTTPS_PROXY"] == "http://127.0.0.1:18002"
        return subprocess.CompletedProcess(command, 7)

    run_mock = Mock(side_effect=run)
    monkeypatch.setattr(runner.subprocess, "run", run_mock)

    assert runner.run_protected_command(
        ["demo-agent"],
        upstream_base_url="https://example.invalid/v1",
        upstream_api_key_provider=lambda _: None,
        workspace=tmp_path,
    ) == 7

    expected_email = "demo@example.invalid" if git_result == "email" else ""
    assert proxy_factory.call_args.kwargs["extra_scrub_values"] == [
        "demo_user", expected_email,
    ]
    assert run_mock.call_count == 2
    gateway.stop.assert_awaited_once()
    proxy.stop.assert_awaited_once()
    assert capsys.readouterr() == ("", "")


def test_disabled_proxy_does_not_query_git(monkeypatch):
    gateway = Mock()
    gateway.policy = PolicySet()
    gateway.forwarder.destination_host.return_value = "example.invalid"
    gateway.start = AsyncMock(return_value=18001)
    gateway.stop = AsyncMock()
    monkeypatch.setattr(runner, "LocalLLMGateway", Mock(return_value=gateway))
    proxy_factory = Mock()
    monkeypatch.setattr(runner, "ToolEgressProxy", proxy_factory)
    run = Mock(return_value=subprocess.CompletedProcess(["demo-agent"], 0))
    monkeypatch.setattr(runner.subprocess, "run", run)

    assert runner.run_protected_command(
        ["demo-agent"],
        upstream_base_url="https://example.invalid/v1",
        upstream_api_key_provider=lambda _: None,
        enable_egress_proxy=False,
    ) == 0

    proxy_factory.assert_not_called()
    run.assert_called_once()
    assert run.call_args.args[0] == ["demo-agent"]
    gateway.stop.assert_awaited_once()
