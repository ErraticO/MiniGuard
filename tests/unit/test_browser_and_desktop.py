"""Tests for Browser Native Messaging host, Desktop Clipboard guard, and Claude launcher."""

from __future__ import annotations

import io
import json
from pathlib import Path

from miniguard.desktop import clipboard_guard
from miniguard.desktop.clipboard_guard import (
    sanitize_clipboard_text,
    sanitize_windows_clipboard_in_place,
)
from miniguard.domain.models import Action
from miniguard.launcher.native_host import (
    NATIVE_HOST_NAME,
    handle_native_request,
    install_native_messaging_manifest,
    read_native_message,
    write_native_message,
)
from miniguard.launcher.runner import prepare_command_for_gateway
from miniguard.vault.session_vault import SessionVault


def test_native_messaging_framing_and_fail_closed(tmp_path: Path) -> None:
    buf = io.BytesIO()
    sample = {"origin": "https://chatgpt.com", "text": "hello"}
    write_native_message(buf, sample)
    buf.seek(0)
    assert read_native_message(buf) == sample
    assert read_native_message(buf) is None

    # Offline pipe must fail closed cleanly preserving user draft
    offline = handle_native_request(sample, pipe_name=r"\\.\pipe\miniguard-nonexistent-test")
    assert offline["status"] == "error"
    assert "Fail-Closed" in offline["message"]

    manifest_path = install_native_messaging_manifest(
        extension_id="abcdefghijklmnop",
        install_dir=tmp_path / "native_host",
        register_windows_registry=False,
    )
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["name"] == NATIVE_HOST_NAME
    assert manifest["allowed_origins"] == ["chrome-extension://abcdefghijklmnop/"]
    assert Path(manifest["path"]).exists()


def test_native_request_dispatches_only_supported_operations(monkeypatch) -> None:
    from miniguard.launcher import native_host

    calls = []

    def fake_call(pipe_name, request, *, timeout_ms):
        calls.append((pipe_name, request, timeout_ms))
        return {"status": "ok"}

    monkeypatch.setattr(native_host, "call_named_pipe", fake_call)
    monkeypatch.setattr(native_host, "_status_request", lambda *a, **kw: {
        "status": "ok", "enabled": True, "epoch": 1, "service_instance": "service-1"})
    assert handle_native_request(
        {"op": "health", "text": "private draft"}, pipe_name="test-pipe", browser="chrome"
    ) == {"status": "ok"}
    assert calls.pop() == ("test-pipe", {"op": "health"}, 2000)

    for payload in ({"text": "draft"}, {"op": "inspect_web"}, {"op": "consume_web_release"}):
        assert handle_native_request(payload, pipe_name="test-pipe", browser="chrome") == {"status": "ok"}
        assert calls.pop() == (
            "test-pipe", {"op": payload.get("op", "inspect_web"), "payload": payload}, 2000
        )

    for op in ("unknown", "inspect_cursor", "", None, [], {}):
        assert handle_native_request({"op": op}, pipe_name="test-pipe", browser="chrome")["status"] == "error"
    assert calls == []


def test_native_health_fails_closed_when_pipe_is_offline(monkeypatch) -> None:
    from miniguard.launcher import native_host

    def offline(*args, **kwargs):
        raise native_host.PipeUnavailableError("offline")

    monkeypatch.setattr(native_host, "call_named_pipe", offline)
    assert handle_native_request({"op": "health"}, pipe_name="test-pipe", browser="chrome")["status"] == "error"


def test_clipboard_guard_sanitization_and_secret_block() -> None:
    vault = SessionVault()
    clean = sanitize_clipboard_text("hello world", session_id="desk_1", vault=vault)
    assert clean.decision == Action.ALLOW
    assert clean.changed is False

    pii = sanitize_clipboard_text(
        "username=demo_user password=secret_pw 13800000000",
        session_id="desk_1",
        vault=vault,
        accounts=("demo_user",),
    )
    assert pii.decision == Action.ALLOW
    assert pii.changed is True
    assert pii.redacted_text == "username=〔账号1〕 password=〔密码已移除〕 〔手机号1〕"

    sec = sanitize_clipboard_text(
        "OPENAI_API_KEY=sk-test-fakekey12345678",
        session_id="desk_1",
        vault=vault,
    )
    assert sec.decision == Action.BLOCK
    assert sec.redacted_text == ""


def test_windows_clipboard_in_place_roundtrip(monkeypatch) -> None:
    fake_clip = {"text": "账号=demo_user 联系13800000000"}
    monkeypatch.setattr(clipboard_guard, "read_windows_clipboard", lambda: fake_clip["text"])
    monkeypatch.setattr(
        clipboard_guard,
        "write_windows_clipboard",
        lambda val: fake_clip.__setitem__("text", val),
    )

    vault = SessionVault()
    res = sanitize_windows_clipboard_in_place(
        session_id="desk_win",
        vault=vault,
        accounts=("demo_user",),
    )
    assert res.decision == Action.ALLOW
    assert res.changed is True
    assert fake_clip["text"] == "账号=〔账号1〕 联系〔手机号1〕"

    fake_clip["text"] = "leak=sk-test-fakekey12345678"
    res_block = sanitize_windows_clipboard_in_place(
        session_id="desk_win",
        vault=vault,
        clear_on_block=True,
    )
    assert res_block.decision == Action.BLOCK
    assert fake_clip["text"] == ""


def test_prepare_command_for_claude_injects_settings_override() -> None:
    cmd = prepare_command_for_gateway(
        ["claude.cmd", "-p", "hi"],
        anthropic_base_url="http://127.0.0.1:18789/anthropic",
        session_token="sk-mg-session-abc",
    )
    assert cmd[0] == "claude.cmd"
    assert cmd[1] == "--settings"
    parsed = json.loads(cmd[2])
    assert parsed["env"]["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:18789/anthropic"
    assert parsed["env"]["ANTHROPIC_API_KEY"] == "sk-mg-session-abc"
    assert cmd[3:] == ["-p", "hi"]
