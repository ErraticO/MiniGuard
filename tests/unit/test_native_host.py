"""Native Messaging trust boundary tests without browser registration."""
import io
import json
from pathlib import Path
import sys
import uuid

import pytest

from miniguard.launcher import native_host as host


def gate(**changes):
    return {"status": "ok", "enabled": True, "epoch": "epoch-1",
            "service_instance": "instance-1", **changes}


@pytest.mark.parametrize("op", ["inspect_web", "consume_web_release"])
@pytest.mark.parametrize("after", [gate(enabled=False), gate(epoch="epoch-2"),
                                  gate(service_instance="instance-2"), {}, None])
def test_body_response_is_discarded_if_gate_changes(monkeypatch, op, after):
    calls = []
    def rpc(pipe, request, **kwargs):
        calls.append((pipe, request))
        if request["op"] == "gate_check":
            if len(calls) == 1:
                return gate()
            if after is None:
                raise host.PipeUnavailableError("offline")
            return after
        return {"status": "authorized", "redacted_text": "must not escape"}
    monkeypatch.setattr(host, "call_named_pipe", rpc)
    result = host.handle_native_request({"op": op}, browser="edge", pipe_name="engine")
    assert result["status"] == "error"
    assert "redacted_text" not in result
    assert [r["op"] for _, r in calls] == ["gate_check", op, "gate_check"]
    assert calls[0][0] == host.default_pipe_name() + "-browser-status"
    assert calls[0][1] == {"op": "gate_check", "browser": "edge"}


@pytest.mark.parametrize("before", [{}, gate(enabled=False), gate(service_instance=""),
                                   gate(epoch=None), None])
def test_no_engine_call_without_enabled_service(monkeypatch, before):
    calls = []
    def rpc(pipe, request, **kwargs):
        calls.append(request)
        if before is None:
            raise host.PipeUnavailableError("offline")
        return before
    monkeypatch.setattr(host, "call_named_pipe", rpc)
    assert host.handle_native_request({"text": "private"}, browser="chrome")["status"] == "error"
    assert calls == [{"op": "gate_check", "browser": "chrome"}]


def test_browserless_explicit_pipe_and_payload_browser_never_bypass(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("No RPC allowed without installed browser identity")
    monkeypatch.setattr(host, "call_named_pipe", forbidden)
    assert host.handle_native_request({"browser": "chrome"}, pipe_name="legacy")["status"] == "error"


def run_frames(payloads, **kwargs):
    incoming, outgoing = io.BytesIO(), io.BytesIO()
    for payload in payloads:
        host.write_native_message(incoming, payload)
    incoming.seek(0)
    host.run_stdio_loop(incoming, outgoing, **kwargs)
    outgoing.seek(0)
    responses = []
    while (response := host.read_native_message(outgoing)) is not None:
        responses.append(response)
    return responses


def test_presence_credentials_stay_local_and_eof_revokes(monkeypatch):
    calls = []
    def rpc(browser, op, **fields):
        calls.append((browser, op, fields))
        return {"status": "ok", "connection_id": "connection", "lease": "secret",
                "service_instance": "instance"}
    monkeypatch.setattr(host, "_status_request", rpc)
    responses = run_frames([
        {"op": "presence_open", "version": "0.1.0"}, {"op": "ping"},
        {"op": "inspect_web", "text": "must not relay"},
    ], browser="chrome", origin=host.EXTENSION_ORIGIN)
    assert responses[:2] == [{"status": "ok"}, {"status": "ok"}]
    assert responses[2]["status"] == "error"
    assert calls == [
        ("chrome", "presence_open", {"version": "0.1.0"}),
        ("chrome", "presence_ping", {"connection_id": "connection", "lease": "secret"}),
        ("chrome", "presence_close", {"connection_id": "connection", "lease": "secret"}),
    ]
    assert "secret" not in json.dumps(responses)


@pytest.mark.parametrize("payloads", [
    [{"op": "ping"}],
    [{"op": "presence_open", "version": "0.1.0", "browser": "edge"}],
    [{"op": "presence_open", "version": ""}],
    [{"op": "presence_open", "version": "x" * 129}],
])
def test_presence_rejects_browser_claims_and_bad_open_without_rpc(monkeypatch, payloads):
    monkeypatch.setattr(host, "_status_request", lambda *a, **kw: pytest.fail("unexpected RPC"))
    assert run_frames(payloads, browser="chrome", origin=host.EXTENSION_ORIGIN)[0]["status"] == "error"


def test_failed_ping_closes_existing_lease(monkeypatch):
    calls = []
    def rpc(browser, op, **fields):
        calls.append(op)
        if op == "presence_ping":
            raise host.PipeUnavailableError("service stopped")
        return {"status": "ok", "connection_id": "c", "lease": "l", "service_instance": "s"}
    monkeypatch.setattr(host, "_status_request", rpc)
    result = run_frames([{"op": "presence_open", "version": "1"}, {"op": "ping"}],
                        browser="edge", origin=host.EXTENSION_ORIGIN)
    assert result[-1]["status"] == "error"
    assert calls == ["presence_open", "presence_ping", "presence_close"]


@pytest.mark.parametrize("browser,origin", [(None, host.EXTENSION_ORIGIN),
    ("chrome", None), ("chrome", "chrome-extension://wrong/"),
    ("chrome", host.EXTENSION_ORIGIN.rstrip("/")), ("firefox", host.EXTENSION_ORIGIN)])
def test_stdio_rejects_unbound_or_wrong_origin_before_rpc(monkeypatch, browser, origin):
    monkeypatch.setattr(host, "call_named_pipe", lambda *a, **kw: pytest.fail("unexpected RPC"))
    assert run_frames([{"op": "health"}], browser=browser, origin=origin)[0]["status"] == "error"


@pytest.mark.parametrize("browser", ["chrome", "edge"])
def test_browser_launcher_binds_identity_and_forwards_origin(tmp_path, browser):
    manifest_path = host.install_native_messaging_manifest(
        extension_id=host.EXTENSION_ORIGIN.split("/")[2], browser=browser,
        install_dir=tmp_path, register_windows_registry=False, python_executable="python.exe")
    manifest = json.loads(manifest_path.read_text())
    launcher = Path(manifest["path"]).read_bytes().decode()
    assert f"--browser {browser} %*\r\n" in launcher
    assert manifest["allowed_origins"] == [host.EXTENSION_ORIGIN]
    assert "--browser" not in host.native_host_launcher_content("python.exe")
    assert "%*" not in host.native_host_launcher_content("python.exe")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows named pipes only")
def test_real_status_pipe_and_engine_roundtrip_without_registration(tmp_path, monkeypatch):
    from miniguard.management.browser_service import BrowserService
    from miniguard.gateway.pipe_server import NamedPipeEngineServer

    pipe = rf"\\.\pipe\miniguard-native-test-{uuid.uuid4().hex}"
    monkeypatch.setattr(host, "default_pipe_name", lambda: pipe)
    service = BrowserService(tmp_path, lambda browser: True, pipe_name=pipe + "-browser-status")
    engine = NamedPipeEngineServer(pipe_name=pipe)
    service.start()
    engine.start()
    try:
        assert run_frames([{"op": "presence_open", "version": "1"}, {"op": "ping"}],
                          browser="chrome", origin=host.EXTENSION_ORIGIN) == [
                              {"status": "ok"}, {"status": "ok"}]
        assert service.registry.status("chrome")["connection_count"] == 0
        assert host.handle_native_request({"op": "health"}, browser="chrome")["status"] == "ok"
        service.gate_provider = lambda browser: False
        assert host.handle_native_request({"op": "health"}, browser="chrome")["status"] == "error"
    finally:
        engine.stop()
        service.stop()
