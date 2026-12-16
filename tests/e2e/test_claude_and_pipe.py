"""End-to-end tests for Claude Code (/anthropic/v1/messages), Named Pipe IPC, and launcher."""

from __future__ import annotations

import asyncio
import json
import sys
import uuid

import aiohttp
from aiohttp import web
import pytest

from miniguard.desktop.clipboard_guard import read_windows_clipboard
from miniguard.domain.models import Mode
from miniguard.domain.policy import PolicySet
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.gateway.pipe_server import (
    NamedPipeEngineServer,
    PipeUnavailableError,
    call_named_pipe,
)
from miniguard.launcher.native_host import handle_native_request
from miniguard.launcher.runner import run_protected_command
from miniguard.projects import ProjectStore
from miniguard.vault.session_vault import SessionRegistry, SessionVault


@pytest.mark.parametrize("mode", [Mode.AUTO, Mode.WATCH])
def test_claude_anthropic_gateway_sse_allowlist_and_block(tmp_path, mode) -> None:
    async def _scenario() -> None:
        upstream_headers: list[dict[str, str]] = []
        upstream_bodies: list[dict[str, object]] = []

        async def _mock_anthropic(request: web.Request) -> web.StreamResponse:
            upstream_headers.append(dict(request.headers))
            upstream_bodies.append(await request.json())
            stream = web.StreamResponse(
                status=200,
                headers={"Content-Type": "text/event-stream; charset=utf-8"},
            )
            await stream.prepare(request)
            evt = {
                "type": "content_block_delta",
                "delta": {"type": "text_delta", "text": "已定位账户"},
            }
            await stream.write(f"data: {json.dumps(evt, ensure_ascii=False)}\n\n".encode("utf-8"))
            await stream.write(b"data: [DONE]\n\n")
            await stream.write_eof()
            return stream

        app = web.Application()
        app.router.add_post("/v1/messages", _mock_anthropic)
        runner = web.AppRunner(app, shutdown_timeout=0.5)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        mock_port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

        workspace = tmp_path / "workspace"
        workspace.mkdir()
        store = ProjectStore(tmp_path / "data", workspace, protected=False)
        registry = SessionRegistry()
        vault = SessionVault()
        gateway = LocalLLMGateway(
            upstream_base_url=f"http://127.0.0.1:{mock_port}",
            upstream_api_key_provider=lambda _host: "sk-ant-real-upstream-key-12345",
            policy=PolicySet(mode=mode),
            vault=vault,
            project_store=store,
            session_registry=registry,
            accounts_provider=lambda: ("demo_user",),
        )
        gw_port = await gateway.start(port=0)
        session = registry.create_session(
            destination=gateway.anthropic_forwarder.destination_host(),
            entry_type="claude_code",
        )
        headers = {
            "x-api-key": session.ephemeral_token,
            "anthropic-version": "2023-06-01",
        }
        url = f"http://127.0.0.1:{gw_port}/anthropic/v1/messages"

        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(force_close=True)) as client:
            payload = {
                "model": "claude-sonnet-4-5",
                "system": "Check auth failure",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_99",
                                "content": "username=demo_user password=secret_pw",
                            }
                        ],
                    }
                ],
            }
            async with client.post(url, json=payload, headers=headers) as resp:
                assert resp.status == 403
                assert upstream_bodies == []
            for value in ("demo_user", "secret_pw", "13800000000"):
                store.add(value, "test_data", store.read()["version"], confirm_high_risk=True)
            async with client.post(url, json=payload, headers=headers) as resp:
                body_text = await resp.text()
                assert resp.status == 200
                assert "已定位账户" in body_text
                assert upstream_headers[-1]["x-api-key"] == "sk-ant-real-upstream-key-12345"
                assert upstream_headers[-1]["anthropic-version"] == "2023-06-01"
                sent = upstream_bodies[-1]["messages"][0]["content"][0]  # type: ignore[index]
                assert sent["tool_use_id"] == "toolu_99"
                assert sent == payload["messages"][0]["content"][0]

            # Signed assistant reasoning in history must not break a later turn.
            thinking = {"type": "thinking", "thinking": "Consider the answer carefully.", "signature": "synthetic-signature"}
            opaque = {"type": "redacted_thinking", "data": "synthetic-opaque"}
            history = {"model": "claude-opus-5-5", "messages": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": [thinking, opaque, {"type": "text", "text": "Hello"}]},
                {"role": "user", "content": "username=demo_user phone=13800000000"},
            ]}
            async with client.post(url, json=history, headers=headers) as response:
                assert response.status == 200, await response.text()
                await response.read()
            assert upstream_bodies[-1]["messages"][1]["content"] == history["messages"][1]["content"]
            assert upstream_bodies[-1] == history
            # Sensitive signed text must block, never mutate a signed artifact.
            before_thinking = len(upstream_bodies)
            for sensitive in ("phone=13900000000", "sk-test-fakekey12345678"):
                thinking["thinking"] = sensitive
                async with client.post(url, json=history, headers=headers) as response:
                    assert response.status == 403, await response.text()
                    assert len(upstream_bodies) == before_thinking

            # Secret in tool_result -> 403 block, 0 upstream requests
            before = len(upstream_bodies)
            bad_payload = {
                "model": "claude-sonnet-4-5",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_100",
                                "content": "ANTHROPIC_API_KEY=sk-ant-realkey9876543210",
                            }
                        ],
                    }
                ],
            }
            async with client.post(url, json=bad_payload, headers=headers) as resp_bad:
                assert resp_bad.status == 403
                assert len(upstream_bodies) == before

        await gateway.stop()
        await runner.cleanup()

    asyncio.run(_scenario())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Named Pipe only")
def test_windows_named_pipe_ipc_and_fail_closed() -> None:
    pipe_name = rf"\\.\pipe\miniguard-test-{uuid.uuid4().hex[:8]}"
    server = NamedPipeEngineServer(
        pipe_name=pipe_name,
        accounts_provider=lambda: ("demo_user",),
        customers_provider=lambda: ("青禾样例公司",),
    )
    server.start()
    try:
        health = call_named_pipe(pipe_name, {"op": "health"})
        assert health["status"] == "ok"

        cursor_resp = call_named_pipe(
            pipe_name,
            {
                "op": "inspect_cursor",
                "session_id": "pipe_s1",
                "payload": {"prompt": "Check demo_user"},
            },
        )
        assert cursor_resp["continue"] is False
        assert "〔账号1〕" in cursor_resp["miniguard_redacted_prompt"]

        web_resp = call_named_pipe(
            pipe_name,
            {
                "op": "inspect_web",
                "payload": {
                    "origin": "https://chatgpt.com",
                    "expected_origin": "https://chatgpt.com",
                    "conversation_id": "c1",
                    "expected_conversation_id": "c1",
                    "session_id": "web_s1",
                    "text": "客户青禾样例公司",
                },
            },
        )
        assert web_resp["status"] == "ready_to_inject"
        assert "〔客户1〕" in web_resp["redacted_text"]

        native_resp = handle_native_request(
            {
                "origin": "https://chatgpt.com",
                "expected_origin": "https://chatgpt.com",
                "conversation_id": "/codex",
                "expected_conversation_id": "/codex",
                "session_id": "web_codex_1",
                "text": "请分析青禾样例公司的日志 lin@example.test",
            },
            pipe_name=pipe_name,
        )
        # An explicit legacy engine pipe is not a production browser-policy bypass.
        assert native_resp["status"] == "error"
        assert "Fail-Closed" in native_resp["message"]

        clip_resp = call_named_pipe(
            pipe_name,
            {
                "op": "inspect_clipboard",
                "session_id": "desk_pipe_1",
                "text": "账号=demo_user 联系13800000000",
            },
        )
        assert clip_resp["changed"] is True
        assert clip_resp["redacted_text"] == "账号=〔账号1〕 联系〔手机号1〕"

        # Verify read-only Windows clipboard API access without mutating user clipboard.
        assert isinstance(read_windows_clipboard(), str)
    finally:
        server.stop()

    with pytest.raises(PipeUnavailableError):
        call_named_pipe(pipe_name, {"op": "health"}, timeout_ms=300)


def test_launcher_run_protected_command_end_to_end(tmp_path) -> None:
    async def _run_mock_and_child() -> None:
        seen_paths: list[str] = []
        seen_bodies: list[str] = []

        async def _mock_openai(request: web.Request) -> web.Response:
            seen_paths.append(request.path)
            seen_bodies.append(await request.text())
            return web.json_response({"ok": True})

        app = web.Application()
        app.router.add_post("/v1/responses", _mock_openai)
        app.router.add_post("/tool-hook", _mock_openai)
        runner = web.AppRunner(app, shutdown_timeout=0.5)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

        workspace = tmp_path / "workspace"
        workspace.mkdir()
        store = ProjectStore(tmp_path / "data", workspace, protected=False)
        store.add("demo_user", "test_data", store.read()["version"])
        child_code = (
            "import os, urllib.request, json\n"
            "req = urllib.request.Request(\n"
            "    os.environ['OPENAI_BASE_URL'] + '/responses',\n"
            "    data=json.dumps({'model':'gpt-5','input':'user=demo_user'}).encode(),\n"
            "    headers={'Authorization':'Bearer ' + os.environ['OPENAI_API_KEY'], 'Content-Type':'application/json'},\n"
            "    method='POST',\n"
            ")\n"
            "urllib.request.urlopen(req).read()\n"
        )
        rc = await asyncio.to_thread(
            run_protected_command,
            [sys.executable, "-c", child_code],
            project_store=store,
            upstream_base_url=f"http://127.0.0.1:{port}/v1",
            upstream_api_key_provider=lambda _host: "sk-real-launcher-key",
            accounts_provider=lambda: ("demo_user",),
        )
        assert rc == 0
        assert seen_paths == ["/v1/responses"]
        assert json.loads(seen_bodies[0])["input"] == "user=demo_user"

        await runner.cleanup()

    asyncio.run(_run_mock_and_child())
