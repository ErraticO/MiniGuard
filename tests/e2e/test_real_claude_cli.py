"""Live integration test running the real local `claude.cmd` CLI through MiniGuard."""

from __future__ import annotations

import asyncio
import json
import shutil
import sys

from aiohttp import web
import pytest

from miniguard.domain.models import Mode
from miniguard.domain.policy import PolicySet
from miniguard.launcher.runner import run_protected_command
from miniguard.projects import ProjectStore

_CLAUDE_BIN = shutil.which("claude.cmd") or shutil.which("claude")


@pytest.mark.skipif(_CLAUDE_BIN is None, reason="Real claude CLI is not installed in PATH")
def test_real_claude_cli_allowlist_and_block(tmp_path, monkeypatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.chdir(tmp_path)
    for key in list(__import__('os').environ):
        if key.startswith(('ANTHROPIC_', 'OPENAI_', 'CLAUDE_', 'CODEX_', 'MINIGUARD_')):
            monkeypatch.delenv(key)
    home = tmp_path / 'claude-home'
    home.mkdir()
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(home))
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:1')
    monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:1')
    monkeypatch.setenv('NO_PROXY', '127.0.0.1,localhost')
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    store = ProjectStore(tmp_path / 'data', workspace, protected=False)
    for value in ('demo_user', '13800000000'):
        store.add(value, 'test_data', store.read()['version'])

    async def _run() -> None:
        upstream_requests: list[tuple[str, dict[str, str], dict[str, object]]] = []

        async def _mock_anthropic(request: web.Request) -> web.StreamResponse:
            body_bytes = await request.read()
            if "messages" in request.path and "count_tokens" not in request.path:
                payload = json.loads(body_bytes.decode("utf-8"))
                upstream_requests.append((request.path_qs, dict(request.headers), payload))
                if payload.get("stream"):
                    stream = web.StreamResponse(
                        status=200,
                        headers={"Content-Type": "text/event-stream; charset=utf-8"},
                    )
                    await stream.prepare(request)
                    events = [
                        (
                            "message_start",
                            {
                                "type": "message_start",
                                "message": {
                                    "id": "msg_real_test",
                                    "type": "message",
                                    "role": "assistant",
                                    "content": [],
                                    "model": payload.get("model", "claude-sonnet-4-5"),
                                    "stop_reason": None,
                                    "usage": {"input_tokens": 10, "output_tokens": 1},
                                },
                            },
                        ),
                        (
                            "content_block_start",
                            {
                                "type": "content_block_start",
                                "index": 0,
                                "content_block": {"type": "text", "text": ""},
                            },
                        ),
                        (
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": "MOCK_CLAUDE_E2E_OK"},
                            },
                        ),
                        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                        (
                            "message_delta",
                            {
                                "type": "message_delta",
                                "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                                "usage": {"output_tokens": 5},
                            },
                        ),
                        ("message_stop", {"type": "message_stop"}),
                    ]
                    for ename, edata in events:
                        await stream.write(
                            f"event: {ename}\ndata: {json.dumps(edata)}\n\n".encode("utf-8")
                        )
                    await stream.write_eof()
                    return stream
                return web.json_response(
                    {
                        "id": "msg_real_test",
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "text", "text": "MOCK_CLAUDE_E2E_OK"}],
                        "model": payload.get("model", "claude-sonnet-4-5"),
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 10, "output_tokens": 5},
                    }
                )
            return web.json_response({"input_tokens": 10})

        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", _mock_anthropic)
        runner = web.AppRunner(app, shutdown_timeout=0.5)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        mock_port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

        assert _CLAUDE_BIN is not None
        # 1. Approved exact values pass unchanged through the real CLI.
        rc_ok = await asyncio.to_thread(
            run_protected_command,
            [
                _CLAUDE_BIN,
                "--bare",
                "-p",
                "Analyze demo_user phone 13800000000",
                "--no-session-persistence",
                "--max-turns",
                "1",
            ],
            upstream_base_url=f"http://127.0.0.1:{mock_port}",
            upstream_api_key_provider=lambda _h: "sk-ant-real-e2e-999",
            anthropic_upstream_base_url=f"http://127.0.0.1:{mock_port}",
            anthropic_api_key_provider=lambda _h: "sk-ant-real-e2e-999",
            project_store=store,
            policy=PolicySet(mode=Mode.AUTO),
            accounts_provider=lambda: ("demo_user",),
        )
        assert rc_ok == 0
        assert len(upstream_requests) >= 1
        _path, hdrs, payload = upstream_requests[-1]
        assert hdrs["x-api-key"] == "sk-ant-real-e2e-999"
        serialized_msgs = json.dumps(payload["messages"], ensure_ascii=False)
        assert "Analyze demo_user phone 13800000000" in serialized_msgs
        assert "〔账号1〕" not in serialized_msgs
        assert "〔手机号1〕" not in serialized_msgs

        # 2. Unapproved PII and secrets both send zero requests upstream.
        for prompt in ("Use phone 13900000000", "Use key sk-test-fakekey12345678"):
            before = len(upstream_requests)
            rc_block = await asyncio.to_thread(
                run_protected_command,
                [
                    _CLAUDE_BIN,
                    "--bare",
                    "-p",
                    prompt,
                    "--no-session-persistence",
                    "--max-turns",
                    "1",
                ],
                upstream_base_url=f"http://127.0.0.1:{mock_port}",
                upstream_api_key_provider=lambda _h: "sk-ant-real-e2e-999",
                anthropic_upstream_base_url=f"http://127.0.0.1:{mock_port}",
                anthropic_api_key_provider=lambda _h: "sk-ant-real-e2e-999",
                project_store=store,
                policy=PolicySet(mode=Mode.AUTO),
            )
            assert rc_block != 0
            assert len(upstream_requests) == before
        await runner.cleanup()

    asyncio.run(_run())
