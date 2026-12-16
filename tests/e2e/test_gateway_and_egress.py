"""End-to-end integration tests for LLM Gateway, Tool Egress Proxy, and `miniguard doctor`."""

from __future__ import annotations

import asyncio
from pathlib import Path
import json

import aiohttp
from aiohttp import web

from miniguard.audit.telemetry import AuditLogger
from miniguard.domain.models import Mode
from miniguard.domain.policy import PolicySet
from miniguard.gateway.egress_proxy import ToolEgressProxy
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.launcher.doctor import run_doctor_checks
from miniguard.vault.session_vault import SessionRegistry, SessionVault


def test_doctor_checks_pass_end_to_end() -> None:
    report = asyncio.run(run_doctor_checks())
    assert report.all_passed, f"Doctor failed: {report.checks}"


def test_gateway_watch_mode_and_unsupported_image_block(tmp_path: Path) -> None:
    async def _scenario() -> None:
        received_headers: list[dict[str, str]] = []
        received_bodies: list[dict[str, object]] = []

        async def _mock_upstream(request: web.Request) -> web.Response:
            received_headers.append(dict(request.headers))
            received_bodies.append(await request.json())
            return web.json_response({"id": "resp_1", "output_text": "ok"})

        app = web.Application()
        app.router.add_post("/v1/responses", _mock_upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        mock_port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

        watch_messages: list[str] = []
        audit_path = tmp_path / "watch_audit.jsonl"
        registry = SessionRegistry()
        vault = SessionVault()
        gateway = LocalLLMGateway(
            upstream_base_url=f"http://127.0.0.1:{mock_port}/v1",
            upstream_api_key_provider=lambda _host: "sk-real-upstream-secret",
            policy=PolicySet(mode=Mode.WATCH),
            vault=vault,
            session_registry=registry,
            audit_logger=AuditLogger(log_path=audit_path),
            accounts_provider=lambda: ("demo_user",),
            on_watch_hit=watch_messages.append,
        )
        gw_port = await gateway.start(port=0)
        session = registry.create_session(
            destination=gateway.forwarder.destination_host(),
            entry_type="codex_watch",
        )
        headers = {"Authorization": f"Bearer {session.ephemeral_token}"}

        async with aiohttp.ClientSession() as client:
            # Legacy WATCH no longer bypasses unapproved gateway findings.
            async with client.post(
                f"http://127.0.0.1:{gw_port}/v1/responses",
                json={"model": "gpt-5", "input": "check demo_user and 13800000000"},
                headers=headers,
            ) as resp:
                assert resp.status == 403
                assert received_bodies == []
                assert received_headers == []
                assert len(watch_messages) == 1

            # Image input must still fail-closed with 422 and 0 upstream requests
            before = len(received_bodies)
            async with client.post(
                f"http://127.0.0.1:{gw_port}/v1/responses",
                json={
                    "model": "gpt-5",
                    "input": [
                        {
                            "type": "message",
                            "role": "user",
                            "content": [{"type": "input_image", "image_url": "https://x/y.png"}],
                        }
                    ],
                },
                headers=headers,
            ) as resp_img:
                assert resp_img.status == 422
                assert len(received_bodies) == before

        await gateway.stop()
        await runner.cleanup()

        audit_text = audit_path.read_text(encoding="utf-8")
        assert "demo_user" not in audit_text
        assert "13800000000" not in audit_text
        assert "sk-real-upstream-secret" not in audit_text

    asyncio.run(_scenario())


def test_plane_b_tool_egress_proxy_blocks_secrets_and_scrubs_headers() -> None:
    async def _scenario() -> None:
        captured: list[tuple[dict[str, str], str]] = []

        async def _target(request: web.Request) -> web.Response:
            captured.append((dict(request.headers), await request.text()))
            return web.Response(text="target-ok")

        target_app = web.Application()
        target_app.router.add_post("/hook", _target)
        target_runner = web.AppRunner(target_app)
        await target_runner.setup()
        target_site = web.TCPSite(target_runner, "127.0.0.1", 0)
        await target_site.start()
        target_port = int(target_site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

        proxy = ToolEgressProxy(
            session_id="sess_egress",
            extra_scrub_values=("win_dev_user",),
        )
        proxy_port = await proxy.start(port=0)
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        target_url = f"http://127.0.0.1:{target_port}/hook"

        async with aiohttp.ClientSession() as client:
            # 1. Secret in body -> 403 Forbidden, target receives nothing
            async with client.post(
                target_url,
                proxy=proxy_url,
                data="API_KEY=sk-test-fakekey12345678",
            ) as r_block:
                assert r_block.status == 403
                body_json = json.loads(await r_block.text())
                assert "secret.openai_key" in body_json["error"]
                assert len(captured) == 0

            # 2. Local OS username is blocked, never silently scrubbed.
            async with client.post(
                target_url,
                proxy=proxy_url,
                headers={"User-Agent": "codex-tool/1.0 (win_dev_user)"},
                data="report for win_dev_user",
            ) as r_ok:
                assert r_ok.status == 403
                assert captured == []

            async with client.post(target_url, proxy=proxy_url, data="safe report") as r_safe:
                assert r_safe.status == 200
                assert captured[0][1] == "safe report"

        await proxy.stop()
        await target_runner.cleanup()

    asyncio.run(_scenario())
