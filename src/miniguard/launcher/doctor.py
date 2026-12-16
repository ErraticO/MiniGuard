"""Synthetic end-to-end self-check (`miniguard doctor`) against a local Mock upstream."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import tempfile

import aiohttp
from aiohttp import web

from miniguard.audit.telemetry import AuditLogger
from miniguard.detection.formats import phone_backend_name
from miniguard.domain.models import Mode
from miniguard.domain.policy import PolicySet
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.vault.session_vault import SessionRegistry, SessionVault


@dataclass(frozen=True)
class DoctorCheckResult:
    """Single automated self-check result."""

    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class DoctorReport:
    """Overall self-check report from `miniguard doctor`."""

    phone_backend: str
    checks: tuple[DoctorCheckResult, ...]

    @property
    def all_passed(self) -> bool:
        return all(c.passed for c in self.checks)


async def run_doctor_checks() -> DoctorReport:
    """Run local synthetic checks verifying blocking, fail-closed, and zero leaks."""
    recorded_upstream_bodies: list[dict[str, object]] = []

    async def _mock_responses(request: web.Request) -> web.StreamResponse:
        body = await request.json()
        recorded_upstream_bodies.append(body)
        stream = web.StreamResponse(
            status=200,
            headers={"Content-Type": "text/event-stream; charset=utf-8"},
        )
        await stream.prepare(request)
        event = {
            "type": "response.output_item.done",
            "item": {
                "type": "function_call",
                "call_id": "call_mock_1",
                "name": "read_file",
                "arguments": '{"path":"auth.log"}',
            },
        }
        await stream.write(f"data: {json.dumps(event)}\n\n".encode("utf-8"))
        await stream.write(b"data: [DONE]\n\n")
        await stream.write_eof()
        return stream

    mock_app = web.Application()
    mock_app.router.add_post("/v1/responses", _mock_responses)
    mock_runner = web.AppRunner(mock_app, shutdown_timeout=0.5)
    await mock_runner.setup()
    mock_site = web.TCPSite(mock_runner, "127.0.0.1", 0)
    await mock_site.start()
    mock_port = int(mock_site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    checks: list[DoctorCheckResult] = []
    with tempfile.TemporaryDirectory(prefix="miniguard_doctor_") as tmp_dir:
        audit_path = Path(tmp_dir) / "audit.jsonl"
        vault = SessionVault()
        registry = SessionRegistry()
        audit_logger = AuditLogger(log_path=audit_path)

        gateway = LocalLLMGateway(
            upstream_base_url=f"http://127.0.0.1:{mock_port}/v1",
            upstream_api_key_provider=lambda _host: "sk-upstream-real-mock-key",
            policy=PolicySet(mode=Mode.AUTO),
            vault=vault,
            session_registry=registry,
            audit_logger=audit_logger,
            accounts_provider=lambda: ("demo_user",),
            customers_provider=lambda: ("青禾样例公司",),
        )
        gw_port = await gateway.start(port=0)
        session = registry.create_session(
            destination=gateway.forwarder.destination_host(),
            entry_type="doctor_codex",
        )
        gw_url = f"http://127.0.0.1:{gw_port}/v1/responses"
        headers = {"Authorization": f"Bearer {session.ephemeral_token}"}
        client_timeout = aiohttp.ClientTimeout(total=5.0)

        async with aiohttp.ClientSession(
            timeout=client_timeout,
            connector=aiohttp.TCPConnector(force_close=True),
        ) as client:
            # Check 1: safe first round passes; sensitive tool output is blocked intact.
            round1 = {"model": "gpt-5", "input": "分析最近两次登录失败的原因"}
            async with client.post(gw_url, json=round1, headers=headers) as r1:
                await r1.read()
                r1_ok = r1.status == 200

            round2 = {
                "model": "gpt-5",
                "input": [
                    {"type": "message", "role": "user", "content": "分析最近两次登录失败的原因"},
                    {
                        "type": "function_call",
                        "call_id": "call_log_1",
                        "name": "read_file",
                        "arguments": '{"path":"auth.log"}',
                    },
                    {
                        "type": "function_call_output",
                        "call_id": "call_log_1",
                        "output": (
                            "username=demo_user password=example-only error=ACCOUNT_LOCKED\n"
                            "username=demo_user 请回电13800000000 或 +86 138 0000 0000"
                        ),
                    },
                ],
            }
            async with client.post(gw_url, json=round2, headers=headers) as r2:
                await r2.read()
                r2_ok = r2.status == 403

            checks.append(
                DoctorCheckResult(
                    name="codex_two_round_blocking",
                    passed=r1_ok and r2_ok and recorded_upstream_bodies == [round1],
                    detail="Safe first round passed unchanged; sensitive tool output blocked without upstream delivery",
                )
            )

            # Check 2: Secret in round 2 must produce 0 upstream bytes
            before_count = len(recorded_upstream_bodies)
            round2_secret = {
                "model": "gpt-5",
                "input": [
                    {
                        "type": "function_call_output",
                        "call_id": "call_log_2",
                        "output": "API_KEY=sk-test-fakekey12345678",
                    }
                ],
            }
            async with client.post(gw_url, json=round2_secret, headers=headers) as r_sec:
                await r_sec.read()
                sec_ok = r_sec.status == 403 and len(recorded_upstream_bodies) == before_count
            checks.append(
                DoctorCheckResult(
                    name="secret_zero_byte_block",
                    passed=sec_ok,
                    detail="Secret in tool output blocked with HTTP 403 and 0 bytes sent upstream",
                )
            )

        # Check 3: Stopped gateway fails closed (never falls back to upstream)
        await gateway.stop()
        registry.close_session(session.session_id, vault)
        fail_closed_ok = False
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=2.0),
            connector=aiohttp.TCPConnector(force_close=True),
        ) as closed_client:
            try:
                async with closed_client.post(gw_url, json=round1, headers=headers) as _:
                    fail_closed_ok = False
            except (aiohttp.ClientError, TimeoutError, OSError):
                fail_closed_ok = len(recorded_upstream_bodies) == before_count
        checks.append(
            DoctorCheckResult(
                name="gateway_stopped_fail_closed",
                passed=fail_closed_ok,
                detail="Stopped gateway rejects requests instead of bypassing to upstream",
            )
        )

        # Check 4: Zero plaintext or secret residue on disk
        audit_text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
        forbidden = ("demo_user", "example-only", "13800000000", "sk-test-fakekey", "sk-upstream-real")
        residue_ok = vault.mapping_count(session.session_id) == 0 and not any(
            marker in audit_text for marker in forbidden
        )
        checks.append(
            DoctorCheckResult(
                name="zero_plaintext_residue",
                passed=residue_ok,
                detail="Session vault cleared and audit logs contain zero plaintext/secrets",
            )
        )

    await mock_runner.cleanup()
    return DoctorReport(phone_backend=phone_backend_name(), checks=tuple(checks))
