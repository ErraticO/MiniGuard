"""Runtime evidence stays bounded, source-derived and submit-only."""
import asyncio
from dataclasses import replace
import json
import time
from unittest.mock import AsyncMock, Mock

from aiohttp import ClientSession, CookieJar, web
import pytest

from miniguard import block_reporting
from miniguard.domain.models import Action, FieldSegment, Finding
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.management.app import BLOCK_REPORT_PATH, ManagementServer
from miniguard.projects import ProjectStore
from miniguard.vault.session_vault import SessionRegistry


BASE = {"value": "opaque-local-value", "rule_id": "custom.first", "category": "custom", "high_risk": False}
META = {"evidence_levels": ["explicit_literal"], "reason_codes": ["scalar_assignment"],
        "context_kinds": ["env"], "can_allowlist": True}


def reporter(monkeypatch, opener):
    monkeypatch.setenv(block_reporting.REPORT_URL_ENV, "http://127.0.0.1:1234/internal/project-blocks")
    monkeypatch.setenv(block_reporting.REPORT_TOKEN_ENV, "x" * 32)
    monkeypatch.setattr(block_reporting, "build_opener", lambda *args: opener)
    return block_reporting.block_reporter_from_env()


def test_reporter_preserves_different_evidence_and_authorization(monkeypatch):
    opener = Mock()
    opener.open.return_value.__enter__ = Mock()
    opener.open.return_value.__exit__ = Mock(return_value=False)
    report = reporter(monkeypatch, opener)
    segment = FieldSegment("text", "prompt", BASE["value"])
    first = Finding("custom.first", "custom", "text", 0, len(segment.text), "unused", Action.TOKENIZE)
    second = replace(first, recommended_action=Action.BLOCK, evidence_level="strong_format",
                     reason_codes=("credential_format",), context_kind="json", can_authorize=False)
    report("request_1", [segment], [first, first, second])
    items = json.loads(opener.open.call_args.args[0].data)["items"]
    assert len(items) == 2
    assert items[0] == {**BASE, "evidence_levels": ["explicit_literal"], "reason_codes": [],
                        "context_kinds": ["unknown"], "can_allowlist": True, "manual_confirm": False}
    assert items[1]["can_allowlist"] is True and items[1]["manual_confirm"] is True
    assert items[1]["high_risk"] is True
    assert items[1]["reason_codes"] == ["credential_format"]


def test_reporter_marks_weakly_mapped_evidence_for_manual_review(monkeypatch):
    opener = Mock()
    opener.open.return_value.__enter__ = Mock()
    opener.open.return_value.__exit__ = Mock(return_value=False)
    report = reporter(monkeypatch, opener)
    segment = FieldSegment("text", "prompt", "raw-encoded-evidence")
    hit = Finding("evasion.base64", "api_key", "text", 0, len(segment.text), "decoded-secret", Action.BLOCK,
                  reason_codes=("encoded_content", "non_authorizable_span"), can_authorize=False)
    report("request", [segment], [hit])
    item = json.loads(opener.open.call_args.args[0].data)["items"][0]
    assert item["value"] == segment.text
    assert item["can_allowlist"] is True and item["manual_confirm"] is True
    assert "decoded-secret" not in str(item)


def test_reporter_enforces_total_size_and_item_count(monkeypatch):
    opener = Mock()
    opener.open.return_value.__enter__ = Mock()
    opener.open.return_value.__exit__ = Mock(return_value=False)
    report = reporter(monkeypatch, opener)
    for value, count in (("中" * 20000, 3), ("small", 100)):
        segment = FieldSegment("text", "prompt", value)
        hits = [Finding(f"custom.{i}", "custom", "text", 0, len(value), "unused", Action.BLOCK)
                for i in range(count)]
        report("request", [segment], hits)
        body = opener.open.call_args.args[0].data
        assert len(body) <= 250000
        assert 1 <= len(json.loads(body)["items"]) <= 64


@pytest.mark.parametrize("patch", [
    {"unknown": True}, {"can_allowlist": 1}, {"high_risk": 1},
    {"evidence_levels": "explicit_literal"}, {"evidence_levels": ["invented"]},
    {"reason_codes": ["arbitrary"]}, {"reason_codes": ["x" * 65]},
    {"context_kinds": [False]}, {"context_kinds": ["env"] * 33},
    {"value": "x" * 65537}, {"rule_id": "x" * 129}, {"value": ""},
])
def test_malformed_report_is_atomic(tmp_path, patch):
    async def run():
        server = ManagementServer(tmp_path / "data", tmp_path, protected=False)
        request = Mock()
        request.read = AsyncMock(
            return_value=json.dumps({"request_id": "r", "items": [BASE, {**BASE, **patch}]}).encode())
        with pytest.raises(ValueError):
            await server.report_block(request)
        assert server.block_records == {}
    asyncio.run(run())


def test_report_total_and_item_limits(tmp_path):
    async def run():
        server = ManagementServer(tmp_path / "data", tmp_path, protected=False)
        for body in (
            {"request_id": "r", "items": [BASE] * 65},
            {"request_id": "r", "items": [{**BASE, "value": "x" * 65536}] * 4},
            {"request_id": "r", "items": [{**BASE, "value": "中" * 20000}] * 3},
            {"request_id": "r", "items": [BASE], "unknown": True},
        ):
            with pytest.raises(ValueError):
                await server.report_block(Mock(read=AsyncMock(return_value=json.dumps(body, ensure_ascii=False).encode())))
            assert server.block_records == {}
    asyncio.run(run())


def test_local_legacy_new_reports_merge_and_approval_guards(tmp_path, monkeypatch):
    async def run():
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        server = ManagementServer(tmp_path / "data", workspace, protected=False)
        # Only HTTP is needed; avoid real browser-service registration or pipes.
        runner = web.AppRunner(server.build_app())
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        server.origin = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        token = "x" * 32
        server.block_report_tokens[token] = time.monotonic() + 60
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                response = await client.post(server.origin + "/api/login", headers={"Origin": server.origin},
                                             json={"code": server.pairing_code})
                headers = {"Origin": server.origin, "X-CSRF-Token": (await response.json())["csrf"]}
                async def send(items):
                    return await client.post(server.origin + BLOCK_REPORT_PATH,
                        headers={"Authorization": "Bearer " + token}, json={"request_id": "r", "items": items})
                assert (await send([BASE])).status == 200
                # Exercise the actual urllib reporter against loopback management.
                monkeypatch.setenv(block_reporting.REPORT_URL_ENV, server.origin + BLOCK_REPORT_PATH)
                monkeypatch.setenv(block_reporting.REPORT_TOKEN_ENV, token)
                segment = FieldSegment("text", "prompt", BASE["value"])
                hit = Finding("custom.second", "custom", "text", 0, len(segment.text), "unused", Action.BLOCK,
                              evidence_level="strong_format", reason_codes=("credential_format",), context_kind="env")
                await asyncio.to_thread(block_reporting.block_reporter_from_env(), "r2", [segment], [hit])
                blocks = await (await client.get(server.origin + "/api/project/blocks")).json()
                record = blocks["items"][0]
                assert BASE["value"] not in str(blocks)
                assert record["rule_id"] == BASE["rule_id"] and record["category"] == "custom"
                assert record["rules"] == ["custom.first", "custom.second"]
                assert record["categories"] == ["custom"] and record["count"] == 2
                assert record["high_risk"] is True and record["can_allowlist"] is True
                assert record["evidence_levels"] == ["strong_format"]
                assert record["reason_codes"] == ["credential_format"]
                assert record["context_kinds"] == ["env"]
                path = server.origin + "/api/project/approvals/block/" + record["id"]
                approval = {"reason": "test_data", "expected_version": 0, "confirm_high_risk": False}
                # Isolated value has no credential syntax: source risk must survive.
                assert (await client.post(path, headers=headers, json=approval)).status == 400
                assert (await client.post(path, headers=headers, json={**approval, "confirm_high_risk": True})).status == 200
                assert (await send([{**BASE, **META, "category": "password", "can_allowlist": False}])).status == 200
                assert (await send([BASE])).status == 200
                record = (await (await client.get(server.origin + "/api/project/blocks")).json())["items"][0]
                # A weakly mapped source becomes manual-only rather than
                # permanently unapprovable; it still needs explicit confirmation.
                assert record["can_allowlist"] is True and record["manual_confirm"] is True
                assert record["high_risk"] is True
                assert record["categories"] == ["custom", "password"]
                assert record["evidence_levels"] == ["strong_format", "explicit_literal"]
                assert record["reason_codes"] == ["credential_format", "scalar_assignment"]
                # Stale version is rejected; the same exact value is idempotent.
                assert (await client.post(path, headers=headers, json={**approval, "expected_version": 0})).status == 400
                assert server.projects.read()["version"] == 1
                assert (await client.post(path, headers=headers, json={**approval, "expected_version": 1,
                                                                     "confirm_high_risk": True})).status == 200
                assert server.projects.read()["version"] == 1
                assert (await send([{**BASE, "can_allowlist": "false"}])).status == 400
        finally:
            await runner.cleanup()
    asyncio.run(run())


def test_report_failure_never_changes_gateway_block(tmp_path, monkeypatch):
    async def run():
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        opener = Mock()
        opener.open.side_effect = OSError("local reporter unavailable")
        report = reporter(monkeypatch, opener)
        registry = SessionRegistry()
        gateway = LocalLLMGateway(upstream_base_url="http://127.0.0.1:1/v1",
            upstream_api_key_provider=lambda host: "unused", session_registry=registry,
            project_store=ProjectStore(tmp_path / "data", workspace, protected=False),
            accounts_provider=lambda: ("demo_user",), on_block=report)
        port = await gateway.start()
        token = registry.create_session(destination="local", entry_type="agent_launcher").ephemeral_token
        try:
            async with ClientSession() as client:
                response = await client.post(f"http://127.0.0.1:{port}/v1/responses",
                    headers={"Authorization": "Bearer " + token}, json={"input": "demo_user"})
                assert response.status == 403
                assert opener.open.called
        finally:
            await gateway.stop()
    asyncio.run(run())
