"""Exercise the actual management HTTP boundary without touching user configuration."""
import asyncio
from uuid import uuid4

from aiohttp import ClientSession, CookieJar

from miniguard.management.app import ManagementServer


def test_management_http_security_and_workflow(tmp_path):
    async def run():
        workspace = tmp_path / "project"
        workspace.mkdir()
        server = ManagementServer(tmp_path / "data", workspace, protected=False, browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        port = await server.start(0)
        origin = f"http://127.0.0.1:{port}"
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                response = await client.get(origin + "/")
                assert response.status == 200
                assert "MiniGuard" in await response.text()
                assert response.headers["Cache-Control"] == "no-store"
                assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
                assert (await client.get(origin + "/static/app.js")).status == 200
                assert (await client.get(origin + "/static/unknown.txt")).status == 404
                assert (await client.get(origin + "/api/config")).status == 401
                assert (await client.get(origin + "/", headers={"Host": "evil.test"})).status == 403
                assert (await client.post(origin + "/api/login", json={"code": server.pairing_code})).status == 403
                assert (await client.post(origin + "/api/login", headers={"Origin": "null"}, json={"code": server.pairing_code})).status == 403
                response = await client.post(origin + "/api/login", headers={"Origin": origin}, json={"code": server.pairing_code})
                assert response.status == 200
                headers = {"Origin": origin, "X-CSRF-Token": (await response.json())["csrf"]}
                response = await client.get(origin + "/api/config")
                assert response.status == 200
                config = await response.json()
                assert (await client.put(origin + "/api/config", headers={"Origin": origin}, json={})).status == 403
                assert (await client.get(origin + "/api/config", headers={"Origin": "http://evil.test"})).status == 403
                rule = {"id": "project", "name": "Project", "pattern": r"DEMO-\d{4}", "enabled": True, "action": "tokenize", "entry_types": ["agent_launcher"]}
                response = await client.put(origin + "/api/config", headers=headers, json={"expected_version": config["version"], "rules": [rule]})
                assert response.status == 200, await response.text()
                config = await response.json()
                response = await client.post(origin + "/api/test", headers=headers, json={"text": "DEMO-2026 demo@example.invalid", "entry_type": "agent_launcher"})
                assert response.status == 200, await response.text()
                result = await response.json()
                assert result["local_only"] is True
                assert result["actual_count"] == 0
                assert result["decision"] == "block"
                assert result["unapproved_count"] == 2
                assert result["text"] is None
                response = await client.post(origin + "/api/dictionaries/accounts/preview", headers=headers, json={"text": "account_a\naccount_a\naccount_b"})
                assert response.status == 200
                preview = await response.json()
                assert len(preview["added"]) == 2
                response = await client.post(origin + "/api/dictionaries/accounts/apply", headers=headers, json={"token": preview["token"]})
                assert response.status == 200, await response.text()
                assert (await response.json())["items"] == ["account_a", "account_b"]
                assert (await client.get(origin + "/api/integrations")).status == 200
                assert (await client.get(origin + "/api/settings")).status == 200
                response = await client.get(origin + "/api/logs")
                assert response.status == 200, await response.text()
                assert (await response.json())["total"] == 0
                assert (await client.post(origin + "/api/logs/clear", headers=headers, json={})).status == 400
                assert (await client.post(origin + "/api/logs/clear", headers=headers, json={"confirm": "CLEAR"})).status == 200
                response = await client.put(origin + "/api/config", headers=headers, json={"expected_version": config["version"], "rules": [{**rule, "pattern": "["}]})
                assert response.status == 400
                # Built-in toggles share the optimistic configuration version and real test engine.
                from miniguard.detection.builtin_rules import BUILTIN_RULE_IDS
                assert {r["id"] for r in config["builtin_rules"]} == BUILTIN_RULE_IDS
                assert "secret.generic_assignment" in {r["id"] for r in config["builtin_rules"]}
                assert not {"account.local_list", "dict.customer_name"} & {r["id"] for r in config["builtin_rules"]}
                response = await client.put(origin + "/api/config", headers=headers, json={
                    "expected_version": config["version"], "builtin_rule_states": {"format.email": False}})
                assert response.status == 200, await response.text()
                toggled = await response.json()
                assert toggled["builtin_rule_states"] == {"format.email": False}
                assert toggled["builtin_rules"] == config["builtin_rules"]
                response = await client.post(origin + "/api/test", headers=headers, json={
                    "text": "demo@example.invalid", "entry_type": "agent_launcher"})
                assert (await response.json())["actual_count"] == 0
                assert (await client.put(origin + "/api/config", headers=headers, json={
                    "expected_version": config["version"], "builtin_rule_states": {}})).status == 400
                for states in (None, [], {"account.local_list": False}, {"format.email": "false"}):
                    assert (await client.put(origin + "/api/config", headers=headers, json={
                        "expected_version": toggled["version"], "builtin_rule_states": states})).status == 400
                # The test input is never persisted by the management service.
                for path in (tmp_path / "data").rglob("*"):
                    if path.is_file() and path.suffix != ".lock":
                        assert b"demo@example.invalid" not in path.read_bytes()
                assert (await client.post(origin + "/api/logout", headers=headers, json={})).status == 200
                assert (await client.get(origin + "/api/config")).status == 401
        finally:
            await server.stop()
    asyncio.run(run())


def test_pairing_rate_limit_and_code_consumed(tmp_path):
    async def run():
        server = ManagementServer(tmp_path / "data", tmp_path, protected=False, browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        await server.start(0)
        try:
            async with ClientSession() as client:
                for _ in range(5):
                    response = await client.post(server.origin + "/api/login", headers={"Origin": server.origin}, json={"code": "wrong"})
                    assert response.status == 401
                response = await client.post(server.origin + "/api/login", headers={"Origin": server.origin}, json={"code": server.pairing_code})
                assert response.status == 429
        finally:
            await server.stop()
    asyncio.run(run())


def test_browser_presence_survives_independent_management_logins(tmp_path, monkeypatch):
    async def run():
        server = ManagementServer(tmp_path / "data", tmp_path, protected=False,
                                  browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        monkeypatch.setattr(server.integrations, "list", lambda: [
            {"id": browser, "enabled": False, "configured": True, "status": "configured_unverified"}
            for browser in ("chrome", "edge")
        ])
        await server.start(0)
        try:
            registry = server.browser_service.registry
            leases = {browser: registry.open(browser, "1.2.3") for browser in ("chrome", "edge")}
            snapshots = []
            # Pairing is single-use and a fresh login revokes older sessions.
            # Use independent cookie jars, logging out before the next pairing.
            for ua in ("Mozilla/5.0 Chrome/132.0.0.0 Safari/537.36",
                       "Mozilla/5.0 Chrome/132.0.0.0 Safari/537.36 Edg/132.0.0.0"):
                async with ClientSession(cookie_jar=CookieJar(unsafe=True), headers={"User-Agent": ua}) as client:
                    response = await client.post(server.origin + "/api/login",
                        headers={"Origin": server.origin}, json={"code": server.pairing_code})
                    assert response.status == 200
                    headers = {"Origin": server.origin, "X-CSRF-Token": (await response.json())["csrf"]}
                    response = await client.get(server.origin + "/api/integrations")
                    assert response.status == 200
                    items = (await response.json())["items"]
                    snapshots.append(items)
                    assert all(item["extension_ready"] and item["connection_count"] == 1 for item in items)
                    assert all(item["status"] == "extension_ready" for item in items)
                    for browser, lease in leases.items():
                        assert lease["lease"] not in str(items)
                    # Deleted HTTP challenge/callback cannot create presence.
                    for path in ("/api/extensions/edge/challenge", "/extension/presence"):
                        assert (await client.post(server.origin + path, headers=headers, json={})).status == 404
                    assert (await client.post(server.origin + "/api/logout", headers=headers, json={})).status == 200
                    assert (await client.get(server.origin + "/api/integrations")).status == 401
                    assert all(registry.status(browser)["extension_ready"] for browser in leases)
            assert snapshots[0] == snapshots[1]
            registry.close("edge", leases["edge"]["connection_id"], leases["edge"]["lease"])
            assert not registry.status("edge")["extension_ready"]
            assert registry.status("chrome")["extension_ready"]
        finally:
            await server.stop()
    asyncio.run(run())
