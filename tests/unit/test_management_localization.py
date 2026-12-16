"""Localization changes only presentation, never management inspection results."""
import asyncio
from uuid import uuid4

from aiohttp import ClientSession, CookieJar

from miniguard.management.app import ManagementServer


def test_localization_assets_errors_and_inspection_invariance(tmp_path, monkeypatch):
    async def run():
        workspace = tmp_path / "project"
        workspace.mkdir()
        server = ManagementServer(tmp_path / "data", workspace, protected=False,
                                  browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        await server.start(0)
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                response = await client.get(server.origin + "/static/i18n.js")
                assert response.status == 200
                assert "javascript" in response.headers["Content-Type"]
                assert response.headers["Cache-Control"] == "no-store"
                response = await client.get(server.origin + "/api/config")
                assert response.status == 401
                assert (await response.json())["error_code"] == "http_401"
                response = await client.post(server.origin + "/api/login",
                    headers={"Origin": server.origin}, json={"code": server.pairing_code})
                headers = {"Origin": server.origin, "X-CSRF-Token": (await response.json())["csrf"]}
                results = []
                for language in ("zh-CN", "en", "ja"):
                    response = await client.post(server.origin + "/api/test",
                        headers={**headers, "Accept-Language": language},
                        json={"text": "demo@example.invalid", "entry_type": "agent_launcher"})
                    assert response.status == 200
                    results.append(await response.json())
                assert results[0] == results[1] == results[2]
                assert results[0]["decision"] == "block"
                assert results[0]["text"] is None
                response = await client.put(server.origin + "/api/config", headers=headers,
                    json={"expected_version": 999})
                assert response.status == 400
                assert (await response.json())["error_code"] == "configuration_conflict"
                response = await client.post(server.origin + "/api/test", headers=headers,
                    json={"text": 42})
                body = await response.json()
                assert body["error_code"] == "invalid_input"
                assert body["message_params"] == {}
                def fail():
                    raise RuntimeError("secret-not-for-display")
                monkeypatch.setattr(server.config, "read", fail)
                response = await client.get(server.origin + "/api/config")
                assert response.status == 500
                body = await response.json()
                assert body["error_code"] == "operation_failed"
                assert "secret-not-for-display" not in str(body)
        finally:
            await server.stop()
    asyncio.run(run())
