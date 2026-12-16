"""Project-bound exact authorization never rewrites or bypasses other findings."""
import asyncio

import aiohttp
from aiohttp import web

from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.projects import ProjectStore
from miniguard.vault.session_vault import SessionRegistry


def test_project_gateway_confirmation_and_isolation(tmp_path):
    async def scenario():
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        store = ProjectStore(tmp_path / "trusted", workspace, protected=False)
        received = []
        events = []

        async def upstream(request):
            received.append(await request.read())
            return web.json_response({"id": "ok"})

        app = web.Application()
        app.router.add_post("/v1/responses", upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        registry = SessionRegistry()
        gateway = LocalLLMGateway(
            upstream_base_url=f"http://127.0.0.1:{port}/v1",
            upstream_api_key_provider=lambda host: "local-test-upstream",
            session_registry=registry, project_store=store,
            accounts_provider=lambda: ("demo_user",),
            on_block=lambda *args: events.append(args),
        )
        gateway_port = await gateway.start()
        token = registry.create_session(destination="local", entry_type="agent_launcher").ephemeral_token
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        raw = b'{ "model": "local", "input": "demo_user" }'
        url = f"http://127.0.0.1:{gateway_port}/v1/responses"
        try:
            async with aiohttp.ClientSession() as client:
                async with client.post(url, data=raw, headers=headers) as response:
                    assert response.status == 403
                assert received == [] and len(events) == 1
                store.add("demo_user", "test_data", expected_version=0)
                async with client.post(url, data=raw, headers=headers) as response:
                    assert response.status == 200
                assert received == [raw]
                secret = "sk-test-fakekey12345678"
                async with client.post(url, json={"input": "demo_user " + secret}, headers=headers) as response:
                    assert response.status == 403
                assert received == [raw]
                store.add(secret, "test_data", expected_version=1, confirm_high_risk=True)
                async with client.post(url, json={"input": "demo_user " + secret}, headers=headers) as response:
                    assert response.status == 200
                entry = store.read()["entries"][0]
                store.remove(entry["id"], expected_version=2)
                async with client.post(url, data=raw, headers=headers) as response:
                    assert response.status == 403
                assert len(received) == 2
                other = tmp_path / "other"
                other.mkdir()
                gateway.project_store = ProjectStore(tmp_path / "trusted", other, protected=False)
                async with client.post(url, json={"input": secret}, headers=headers) as response:
                    assert response.status == 403
                assert len(received) == 2
        finally:
            await gateway.stop()
            await runner.cleanup()
    asyncio.run(scenario())


def test_gateway_source_context_does_not_bypass_literal_credentials(tmp_path):
    async def scenario():
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        store = ProjectStore(tmp_path / "trusted", workspace, protected=False)
        received = []

        async def upstream(request):
            received.append(await request.json())
            return web.json_response({"id": "ok"})

        app = web.Application()
        app.router.add_post("/v1/responses", upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        registry = SessionRegistry()
        gateway = LocalLLMGateway(
            upstream_base_url=f"http://127.0.0.1:{port}/v1",
            upstream_api_key_provider=lambda host: "local-test-upstream",
            session_registry=registry, project_store=store,
        )
        gateway_port = await gateway.start()
        token = registry.create_session(destination="local", entry_type="agent_launcher").ephemeral_token
        url = f"http://127.0.0.1:{gateway_port}/v1/responses"
        headers = {"Authorization": f"Bearer {token}"}
        try:
            async with aiohttp.ClientSession() as client:
                safe = '```python\nservice_account=f"{user}@{domain}"\nowner_token: str\nrewrite(token=token)\n```'
                async with client.post(url, json={"input": safe}, headers=headers) as response:
                    assert response.status == 200, await response.text()
                assert len(received) == 1
                for text in ('password="write"', 'API_KEY="demo-actual-credential-123"',
                             '# sk-' + 'A' * 24):
                    async with client.post(url, json={"input": text}, headers=headers) as response:
                        assert response.status == 403, await response.text()
                    assert len(received) == 1
        finally:
            await gateway.stop()
            await runner.cleanup()
    asyncio.run(scenario())


def test_gateway_configuration_failure_is_closed(tmp_path):
    class BrokenStore:
        def snapshot(self):
            raise OSError("sensitive internal error")

    async def scenario():
        registry = SessionRegistry()
        gateway = LocalLLMGateway(upstream_base_url="http://127.0.0.1:1/v1",
                                  upstream_api_key_provider=lambda host: "local-test-upstream",
                                  project_store=BrokenStore(), session_registry=registry)
        port = await gateway.start()
        session = registry.create_session(destination="local", entry_type="agent_launcher")
        try:
            async with aiohttp.ClientSession() as client:
                async with client.post(f"http://127.0.0.1:{port}/v1/responses", json={"input": "safe"},
                                       headers={"Authorization": f"Bearer {session.ephemeral_token}"}) as response:
                    assert response.status == 503
                    assert "sensitive internal error" not in await response.text()
        finally:
            await gateway.stop()
    asyncio.run(scenario())
