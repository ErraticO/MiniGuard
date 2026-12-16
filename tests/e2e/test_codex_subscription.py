"""Subscription transport tests use synthetic OAuth and a local mock only."""
import asyncio
import json

import aiohttp
from aiohttp import web
import pytest

from miniguard.audit.telemetry import AuditLogger
from miniguard.gateway.delivery import UpstreamForwarder
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.projects import ProjectStore
from miniguard.launcher.runner import prepare_command_for_gateway


OFFICIAL = "https://chatgpt.com/backend-api/codex"


def test_subscription_provider_keeps_oauth_and_separate_local_auth():
    command = prepare_command_for_gateway(
        ['codex', 'exec', '--', 'hello'],
        anthropic_base_url='http://127.0.0.1:1234/anthropic',
        session_token='local-secret', codex_subscription=True,
    )
    joined = ' '.join(command)
    assert 'requires_openai_auth=true' in joined
    assert 'env_key=' not in joined
    assert 'env_http_headers={"x-miniguard-session"="MINIGUARD_SESSION_TOKEN"}' in joined
    assert 'supports_websockets=false' in joined
    assert 'local-secret' not in joined
    assert command[-2:] == ['--', 'hello']


@pytest.mark.parametrize('url', ['https://example.test', 'http://chatgpt.com/backend-api/codex', 'https://chatgpt.com.evil.test/backend-api/codex'])
def test_subscription_refuses_other_destinations(url):
    with pytest.raises(ValueError, match='fixed official upstream'):
        UpstreamForwarder(upstream_base_url=url, upstream_api_key_provider=lambda _: None,
                          codex_subscription=True)


def test_subscription_auth_allowlist_block_and_discovery(tmp_path, monkeypatch):
    async def scenario():
        captured = []

        async def upstream(request):
            captured.append((request.method, request.path_qs, dict(request.headers), await request.read()))
            if request.method == 'GET':
                return web.json_response({'models': []})
            return web.Response(content_type='text/event-stream', body=b'data: {"type":"response.completed"}\n\n')

        app = web.Application()
        app.router.add_route('*', '/backend-api/codex/{endpoint}', upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        original_request = aiohttp.ClientSession.request

        def mock_official(self, method, url, **kwargs):
            # Redirect *only inside this synthetic test*, after production target validation.
            assert url.startswith(OFFICIAL + '/')
            assert kwargs['allow_redirects'] is False
            url = f'http://127.0.0.1:{port}/backend-api/codex' + url[len(OFFICIAL):]
            return original_request(self, method, url, **kwargs)

        monkeypatch.setattr(aiohttp.ClientSession, 'request', mock_official)
        log = tmp_path / 'audit.jsonl'
        workspace = tmp_path / 'workspace'
        workspace.mkdir()
        store = ProjectStore(tmp_path / 'data', workspace, protected=False)
        gateway = LocalLLMGateway(
            project_store=store,
            upstream_base_url=OFFICIAL, upstream_api_key_provider=lambda _: pytest.fail('No API key lookup'),
            codex_subscription=True, audit_logger=AuditLogger(log),
            accounts_provider=lambda: ('synthetic_customer',),
        )
        gw_port = await gateway.start()
        session = gateway.session_registry.create_session(destination='chatgpt.com', entry_type='subscription_test')
        headers = {'Authorization': 'Bearer synthetic-oauth-token', 'chatgpt-account-id': 'synthetic-account',
                   'x-miniguard-session': session.ephemeral_token}
        url = f'http://127.0.0.1:{gw_port}/v1/responses'
        try:
            async with aiohttp.ClientSession() as client:
                # OAuth alone must not authenticate a local request.
                async with client.post(url, json={'input': 'hello'}, headers={'Authorization': headers['Authorization']}) as resp:
                    assert resp.status == 401
                assert captured == []
                async with client.post(url, json={'input': 'hello'}, headers={'x-miniguard-session': session.ephemeral_token}) as resp:
                    assert resp.status == 502
                assert captured == []
                async with client.post(url, json={'input': 'hello synthetic_customer', 'stream': True}, headers=headers) as resp:
                    assert resp.status == 403
                assert not captured
                store.add('synthetic_customer', 'test_data', store.read()['version'])
                async with client.post(url, json={'input': 'hello synthetic_customer', 'stream': True}, headers=headers) as resp:
                    assert resp.status == 200
                    assert 'response.completed' in await resp.text()
                method, path, sent_headers, body = captured[-1]
                assert method == 'POST' and path == '/backend-api/codex/responses'
                lower_headers = {k.lower(): v for k, v in sent_headers.items()}
                assert lower_headers['authorization'] == headers['Authorization']
                assert lower_headers['chatgpt-account-id'] == 'synthetic-account'
                assert 'x-miniguard-session' not in lower_headers
                assert json.loads(body) == {'input': 'hello synthetic_customer', 'stream': True}
                before = len(captured)
                async with client.post(url, json={'input': 'API_KEY=sk-test-fakekey12345678'}, headers=headers) as resp:
                    assert resp.status == 403
                async with client.post(f'http://127.0.0.1:{gw_port}/v1/messages', json={}, headers=headers) as resp:
                    assert resp.status == 403
                assert len(captured) == before
                async with client.get(f'http://127.0.0.1:{gw_port}/v1/models?client_version=0.172.0&ignored=value', headers=headers) as resp:
                    assert resp.status == 200
                    assert await resp.json() == {'models': []}
                assert captured[-1][0:2] == ('GET', '/backend-api/codex/models?client_version=0.172.0')
                before = len(captured)
                async with client.get(f'http://127.0.0.1:{gw_port}/v1/models', headers={}) as resp:
                    assert resp.status == 401
                assert len(captured) == before
        finally:
            await gateway.stop()
            await runner.cleanup()
        audit = log.read_text(encoding='utf-8')
        for secret in ('synthetic-oauth-token', 'synthetic_customer', 'synthetic-account', session.ephemeral_token):
            assert secret not in audit

    asyncio.run(scenario())
