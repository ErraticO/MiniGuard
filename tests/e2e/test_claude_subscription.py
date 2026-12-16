"""Claude subscription tests: synthetic credentials and local mock, no paid requests."""
import asyncio
import json

import aiohttp
from aiohttp import web
from click.testing import CliRunner
import pytest

from miniguard.audit.telemetry import AuditLogger
from miniguard.cli import main
from miniguard.gateway.delivery import UpstreamForwarder
from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.projects import ProjectStore
from miniguard.launcher.client_config import discover_client_upstream
from miniguard.launcher.runner import prepare_command_for_gateway


@pytest.mark.parametrize('mode', ['run', 'watch'])
def test_cli_subscription_preserves_login(tmp_path, monkeypatch, mode):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(tmp_path))
    for name in list(__import__('os').environ):
        if name.startswith(('ANTHROPIC_', 'CLAUDE_CODE_', 'MINIGUARD_')):
            monkeypatch.delenv(name)
    settings = tmp_path / 'settings.json'
    settings.write_text('{"env":{}}')
    captured = {}
    def launch(command, **kwargs):
        captured.update(kwargs)
        return 0
    monkeypatch.setattr('miniguard.cli.run_protected_command', launch)
    discovered = discover_client_upstream(['claude'], env={'CLAUDE_CONFIG_DIR': str(tmp_path)})
    assert discovered.auth_mode == 'claude_subscription'
    result = CliRunner().invoke(main, [mode, '--workspace', str(workspace), '--skip-preflight', '--', 'claude'])
    assert result.exit_code == 0, result.output
    assert captured['claude_subscription'] is True
    assert captured['codex_subscription'] is False
    assert captured['anthropic_upstream_base_url'] == 'https://api.anthropic.com'
    assert captured['anthropic_api_key_provider']('api.anthropic.com') is None
    assert settings.read_text() == '{"env":{}}'
    captured.clear()
    result = CliRunner().invoke(main, [mode, '--workspace', str(workspace), '--skip-preflight', '--anthropic-upstream', 'https://example.test', '--', 'claude'])
    assert result.exit_code != 0
    assert not captured


def test_subscription_command_uses_no_replacement_credential():
    settings = json.dumps({'env': {'EXISTING': 'yes'}, 'permissions': {'deny': ['Bash']}})
    command = prepare_command_for_gateway(
        ['claude', '--settings', settings, '-p', 'hello'],
        anthropic_base_url='http://127.0.0.1:1234/anthropic',
        session_token='synthetic-local', claude_subscription=True,
    )
    data = json.loads(command[2])
    assert data['permissions'] == {'deny': ['Bash']}
    assert data['env']['EXISTING'] == 'yes'
    assert data['env']['ANTHROPIC_CUSTOM_HEADERS'] == 'x-miniguard-session: synthetic-local'
    assert data['env']['ANTHROPIC_BASE_URL'] == 'http://127.0.0.1:1234/anthropic'
    assert 'ANTHROPIC_API_KEY' not in data['env']
    assert 'ANTHROPIC_AUTH_TOKEN' not in data['env']


@pytest.mark.parametrize('url', ['https://example.test', 'http://api.anthropic.com', 'https://api.anthropic.com.evil.test'])
def test_subscription_rejects_nonofficial_upstream(url):
    with pytest.raises(ValueError, match='fixed official upstream'):
        UpstreamForwarder(upstream_base_url=url, upstream_api_key_provider=lambda _: None,
                          claude_subscription=True)


def test_subscription_child_environment(monkeypatch, tmp_path):
    import os
    from types import SimpleNamespace
    from miniguard.launcher.runner import run_protected_command
    for name in list(os.environ):
        if name.startswith(('ANTHROPIC_', 'CLAUDE_CODE_OAUTH_TOKEN')):
            monkeypatch.delenv(name)
    captured = {}
    def child(command, **kwargs):
        captured.update(kwargs['env'])
        settings = json.loads(command[2])
        assert 'ANTHROPIC_API_KEY' not in settings['env']
        assert settings['env']['ANTHROPIC_CUSTOM_HEADERS'] == captured['ANTHROPIC_CUSTOM_HEADERS']
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr('miniguard.launcher.runner.subprocess.run', child)
    monkeypatch.setattr('miniguard.launcher.runner._git_email', lambda workspace=None: '')
    assert run_protected_command(
        ['claude'], upstream_base_url='https://api.openai.com/v1',
        upstream_api_key_provider=lambda _: None,
        anthropic_upstream_base_url='https://api.anthropic.com',
        claude_subscription=True, enable_egress_proxy=False,
        audit_logger=AuditLogger(tmp_path / 'audit.jsonl'),
    ) == 0
    assert 'ANTHROPIC_API_KEY' not in captured
    assert 'ANTHROPIC_AUTH_TOKEN' not in captured
    assert 'CLAUDE_CODE_OAUTH_TOKEN' not in captured
    assert captured['ANTHROPIC_CUSTOM_HEADERS'].startswith('x-miniguard-session: ')
    assert captured['ANTHROPIC_BASE_URL'].startswith('http://127.0.0.1:')


def test_subscription_messages_auth_allowlist_and_block(tmp_path, monkeypatch):
    async def scenario():
        received = []
        async def upstream(request):
            received.append((request.path_qs, dict(request.headers), await request.json()))
            return web.Response(content_type='text/event-stream', body=b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
        app = web.Application()
        app.router.add_post('/v1/messages', upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        original = aiohttp.ClientSession.request
        def mock_official(self, method, url, **kwargs):
            assert url.startswith('https://api.anthropic.com/v1/messages')
            assert kwargs['allow_redirects'] is False
            return original(self, method, url.replace('https://api.anthropic.com', f'http://127.0.0.1:{port}', 1), **kwargs)
        monkeypatch.setattr(aiohttp.ClientSession, 'request', mock_official)
        log = tmp_path / 'audit.jsonl'
        workspace = tmp_path / 'workspace'
        workspace.mkdir()
        store = ProjectStore(tmp_path / 'data', workspace, protected=False)
        gateway = LocalLLMGateway(
            project_store=store,
            upstream_base_url='https://api.openai.com/v1',
            upstream_api_key_provider=lambda _: pytest.fail('Must not look up API keys'),
            anthropic_upstream_base_url='https://api.anthropic.com', claude_subscription=True,
            accounts_provider=lambda: ('synthetic_user',), audit_logger=AuditLogger(log),
        )
        gw_port = await gateway.start()
        session = gateway.session_registry.create_session(destination='api.anthropic.com', entry_type='claude_subscription')
        headers = {'Authorization': 'Bearer synthetic-oauth', 'x-miniguard-session': session.ephemeral_token,
                   'anthropic-beta': 'oauth-2025-04-20', 'anthropic-version': '2023-06-01', 'x-api-key': 'must-not-forward'}
        url = f'http://127.0.0.1:{gw_port}/anthropic/v1/messages?beta=true&ignored=secret'
        def payload(text):
            return {'model': 'claude-opus-5-5', 'messages': [{'role': 'user', 'content': text}], 'stream': True}
        try:
            async with aiohttp.ClientSession() as client:
                async with client.post(url, json=payload('hello'), headers={'Authorization': headers['Authorization']}) as resp:
                    assert resp.status == 401
                async with client.post(url, json=payload('hello'), headers={'x-miniguard-session': session.ephemeral_token}) as resp:
                    assert resp.status == 502
                assert not received
                async with client.post(url, json=payload('hello synthetic_user'), headers=headers) as resp:
                    assert resp.status == 403
                assert not received
                store.add('synthetic_user', 'test_data', store.read()['version'])
                async with client.post(url, json=payload('hello synthetic_user'), headers=headers) as resp:
                    assert resp.status == 200
                    assert 'message_stop' in await resp.text()
                path, sent, body = received[-1]
                sent = {k.lower(): v for k, v in sent.items()}
                assert path == '/v1/messages?beta=true'
                assert sent['authorization'] == 'Bearer synthetic-oauth'
                assert sent['anthropic-beta'] == 'oauth-2025-04-20'
                assert sent['anthropic-version'] == '2023-06-01'
                assert 'x-api-key' not in sent and 'x-miniguard-session' not in sent
                assert body == payload('hello synthetic_user')
                thinking = {'type': 'thinking', 'thinking': 'Consider carefully', 'signature': 'synthetic-signature'}
                history = payload('hello')
                history['messages'].extend([{'role': 'assistant', 'content': [thinking]},
                    {'role': 'user', 'content': [{'type': 'tool_result', 'tool_use_id': 'toolu_1', 'content': 'synthetic_user'}]}])
                async with client.post(url, json=history, headers=headers) as resp:
                    assert resp.status == 200
                    await resp.read()
                assert received[-1][2]['messages'][1]['content'][0] == thinking
                assert received[-1][2] == history
                count = len(received)
                async with client.post(url, json=payload('API_KEY=sk-test-fakekey12345678'), headers=headers) as resp:
                    assert resp.status == 403
                async with client.post(f'http://127.0.0.1:{gw_port}/v1/responses', json={}, headers=headers) as resp:
                    assert resp.status == 403
                assert len(received) == count
        finally:
            await gateway.stop()
            await runner.cleanup()
        audit = log.read_text(encoding='utf-8')
        for value in ('synthetic-oauth', 'synthetic_user', session.ephemeral_token):
            assert value not in audit
    asyncio.run(scenario())
