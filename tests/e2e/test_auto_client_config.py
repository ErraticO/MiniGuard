"""Real client discovery and launch against loopback-only synthetic upstreams."""
import asyncio
import json
from pathlib import Path
import shutil

from aiohttp import web
from click.testing import CliRunner
import pytest

from miniguard.cli import main


@pytest.mark.parametrize('client', ['codex', 'claude'])
@pytest.mark.parametrize('text', ['Repeat SYNTHETIC_OK; do not use tools.', 'Repeat phone=13800000000; do not use tools.'])
def test_real_client_auto_config(tmp_path: Path, monkeypatch, client, text):
    binary = shutil.which(client + '.cmd') or shutil.which(client)
    if not binary:
        pytest.skip(f'{client} unavailable')
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    for key in list(__import__('os').environ):
        if key.startswith(('ANTHROPIC_', 'OPENAI_', 'CODEX_', 'CLAUDE_', 'MINIGUARD_')):
            monkeypatch.delenv(key)
    home = tmp_path / 'client-home'
    home.mkdir()
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(home))
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(home))
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:1')
    monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:1')
    monkeypatch.setenv('NO_PROXY', '127.0.0.1,localhost')

    async def scenario():
        received = []
        async def upstream(request):
            payload = await request.json()
            received.append((dict(request.headers), payload))
            if client == 'codex':
                item = {'type': 'message', 'id': 'msg_test', 'role': 'assistant', 'status': 'completed', 'content': [{'type': 'output_text', 'text': 'SYNTHETIC_OK', 'annotations': []}]}
                response = {'id': 'resp_test', 'object': 'response', 'status': 'completed', 'output': [item], 'usage': {'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 15}}
                events = [{'type': 'response.created', 'response': {**response, 'status': 'in_progress', 'output': []}}, {'type': 'response.output_item.added', 'output_index': 0, 'item': item}, {'type': 'response.output_item.done', 'output_index': 0, 'item': item}, {'type': 'response.completed', 'response': response}]
            else:
                response = {'id': 'msg_test', 'type': 'message', 'role': 'assistant', 'model': payload['model'], 'content': [{'type': 'text', 'text': 'SYNTHETIC_OK'}], 'stop_reason': 'end_turn', 'usage': {'input_tokens': 10, 'output_tokens': 5}}
                if not payload.get('stream'):
                    return web.json_response(response)
                events = [{'type': 'message_start', 'message': {**response, 'content': [], 'stop_reason': None}}, {'type': 'content_block_start', 'index': 0, 'content_block': {'type': 'text', 'text': 'SYNTHETIC_OK'}}, {'type': 'content_block_stop', 'index': 0}, {'type': 'message_delta', 'delta': {'stop_reason': 'end_turn'}, 'usage': {'output_tokens': 5}}, {'type': 'message_stop'}]
            stream = web.StreamResponse(headers={'Content-Type': 'text/event-stream'})
            await stream.prepare(request)
            for event in events:
                await stream.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())
            await stream.write_eof()
            return stream
        app = web.Application()
        app.router.add_post('/v1/responses', upstream)
        app.router.add_post('/v1/messages', upstream)
        server = web.AppRunner(app)
        await server.setup()
        site = web.TCPSite(server, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        if client == 'codex':
            path = home / 'config.toml'
            path.write_text(f'model_provider="existing"\n[model_providers.existing]\nname="Existing"\nbase_url="http://127.0.0.1:{port}/v1"\nenv_key="SYNTHETIC_CONFIG_KEY"\n')
            monkeypatch.setenv('SYNTHETIC_CONFIG_KEY', 'synthetic-config-key')
            args = ['exec', '--ephemeral', '--skip-git-repo-check', '-s', 'read-only']
        else:
            path = home / 'settings.json'
            path.write_text(json.dumps({'env': {'ANTHROPIC_BASE_URL': f'http://127.0.0.1:{port}', 'ANTHROPIC_API_KEY': 'synthetic-config-key'}}))
            args = ['--no-session-persistence', '--max-turns', '1', '-p']
        before = path.read_bytes()
        try:
            result = await asyncio.wait_for(asyncio.to_thread(CliRunner().invoke, main, ['run', '--workspace', str(workspace), '--skip-preflight', '--', client, *args, text]), 90)
            if '13800000000' in text:
                assert result.exit_code != 0, result.output
                assert received == [], result.output
                assert '[MiniGuard] Blocked request' in result.output, result.output
            else:
                assert result.exit_code == 0, result.output
                assert received, result.output
            for headers, payload in received:
                sent_text = json.dumps(payload.get('input', payload.get('messages')), ensure_ascii=False)
                assert 'Repeat SYNTHETIC_OK; do not use tools.' in sent_text
                assert '〔手机号1〕' not in sent_text
                header = 'Authorization' if client == 'codex' else 'x-api-key'
                assert headers[header] == ('Bearer ' if client == 'codex' else '') + 'synthetic-config-key'
            assert path.read_bytes() == before
        finally:
            await server.cleanup()
    asyncio.run(scenario())
