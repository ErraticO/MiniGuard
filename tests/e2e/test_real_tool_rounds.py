"""Real CLI tool continuations against loopback-only synthetic upstreams."""
from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess

from aiohttp import web
import pytest

from miniguard.gateway.llm_server import LocalLLMGateway
from miniguard.projects import ProjectStore


def _binary(client: str) -> str:
    binary = shutil.which(client + '.cmd') or shutil.which(client)
    if not binary:
        pytest.skip(f'{client} CLI unavailable')
    return binary


@pytest.mark.parametrize('client', ['codex', 'claude'])
@pytest.mark.parametrize('sample', ['safe', 'pii', 'approved', 'secret', 'encoded'])
def test_real_tool_continuation(tmp_path: Path, client: str, sample: str) -> None:
    binary = _binary(client)
    text = 'username=demo_user password=example-only 13800000000 error=ACCOUNT_LOCKED'
    if sample == 'safe':
        text = 'error=ACCOUNT_LOCKED synthetic fixture'
    elif sample == 'secret':
        text += ' sk-test-fakekey12345678'
    elif sample == 'encoded':
        text += ' ' + base64.b64encode(b'sk-test-fakekey12345678').decode()
    fixture = tmp_path / 'synthetic.log'
    fixture.write_text(text, encoding='utf-8')

    async def scenario() -> None:
        received = []
        async def upstream(request):
            payload = await request.json()
            received.append(payload)
            first = len(received) == 1
            if client == 'codex':
                item = {'type': 'custom_tool_call', 'id': 'fc_mock', 'call_id': 'call_mock', 'name': 'exec', 'namespace': 'functions', 'input': 'text(await tools.exec_command(' + json.dumps({'cmd': 'cat synthetic.log', 'max_output_tokens': 1000}) + '));'} if first else {'type': 'message', 'id': 'msg_mock', 'role': 'assistant', 'status': 'completed', 'content': [{'type': 'output_text', 'text': 'SYNTHETIC_DONE', 'annotations': []}]}
                response = {'id': 'resp_mock', 'object': 'response', 'status': 'completed', 'output': [item], 'usage': {'input_tokens': 10, 'output_tokens': 10, 'total_tokens': 20}}
                events = [{'type': 'response.created', 'response': {**response, 'status': 'in_progress', 'output': []}}, {'type': 'response.output_item.added', 'output_index': 0, 'item': item}, {'type': 'response.output_item.done', 'output_index': 0, 'item': item}, {'type': 'response.completed', 'response': response}]
            else:
                block = {'type': 'tool_use', 'id': 'toolu_mock', 'name': 'Read', 'input': {'file_path': str(fixture)}} if first else {'type': 'text', 'text': 'SYNTHETIC_DONE'}
                response = {'id': 'msg_mock', 'type': 'message', 'role': 'assistant', 'model': payload['model'], 'content': [block], 'stop_reason': 'tool_use' if first else 'end_turn', 'usage': {'input_tokens': 10, 'output_tokens': 10}}
                if not payload.get('stream'):
                    return web.json_response(response)
                events = [{'type': 'message_start', 'message': {**response, 'content': [], 'stop_reason': None}}, {'type': 'content_block_start', 'index': 0, 'content_block': {**block, 'input': {}} if first else block}]
                if first:
                    events.append({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'input_json_delta', 'partial_json': json.dumps(block['input'])}})
                events += [{'type': 'content_block_stop', 'index': 0}, {'type': 'message_delta', 'delta': {'stop_reason': response['stop_reason']}, 'usage': {'output_tokens': 10}}, {'type': 'message_stop'}]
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
        store = ProjectStore(tmp_path.parent / (tmp_path.name + '-data'), tmp_path, protected=False)
        if sample in ('approved', 'secret', 'encoded'):
            for value in ('demo_user', 'example-only', '13800000000'):
                store.add(value, 'test_data', store.read()['version'], confirm_high_risk=True)
        gateway = LocalLLMGateway(project_store=store, upstream_base_url=f'http://127.0.0.1:{port}', upstream_api_key_provider=lambda _: 'synthetic-upstream', accounts_provider=lambda: ('demo_user',))
        try:
            gw_port = await gateway.start()
            session = gateway.session_registry.create_session(destination='local', entry_type='test')
            (tmp_path / 'codex-home').mkdir()
            (tmp_path / 'claude-home').mkdir()
            env = os.environ.copy()
            for key in list(env):
                if key.startswith(('ANTHROPIC_', 'CLAUDE_', 'OPENAI_', 'CODEX_')):
                    env.pop(key)
            env.update(OPENAI_BASE_URL=f'http://127.0.0.1:{gw_port}/v1', OPENAI_API_KEY=session.ephemeral_token, ANTHROPIC_BASE_URL=f'http://127.0.0.1:{gw_port}/anthropic', ANTHROPIC_API_KEY=session.ephemeral_token, CODEX_HOME=str(tmp_path / 'codex-home'), CLAUDE_CONFIG_DIR=str(tmp_path / 'claude-home'), NO_PROXY='127.0.0.1,localhost', HTTP_PROXY='http://127.0.0.1:1', HTTPS_PROXY='http://127.0.0.1:1')
            prompt = 'Read synthetic.log with the provided file reading tool, then finish.'
            if client == 'codex':
                cmd = [binary, 'exec', '--ignore-user-config', '--ignore-rules', '--ephemeral', '--skip-git-repo-check', '-s', 'read-only', '-c', 'model_provider="miniguard"', '-c', 'model_providers.miniguard.name="MiniGuard"', '-c', f'model_providers.miniguard.base_url="http://127.0.0.1:{gw_port}/v1"', '-c', 'model_providers.miniguard.env_key="OPENAI_API_KEY"', '-c', 'model_providers.miniguard.wire_api="responses"', '-c', 'model_providers.miniguard.supports_websockets=false', prompt]
            else:
                cmd = [binary, '--bare', '-p', prompt, '--no-session-persistence', '--max-turns', '3', '--allowedTools', 'Read']
            result = await asyncio.to_thread(subprocess.run, cmd, cwd=tmp_path, env=env, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
            if client == 'codex' and 'rejected: blocked by policy' in result.stderr:
                pytest.skip('Windows Codex sandbox rejects the read-only fixture command; tool-output acceptance is not verified')
            if sample in ('safe', 'approved'):
                assert len(received) >= 2, (result.returncode, result.stdout, result.stderr, len(received))
                serialized = json.dumps(received[1], ensure_ascii=False)
                assert text in serialized, (received[1].get('input', received[1].get('messages')), result.stdout, result.stderr)
                assert '〔账号1〕' not in serialized and '〔手机号1〕' not in serialized and '〔密码已移除〕' not in serialized
                assert result.returncode == 0, result.stderr
            else:
                assert len(received) == 1, (result.stdout, result.stderr, len(received))
                assert any(r.state == 'blocked' for r in gateway.audit_logger.recent()), (result.stdout, result.stderr)
        finally:
            await gateway.stop()
            await server.cleanup()
    asyncio.run(scenario())
