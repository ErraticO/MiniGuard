"""Explicit authenticated workspace selection preserves project isolation."""
import asyncio
from uuid import uuid4

from aiohttp import ClientSession, CookieJar

from miniguard.management.app import ManagementServer, BLOCK_REPORT_PATH


def test_select_arbitrary_project_and_keep_authorizations_isolated(tmp_path):
    async def scenario():
        first, second = tmp_path / 'first', tmp_path / 'another-project'
        first.mkdir()
        second.mkdir()
        server = ManagementServer(tmp_path / 'data', first, protected=False,
                                  browser_pipe_name=rf'\\.\pipe\miniguard-test-{uuid4().hex}')
        port = await server.start(0)
        origin = f'http://127.0.0.1:{port}'
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                url = origin + '/api/project/workspace'
                assert (await client.post(url, json={'workspace': str(second), 'confirm': True},
                                          headers={'Origin': origin})).status == 401
                login = await client.post(origin + '/api/login', json={'code': server.pairing_code},
                                          headers={'Origin': origin})
                headers = {'Origin': origin, 'X-CSRF-Token': (await login.json())['csrf']}
                old = server.projects
                old.add('demo@example.invalid', 'test_data', expected_version=0)
                server.block_report_tokens['old-token'] = float('inf')
                server.block_records['old'] = {'value': 'private', 'expires': float('inf')}
                for body in ({'workspace': str(second), 'confirm': False},
                             {'workspace': 'relative', 'confirm': True},
                             {'workspace': str(tmp_path / 'missing'), 'confirm': True}):
                    response = await client.post(url, json=body, headers=headers)
                    assert response.status == 400
                    assert server.workspace == first.resolve()
                assert (await client.post(url, json={'workspace': str(second), 'confirm': True},
                                          headers={'Origin': origin})).status == 403
                response = await client.post(url, json={'workspace': str(second), 'confirm': True}, headers=headers)
                assert response.status == 200
                project = await response.json()
                assert project['workspace'].lower() == str(second.resolve()).lower()
                assert project['entries'] == []
                assert server.integrations.workspace == second.resolve()
                assert server.block_records == {} and server.project_scan_result is None
                assert old.snapshot().matches('demo@example.invalid')
                assert not server.projects.snapshot().matches('demo@example.invalid')
                assert (await client.post(origin + BLOCK_REPORT_PATH, json={},
                                          headers={'Authorization': 'Bearer old-token'})).status == 403
                async with server._scan_lock:
                    response = await client.post(url, json={'workspace': str(first), 'confirm': True}, headers=headers)
                    assert response.status == 409
                response = await client.post(url, json={'workspace': str(first), 'confirm': True}, headers=headers)
                assert response.status == 200
                assert len((await response.json())['entries']) == 1
        finally:
            await server.stop()
    asyncio.run(scenario())
