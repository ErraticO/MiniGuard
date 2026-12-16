"""Workspace history persists independently of projects and authorizations."""
import asyncio
from uuid import uuid4

from aiohttp import ClientSession, CookieJar

from miniguard.management.app import ManagementServer
from miniguard.management.workspace_history import WorkspaceHistory


def test_history_recency_persistence_and_removal(tmp_path):
    first, second = tmp_path / 'first', tmp_path / 'second'
    first.mkdir()
    second.mkdir()
    data = tmp_path / 'data'
    history = WorkspaceHistory(data, first, protected=False)
    assert history.items() == [str(first)]
    history.remember(second)
    history.remember(first)
    assert history.items() == [str(first), str(second)]
    history.remove(str(first))
    restarted = WorkspaceHistory(data, first, protected=False)
    assert restarted.items() == [str(second)]
    restarted.remove(str(second))
    assert WorkspaceHistory(data, first, protected=False).items() == []
    assert first.exists() and second.exists()


def test_history_api_access_and_delete_does_not_change_project(tmp_path):
    async def scenario():
        first, second = tmp_path / 'first', tmp_path / 'second'
        first.mkdir()
        second.mkdir()
        server = ManagementServer(tmp_path / 'data', first, protected=False,
                                  browser_pipe_name=rf'\\.\pipe\miniguard-test-{uuid4().hex}')
        port = await server.start(0)
        origin = f'http://127.0.0.1:{port}'
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                url = origin + '/api/project/history'
                assert (await client.get(url)).status == 401
                login = await client.post(origin + '/api/login', json={'code': server.pairing_code}, headers={'Origin': origin})
                headers = {'Origin': origin, 'X-CSRF-Token': (await login.json())['csrf']}
                response = await client.post(origin + '/api/project/workspace', json={'workspace': str(second), 'confirm': True}, headers=headers)
                assert response.status == 200
                current = server.projects
                current.add('sample@example.invalid', 'test_data', expected_version=0)
                history = await (await client.get(url)).json()
                assert history['items'] == [str(second.resolve()), str(first.resolve())]
                assert (await client.delete(url, json={'workspace': str(second)}, headers={'Origin': origin})).status == 403
                response = await client.delete(url, json={'workspace': str(second.resolve())}, headers=headers)
                assert response.status == 200
                assert (await response.json())['items'] == [str(first.resolve())]
                assert server.workspace == second.resolve()
                assert current.snapshot().matches('sample@example.invalid')
                assert second.exists()
        finally:
            await server.stop()
    asyncio.run(scenario())
