"""Migration API requires management authentication, CSRF and explicit confirmation."""
import asyncio
from uuid import uuid4

import pytest
from aiohttp import ClientSession, CookieJar
from miniguard.management.app import ManagementServer


def test_migration_confirmation_boundary(tmp_path, monkeypatch):
    async def run():
        server = ManagementServer(tmp_path/'data', tmp_path, protected=False, browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        calls=[]
        monkeypatch.setattr(server.integrations, 'migration_preview', lambda client: {'client_id':client,'version':'safe-version','can_migrate':True,'message':'old registration'})
        monkeypatch.setattr(server.integrations, 'migrate', lambda client, version: calls.append((client,version)) or {'prepared':True,'enabled':False})
        await server.start(0)
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                path=server.origin+'/api/integrations/edge/'
                assert (await client.post(path+'migrate',headers={'Origin':server.origin},json={'confirm':True,'version':'safe-version'})).status==401
                response=await client.post(server.origin+'/api/login',headers={'Origin':server.origin},json={'code':server.pairing_code})
                headers={'Origin':server.origin,'X-CSRF-Token':(await response.json())['csrf']}
                assert (await client.post(path+'migration-preview',headers=headers,json={})).status==200
                assert not calls
                assert (await client.post(path+'migrate',headers=headers,json={'version':'safe-version'})).status==400
                assert not calls
                assert (await client.post(path+'migrate',headers={'Origin':server.origin},json={'confirm':True,'version':'safe-version'})).status==403
                assert not calls
                response=await client.post(path+'migrate',headers=headers,json={'confirm':True,'version':'safe-version'})
                assert response.status==200
                assert (await response.json())=={'prepared':True,'enabled':False}
                assert calls==[('edge','safe-version')]
        finally:
            await server.stop()
    asyncio.run(run())


@pytest.mark.parametrize('browser', ['chrome', 'edge'])
@pytest.mark.parametrize('operation', ['prepare', 'uninstall'])
def test_component_confirmation_boundary(tmp_path, monkeypatch, browser, operation):
    """Mock component writes: never register a Native Host in the user's registry."""
    async def run():
        server = ManagementServer(tmp_path / 'data', tmp_path, protected=False,
                                  browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        calls = []
        monkeypatch.setattr(server.integrations, 'list', lambda: [
            {'id': browser, 'enabled': False, 'configured': False, 'status': 'not_configured'}
        ])
        monkeypatch.setattr(server.integrations, 'component_preview',
                            lambda client, op: {'client_id': client, 'operation': op, 'version': 'safe-version'})

        def apply(client, op, version):
            if version != 'safe-version':
                raise ValueError('stale preview')
            calls.append((client, op, version))
            return {'prepared': op == 'prepare', 'enabled': False}

        monkeypatch.setattr(server.integrations, 'component_apply', apply)
        await server.start(0)
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                path = server.origin + f'/api/integrations/{browser}/component-'
                payload = {'operation': operation, 'version': 'safe-version', 'confirm': True}
                assert (await client.post(path + 'apply', headers={'Origin': server.origin}, json=payload)).status == 401
                response = await client.post(server.origin + '/api/login',
                    headers={'Origin': server.origin}, json={'code': server.pairing_code})
                assert response.status == 200
                headers = {'Origin': server.origin, 'X-CSRF-Token': (await response.json())['csrf']}
                response = await client.post(path + 'preview', headers=headers, json={'operation': operation})
                assert response.status == 200
                assert (await response.json())['operation'] == operation
                assert not calls
                assert (await client.post(path + 'apply', headers={'Origin': server.origin}, json=payload)).status == 403
                for invalid in ({'operation': operation, 'version': 'safe-version'},
                                {**payload, 'confirm': False}, {**payload, 'confirm': 1},
                                {**payload, 'extra': True}, {**payload, 'version': 'stale'}):
                    assert (await client.post(path + 'apply', headers=headers, json=invalid)).status == 400
                assert not calls
                response = await client.post(path + 'apply', headers=headers, json=payload)
                assert response.status == 200
                assert await response.json() == {'prepared': operation == 'prepare', 'enabled': False}
                assert calls == [(browser, operation, 'safe-version')]
                assert server.browser_service.gate_check(browser)['enabled'] is False
        finally:
            await server.stop()
    asyncio.run(run())
