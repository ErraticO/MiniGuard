"""Changed dictionaries must prevent gateway delivery of a stale inspection."""
import asyncio

import aiohttp
from aiohttp import web

from miniguard.gateway.llm_server import LocalLLMGateway


def test_dictionary_changes_before_delivery_send_no_upstream_request():
    async def scenario():
        received = []
        async def upstream(request):
            received.append(await request.read())
            return web.json_response({'ok': True})
        app = web.Application()
        app.router.add_post('/v1/responses', upstream)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        calls = 0
        def accounts():
            nonlocal calls
            calls += 1
            return () if calls == 1 else ('new_account',)
        gateway = LocalLLMGateway(upstream_base_url=f'http://127.0.0.1:{port}', upstream_api_key_provider=lambda _: 'synthetic', accounts_provider=accounts)
        try:
            gw = await gateway.start()
            session = gateway.session_registry.create_session(destination='local', entry_type='test')
            async with aiohttp.ClientSession() as client:
                async with client.post(f'http://127.0.0.1:{gw}/v1/responses', json={'input': 'new_account'}, headers={'Authorization': 'Bearer ' + session.ephemeral_token}) as response:
                    assert response.status == 409
                    assert (await response.json())['error']['code'] == 'dictionary_changed'
            assert received == []
        finally:
            await gateway.stop()
            await runner.cleanup()
    asyncio.run(scenario())
