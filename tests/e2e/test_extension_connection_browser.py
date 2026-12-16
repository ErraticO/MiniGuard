"""Real browser UI over simulated presence, NOT Native Messaging transport acceptance.

Disposable profiles contain no extension: no real Native Host registration is read
or written. A server-side lease simulates Edge running while either browser views
its status. Actual extension -> registered Native Host -> SID pipe needs separate
explicitly authorized acceptance testing.
"""
import asyncio
import base64
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

import aiohttp
import pytest


@pytest.mark.parametrize('browser_name', ['chrome', 'edge'])
@pytest.mark.parametrize('headless', [True, False], ids=['headless', 'headed'])
def test_extension_connection_browser(tmp_path, monkeypatch, browser_name, headless):
    if browser_name == 'edge':
        executable = Path(os.environ.get('PROGRAMFILES(X86)', r'C:\Program Files (x86)')) / 'Microsoft/Edge/Application/msedge.exe'
    else:
        executable = Path(os.environ.get('PROGRAMFILES', r'C:\Program Files')) / 'Google/Chrome/Application/chrome.exe'
    if not executable.exists():
        pytest.skip(f'{browser_name} not installed')

    async def run():
        from miniguard.management.app import ManagementServer
        server = ManagementServer(tmp_path / 'data', tmp_path, protected=False,
                                  browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        monkeypatch.setattr(server.integrations, 'list', lambda: [
            {'id': name, 'name': name.title(), 'group': 'browser', 'enabled': False,
             'configured': True, 'status': 'configured_unverified'}
            for name in ('chrome', 'edge')
        ])
        await server.start(0)
        # Mock presence only; there is no extension/native transport in this test.
        registry = server.browser_service.registry
        edge_lease = registry.open('edge', '1.2.3')
        profile = tmp_path / f'{browser_name}-profile'
        args = [str(executable), '--no-first-run', '--disable-background-networking',
                '--disable-sync', '--disable-extensions', '--no-default-browser-check',
                '--remote-debugging-port=0', '--remote-allow-origins=http://localhost',
                '--user-data-dir=' + str(profile), 'about:blank']
        if headless:
            args.insert(1, '--headless=new')
        browser = None
        try:
            browser = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 25
            active = profile / 'DevToolsActivePort'
            while not active.exists():
                assert browser.poll() is None, 'Isolated browser exited before CDP startup'
                assert time.monotonic() < deadline, 'Isolated browser debugging startup timed out'
                await asyncio.sleep(.1)
            port = active.read_text().splitlines()[0]
            async with aiohttp.ClientSession() as client:
                async with client.get(f'http://127.0.0.1:{port}/json') as response:
                    targets = await response.json()
                target = next(t for t in targets if t['type'] == 'page')
                async with client.ws_connect(target['webSocketDebuggerUrl']) as ws:
                    seq = 0
                    events = []

                    async def command(method, params=None):
                        nonlocal seq
                        seq += 1
                        current = seq
                        await ws.send_json({'id': current, 'method': method, 'params': params or {}})
                        while True:
                            msg = await ws.receive_json(timeout=20)
                            if msg.get('method') in ('Runtime.exceptionThrown', 'Log.entryAdded'):
                                events.append(msg)
                            if msg.get('id') == current:
                                assert 'error' not in msg, msg
                                return msg.get('result', {})

                    async def evaluate(expression):
                        result = await command('Runtime.evaluate', {'expression': expression, 'awaitPromise': True, 'returnByValue': True})
                        assert 'exceptionDetails' not in result, result
                        return result.get('result', {}).get('value')

                    async def wait(expression):
                        end = time.monotonic() + 20
                        while not await evaluate(expression):
                            if time.monotonic() >= end:
                                await screenshot('failure')
                                raise AssertionError((expression, await evaluate('document.body.innerText'), events))
                            await asyncio.sleep(.1)

                    async def screenshot(label):
                        shot = await command('Page.captureScreenshot', {'format': 'png', 'captureBeyondViewport': True})
                        path = tmp_path / f'{browser_name}-{label}-mock-presence.png'
                        path.write_bytes(base64.b64decode(shot['data']))
                        print('SCREENSHOT (mock presence, no Native transport):', path)

                    await command('Runtime.enable')
                    await command('Log.enable')
                    await command('Page.navigate', {'url': server.origin})
                    await wait("typeof api === 'function' && !!document.querySelector('#pair-code')")
                    await evaluate("document.querySelector('#pair-code').value=" + json.dumps(server.pairing_code) + ";document.querySelector('#login-form button').click()")
                    await wait("!document.querySelector('#shell').hidden && document.querySelectorAll('.card').length===2")
                    edge_card = "Array.from(document.querySelectorAll('.card')).find(c=>c.querySelector('h3').textContent==='Edge')"
                    chrome_card = "Array.from(document.querySelectorAll('.card')).find(c=>c.querySelector('h3').textContent==='Chrome')"
                    await wait(edge_card + ".textContent.includes('扩展已就绪')")
                    assert await evaluate(edge_card + ".querySelector('[role=switch]').disabled===false")
                    assert await evaluate(chrome_card + ".querySelector('[role=switch]').disabled")
                    await screenshot('edge-online')
                    # Management logout must not revoke the independently owned lease.
                    await evaluate("send('logout',{}).then(()=>showLogin())")
                    assert registry.status('edge')['extension_ready']
                    await evaluate("document.querySelector('#pair-code').value=" + json.dumps(server.pairing_code) + ";document.querySelector('#login-form button').click()")
                    await wait("!document.querySelector('#shell').hidden && document.querySelectorAll('.card').length===2")
                    await wait(edge_card + ".textContent.includes('扩展已就绪')")
                    # Only closing the simulated Native lease removes Edge liveness.
                    registry.close('edge', edge_lease['connection_id'], edge_lease['lease'])
                    registry.open('chrome', '1.2.3')
                    await evaluate("navigate('integrations')")
                    await wait(edge_card + ".textContent.includes('未检测到扩展连接')")
                    assert await evaluate(edge_card + ".querySelector('[role=switch]').disabled")
                    assert await evaluate(chrome_card + ".textContent.includes('扩展已就绪')")
                    await screenshot('chrome-online')
                    assert not [e for e in events if e.get('method') == 'Runtime.exceptionThrown'], events
        finally:
            if browser is not None:
                browser.terminate()
                try:
                    browser.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    browser.kill()
                    browser.wait(timeout=10)
            await server.stop()
    asyncio.run(run())
