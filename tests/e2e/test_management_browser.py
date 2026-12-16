"""Real isolated Chrome smoke; no external requests or user client configuration."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

import aiohttp
import pytest


def test_management_browser(tmp_path, monkeypatch):
    chrome = Path(os.environ.get('PROGRAMFILES', '')) / 'Google/Chrome/Application/chrome.exe'
    if not chrome.exists():
        pytest.skip('Chrome not installed')

    async def run():
        from miniguard.management.app import ManagementServer
        workspace = tmp_path / 'project'
        workspace.mkdir()
        (workspace / 'sample.txt').write_text('demo@example.invalid', encoding='utf-8')
        server = ManagementServer(tmp_path / 'data', workspace, protected=False,
                                  browser_pipe_name=rf"\\.\pipe\miniguard-test-{uuid4().hex}")
        # Stable disposable integration inventory; never inspect the real registry.
        monkeypatch.setattr(server.integrations, 'list', lambda: [
            {'id': browser, 'name': browser.title(), 'group': 'browser',
             'enabled': False, 'configured': True, 'status': 'configured_unverified'}
            for browser in ('chrome', 'edge')
        ])
        await server.start(0)
        # Simulated Native presence, not a real Native Messaging registration.
        server.browser_service.registry.open('edge', '1.2.3')
        profile = tmp_path / 'chrome-profile'
        browser = subprocess.Popen([str(chrome), '--headless=new', '--no-first-run', '--disable-background-networking', '--disable-extensions', '--disable-sync', '--no-default-browser-check', '--remote-debugging-port=0', '--remote-allow-origins=http://localhost', '--user-data-dir='+str(profile), 'about:blank'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic()+20
            active = profile/'DevToolsActivePort'
            while not active.exists():
                if time.monotonic()>deadline:
                    raise AssertionError('Chrome debugging startup timed out')
                await asyncio.sleep(.1)
            port = active.read_text().splitlines()[0]
            async with aiohttp.ClientSession() as client:
                async with client.get(f'http://127.0.0.1:{port}/json') as response:
                    targets=await response.json()
                async with client.ws_connect(targets[0]['webSocketDebuggerUrl']) as ws:
                    seq=0
                    events=[]
                    async def command(method, params=None):
                        nonlocal seq
                        seq+=1
                        current=seq
                        await ws.send_json({'id':current,'method':method,'params':params or {}})
                        while True:
                            msg=await ws.receive_json(timeout=15)
                            if msg.get('method') in ('Runtime.exceptionThrown','Log.entryAdded'):
                                events.append(msg)
                            if msg.get('id')==current:
                                assert 'error' not in msg, msg
                                return msg.get('result',{})
                    async def evaluate(expression):
                        result=await command('Runtime.evaluate',{'expression':expression,'awaitPromise':True,'returnByValue':True})
                        assert 'exceptionDetails' not in result,result
                        return result.get('result',{}).get('value')
                    async def wait(expression):
                        end=time.monotonic()+15
                        while not await evaluate(expression):
                            if time.monotonic()>end:
                                import base64
                                shot = await command('Page.captureScreenshot', {'format': 'png', 'captureBeyondViewport': True})
                                (tmp_path / 'management-failure.png').write_bytes(base64.b64decode(shot['data']))
                                print('Management failure screenshot:', tmp_path / 'management-failure.png')
                                raise AssertionError('Browser condition timed out: '+expression+'; body='+str(await evaluate('document.body.innerText'))+'; events='+str(events))
                            await asyncio.sleep(.1)
                    await command('Runtime.enable')
                    await command('Log.enable')
                    await command('Page.navigate',{'url':server.origin})
                    await wait("typeof api === 'function' && !!document.querySelector('#pair-code') && !!window.MiniGuardI18n")
                    await evaluate("MiniGuardI18n.setLanguage('zh-CN')")
                    await evaluate("document.querySelector('#pair-code').value='unsaved-pair-code';MiniGuardI18n.setLanguage('en')")
                    assert await evaluate("document.documentElement.lang === 'en' && document.querySelector('#pair-code').value === 'unsaved-pair-code'")
                    await evaluate("MiniGuardI18n.setLanguage('ja')")
                    assert await evaluate("document.documentElement.lang === 'ja'")
                    await evaluate("MiniGuardI18n.setLanguage('zh-CN')")
                    await evaluate("document.querySelector('#pair-code').value="+json.dumps(server.pairing_code)+";document.querySelector('#login-form button').click()")
                    await wait("!document.querySelector('#shell').hidden && document.querySelectorAll('.card').length===2")
                    assert await evaluate("Array.from(document.querySelectorAll('.card')).find(c=>c.querySelector('h3').textContent==='Edge').textContent.includes('扩展已就绪')")
                    assert await evaluate("Array.from(document.querySelectorAll('.card')).find(c=>c.querySelector('h3').textContent==='Chrome').querySelector('[role=switch]').disabled")
                    await evaluate("document.querySelector('[data-page=rules]').click()")
                    await wait("document.querySelector('.tabs')!==null")
                    await evaluate("Array.from(document.querySelectorAll('.tabs button')).find(x=>x.textContent==='测试台').click()")
                    await wait("document.querySelector('textarea')!==null")
                    original_input = await evaluate("document.querySelector('textarea').value")
                    await evaluate("document.querySelector('textarea').value='unsaved-draft-未保存';document.querySelector('textarea').focus();MiniGuardI18n.setLanguage('en')")
                    assert await evaluate("document.querySelector('textarea').value === 'unsaved-draft-未保存' && document.activeElement === document.querySelector('textarea')")
                    await evaluate("MiniGuardI18n.setLanguage('ja')")
                    assert await evaluate("document.querySelector('textarea').value === 'unsaved-draft-未保存'")
                    await evaluate("MiniGuardI18n.setLanguage('zh-CN');document.querySelector('textarea').value=" + json.dumps(original_input))
                    await evaluate("Array.from(document.querySelectorAll('button')).find(x=>x.textContent==='运行完整规则集').click()")
                    await wait("document.querySelector('#content').textContent.includes('最终处理 0 处')")
                    assert not await evaluate("document.querySelector('.split > :last-child .pre').textContent.includes('demo@example.invalid')")
                    await evaluate("document.querySelector('[data-page=project]').click()")
                    await wait("document.querySelector('#content').textContent.includes('保存扫描忽略')")
                    await evaluate("Array.from(document.querySelectorAll('#content button')).find(x=>x.textContent==='扫描项目').click()")
                    await wait("document.querySelector('#content').textContent.includes('扫描结果')")
                    await evaluate("Array.from(document.querySelectorAll('#content button')).find(x=>x.textContent==='加入项目白名单').click()")
                    await wait("document.querySelector('dialog').open")
                    await evaluate("Array.from(document.querySelectorAll('dialog button')).find(x=>x.textContent==='确认授权').click()")
                    await wait("!document.querySelector('dialog').open && document.querySelector('#content').textContent.includes('已授权')")
                    assert not await evaluate("document.querySelector('#content').textContent.includes('demo@example.invalid')")
                    await evaluate("document.querySelector('[data-page=logs]').click()")
                    await wait("document.querySelector('#content').textContent.includes('共 0 条')")
                    await evaluate("document.querySelector('#settings').click()")
                    await wait("document.querySelector('dialog').open")
                    assert await evaluate("document.querySelector('dialog').textContent.includes('日志保留天数')")
                    await evaluate("document.querySelector('#drawer-close').click()")
                    await evaluate("document.querySelector('[data-page=integrations]').click()")
                    await wait("document.querySelectorAll('.card').length===2")
                    shot=await command('Page.captureScreenshot',{'format':'png','captureBeyondViewport':True})
                    import base64
                    (tmp_path/'management.png').write_bytes(base64.b64decode(shot['data']))
                    print('Management screenshot:', tmp_path/'management.png')
        finally:
            browser.terminate()
            try:
                browser.wait(timeout=10)
            except subprocess.TimeoutExpired:
                browser.kill()
                browser.wait(timeout=10)
            await server.stop()
    asyncio.run(run())
