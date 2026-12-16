"""Project HTTP capabilities never grant approval rights to a launched process."""
import asyncio
from types import SimpleNamespace
from uuid import uuid4

from aiohttp import ClientSession, CookieJar

from miniguard.management.app import ManagementServer, BLOCK_REPORT_PATH
from miniguard.management import integrations


def test_project_management_and_submit_only_runtime_capability(tmp_path):
    async def run():
        workspace = tmp_path / 'project'
        workspace.mkdir()
        (workspace / 'sample.txt').write_text('demo@example.invalid', encoding='utf-8')
        server = ManagementServer(tmp_path / 'data', workspace, protected=False,
                                  browser_pipe_name=rf'\\.\pipe\miniguard-test-{uuid4().hex}')
        port = await server.start(0)
        origin = f'http://127.0.0.1:{port}'
        try:
            async with ClientSession(cookie_jar=CookieJar(unsafe=True)) as client:
                assert (await client.get(origin + '/api/project')).status == 401
                response = await client.post(origin + '/api/login', headers={'Origin': origin}, json={'code': server.pairing_code})
                headers = {'Origin': origin, 'X-CSRF-Token': (await response.json())['csrf']}
                async def send(path, body, method='POST', hdr=headers):
                    return await client.request(method, origin + path, json=body, headers=hdr)
                project = await (await client.get(origin + '/api/project')).json()
                assert project['version'] == 0
                # Legacy rule-level exceptions never bypass gateway test semantics.
                server.config.update(expected_version=0, exceptions=[{'id': 'legacy', 'rule_id': 'format.email', 'value': 'demo@example.invalid', 'entry_types': ['agent_launcher'], 'expires_at': None}])
                for entry in ('agent_launcher', 'serve_profile', 'tool_egress'):
                    result = await (await send('/api/test', {'text': 'demo@example.invalid', 'entry_type': entry})).json()
                    assert result['decision'] == 'block'
                    assert result['actual_count'] == 0 and result['text'] is None
                assert (await send('/api/integrations/claude/launch', {'confirm': True})).status == 400
                scan = await (await send('/api/project/scan', {'confirm': True})).json()
                assert scan['status'] == 'complete'
                finding = scan['findings'][0]
                assert 'demo@example.invalid' not in str(scan)
                detail = await (await client.get(origin + '/api/project/details/scan/' + finding['id'])).json()
                assert detail['value'] == 'demo@example.invalid'
                approve = {'reason': 'test_data', 'expected_version': 0, 'confirm_high_risk': False}
                response = await send('/api/project/approvals/scan/' + finding['id'], approve)
                assert response.status == 200
                project = await response.json()
                refreshed = await (await client.get(origin + '/api/project/scan')).json()
                assert refreshed['findings'][0]['allowlisted'] is True
                for entry in ('agent_launcher', 'serve_profile', 'tool_egress'):
                    result = await (await send('/api/test', {'text': 'demo@example.invalid', 'entry_type': entry})).json()
                    assert result['decision'] == 'allow'
                    assert result['actual_count'] == 0 and result['text'] == 'demo@example.invalid'
                assert (await send('/api/project/ignores', {'patterns': [], 'expected_version': 0}, 'PUT')).status == 400
                calls = []
                server.integrations.launch = lambda *a, **kw: calls.append(kw) or {'status': 'launch_requested'}
                response = await send('/api/integrations/claude/launch', {'confirm': True, 'preflight': 'scan', 'acknowledge_risk': True})
                assert response.status == 200
                capability = {'Authorization': 'Bearer ' + calls[0]['block_report_token']}
                event = {'request_id': 'r1', 'items': [{'value': 'CUSTOM_SECRET', 'rule_id': 'custom', 'category': 'custom', 'high_risk': True}]}
                assert (await send(BLOCK_REPORT_PATH, event, hdr={})).status == 403
                assert (await send(BLOCK_REPORT_PATH, event, hdr={**capability, 'Origin': origin})).status == 403
                assert (await send(BLOCK_REPORT_PATH, event, hdr=capability)).status == 200
                assert (await send(BLOCK_REPORT_PATH, event, hdr=capability)).status == 200
                blocks = await (await client.get(origin + '/api/project/blocks')).json()
                assert 'CUSTOM_SECRET' not in str(blocks)
                assert blocks['items'][0]['count'] == 2
                record = blocks['items'][0]
                assert record['rule_id'] == 'custom' and record['category'] == 'custom'
                assert record['request_id'] == 'r1' and record['created_at']
                assert record['rules'] == ['custom'] and record['categories'] == ['custom']
                assert record['evidence_levels'] == record['reason_codes'] == record['context_kinds'] == []
                assert record['can_allowlist'] is True and record['high_risk'] is True
                block_id = blocks['items'][0]['id']
                approval = {**approve, 'expected_version': project['version']}
                path = '/api/project/approvals/block/' + block_id
                assert (await send(path, approval, hdr=capability)).status == 403
                assert (await send(path, approval)).status == 400
                assert (await send(path, {**approval, 'value': 'injected', 'confirm_high_risk': True})).status == 400
                response = await send(path, {**approval, 'confirm_high_risk': True})
                assert response.status == 200
                updated = await response.json()
                assert len(updated['entries']) == 2
                assert (await send('/api/project/allowlist/' + updated['entries'][0]['id'], {'expected_version': updated['version']}, 'DELETE')).status == 200
                server.block_records[block_id]['expires'] = 0
                assert (await client.get(origin + '/api/project/details/block/' + block_id)).status == 410
                server.project_scan_result.clear_details()
                assert (await client.get(origin + '/api/project/details/scan/' + finding['id'])).status == 410
        finally:
            await server.stop()
    asyncio.run(run())


def test_launch_capability_only_in_child_environment(tmp_path, monkeypatch):
    workspace = tmp_path / 'project'
    workspace.mkdir()
    manager = integrations.IntegrationManager(tmp_path / 'data', workspace)
    monkeypatch.setattr(manager, '_state', lambda: {'claude': {'enabled': True}})
    monkeypatch.setattr(manager, '_resolved_client', lambda _: 'trusted.cmd')
    monkeypatch.setattr(integrations.sys, 'platform', 'win32')
    monkeypatch.setattr(integrations.subprocess, 'CREATE_NEW_CONSOLE', 16, raising=False)
    monkeypatch.setenv('MINIGUARD_BLOCK_REPORT_TOKEN', 'untrusted-inherited')
    calls = []
    monkeypatch.setattr(integrations.subprocess, 'Popen', lambda *a, **kw: calls.append((a, kw)) or SimpleNamespace(pid=42))
    manager.launch('claude', block_report_url='http://127.0.0.1:123/internal/project-blocks', block_report_token='launch-secret', skip_preflight=True)
    args, kwargs = calls[0]
    assert '--workspace' in args[0] and '--skip-preflight' in args[0]
    assert 'launch-secret' not in str(args)
    assert kwargs['env']['MINIGUARD_BLOCK_REPORT_TOKEN'] == 'launch-secret'
    manager.launch('claude')
    assert 'MINIGUARD_BLOCK_REPORT_TOKEN' not in calls[1][1]['env']
