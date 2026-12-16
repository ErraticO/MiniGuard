"""Startup preparation is automatic but never writes real browser configuration in tests."""
import asyncio
import uuid

from miniguard.management.app import ManagementServer


def test_start_prepares_before_inspection_without_enabling(tmp_path, monkeypatch):
    async def run():
        server = ManagementServer(tmp_path/'data', tmp_path, protected=False,
                                  auto_prepare=True, browser_pipe_name=r'\\.\pipe\miniguard-startup-'+uuid.uuid4().hex)
        calls=[]
        def prepare():
            calls.append('prepare')
            return [{'client_id':'chrome','status':'prepared','reason_code':'prepared','enabled':False},
                    {'client_id':'edge','status':'failed','reason_code':'preparation_failed','enabled':False}]
        monkeypatch.setattr(server.integrations,'ensure_browser_components',prepare)
        async def no_engine():
            raise AssertionError('Preparing components must not enable or start the engine')
        monkeypatch.setattr(server.browser_engine,'ensure_started',no_engine)
        try:
            await server.start(0)
            assert calls==['prepare']
            assert server.browser_preparation['chrome']['enabled'] is False
            assert server.browser_preparation['edge']['reason_code']=='preparation_failed'
        finally:
            await server.stop()
    asyncio.run(run())


def test_unprotected_test_server_skips_system_preparation(tmp_path, monkeypatch):
    async def run():
        server=ManagementServer(tmp_path/'data',tmp_path,protected=False,
                                browser_pipe_name=r'\\.\pipe\miniguard-startup-'+uuid.uuid4().hex)
        def unexpected():
            raise AssertionError('Test server must not register user browser components')
        monkeypatch.setattr(server.integrations,'ensure_browser_components',unexpected)
        try:
            await server.start(0)
            assert server.browser_preparation=={}
        finally:
            await server.stop()
    asyncio.run(run())
