import concurrent.futures
import sys
import uuid

import pytest

from miniguard.management.browser_extension import ExtensionPresence
from miniguard.management.browser_service import BrowserService, default_browser_pipe_name


def test_leases_aggregate_and_expire_without_sessions():
    now = [100.0]
    registry = ExtensionPresence(clock=lambda: now[0])
    first = registry.open('chrome', '0.1.0')
    second = registry.open('chrome', '0.2.0')
    assert registry.status('chrome')['connection_count'] == 2
    assert not registry.status('edge')['extension_ready']
    for browser, connection, lease in [('edge', first['connection_id'], first['lease']),
                                        ('chrome', first['connection_id'], second['lease'])]:
        with pytest.raises(ValueError):
            registry.ping(browser, connection, lease)
        with pytest.raises(ValueError):
            registry.close(browser, connection, lease)
    registry.close('chrome', first['connection_id'], first['lease'])
    now[0] += 19
    registry.ping('chrome', second['connection_id'], second['lease'])
    now[0] += 19
    assert registry.status('chrome')['extension_ready']
    now[0] += 1
    assert not registry.status('chrome')['extension_ready']
    with pytest.raises(ValueError):
        registry.ping('chrome', second['connection_id'], second['lease'])


def test_registry_thread_safe():
    registry = ExtensionPresence()
    def visit(_):
        lease = registry.open('chrome', '1.0')
        registry.ping('chrome', lease['connection_id'], lease['lease'])
        registry.status('chrome')
        registry.close('chrome', lease['connection_id'], lease['lease'])
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(visit, range(100)))
    assert registry.status('chrome')['connection_count'] == 0


def service_for_test(tmp_path, provider=lambda browser: True):
    return BrowserService(tmp_path, provider,
                          pipe_name=default_browser_pipe_name() + '-test-' + uuid.uuid4().hex)


def test_dispatch_strict_fields_and_instance(tmp_path):
    service = service_for_test(tmp_path)
    opened = service.dispatch({'op': 'presence_open', 'browser': 'chrome', 'version': '1.0'})
    assert opened['status'] == 'ok'
    assert opened['lease_seconds'] == 20 and opened['ping_interval'] == 5
    assert opened['service_instance'] == service.service_instance
    credentials = {key: opened[key] for key in ('connection_id', 'lease')}
    assert service.dispatch({'op': 'presence_ping', 'browser': 'edge', **credentials})['status'] == 'error'
    assert service.dispatch({'op': 'presence_ping', 'browser': 'chrome', **credentials})['status'] == 'ok'
    for request in [None, [], {'op': []}, {'op': 'inspect_web', 'browser': 'chrome'},
                    {'op': 'gate_check', 'browser': 'chrome', 'text': 'forbidden'},
                    {'op': 'gate_check', 'browser': []},
                    {'op': 'presence_open', 'browser': 'chrome', 'version': '<bad>'}]:
        assert service.dispatch(request)['status'] == 'error'
    assert service.dispatch({'op': 'presence_close', 'browser': 'chrome', **credentials})['status'] == 'ok'
    assert not service.status('chrome')['extension_ready']


def test_registry_capacity_is_bounded():
    registry = ExtensionPresence()
    for _ in range(256):
        registry.open('chrome', '1.0')
    with pytest.raises(ValueError):
        registry.open('edge', '1.0')


def test_gate_epochs_and_provider_failure(tmp_path):
    gate = {'enabled': True, 'revision': 1}
    service = service_for_test(tmp_path, lambda browser: gate)
    original = service.gate_check('chrome')
    assert service.gate_check('chrome') == original
    gate['revision'] = 2
    assert service.gate_check('chrome')['epoch'] != original['epoch']
    before = service.gate_check('chrome')['epoch']
    service.sync_gate('chrome', False, 3)
    service.sync_gate('chrome', True, 4)
    gate['revision'] = 4
    assert service.gate_check('chrome')['epoch'] != before
    service.gate_provider = lambda browser: 1 / 0
    failed = service.gate_check('chrome')
    assert not failed['enabled']
    assert failed['epoch'] != original['epoch']


@pytest.mark.skipif(sys.platform != 'win32', reason='Windows named pipes')
def test_real_pipe_exclusive_bounded_and_restart(tmp_path):
    from miniguard.gateway.pipe_server import call_named_pipe
    import win32file
    service = service_for_test(tmp_path)
    competitor = BrowserService(tmp_path, lambda browser: True, pipe_name=service.pipe_name)
    service.start()
    idle = []
    try:
        with pytest.raises(Exception):
            competitor.start()
        opened = call_named_pipe(service.pipe_name, {'op': 'presence_open', 'browser': 'chrome', 'version': '1.0'})
        assert opened['status'] == 'ok'
        assert service.status('chrome')['extension_ready']
        # A peer that never writes must not block another client's short RPC.
        idle.append(win32file.CreateFile(service.pipe_name, 0xC0000000, 0, None, 3, 0, None))
        gate = call_named_pipe(service.pipe_name, {'op': 'gate_check', 'browser': 'chrome'})
        assert gate['enabled']
        assert gate['service_instance'] == opened['service_instance']
    finally:
        for handle in idle:
            win32file.CloseHandle(handle)
        service.stop()
    previous_instance = service.service_instance
    service.start()
    try:
        assert service.service_instance != previous_instance
        assert not service.status('chrome')['extension_ready']
    finally:
        service.stop()


@pytest.mark.skipif(sys.platform == 'win32', reason='Non-Windows memory-only API')
def test_non_windows_explicitly_unsupported(tmp_path):
    service = service_for_test(tmp_path)
    service.start()
    try:
        assert not service.status('chrome')['supported']
    finally:
        service.stop()
