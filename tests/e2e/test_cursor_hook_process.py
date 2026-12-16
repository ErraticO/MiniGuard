"""Actual hook process over Windows IPC; not Cursor application UI acceptance."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from miniguard.gateway.pipe_server import NamedPipeEngineServer, default_pipe_name

pytestmark = pytest.mark.skipif(sys.platform != 'win32', reason='Windows IPC required')


def test_cursor_hook_process_online_and_offline(tmp_path: Path):
    # Use a unique test pipe rather than attaching to an existing user engine.
    pipe_name = default_pipe_name() + '-acceptance-' + str(os.getpid())
    server = NamedPipeEngineServer(pipe_name=pipe_name, accounts_provider=lambda: ('demo_user',))
    src = str(Path(__file__).resolve().parents[2] / 'src')
    script = ('import miniguard.cli as cli; '
              f'cli.default_pipe_name = lambda: {pipe_name!r}; '
              'cli.main(["cursor-hook"])')
    env = {**os.environ, 'PYTHONPATH': src}

    def invoke(prompt):
        result = subprocess.run([sys.executable, '-c', script], input=json.dumps({'prompt': prompt}),
                                capture_output=True, text=True, encoding='utf-8', env=env, timeout=10)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    server.start()
    try:
        assert invoke('synthetic clean')['continue'] is True
        redacted = invoke('username=demo_user')
        assert redacted['continue'] is False
        assert '〔账号1〕' in redacted['miniguard_redacted_prompt']
        blocked = invoke('sk-test-fakekey12345678')
        assert blocked['continue'] is False
    finally:
        server.stop()
    assert invoke('synthetic clean')['continue'] is False
