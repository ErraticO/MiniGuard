"""Synthetic client configurations only: never inspect developer credentials."""
import json

from click.testing import CliRunner
import pytest

from miniguard.cli import main
from miniguard.i18n import translate
from miniguard.launcher.client_config import ClientConfigError, discover_client_upstream
from miniguard.launcher.runner import prepare_command_for_gateway


def test_codex_provider_profile_and_key_are_read_only(tmp_path):
    config = tmp_path / 'config.toml'
    auth = tmp_path / 'auth.json'
    config.write_text('model_provider="other"\n[profiles.work]\nmodel_provider="custom"\n[model_providers.custom]\nbase_url="https://example.test/api/v1"\nenv_key="CUSTOM_KEY"\n', encoding='utf-8')
    auth.write_text('{"OPENAI_API_KEY":"unused"}', encoding='utf-8')
    before = (config.read_bytes(), auth.read_bytes())
    result = discover_client_upstream(['codex.cmd', '-p', 'work'], env={'CODEX_HOME': str(tmp_path), 'CUSTOM_KEY': 'synthetic'})
    assert result.base_url == 'https://example.test/api/v1'
    assert result.api_key == 'synthetic'
    assert 'synthetic' not in repr(result)
    assert before == (config.read_bytes(), auth.read_bytes())


def test_codex_auth_file_and_overrides(tmp_path):
    (tmp_path / 'auth.json').write_text('{"OPENAI_API_KEY":"synthetic"}')
    result = discover_client_upstream(['codex', '-c', 'model_provider="demo"', '-c', 'model_providers.demo.base_url="https://example.test/v1"'], env={'CODEX_HOME': str(tmp_path)})
    assert result.api_key == 'synthetic'
    assert result.base_url == 'https://example.test/v1'


def test_codex_new_profile_file(tmp_path):
    (tmp_path / 'work.config.toml').write_text('model_provider="demo"\n[model_providers.demo]\nbase_url="https://example.test/v1"\nenv_key="DEMO_KEY"\n')
    result = discover_client_upstream(['codex', '--profile=work'], env={'CODEX_HOME': str(tmp_path), 'DEMO_KEY': 'synthetic'})
    assert result.api_key == 'synthetic'


def test_codex_oauth_is_not_imported(tmp_path):
    (tmp_path / 'auth.json').write_text('{"tokens":{"access_token":"DO_NOT_USE"}}')
    result = discover_client_upstream(['codex'], env={'CODEX_HOME': str(tmp_path)})
    assert result.api_key is None
    assert result.auth_mode == 'chatgpt'


@pytest.mark.parametrize('auth, expected_mode, expected_key', [
    ({'auth_mode': 'apikey', 'OPENAI_API_KEY': 'synthetic'}, 'apikey', 'synthetic'),
    ({'OPENAI_API_KEY': 'synthetic'}, 'apikey', 'synthetic'),
    ({'auth_mode': 'apikey'}, 'apikey', None),
    ({'auth_mode': 'chatgpt', 'OPENAI_API_KEY': None}, 'chatgpt', None),
    ({'auth_mode': 'chatgpt', 'tokens': {'access_token': 'DO_NOT_USE'}}, 'chatgpt', None),
    ({'tokens': {'refresh_token': 'DO_NOT_USE'}}, 'chatgpt', None),
    ({}, 'unknown', None),
    ({'OPENAI_API_KEY': '   '}, 'unknown', None),
    ({'auth_mode': 'future', 'OPENAI_API_KEY': 'synthetic'}, 'unknown', None),
    ({'auth_mode': [], 'OPENAI_API_KEY': 'synthetic'}, 'unknown', None),
    ({'OPENAI_API_KEY': 'synthetic', 'tokens': {'access_token': 'DO_NOT_USE'}}, 'unknown', None),
    ({'auth_mode': 'chatgpt', 'OPENAI_API_KEY': 'synthetic'}, 'unknown', None),
    ({'auth_mode': 'apikey', 'tokens': {'access_token': 'DO_NOT_USE'}}, 'unknown', None),
])
def test_codex_auth_modes(tmp_path, auth, expected_mode, expected_key):
    path = tmp_path / 'auth.json'
    path.write_text(json.dumps(auth))
    before = path.read_bytes()
    result = discover_client_upstream(['codex'], env={'CODEX_HOME': str(tmp_path)})
    assert result.auth_mode == expected_mode
    assert result.api_key == expected_key
    assert 'DO_NOT_USE' not in repr(result)
    assert 'synthetic' not in repr(result)
    assert path.read_bytes() == before


@pytest.mark.parametrize('source', ['environment', 'provider', 'bearer'])
def test_codex_explicit_key_takes_priority_over_stored_login(tmp_path, source):
    (tmp_path / 'auth.json').write_text('{"auth_mode":"chatgpt","tokens":{"access_token":"DO_NOT_USE"}}')
    env = {'CODEX_HOME': str(tmp_path)}
    if source == 'environment':
        env['OPENAI_API_KEY'] = 'synthetic'
    else:
        setting = 'env_key="CUSTOM_KEY"' if source == 'provider' else 'experimental_bearer_token="synthetic"'
        (tmp_path / 'config.toml').write_text('model_provider="custom"\n[model_providers.custom]\n' + setting)
        if source == 'provider':
            env['CUSTOM_KEY'] = 'synthetic'
    result = discover_client_upstream(['codex'], env=env)
    assert result.auth_mode == 'apikey'
    assert result.api_key == 'synthetic'


def test_codex_missing_auth_file_is_unknown(tmp_path):
    result = discover_client_upstream(['codex'], env={'CODEX_HOME': str(tmp_path)})
    assert result.auth_mode == 'unknown'
    assert result.api_key is None


@pytest.mark.parametrize('endpoint', [False, True])
def test_codex_unknown_auth_is_reported(tmp_path, monkeypatch, endpoint):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    for name in list(__import__('os').environ):
        if name.startswith(('OPENAI_', 'MINIGUARD_')):
            monkeypatch.delenv(name)
    (tmp_path / 'auth.json').write_text('{"auth_mode":"future","OPENAI_API_KEY":"DO_NOT_USE"}')
    options = ['--upstream', 'https://example.test/v1'] if endpoint else []
    def must_not_launch(*args, **kwargs):
        pytest.fail('Unknown authentication without a supported key must not launch')
    monkeypatch.setattr('miniguard.cli.run_protected_command', must_not_launch)
    result = CliRunner().invoke(main, ["--lang", "zh-CN", 'run', '--workspace', str(workspace), '--skip-preflight', *options, '--', 'codex'])
    assert result.exit_code != 0
    assert 'Codex 认证模式未知' in result.output
    assert 'DO_NOT_USE' not in result.output


def test_codex_missing_provider_key_does_not_use_stored_login(tmp_path):
    (tmp_path / 'config.toml').write_text('model_provider="custom"\n[model_providers.custom]\nenv_key="CUSTOM_KEY"')
    (tmp_path / 'auth.json').write_text('{"auth_mode":"chatgpt"}')
    result = discover_client_upstream(['codex'], env={'CODEX_HOME': str(tmp_path)})
    assert result.auth_mode == 'unknown'
    assert result.api_key is None


@pytest.mark.parametrize('mode', ['run', 'watch'])
@pytest.mark.parametrize('explicit', [False, True])
def test_codex_chatgpt_login_uses_subscription_only(tmp_path, monkeypatch, mode, explicit):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    for name in list(__import__('os').environ):
        if name.startswith(('OPENAI_', 'MINIGUARD_')):
            monkeypatch.delenv(name)
    path = tmp_path / 'auth.json'
    path.write_text('{"auth_mode":"chatgpt","tokens":{"access_token":"DO_NOT_USE"}}')
    before = path.read_bytes()
    captured = {}
    def launch(*args, **kwargs):
        captured.update(kwargs)
        return 0
    monkeypatch.setattr('miniguard.cli.run_protected_command', launch)
    options = ['--upstream', 'https://example.test/v1'] if explicit else []
    if explicit:
        monkeypatch.setenv('MINIGUARD_UPSTREAM_API_KEY', 'synthetic')
    result = CliRunner().invoke(main, ["--lang", "zh-CN", mode, '--workspace', str(workspace), '--skip-preflight', *options, '--', 'codex'])
    if explicit:
        assert result.exit_code != 0
        assert not captured
        assert '不允许自定义上游' in result.output
    else:
        assert result.exit_code == 0, result.output
        assert captured['codex_subscription'] is True
        assert captured['upstream_base_url'] == 'https://chatgpt.com/backend-api/codex'
        assert captured['upstream_api_key_provider']('chatgpt.com') is None
    assert 'DO_NOT_USE' not in result.output
    assert 'synthetic' not in result.output
    assert 'auto-configured' not in result.output
    assert path.read_bytes() == before


def test_claude_settings_and_explicit_override(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    home = tmp_path / 'home'
    home.mkdir()
    path = home / 'settings.json'
    path.write_text(json.dumps({'env': {'ANTHROPIC_BASE_URL': 'https://example.test', 'ANTHROPIC_API_KEY': 'synthetic'}}))
    before = path.read_bytes()
    result = discover_client_upstream(['claude.exe'], env={'CLAUDE_CONFIG_DIR': str(home), 'ANTHROPIC_API_KEY': 'old'})
    assert result.api_key == 'synthetic'
    assert result.base_url == 'https://example.test'
    assert path.read_bytes() == before
    explicit = json.dumps({'env': {'ANTHROPIC_API_KEY': 'explicit'}})
    result = discover_client_upstream(['claude', '--settings', explicit], env={'CLAUDE_CONFIG_DIR': str(home)})
    assert result.api_key == 'explicit'


@pytest.mark.parametrize('settings', [
    {'apiKeyHelper': 'do-not-execute'},
    {'env': {'ANTHROPIC_AUTH_TOKEN': 'hidden'}},
    {'env': {'CLAUDE_CODE_USE_BEDROCK': '1'}},
])
def test_unsupported_claude_config_fails_safely(tmp_path, monkeypatch, settings):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'settings.json').write_text(json.dumps(settings))
    with pytest.raises(ClientConfigError) as error:
        discover_client_upstream(['claude'], env={'CLAUDE_CONFIG_DIR': str(tmp_path)})
    assert 'hidden' not in str(error.value)


def test_parse_error_never_discloses_config(tmp_path):
    (tmp_path / 'config.toml').write_text('key="SUPER_SECRET')
    with pytest.raises(ClientConfigError) as error:
        discover_client_upstream(['codex'], env={'CODEX_HOME': str(tmp_path)})
    assert 'SUPER_SECRET' not in str(error.value)


def test_runtime_codex_overrides_preserve_arguments():
    command = ['codex.cmd', 'exec', '-m', 'existing-model', '-c', 'model_provider="old"', '--', 'hello']
    routed = prepare_command_for_gateway(command, anthropic_base_url='http://127.0.0.1:1234/anthropic', session_token='temporary')
    assert routed[:len(command) - 2] == command[:-2]
    assert routed[-2:] == ['--', 'hello']
    assert 'model_providers.miniguard_runtime.base_url="http://127.0.0.1:1234/v1"' in routed
    assert 'model_providers.miniguard_runtime.supports_websockets=false' in routed
    assert 'temporary' not in ' '.join(routed)


@pytest.mark.parametrize('scheme', ['http', 'https'])
@pytest.mark.parametrize('mode', ['run', 'watch'])
@pytest.mark.parametrize('client', ['codex', 'claude'])
def test_cli_automatically_discovers_configuration(tmp_path, monkeypatch, mode, client, scheme):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    monkeypatch.setenv('CLAUDE_CONFIG_DIR', str(tmp_path))
    for name in list(__import__('os').environ):
        if name.startswith(('ANTHROPIC_', 'MINIGUARD_', 'CLAUDE_CODE_USE_', 'OPENAI_')):
            monkeypatch.delenv(name)
    if client == 'codex':
        (tmp_path / 'config.toml').write_text(f'model_provider="custom"\n[model_providers.custom]\nbase_url="{scheme}://example.test/v1"\nenv_key="CUSTOM_KEY"\n')
        monkeypatch.setenv('CUSTOM_KEY', 'synthetic')
    else:
        (tmp_path / 'settings.json').write_text(json.dumps({'env': {'ANTHROPIC_BASE_URL': f'{scheme}://example.test/v1', 'ANTHROPIC_API_KEY': 'synthetic'}}))
    captured = {}
    def launch(command, **kwargs):
        captured.update(kwargs)
        return 0
    monkeypatch.setattr('miniguard.cli.run_protected_command', launch)
    result = CliRunner().invoke(main, ["--lang", "zh-CN", mode, '--workspace', str(workspace), '--skip-preflight', '--', client])
    assert result.exit_code == 0, result.output
    prefix = 'anthropic_' if client == 'claude' else ''
    assert captured[prefix + 'upstream_base_url'] == f'{scheme}://example.test/v1'
    assert ('连接未加密' in result.output) == (scheme == 'http')
    provider = captured['anthropic_api_key_provider' if client == 'claude' else 'upstream_api_key_provider']
    assert provider('example.test') == 'synthetic'
    assert provider('different.test') is None
    assert 'synthetic' not in result.output
    assert translate("cli.auto_configured", locale="zh-CN", client=client) in result.output
    # A changed endpoint must not receive credentials discovered for the original.
    option = '--anthropic-upstream' if client == 'claude' else '--upstream'
    result = CliRunner().invoke(main, ["--lang", "zh-CN", mode, '--workspace', str(workspace), '--skip-preflight', option, 'https://different.test', '--', client])
    assert result.exit_code != 0
    assert translate("cli.missing_key", locale="zh-CN") in result.output


@pytest.mark.parametrize('mode', ['run', 'watch'])
@pytest.mark.parametrize('missing', ['endpoint', 'key', 'both'])
def test_incomplete_codex_configuration_never_launches(tmp_path, monkeypatch, mode, missing):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    for name in list(__import__('os').environ):
        if name.startswith(('OPENAI_', 'MINIGUARD_')):
            monkeypatch.delenv(name)
    if missing != 'endpoint':
        (tmp_path / 'config.toml').write_text('model="existing-model"\n')
    if missing == 'key':
        monkeypatch.setenv('OPENAI_BASE_URL', 'https://example.test/v1')
    elif missing == 'endpoint':
        (tmp_path / 'auth.json').write_text('{"OPENAI_API_KEY":"synthetic-secret"}')
    def must_not_launch(*args, **kwargs):
        pytest.fail('Incomplete client configuration must fail before launching gateway/client')
    monkeypatch.setattr('miniguard.cli.run_protected_command', must_not_launch)
    result = CliRunner().invoke(main, ["--lang", "zh-CN", mode, '--workspace', str(workspace), '--skip-preflight', '--', 'codex'])
    assert result.exit_code != 0
    assert 'auto-configured' not in result.output
    assert 'synthetic-secret' not in result.output
    assert translate("cli.missing_key" if missing == "key" else "cli.missing_upstream", locale="zh-CN") in result.output


def test_codex_explicit_endpoint_and_key_can_launch(tmp_path, monkeypatch):
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    monkeypatch.setenv('LOCALAPPDATA', str(tmp_path / 'data'))
    monkeypatch.setenv('CODEX_HOME', str(tmp_path))
    monkeypatch.delenv('OPENAI_BASE_URL', raising=False)
    monkeypatch.setenv('MINIGUARD_UPSTREAM_API_KEY', 'synthetic-explicit')
    captured = {}
    def launch(command, **kwargs):
        captured.update(kwargs)
        return 0
    monkeypatch.setattr('miniguard.cli.run_protected_command', launch)
    result = CliRunner().invoke(main, ["--lang", "zh-CN", 'run', '--workspace', str(workspace), '--skip-preflight', '--upstream', 'https://example.test/v1', '--', 'codex'])
    assert result.exit_code == 0, result.output
    assert captured['upstream_base_url'] == 'https://example.test/v1'
    assert captured['upstream_api_key_provider']('example.test') == 'synthetic-explicit'
