"""Locale selection and presentation must not affect protection or payloads."""
from string import Formatter

from click.testing import CliRunner
import pytest

from miniguard.cli import main
from miniguard.desktop.clipboard_guard import sanitize_clipboard_text
from miniguard.domain.models import Mode
from miniguard.domain.policy import PolicySet
from miniguard.i18n import get_locale, resolve_locale, set_locale, translate, translate_prose
from miniguard.i18n.catalogs import CATALOGS
from miniguard.vault.session_vault import SessionVault


@pytest.fixture(autouse=True)
def restore_locale():
    previous = get_locale()
    yield
    set_locale(previous)


def test_locale_precedence(monkeypatch):
    monkeypatch.setattr("miniguard.i18n.system_locale.getlocale", lambda: ("ja_JP", "UTF-8"))
    monkeypatch.setenv("MINIGUARD_LANG", "en")
    assert resolve_locale() == "en"
    assert resolve_locale("zh-CN") == "zh-CN"
    assert resolve_locale("auto") == "ja"
    monkeypatch.setenv("MINIGUARD_LANG", "auto")
    assert resolve_locale() == "ja"
    monkeypatch.delenv("MINIGUARD_LANG")
    assert resolve_locale() == "ja"
    monkeypatch.setattr("miniguard.i18n.system_locale.getlocale", lambda: ("fr_FR", None))
    assert resolve_locale() == "zh-CN"
    monkeypatch.setattr("miniguard.i18n.system_locale.getlocale", lambda: (None, None))
    assert resolve_locale() == "zh-CN"
    monkeypatch.setenv("MINIGUARD_LANG", "unsupported")
    assert resolve_locale() == "zh-CN"


@pytest.mark.parametrize("source, expected", [("zh_TW.UTF-8", "zh-CN"), ("en_US", "en"), ("ja-JP", "ja")])
def test_locale_normalization(source, expected):
    assert resolve_locale(source) == expected


def test_catalog_completeness_and_placeholders():
    base = CATALOGS["zh-CN"]
    formatter = Formatter()
    for catalog in CATALOGS.values():
        assert catalog.keys() == base.keys()
        for key, template in catalog.items():
            fields = {field for _, field, _, _ in formatter.parse(template) if field is not None}
            assert fields == {field for _, field, _, _ in formatter.parse(base[key]) if field is not None}
            assert all(field.isidentifier() for field in fields)
            assert template.format(**dict.fromkeys(fields, "{opaque_user_content}"))


def test_interpolation_preserves_opaque_values():
    opaque = "日本語 原文 〔密码已移除〕 {not_a_template}"
    for locale in CATALOGS:
        assert opaque in translate("cli.config", locale=locale, path=opaque)
        assert translate_prose(opaque, locale=locale) == opaque
    assert translate("unknown.key") == "unknown.key"
    with pytest.raises(KeyError):
        translate("cli.config")


@pytest.mark.parametrize("locale, heading", [("zh-CN", "用法:"), ("en", "Usage:"), ("ja", "使用法:")])
@pytest.mark.parametrize("command", [[], ["run"], ["accounts"], ["accounts", "add"]])
def test_localized_cli_help(locale, heading, command):
    result = CliRunner().invoke(main, ["--lang", locale, *command, "--help"])
    assert result.exit_code == 0, result.output
    assert heading in result.output
    assert translate("cli.help", locale=locale) in result.output
    assert "cli." not in result.output


@pytest.mark.parametrize("args, key", [(["bogus"], "cli.no_command"), (["--bogus"], "cli.no_option"), (["run"], "cli.missing_parameter"), (["--lang", "bogus"], "cli.invalid_value")])
def test_localized_cli_usage_errors(args, key):
    result = CliRunner().invoke(main, ["--lang", "ja", *args])
    assert result.exit_code == 2
    assert "エラー:" in result.output
    assert "Usage:" not in result.output
    assert "Error:" not in result.output
    assert "No such" not in result.output


def test_cli_env_language_and_auto(monkeypatch):
    monkeypatch.setenv("MINIGUARD_LANG", "en")
    monkeypatch.setattr("miniguard.i18n.system_locale.getlocale", lambda: ("ja_JP", None))
    assert "Usage:" in CliRunner().invoke(main, ["--help"]).output
    assert "使用法:" in CliRunner().invoke(main, ["--lang", "auto", "--help"]).output


@pytest.mark.parametrize("text", ["", "hello 日本語 {customer}", "password=example-only", "sk-proj-" + "A" * 48])
def test_clipboard_protection_invariant(text):
    results = []
    for locale in CATALOGS:
        set_locale(locale)
        result = sanitize_clipboard_text(text, session_id="locale-test", vault=SessionVault(), policy=PolicySet(mode=Mode.AUTO))
        results.append((result.decision, result.changed, result.redacted_text, result.blocked_rule_id))
    assert results[0] == results[1] == results[2]


def test_watch_envelope_retains_technical_data():
    from miniguard.cli import _watch_message
    set_locale("ja")
    assert _watch_message("[watch] req-1 hits: phone=1 (2.0ms)") == "[watch] req-1 検出: phone=1 (2.0ms)"
    assert _watch_message("opaque {user_content}") == "opaque {user_content}"


def test_desktop_locale_preference(monkeypatch):
    from miniguard.desktop.tray import WindowsTrayHost
    monkeypatch.setattr("miniguard.desktop.tray.sys.platform", "win32")
    set_locale("en")
    host = WindowsTrayHost(on_sanitize_clipboard=lambda: None, on_clear_vault=lambda: None,
                           status_provider=lambda: "opaque", locale="ja")
    assert host.locale == "ja"
    inherited = WindowsTrayHost(on_sanitize_clipboard=lambda: None, on_clear_vault=lambda: None,
                                status_provider=lambda: "opaque")
    assert inherited.locale == "en"


def test_cursor_protocol_is_locale_invariant(monkeypatch):
    def unavailable(*args, **kwargs):
        raise RuntimeError("synthetic")
    monkeypatch.setattr("miniguard.cli.call_named_pipe", unavailable)
    outputs = [CliRunner().invoke(main, ["--lang", locale, "cursor-hook"], input='{"prompt":"原文"}').output for locale in CATALOGS]
    assert outputs[0] == outputs[1] == outputs[2]
