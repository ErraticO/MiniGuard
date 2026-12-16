"""Tests for CustomerDictStore and isolated Codex profile management."""

from __future__ import annotations

from pathlib import Path

from miniguard.launcher.profiles import (
    detect_codex_status,
    install_codex_profile,
    remove_codex_profile,
)
from miniguard.vault.accounts import CustomerDictStore


def test_customer_dict_store_operations(tmp_path: Path) -> None:
    store = CustomerDictStore(tmp_path / "customers.txt")
    assert store.add("青禾样例公司") is True
    assert store.add("青禾样例公司") is False
    assert store.list_customers() == ("青禾样例公司",)
    assert store.remove("青禾样例公司") is True
    assert store.list_customers() == ()


def test_codex_profile_install_detect_and_clean_rollback(tmp_path: Path) -> None:
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    cfg = codex_home / "config.toml"
    cfg.write_text('model = "gpt-5"\n', encoding="utf-8")
    (codex_home / "auth.json").write_text('{"tokens": {"access_token": "x"}}', encoding="utf-8")

    st_before = detect_codex_status(codex_home)
    assert st_before.has_miniguard_profile is False
    assert st_before.auth_mode == "chatgpt_oauth"

    install_codex_profile(gateway_port=18789, codex_home=codex_home)
    st_after = detect_codex_status(codex_home)
    assert st_after.has_miniguard_profile is True
    text = cfg.read_text(encoding="utf-8")
    assert 'model = "gpt-5"' in text
    assert 'base_url = "http://127.0.0.1:18789/v1"' in text

    assert remove_codex_profile(codex_home=codex_home) is True
    assert cfg.read_text(encoding="utf-8").strip() == 'model = "gpt-5"'
    assert remove_codex_profile(codex_home=codex_home) is False
