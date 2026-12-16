"""Windows protected dictionary persistence and failure-preservation tests."""

from pathlib import Path
import sys

import pytest
from click.testing import CliRunner

from miniguard.cli import main
from miniguard.vault import accounts as accounts_module
from miniguard.vault.accounts import AccountListStore, CustomerDictStore
from miniguard.vault.store import SecretStoreError

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI only")


@pytest.mark.parametrize("store_type", [AccountListStore, CustomerDictStore])
def test_protected_dictionary_roundtrip_and_empty_list(tmp_path: Path, store_type) -> None:
    path = tmp_path / "dictionary.dpapi"
    store = store_type(path, protected=True)
    assert store.add("synthetic_demo_user")
    ciphertext = path.read_bytes()
    assert b"synthetic_demo_user" not in ciphertext
    assert store_type(path, protected=True).list_accounts() == ("synthetic_demo_user",)
    assert store.remove("synthetic_demo_user")
    assert path.read_bytes()  # Empty list is still encrypted.
    assert store_type(path, protected=True).list_accounts() == ()
    assert not list(tmp_path.glob("*.tmp"))


def test_import_and_encryption_failure_preserve_disk_and_memory(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "accounts.dpapi"
    store = AccountListStore(path, protected=True)
    store.add("synthetic_original")
    before = path.read_bytes()
    source = tmp_path / "bad-import.txt"
    source.write_bytes(b"\xff")
    with pytest.raises(UnicodeDecodeError):
        store.import_utf8_file(source)
    assert path.read_bytes() == before

    def broken_protect(*args, **kwargs):
        raise SecretStoreError("synthetic encryption failure")

    monkeypatch.setattr(accounts_module, "dpapi_protect", broken_protect)
    with pytest.raises(SecretStoreError):
        store.add("synthetic_new")
    assert store.list_accounts() == ("synthetic_original",)
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("data", [b"", b"not-a-dpapi-blob"])
def test_corrupt_dictionary_fails_closed(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "accounts.dpapi"
    path.write_bytes(data)
    with pytest.raises(SecretStoreError):
        AccountListStore(path, protected=True)
    assert path.read_bytes() == data


def test_legacy_plaintext_is_not_silently_ignored(tmp_path: Path) -> None:
    legacy = tmp_path / "accounts.txt"
    legacy.write_text("synthetic_original\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Legacy plaintext"):
        AccountListStore(tmp_path / "accounts.dpapi", protected=True)
    assert not (tmp_path / "accounts.dpapi").exists()
    assert legacy.read_text(encoding="utf-8") == "synthetic_original\n"


@pytest.mark.parametrize("group", ["accounts", "customers"])
def test_cli_uses_protected_storage(tmp_path: Path, monkeypatch, group: str) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    runner = CliRunner()
    assert runner.invoke(main, [group, "add", "synthetic_cli_value"]).exit_code == 0
    path = tmp_path / "MiniGuard" / f"{group}.dpapi"
    assert path.exists()
    assert b"synthetic_cli_value" not in path.read_bytes()
    assert not path.with_suffix(".txt").exists()
    result = runner.invoke(main, [group, "list"])
    assert result.exit_code == 0
    assert "synthetic_cli_value" in result.output
