"""Unit tests for SessionVault isolation, AccountListStore, ReleaseTickets, and DPAPI."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from miniguard.domain.models import PayloadSnapshot, RequestState, SendRequest
from miniguard.domain.state_machine import (
    InvalidStateTransitionError,
    ReleaseTicketStore,
    transition_request,
)
from miniguard.vault.accounts import AccountListStore
from miniguard.vault.session_vault import SessionVault
from miniguard.vault.store import ProtectedCredentialStore, dpapi_protect, dpapi_unprotect


def test_session_vault_isolation_and_cleanup() -> None:
    vault = SessionVault()
    t1 = vault.get_or_allocate("sess_a", "account", "demo_user")
    t2 = vault.get_or_allocate("sess_b", "account", "demo_user")
    assert t1 == "〔账号1〕"
    assert t2 == "〔账号1〕"
    assert vault.get_or_allocate("sess_a", "account", "other") == "〔账号2〕"

    vault.clear_session("sess_a")
    assert vault.mapping_count("sess_a") == 0
    assert vault.mapping_count("sess_b") == 1


def test_account_list_atomic_import_and_failure_preservation(tmp_path: Path) -> None:
    store_path = tmp_path / "accounts.txt"
    store = AccountListStore(store_path)
    assert store.add("demo_user") is True
    assert store.add("demo_user") is False

    import_file = tmp_path / "import.txt"
    import_file.write_text("demo_user\n\nnew_user\n   \n", encoding="utf-8")
    result = store.import_utf8_file(import_file)
    assert result.added == 1
    assert result.duplicates == 1
    assert store.list_accounts() == ("demo_user", "new_user")

    # Corrupted non-UTF-8 import must fail and leave existing store intact
    bad_file = tmp_path / "bad.txt"
    bad_file.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(UnicodeDecodeError):
        store.import_utf8_file(bad_file)
    assert store.list_accounts() == ("demo_user", "new_user")

    assert store.remove("demo_user") is True
    assert store.list_accounts() == ("new_user",)


def test_release_ticket_single_use_and_hash_verification() -> None:
    store = ReleaseTicketStore()
    req = SendRequest(
        session_id="s1",
        snapshot=PayloadSnapshot("codex", "api.openai.com", (), 10, revision=1),
        policy_version="1.0.0",
    )
    transition_request(req, RequestState.INSPECTING)
    transition_request(req, RequestState.RELEASED)

    texts = {"input[0]": "hello 〔账号1〕"}
    ticket = store.issue(req, texts)

    # Tampered payload must fail
    with pytest.raises(InvalidStateTransitionError):
        store.consume(
            ticket.ticket_id,
            destination="api.openai.com",
            policy_version="1.0.0",
            patched_texts={"input[0]": "tampered"},
        )

    # Already popped (fail-closed) or second consume must fail
    req2 = SendRequest(
        session_id="s1",
        snapshot=PayloadSnapshot("codex", "api.openai.com", (), 10, revision=1),
        policy_version="1.0.0",
    )
    transition_request(req2, RequestState.INSPECTING)
    transition_request(req2, RequestState.RELEASED)
    t2 = store.issue(req2, texts)
    consumed = store.consume(
        t2.ticket_id,
        destination="api.openai.com",
        policy_version="1.0.0",
        patched_texts=texts,
    )
    assert consumed.ticket_id == t2.ticket_id
    with pytest.raises(InvalidStateTransitionError):
        store.consume(
            t2.ticket_id,
            destination="api.openai.com",
            policy_version="1.0.0",
            patched_texts=texts,
        )


@pytest.mark.skipif(sys.platform != "win32", reason="Windows DPAPI only")
def test_windows_dpapi_credential_roundtrip(tmp_path: Path) -> None:
    raw = b"super-secret-upstream-key"
    protected = dpapi_protect(raw)
    assert protected != raw
    assert dpapi_unprotect(protected) == raw

    cred_store = ProtectedCredentialStore(tmp_path / "secrets")
    cred_store.set_upstream_key("api.openai.com", "sk-real-key-xyz")
    assert cred_store.get_upstream_key("api.openai.com") == "sk-real-key-xyz"
    assert cred_store.get_upstream_key("other.host") is None
