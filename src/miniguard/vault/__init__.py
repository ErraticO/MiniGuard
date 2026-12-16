"""Vault package exports."""

from miniguard.vault.accounts import AccountImportResult, AccountListStore, CustomerDictStore
from miniguard.vault.session_vault import (
    CATEGORY_LABELS,
    SessionRecord,
    SessionRegistry,
    SessionVault,
)
from miniguard.vault.store import (
    ProtectedCredentialStore,
    SecretStoreError,
    dpapi_protect,
    dpapi_unprotect,
)

__all__ = [
    "AccountImportResult",
    "AccountListStore",
    "CATEGORY_LABELS",
    "CustomerDictStore",
    "ProtectedCredentialStore",
    "SecretStoreError",
    "SessionRecord",
    "SessionRegistry",
    "SessionVault",
    "dpapi_protect",
    "dpapi_unprotect",
]
