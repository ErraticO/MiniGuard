"""Bind inspection decisions to the exact dictionary snapshot used to check them."""
import hashlib
import json
from collections.abc import Iterable


def inspection_version(policy_version: str, accounts: Iterable[str], customers: Iterable[str]) -> str:
    serialized = json.dumps(
        {"accounts": sorted(set(accounts)), "customers": sorted(set(customers))},
        ensure_ascii=False, sort_keys=True,
    ).encode("utf-8")
    return policy_version + ":dict:" + hashlib.sha256(serialized).hexdigest()
