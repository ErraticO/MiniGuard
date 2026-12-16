"""Protected, atomically updated shared rule configuration."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from miniguard.domain.models import Action
from miniguard.detection.builtin_rules import BUILTIN_RULE_IDS
from miniguard.vault.accounts import AccountListStore
from miniguard.vault.store import dpapi_protect, dpapi_unprotect

ENTRY_TYPES = frozenset({"agent_launcher", "serve_profile", "cursor_hook", "web_sidebar", "desktop_clipboard", "tool_egress"})


class ConfigConflictError(ValueError):
    """The caller edited a stale configuration revision."""


def parse_expiry(value: str | None) -> datetime | None:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Expiry requires a timezone")
    return parsed.astimezone(timezone.utc)


def _entries(value: object) -> None:
    if not isinstance(value, list) or not value or any(not isinstance(x, str) or x not in ENTRY_TYPES for x in value):
        raise ValueError("Explicit supported entry_types are required")


def validate_configuration(config: dict) -> None:
    from miniguard.detection.user_regex import validate_pattern

    if type(config.get("version")) is not int or config["version"] < 0:
        raise ValueError("Invalid configuration version")
    for key, maximum in (("rules", 100), ("exceptions", 1000), ("allowed_destinations", 100)):
        if not isinstance(config.get(key), list) or len(config[key]) > maximum:
            raise ValueError("Invalid configuration collection")
    states = config.get("builtin_rule_states", {})
    if not isinstance(states, dict) or any(key not in BUILTIN_RULE_IDS or type(value) is not bool
                                          for key, value in states.items()):
        raise ValueError("Invalid built-in rule states")
    ids: set[str] = set()
    for rule in config["rules"]:
        if not isinstance(rule, dict) or set(rule) - {"id", "name", "pattern", "action", "enabled", "entry_types"}:
            raise ValueError("Invalid rule fields")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", rule_id) or rule_id in ids:
            raise ValueError("Invalid or duplicate rule id")
        ids.add(rule_id)
        if "name" in rule and (not isinstance(rule["name"], str) or len(rule["name"]) > 128):
            raise ValueError("Invalid rule name")
        if rule.get("action") not in {a.value for a in (Action.TOKENIZE, Action.MASK, Action.REVIEW, Action.BLOCK)}:
            raise ValueError("Unsupported rule action")
        if type(rule.get("enabled")) is not bool:
            raise ValueError("Rule enabled must be boolean")
        _entries(rule.get("entry_types"))
        validate_pattern(rule.get("pattern"))
    ids.clear()
    for item in config["exceptions"]:
        if not isinstance(item, dict) or set(item) - {"id", "rule_id", "value", "entry_types", "expires_at"}:
            raise ValueError("Invalid exception fields")
        if not isinstance(item.get("id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", item["id"]) or item["id"] in ids:
            raise ValueError("Invalid or duplicate exception id")
        ids.add(item["id"])
        if not isinstance(item.get("rule_id"), str) or not item["rule_id"] or len(item["rule_id"]) > 128:
            raise ValueError("Exception requires an exact rule_id")
        if not isinstance(item.get("value"), str) or not item["value"] or len(item["value"]) > 4096:
            raise ValueError("Exception requires an exact value")
        _entries(item.get("entry_types"))
        parse_expiry(item.get("expires_at"))
    if any(not isinstance(x, str) or not x or len(x) > 2048 or any(c.isspace() for c in x) for x in config["allowed_destinations"]):
        raise ValueError("Invalid allowed destination")


class ConfigStore:
    """Read snapshots and perform optimistic updates under the dictionary store lock."""

    def __init__(self, data_dir: Path | str, protected: bool = True) -> None:
        self.storage_path = Path(data_dir).resolve() / ("configuration.dpapi" if protected else "configuration.json")
        self.protected = protected
        self._lock = AccountListStore(self.storage_path.with_name("configuration.guard"))
        self._loaded = False

    def _read(self) -> dict:
        try:
            data = self.storage_path.read_bytes()
        except FileNotFoundError:
            if self._loaded:
                raise
            return {"version": 0, "rules": [], "exceptions": [], "allowed_destinations": [], "builtin_rule_states": {}}
        if self.protected:
            data = dpapi_unprotect(data)
        config = json.loads(data.decode("utf-8"))
        validate_configuration(config)
        config.setdefault("builtin_rule_states", {})
        self._loaded = True
        return config

    def read(self) -> dict:
        with self._lock._transaction():
            return deepcopy(self._read())

    def update(self, *, expected_version: int, rules: list | None = None,
               exceptions: list | None = None, allowed_destinations: list | None = None,
               builtin_rule_states: dict | None = None) -> dict:
        with self._lock._transaction():
            current = self._read()
            if type(expected_version) is not int or current["version"] != expected_version:
                raise ConfigConflictError("Configuration changed; reload before saving")
            updated = deepcopy(current)
            for key, value in (("rules", rules), ("exceptions", exceptions), ("allowed_destinations", allowed_destinations),
                               ("builtin_rule_states", builtin_rule_states)):
                if value is not None:
                    updated[key] = deepcopy(value)
            updated["version"] += 1
            validate_configuration(updated)
            data = json.dumps(updated, ensure_ascii=False, sort_keys=True).encode("utf-8")
            if self.protected:
                data = dpapi_protect(data, description="MiniGuard Rule Configuration")
            fd, name = tempfile.mkstemp(dir=self.storage_path.parent, prefix=".configuration_", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(name, self.storage_path)
                self._loaded = True
            finally:
                Path(name).unlink(missing_ok=True)
            return deepcopy(updated)


def configured_policy(policy, entry_type: str):
    """Fix a request's configuration snapshot; expiry changes its release version."""
    if policy.config_store is None:
        return policy
    config = policy.config_store.read()
    now = datetime.now(timezone.utc)
    active = tuple(item for item in config["exceptions"]
                   if entry_type in item["entry_types"] and
                   (parse_expiry(item.get("expires_at")) is None or parse_expiry(item.get("expires_at")) > now))
    digest = hashlib.sha256(json.dumps({"config": config, "active_exceptions": [x["id"] for x in active]}, sort_keys=True).encode()).hexdigest()
    return replace(policy, version=policy.version + ":config:" + digest,
                   user_rules=tuple(x for x in config["rules"] if x["enabled"] and entry_type in x["entry_types"]),
                   disabled_builtin_rules=frozenset(key for key, enabled in config["builtin_rule_states"].items() if not enabled),
                   content_exceptions=active, allowed_destinations=tuple(config["allowed_destinations"]))


class SharedConfiguration:
    """Small common constructor for management previews and real inspection paths."""

    def __init__(self, store: ConfigStore, *, accounts_provider=lambda: (), customers_provider=lambda: ()):
        self.store = store
        self.accounts_provider = accounts_provider
        self.customers_provider = customers_provider

    def snapshot(self, policy, entry_type: str):
        from miniguard.detection.pipeline import DetectionPipeline
        from miniguard.domain.inspection_version import inspection_version
        accounts, customers = tuple(self.accounts_provider()), tuple(self.customers_provider())
        active = configured_policy(replace(policy, config_store=self.store), entry_type)
        active = replace(active, version=inspection_version(active.version, accounts, customers))
        return active, DetectionPipeline.default(accounts=accounts, customers=customers,
            allow_evasion_decode=active.allow_evasion_decode, user_rules=active.user_rules,
            disabled_builtin_rules=active.disabled_builtin_rules)
