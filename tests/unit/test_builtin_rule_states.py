"""Built-in toggles persist and affect real inspections, not exact dictionaries."""
import base64
import json

import pytest

from miniguard.configuration import ConfigConflictError, ConfigStore, SharedConfiguration
from miniguard.detection.builtin_rules import BUILTIN_RULE_IDS
from miniguard.domain.models import FieldSegment
from miniguard.domain.policy import PolicySet


def hits(store, text, *, accounts=(), customers=()):
    _, pipeline = SharedConfiguration(store, accounts_provider=lambda: accounts,
                                      customers_provider=lambda: customers).snapshot(PolicySet(), "web_sidebar")
    return pipeline.inspect_segments((FieldSegment("text", "test", text),))


@pytest.mark.parametrize("rule_id,text", [
    ("secret.private_key", "-----BEGIN PRIVATE KEY-----"),
    ("secret.anthropic_key", "sk-ant-abcdefghijklmnopqrst"),
    ("secret.openai_key", "sk-proj-abcdefghijklmnopqrst"),
    ("secret.github_token", "ghp_abcdefghijklmnopqrst"),
    ("secret.aws_access_key", "AKIA1234567890ABCDEF"),
    ("secret.google_api_key", "AIza" + "a" * 35),
    ("secret.slack_token", "xoxb-abcdefghijklmnop"),
    ("secret.bearer_token", "Bearer " + "a" * 24),
    ("password.json_field", '{"password": "example"}'),
    ("password.kv_assignment", "password=example"),
    ("account.json_field", '{"account": "demo"}'),
    ("account.kv_assignment", "account=demo"),
    ("format.email", "demo@example.invalid"),
    ("format.phone_cn", "13800138000"),
])
def test_each_rule_disable_persist_reenable(tmp_path, rule_id, text):
    store = ConfigStore(tmp_path, False)
    assert rule_id in {hit.rule_id for hit in hits(store, text)}
    store.update(expected_version=0, builtin_rule_states={rule_id: False})
    store = ConfigStore(tmp_path, False)
    assert rule_id not in {hit.rule_id for hit in hits(store, text)}
    store.update(expected_version=1, builtin_rule_states={rule_id: True})
    assert rule_id in {hit.rule_id for hit in hits(store, text)}


def test_disable_all_preserves_exact_dictionaries(tmp_path):
    store = ConfigStore(tmp_path, False)
    store.update(expected_version=0, builtin_rule_states=dict.fromkeys(BUILTIN_RULE_IDS, False))
    result = hits(store, 'account=demo customerA demo@example.invalid password=example',
                  accounts=("demo",), customers=("customerA",))
    assert {hit.rule_id for hit in result} == {"account.local_list", "dict.customer_name"}


def test_disabled_secret_includes_encoded_variants_and_other_rules_stay_active(tmp_path):
    store = ConfigStore(tmp_path, False)
    encoded = base64.b64encode(b"ghp_abcdefghijklmnopqrst").decode()
    assert any(hit.rule_id.startswith("evasion.") for hit in hits(store, encoded))
    store.update(expected_version=0, builtin_rule_states={"secret.github_token": False})
    assert not hits(store, encoded)
    assert hits(store, "demo@example.invalid")


@pytest.mark.parametrize("states", [[], {"format.email": 0}, {"format.email": "false"},
                                     {"unknown": False}, {"account.local_list": False},
                                     {"dict.customer_name": False}])
def test_reject_invalid_states(tmp_path, states):
    store = ConfigStore(tmp_path, False)
    with pytest.raises(ValueError):
        store.update(expected_version=0, builtin_rule_states=states)
    assert store.read()["version"] == 0


def test_legacy_config_defaults_enabled_and_change_invalidates_snapshot(tmp_path):
    store = ConfigStore(tmp_path, False)
    store.storage_path.write_text(json.dumps(dict(version=1, rules=[], exceptions=[], allowed_destinations=[])), encoding="utf-8")
    before, pipeline = SharedConfiguration(store).snapshot(PolicySet(), "web_sidebar")
    assert not before.disabled_builtin_rules
    assert store.read()["builtin_rule_states"] == {}
    store.update(expected_version=1, builtin_rule_states={"format.email": False})
    after, _ = SharedConfiguration(store).snapshot(PolicySet(), "web_sidebar")
    assert before.version != after.version
    with pytest.raises(ConfigConflictError):
        store.update(expected_version=1, builtin_rule_states={})


def test_disabled_regex_preserved_but_does_not_match(tmp_path):
    store = ConfigStore(tmp_path, False)
    rule = dict(id="demo", pattern="DEMO", action="block", enabled=False, entry_types=["web_sidebar"])
    store.update(expected_version=0, rules=[rule])
    assert not hits(store, "DEMO")
    assert store.read()["rules"] == [rule]
    store.update(expected_version=1, rules=[{**rule, "enabled": True}])
    assert hits(store, "DEMO")[0].rule_id == "user.regex.demo"
