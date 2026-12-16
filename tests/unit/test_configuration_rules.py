"""Shared rule storage, bounded execution and release invalidation."""
from datetime import datetime, timedelta, timezone
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor

import pytest

from miniguard.configuration import ConfigConflictError, ConfigStore, SharedConfiguration, configured_policy
from miniguard.detection.base import InspectionError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment
from miniguard.domain.planner import PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.vault.session_vault import SessionVault
from miniguard.adapters.web_sidebar import process_web_sidebar_submission, consume_web_release


def rule(**changes):
    return dict(id="project", name="Project", pattern="ACME", action="mask", enabled=True,
                entry_types=["web_sidebar"], **changes)


def exception(**changes):
    result = dict(id="permit", rule_id="user.regex.project", value="ACME", entry_types=["web_sidebar"], expires_at=None)
    result.update(changes)
    return result


def run(store, text="ACME", mutable=True):
    policy, pipeline = SharedConfiguration(store).snapshot(PolicySet(), "web_sidebar")
    segments = (FieldSegment("text", "test", text, mutable),)
    findings = pipeline.inspect_segments(segments)
    return PlanBuilder.build(session_id="test", segments=segments, findings=findings, policy=policy, vault=SessionVault())


def test_optimistic_atomic_updates(tmp_path, monkeypatch):
    store = ConfigStore(tmp_path, protected=False)
    assert store.read()["version"] == 0
    store.update(expected_version=0, rules=[rule()])
    with pytest.raises(ConfigConflictError):
        store.update(expected_version=0, rules=[])
    import miniguard.configuration as module
    monkeypatch.setattr(module.os, "replace", lambda *args: (_ for _ in ()).throw(OSError("failed")))
    with pytest.raises(OSError):
        store.update(expected_version=1, rules=[])
    assert store.read()["rules"] == [rule()]


def test_concurrent_updates_only_one_succeeds(tmp_path):
    a, b = ConfigStore(tmp_path, False), ConfigStore(tmp_path, False)
    def update(store):
        try:
            store.update(expected_version=0, rules=[rule()])
            return True
        except ConfigConflictError:
            return False
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(update, (a, b))) == [False, True]


def test_exception_exact_hit_retained_and_immutable_block(tmp_path):
    store = ConfigStore(tmp_path, False)
    store.update(expected_version=0, rules=[rule()], exceptions=[exception()])
    plan = run(store)
    assert not plan.patches and plan.rule_hits
    assert run(store, mutable=False).decision == Action.BLOCK
    store.update(expected_version=1, exceptions=[exception(value="acme")])
    assert len(run(store).patches) == 1
    block = rule(); block["action"] = "block"
    store.update(expected_version=2, rules=[block], exceptions=[exception()])
    assert run(store).decision == Action.BLOCK


def test_custom_action_not_overridden_and_scope(tmp_path):
    store = ConfigStore(tmp_path, False)
    store.update(expected_version=0, rules=[rule()])
    policy, pipeline = SharedConfiguration(store).snapshot(PolicySet(category_actions={"user_regex": Action.ALLOW}), "web_sidebar")
    segments = (FieldSegment("text", "test", "ACME"),)
    assert PlanBuilder.build(session_id="x", segments=segments, findings=pipeline.inspect_segments(segments), policy=policy, vault=SessionVault()).patches
    assert not configured_policy(PolicySet(config_store=store), "cursor_hook").user_rules


@pytest.mark.parametrize("pattern", ["", "(", ".*", "(?=ACME)"])
def test_invalid_or_zero_width_rules_fail_closed(tmp_path, pattern):
    store = ConfigStore(tmp_path, False)
    custom = rule(); custom["pattern"] = pattern
    try:
        store.update(expected_version=0, rules=[custom])
    except ValueError:
        return
    with pytest.raises(InspectionError):
        run(store)


def test_match_and_input_budgets(tmp_path):
    store = ConfigStore(tmp_path, False)
    store.update(expected_version=0, rules=[rule()])
    for text in ("ACME " * 1001, "x" * 1_000_001):
        with pytest.raises(InspectionError):
            run(store, text)


def test_configuration_change_burns_release_and_expiry_versions(tmp_path):
    store = ConfigStore(tmp_path, False)
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)
    store.update(expected_version=0, rules=[rule()], exceptions=[exception(expires_at=expiry.isoformat())])
    policy = PolicySet(config_store=store)
    before = configured_policy(policy, "web_sidebar").version
    from miniguard.domain.state_machine import ReleaseTicketStore
    tickets = ReleaseTicketStore()
    payload = dict(origin="https://chatgpt.com", session_id="x", text="ACME", tab_id=1)
    response = process_web_sidebar_submission(payload, vault=SessionVault(), ticket_store=tickets, policy=policy)
    store.update(expected_version=1, exceptions=[])
    assert before != configured_policy(policy, "web_sidebar").version
    assert consume_web_release(dict(payload, ticket_id=response.ticket_id, redacted_text=response.redacted_text), ticket_store=tickets, policy=policy)["status"] == "blocked"


def test_expired_exception_invalidates_ticket_without_config_edit(tmp_path, monkeypatch):
    import miniguard.configuration as module
    now = datetime.now(timezone.utc)
    store = ConfigStore(tmp_path, False)
    store.update(expected_version=0, rules=[rule()], exceptions=[exception(expires_at=(now + timedelta(minutes=1)).isoformat())])
    policy = PolicySet(config_store=store)
    from miniguard.domain.state_machine import ReleaseTicketStore
    tickets = ReleaseTicketStore()
    payload = dict(origin="https://chatgpt.com", session_id="x", text="ACME", tab_id=1)
    response = process_web_sidebar_submission(payload, vault=SessionVault(), ticket_store=tickets, policy=policy)
    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return now + timedelta(minutes=2)
    monkeypatch.setattr(module, "datetime", Later)
    assert store.read()["version"] == 1
    assert consume_web_release(dict(payload, ticket_id=response.ticket_id, redacted_text=response.redacted_text), ticket_store=tickets, policy=policy)["status"] == "blocked"
    assert run(store).patches


def test_protected_store_and_corruption(tmp_path, monkeypatch):
    import miniguard.configuration as module
    monkeypatch.setattr(module, "dpapi_protect", lambda value, **kw: b"protected:" + value)
    def unprotect(value):
        if not value.startswith(b"protected:"):
            raise ValueError("corrupted")
        return value[len(b"protected:"):]
    monkeypatch.setattr(module, "dpapi_unprotect", unprotect)
    store = ConfigStore(tmp_path)
    store.update(expected_version=0, rules=[rule()])
    assert store.read()["rules"] == [rule()]
    store.storage_path.write_bytes(b"broken")
    with pytest.raises(ValueError):
        store.read()
    with pytest.raises(ValueError):
        store.update(expected_version=1, rules=[])


def test_regex_timeout(tmp_path):
    store = ConfigStore(tmp_path, False)
    custom = rule(); custom["pattern"] = "(a+)+$"
    store.update(expected_version=0, rules=[custom])
    with pytest.raises(InspectionError):
        run(store, "a" * 20000 + "!")
