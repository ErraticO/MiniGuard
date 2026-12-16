"""Regression tests for single-use, context-bound browser release tickets."""

import pytest

from miniguard.adapters.web_sidebar import consume_web_release, process_web_sidebar_submission
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import ReleaseTicketStore
from miniguard.vault.session_vault import SessionVault


@pytest.mark.parametrize("changed", [None, "redacted_text", "origin", "conversation_id", "session_id", "tab_id"])
def test_web_release_is_single_use_and_context_bound(changed) -> None:
    policy = PolicySet()
    tickets = ReleaseTicketStore()
    payload = {
        "origin": "https://chatgpt.com",
        "conversation_id": "/c/test",
        "session_id": "web_test",
        "tab_id": 17,
        "text": "Contact lin@example.test",
    }
    inspected = process_web_sidebar_submission(
        payload, vault=SessionVault(), ticket_store=tickets, policy=policy
    )
    assert inspected.status == "ready_to_inject"
    release = {**payload, "ticket_id": inspected.ticket_id, "redacted_text": inspected.redacted_text}
    if changed:
        release[changed] = "tampered"
    result = consume_web_release(release, ticket_store=tickets, policy=policy)
    assert result["status"] == ("blocked" if changed else "authorized")
    # A failed verification also burns the ticket; no replay or automatic retry.
    assert consume_web_release(release, ticket_store=tickets, policy=policy)["status"] == "blocked"


def test_native_host_routes_release_to_engine(monkeypatch) -> None:
    from miniguard.launcher import native_host

    captured = []
    def fake_call(pipe, request, **kwargs):
        captured.append(request)
        return {"status": "authorized"}

    monkeypatch.setattr(native_host, "call_named_pipe", fake_call)
    monkeypatch.setattr(native_host, "_status_request", lambda *a, **kw: {
        "status": "ok", "enabled": True, "epoch": 1, "service_instance": "service-1"})
    result = native_host.handle_native_request(
        {"op": "consume_web_release"}, pipe_name="test", browser="chrome")
    assert result["status"] == "authorized"
    assert captured[0]["op"] == "consume_web_release"
