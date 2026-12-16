"""Browser extension sidebar adapter with tab/origin/conversation validation."""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Iterable

from miniguard.configuration import configured_policy
from miniguard.audit.telemetry import AuditLogger
from miniguard.detection.base import InspectionError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment, Mode, PayloadSnapshot, RequestState, SendRequest
from miniguard.domain.inspection_version import inspection_version
from miniguard.domain.planner import PlanBuilder, actual_actions
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import ReleaseTicketStore, transition_request
from miniguard.vault.session_vault import SessionVault

def _web_context(payload: dict[str, object]) -> str:
    """Bind release to the checked browser tab, conversation, and session."""
    return json.dumps(
        {key: payload.get(key, "") for key in ("tab_id", "conversation_id", "session_id")},
        sort_keys=True,
    )


def consume_web_release(
    payload: dict[str, object], *, ticket_store: ReleaseTicketStore, policy: PolicySet,
    accounts: Iterable[str] = (), customers: Iterable[str] = (),
) -> dict[str, str]:
    """Authorize one DOM handoff; rejection must not trigger an automatic retry."""
    from miniguard.domain.state_machine import InvalidStateTransitionError

    policy = configured_policy(policy, "web_sidebar")
    try:
        ticket_store.consume(
            str(payload.get("ticket_id", "")),
            destination=str(payload.get("origin", "")).rstrip("/"),
            policy_version=inspection_version(policy.version, accounts, customers),
            patched_texts={
                "sidebar_text": str(payload.get("redacted_text", "")),
                "web_context": _web_context(payload),
            },
        )
    except InvalidStateTransitionError:
        return {"status": "blocked", "message": "[MiniGuard] 放行票据无效、已使用或上下文已改变，请重新检查草稿。"}
    return {"status": "authorized"}


DEFAULT_WEB_ORIGINS: frozenset[str] = frozenset({
    "https://chatgpt.com",
    "https://chat.openai.com",
    "https://claude.ai",
})


@dataclass(frozen=True)
class WebSidebarResponse:
    """Response returned to the browser extension over Native Messaging / pipe."""

    status: str              # ready_to_inject / blocked / review_required / stale_context / error
    redacted_text: str = ""
    ticket_id: str = ""
    request_id: str = ""
    message: str = ""


def process_web_sidebar_submission(
    payload: dict[str, object],
    *,
    vault: SessionVault,
    ticket_store: ReleaseTicketStore,
    policy: PolicySet | None = None,
    accounts: Iterable[str] = (),
    customers: Iterable[str] = (),
    allowed_origins: frozenset[str] = DEFAULT_WEB_ORIGINS,
    audit_logger: AuditLogger | None = None,
) -> WebSidebarResponse:
    """Validate tab/origin binding and return redacted plain text for DOM injection."""
    active_policy = configured_policy(policy or PolicySet(mode=Mode.AUTO), "web_sidebar")
    accounts, customers = tuple(accounts), tuple(customers)
    origin = str(payload.get("origin", "")).rstrip("/")
    expected_origin = str(payload.get("expected_origin", origin)).rstrip("/")
    conversation_id = str(payload.get("conversation_id", ""))
    expected_conversation_id = str(payload.get("expected_conversation_id", conversation_id))
    session_id = str(payload.get("session_id", ""))
    text = payload.get("text")

    if origin not in allowed_origins or not active_policy.is_destination_allowed(origin):
        return WebSidebarResponse(
            status="blocked",
            message=f"[MiniGuard] 未受支持的网页来源: {origin or '<empty>'}",
        )
    if origin != expected_origin or conversation_id != expected_conversation_id:
        return WebSidebarResponse(
            status="stale_context",
            message="[MiniGuard] 检测到标签页或对话已切换，已保留草稿，请确认后重试。",
        )
    if not session_id or not isinstance(text, str):
        return WebSidebarResponse(
            status="error",
            message="[MiniGuard] 缺少会话标识或纯文本内容。",
        )

    seg = FieldSegment(field_path="sidebar_text", channel="web.sidebar", text=text, mutable=True)
    snapshot = PayloadSnapshot(
        entry_type="web_sidebar",
        destination=origin,
        segments=(seg,),
        raw_size_bytes=len(text.encode("utf-8")),
    )
    req = SendRequest(
        session_id=session_id,
        snapshot=snapshot,
        policy_version=inspection_version(active_policy.version, accounts, customers),
    )
    transition_request(req, RequestState.INSPECTING)

    pipeline = DetectionPipeline.default(
        accounts=accounts,
        customers=customers,
        allow_evasion_decode=active_policy.allow_evasion_decode,
        user_rules=active_policy.user_rules,
        disabled_builtin_rules=active_policy.disabled_builtin_rules,
    )
    try:
        findings = pipeline.inspect_segments(snapshot.segments)
    except InspectionError as exc:
        transition_request(req, RequestState.UNABLE_TO_INSPECT, reason=str(exc))
        return WebSidebarResponse(
            status="error",
            request_id=req.request_id,
            message=f"[MiniGuard Fail-Closed] 检测异常，已停止发送 ({req.request_id})。",
        )

    plan = PlanBuilder.build(
        session_id=session_id,
        segments=snapshot.segments,
        findings=findings,
        policy=active_policy,
        vault=vault,
        unattended_agent=False,
    )
    if plan.decision in (Action.BLOCK, Action.REVIEW):
        target = (
            RequestState.BLOCKED
            if plan.decision == Action.BLOCK
            else RequestState.REVIEW_REQUIRED
        )
        transition_request(req, target, reason=plan.reason)
        if audit_logger is not None:
            audit_logger.record(
                policy_version=req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=req.request_id,
                session_id=session_id,
                entry_type="web_sidebar",
                mode=active_policy.mode,
                state=req.state,
                destination=origin,
                rule_hits=plan.rule_hits,
                latency_ms=0.0,
                upstream_bytes_sent=0,
                blocked_rule_id=plan.blocked_rule_id,
            )
        status = "blocked" if plan.decision == Action.BLOCK else "review_required"
        return WebSidebarResponse(
            status=status,
            request_id=req.request_id,
            message=f"[MiniGuard] {plan.reason} ({req.request_id})",
        )

    transition_request(req, RequestState.RELEASED)
    ticket_texts = {
        "sidebar_text": plan.patched_texts["sidebar_text"],
        "web_context": _web_context(payload),
    }
    ticket = ticket_store.issue(req, ticket_texts)
    if audit_logger is not None:
        audit_logger.record(
            policy_version=req.policy_version,
            actual_actions=actual_actions(plan),
            processing_result="draft_prepared",
            delivery_status="not_sent",
            request_id=req.request_id,
            session_id=session_id,
            entry_type="web_sidebar",
            mode=active_policy.mode,
            state=req.state,
            destination=origin,
            rule_hits=plan.rule_hits,
            latency_ms=0.0,
            upstream_bytes_sent=0,
        )
    return WebSidebarResponse(
        status="ready_to_inject",
        redacted_text=plan.patched_texts["sidebar_text"],
        ticket_id=ticket.ticket_id,
        request_id=req.request_id,
    )
