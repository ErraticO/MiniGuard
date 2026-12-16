"""Desktop clipboard guard for ChatGPT Windows Desktop (including Codex) and native apps."""

from __future__ import annotations

from dataclasses import dataclass
import sys
from typing import Iterable

from miniguard.i18n import translate
from miniguard.configuration import configured_policy
from miniguard.audit.telemetry import AuditLogger
from miniguard.detection.base import InspectionError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import (
    Action,
    FieldSegment,
    Mode,
    PayloadSnapshot,
    RequestState,
    SendRequest,
)
from miniguard.domain.planner import PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import transition_request
from miniguard.vault.session_vault import SessionVault


@dataclass(frozen=True)
class ClipboardGuardResult:
    """Outcome of inspecting and sanitizing desktop clipboard text."""

    decision: Action
    changed: bool
    redacted_text: str
    request_id: str
    message: str
    blocked_rule_id: str = ""


def sanitize_clipboard_text(
    text: str,
    *,
    session_id: str,
    vault: SessionVault,
    policy: PolicySet | None = None,
    accounts: Iterable[str] = (),
    customers: Iterable[str] = (),
    audit_logger: AuditLogger | None = None,
) -> ClipboardGuardResult:
    """Inspect clipboard text and return sanitized text or block decision."""
    active_policy = configured_policy(policy or PolicySet(mode=Mode.AUTO), "desktop_clipboard")
    if not active_policy.is_destination_allowed("desktop_app"):
        return ClipboardGuardResult(decision=Action.BLOCK, changed=False, redacted_text="",
                                    request_id="", message=translate("clipboard.destination"))
    if not text:
        return ClipboardGuardResult(
            decision=Action.ALLOW,
            changed=False,
            redacted_text="",
            request_id="",
            message=translate("clipboard.empty"),
        )

    seg = FieldSegment(field_path="clipboard", channel="desktop.clipboard", text=text, mutable=True)
    snapshot = PayloadSnapshot(
        entry_type="desktop_clipboard",
        destination="desktop_app",
        segments=(seg,),
        raw_size_bytes=len(text.encode("utf-8")),
    )
    req = SendRequest(
        session_id=session_id,
        snapshot=snapshot,
        policy_version=active_policy.version,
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
        if audit_logger is not None:
            audit_logger.record(
                request_id=req.request_id,
                session_id=session_id,
                entry_type="desktop_clipboard",
                mode=active_policy.mode,
                state=req.state,
                destination="desktop_app",
                rule_hits=(),
                latency_ms=0.0,
                upstream_bytes_sent=0,
            )
        return ClipboardGuardResult(
            decision=Action.BLOCK,
            changed=False,
            redacted_text="",
            request_id=req.request_id,
            message=translate("clipboard.failed", request_id=req.request_id),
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
                request_id=req.request_id,
                session_id=session_id,
                entry_type="desktop_clipboard",
                mode=active_policy.mode,
                state=req.state,
                destination="desktop_app",
                rule_hits=plan.rule_hits,
                latency_ms=0.0,
                upstream_bytes_sent=0,
                blocked_rule_id=plan.blocked_rule_id,
            )
        return ClipboardGuardResult(
            decision=plan.decision,
            changed=False,
            redacted_text="",
            request_id=req.request_id,
            message=translate("clipboard.blocked", rule_id=plan.blocked_rule_id or "—", request_id=req.request_id),
            blocked_rule_id=plan.blocked_rule_id,
        )

    redacted = plan.patched_texts.get("clipboard", text)
    changed = bool(plan.patches)
    transition_request(req, RequestState.RELEASED)
    transition_request(req, RequestState.DELIVERING)
    transition_request(req, RequestState.DELIVERED)
    if audit_logger is not None:
        audit_logger.record(
            request_id=req.request_id,
            session_id=session_id,
            entry_type="desktop_clipboard",
            mode=active_policy.mode,
            state=req.state,
            destination="desktop_app",
            rule_hits=plan.rule_hits,
            latency_ms=0.0,
            upstream_bytes_sent=0,
        )
    msg = (
        translate("clipboard.sanitized", count=len(plan.patches))
        if changed
        else translate("clipboard.clean")
    )
    return ClipboardGuardResult(
        decision=Action.ALLOW,
        changed=changed,
        redacted_text=redacted,
        request_id=req.request_id,
        message=msg,
    )


def read_windows_clipboard() -> str:
    """Read current CF_UNICODETEXT from the Windows clipboard."""
    if sys.platform != "win32":
        raise RuntimeError(translate("desktop.windows_only"))
    import win32clipboard
    import win32con

    win32clipboard.OpenClipboard()
    try:
        if not win32clipboard.IsClipboardFormatAvailable(win32con.CF_UNICODETEXT):
            return ""
        data = win32clipboard.GetClipboardData(win32con.CF_UNICODETEXT)
        return str(data or "")
    finally:
        win32clipboard.CloseClipboard()


def write_windows_clipboard(text: str) -> None:
    """Write CF_UNICODETEXT to the Windows clipboard."""
    if sys.platform != "win32":
        raise RuntimeError(translate("desktop.windows_only"))
    import win32clipboard
    import win32con

    win32clipboard.OpenClipboard()
    try:
        win32clipboard.EmptyClipboard()
        if text:
            win32clipboard.SetClipboardData(win32con.CF_UNICODETEXT, text)
    finally:
        win32clipboard.CloseClipboard()


def sanitize_windows_clipboard_in_place(
    *,
    session_id: str,
    vault: SessionVault,
    policy: PolicySet | None = None,
    accounts: Iterable[str] = (),
    customers: Iterable[str] = (),
    audit_logger: AuditLogger | None = None,
    clear_on_block: bool = True,
) -> ClipboardGuardResult:
    """Sanitize Windows clipboard in place; clears clipboard on secret block by default."""
    raw = read_windows_clipboard()
    result = sanitize_clipboard_text(
        raw,
        session_id=session_id,
        vault=vault,
        policy=policy,
        accounts=accounts,
        customers=customers,
        audit_logger=audit_logger,
    )
    if result.decision in (Action.BLOCK, Action.REVIEW) and clear_on_block:
        write_windows_clipboard("")
    elif result.changed:
        write_windows_clipboard(result.redacted_text)
    return result
