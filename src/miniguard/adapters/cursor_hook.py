"""Cursor Agent `beforeSubmitPrompt` hook adapter (fail-closed inspection)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from miniguard.configuration import configured_policy
from miniguard.audit.telemetry import AuditLogger
from miniguard.detection.base import InspectionError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment, Mode, PayloadSnapshot, RequestState, SendRequest
from miniguard.domain.planner import PlanBuilder, actual_actions
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import transition_request
from miniguard.vault.session_vault import SessionVault

_ALLOWED_TEXT_EXTS = frozenset({
    ".txt", ".md", ".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".log", ".csv", ".sql", ".html", ".css", ".xml", ".env",
})
_MAX_ATTACHMENT_BYTES = 1024 * 1024


@dataclass(frozen=True)
class CursorHookResult:
    """Structured response conforming to Cursor beforeSubmitPrompt hook contract."""

    allow_submit: bool
    user_message: str = ""
    redacted_prompt: str = ""
    request_id: str = ""

    def to_cursor_json(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"continue": self.allow_submit}
        if self.user_message:
            payload["user_message"] = self.user_message
        if self.redacted_prompt:
            payload["miniguard_redacted_prompt"] = self.redacted_prompt
        if self.request_id:
            payload["miniguard_request_id"] = self.request_id
        return payload


def evaluate_cursor_prompt(
    hook_payload: dict[str, Any],
    *,
    session_id: str,
    vault: SessionVault,
    policy: PolicySet | None = None,
    accounts: Iterable[str] = (),
    customers: Iterable[str] = (),
    audit_logger: AuditLogger | None = None,
) -> CursorHookResult:
    """Inspect Cursor prompt & readable text attachments; block with redacted draft on hits."""
    active_policy = configured_policy(policy or PolicySet(mode=Mode.AUTO), "cursor_hook")
    if not active_policy.is_destination_allowed("cursor_backend"):
        return CursorHookResult(allow_submit=False, user_message="[MiniGuard] Destination not allowed.")
    prompt = hook_payload.get("prompt")
    if not isinstance(prompt, str):
        return CursorHookResult(
            allow_submit=False,
            user_message="[MiniGuard Blocked] Missing or non-string Cursor prompt.",
        )

    segments: list[FieldSegment] = [
        FieldSegment(field_path="prompt", channel="cursor.prompt", text=prompt, mutable=True)
    ]

    attachments = hook_payload.get("attachments") or []
    if not isinstance(attachments, list):
        return CursorHookResult(
            allow_submit=False,
            user_message="[MiniGuard Blocked] Invalid attachments structure in Cursor hook.",
        )

    for idx, att in enumerate(attachments):
        att_text, err = _read_cursor_attachment(att)
        if err is not None:
            return CursorHookResult(
                allow_submit=False,
                user_message=f"[MiniGuard Blocked] 无法检查附件[{idx}]: {err}",
            )
        assert att_text is not None
        segments.append(
            FieldSegment(
                field_path=f"attachments[{idx}]",
                channel="cursor.attachment",
                text=att_text,
                mutable=True,
                content_hint=Path(str(att.get("file_path") or att.get("path") or "")).name,
            )
        )

    snapshot = PayloadSnapshot(
        entry_type="cursor_hook",
        destination="cursor_backend",
        segments=tuple(segments),
        raw_size_bytes=sum(len(s.text.encode("utf-8")) for s in segments),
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
                policy_version=req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=req.request_id,
                session_id=session_id,
                entry_type="cursor_hook",
                mode=active_policy.mode,
                state=req.state,
                destination="cursor_backend",
                rule_hits=(),
                latency_ms=0.0,
                upstream_bytes_sent=0,
            )
        return CursorHookResult(
            allow_submit=False,
            user_message=f"[MiniGuard Fail-Closed] 检测异常，已阻止提交 ({req.request_id})。",
            request_id=req.request_id,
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
                entry_type="cursor_hook",
                mode=active_policy.mode,
                state=req.state,
                destination="cursor_backend",
                rule_hits=plan.rule_hits,
                latency_ms=0.0,
                upstream_bytes_sent=0,
                blocked_rule_id=plan.blocked_rule_id,
            )
        return CursorHookResult(
            allow_submit=False,
            user_message=f"[MiniGuard Blocked] {plan.reason} ({req.request_id})",
            request_id=req.request_id,
        )

    # Zero patches needed -> allow original submission cleanly.
    if not plan.patches:
        transition_request(req, RequestState.RELEASED)
        transition_request(req, RequestState.DELIVERING)
        transition_request(req, RequestState.DELIVERED)
        if audit_logger is not None:
            audit_logger.record(
                policy_version=req.policy_version,
                actual_actions=[],
                processing_result="not_applied",
                delivery_status="not_sent",
                request_id=req.request_id,
                session_id=session_id,
                entry_type="cursor_hook",
                mode=active_policy.mode,
                state=req.state,
                destination="cursor_backend",
                rule_hits=plan.rule_hits,
                latency_ms=0.0,
                upstream_bytes_sent=0,
            )
        return CursorHookResult(allow_submit=True, request_id=req.request_id)

    # Cursor beforeSubmitPrompt cannot mutate prompt in-place; block and return redacted draft.
    redacted_prompt = plan.patched_texts.get("prompt", prompt)
    transition_request(
        req,
        RequestState.BLOCKED,
        reason="Sensitive values detected; user must resubmit redacted draft",
    )
    if audit_logger is not None:
        audit_logger.record(
            policy_version=req.policy_version,
            actual_actions=actual_actions(plan),
            processing_result="draft_prepared",
            delivery_status="awaiting_resubmit",
            request_id=req.request_id,
            session_id=session_id,
            entry_type="cursor_hook",
            mode=active_policy.mode,
            state=req.state,
            destination="cursor_backend",
            rule_hits=plan.rule_hits,
            latency_ms=0.0,
            upstream_bytes_sent=0,
        )
    return CursorHookResult(
        allow_submit=False,
        user_message=(
            f"[MiniGuard] 检测到敏感信息，已阻止原稿提交。请复制脱敏稿在原框重发 "
            f"({req.request_id})。"
        ),
        redacted_prompt=redacted_prompt,
        request_id=req.request_id,
    )


def _read_cursor_attachment(att: Any) -> tuple[str | None, str | None]:
    if not isinstance(att, dict):
        return None, "无效的附件对象"
    att_type = str(att.get("type", "file")).lower()
    if att_type in ("image", "binary"):
        return None, f"不支持的附件类型 '{att_type}'"
    if isinstance(att.get("content"), str):
        return att["content"], None

    raw_path = att.get("file_path") or att.get("path")
    if not isinstance(raw_path, str) or not raw_path:
        return None, "缺少可读文本内容或本地路径"

    p = Path(raw_path)
    if p.suffix.lower() not in _ALLOWED_TEXT_EXTS:
        return None, f"不支持非纯文本附件扩展名 '{p.suffix or 'unknown'}'"
    if not p.exists() or not p.is_file():
        return None, "附件文件不存在或不可读取"
    if p.stat().st_size > _MAX_ATTACHMENT_BYTES:
        return None, "附件超过大小限制"
    try:
        return p.read_text(encoding="utf-8", errors="strict"), None
    except UnicodeDecodeError:
        return None, "附件不是有效的 UTF-8 文本"
