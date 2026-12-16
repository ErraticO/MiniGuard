"""Core domain models and value objects for MiniGuard send-guard."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import uuid


class Action(StrEnum):
    """Disposition action for a finding or request."""

    ALLOW = "allow"
    TOKENIZE = "tokenize"
    MASK = "mask"
    REVIEW = "review"
    BLOCK = "block"


class Mode(StrEnum):
    """Operating mode of the send-guard policy."""

    WATCH = "watch"
    AUTO = "auto"
    STRICT_PREVIEW = "strict_preview"


class RequestState(StrEnum):
    """Lifecycle states of a SendRequest aggregate."""

    INTERCEPTED = "intercepted"
    INSPECTING = "inspecting"
    REVIEW_REQUIRED = "review_required"
    BLOCKED = "blocked"
    UNABLE_TO_INSPECT = "unable_to_inspect"
    RELEASED = "released"
    DELIVERING = "delivering"
    DELIVERED = "delivered"
    HANDED_TO_PAGE = "handed_to_page"
    DELIVERY_UNKNOWN = "delivery_unknown"
    CANCELLED = "cancelled"


ACTION_SEVERITY: dict[Action, int] = {
    Action.ALLOW: 0,
    Action.TOKENIZE: 1,
    Action.MASK: 2,
    Action.REVIEW: 3,
    Action.BLOCK: 4,
}


@dataclass(frozen=True)
class FieldSegment:
    """Single inspectable text segment extracted by a client adapter."""

    field_path: str
    channel: str
    text: str
    mutable: bool = True
    content_hint: str = ""


@dataclass(frozen=True)
class PayloadSnapshot:
    """Immutable snapshot of an intercepted request payload."""

    entry_type: str
    destination: str
    segments: tuple[FieldSegment, ...]
    raw_size_bytes: int
    revision: int = 1


@dataclass(frozen=True)
class Finding:
    """Deterministic detection finding on raw segment coordinates."""

    rule_id: str
    category: str
    field_path: str
    start: int
    end: int
    canonical_key: str
    recommended_action: Action
    detail: str = ""
    evidence_level: str = "explicit_literal"
    reason_codes: tuple[str, ...] = ()
    context_kind: str = "unknown"
    can_authorize: bool = True


@dataclass(frozen=True)
class PatchOp:
    """Single non-overlapping replacement operation to apply in reverse offset order."""

    field_path: str
    start: int
    end: int
    replacement: str
    rule_id: str
    category: str


@dataclass(frozen=True)
class RuleHitSummary:
    """Zero-plaintext summary of rule hits for audit telemetry."""

    rule_id: str
    category: str
    count: int


@dataclass(frozen=True)
class ReplacementPlan:
    """Computed redaction plan and final disposition for a request revision."""

    decision: Action
    patched_texts: dict[str, str]
    patches: tuple[PatchOp, ...]
    rule_hits: tuple[RuleHitSummary, ...]
    reason: str = ""
    blocked_rule_id: str = ""


@dataclass(frozen=True)
class ReleaseTicket:
    """Single-use atomic ticket authorizing outbound delivery of a specific snapshot."""

    ticket_id: str
    request_id: str
    revision: int
    destination: str
    policy_version: str
    payload_hash: str
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @staticmethod
    def compute_hash(patched_texts: dict[str, str]) -> str:
        """Compute deterministic SHA-256 hash over ordered patched texts."""
        hasher = hashlib.sha256()
        for key in sorted(patched_texts):
            hasher.update(key.encode("utf-8"))
            hasher.update(b"\x00")
            hasher.update(patched_texts[key].encode("utf-8"))
            hasher.update(b"\x00")
        return hasher.hexdigest()


@dataclass
class SendRequest:
    """Core aggregate root tracking an intercepted request through inspection and delivery."""

    session_id: str
    snapshot: PayloadSnapshot
    policy_version: str
    request_id: str = field(default_factory=lambda: f"req_{uuid.uuid4().hex[:12]}")
    state: RequestState = RequestState.INTERCEPTED
    plan: ReplacementPlan | None = None
    reason: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
