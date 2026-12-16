"""Policy configuration and immutable versioned policy sets."""

from __future__ import annotations

from dataclasses import dataclass, field

from miniguard.domain.models import Action, Mode

DEFAULT_CATEGORY_ACTIONS: dict[str, Action] = {
    "api_key": Action.BLOCK,
    "private_key": Action.BLOCK,
    "password": Action.MASK,
    "account": Action.TOKENIZE,
    "email": Action.TOKENIZE,
    "phone": Action.TOKENIZE,
    "customer_name": Action.TOKENIZE,
    "ambiguous": Action.REVIEW,
}


@dataclass(frozen=True)
class PolicySet:
    """Immutable versioned policy set governing inspection and redaction."""

    version: str = "1.0.0"
    mode: Mode = Mode.AUTO
    category_actions: dict[str, Action] = field(
        default_factory=lambda: dict(DEFAULT_CATEGORY_ACTIONS)
    )
    max_payload_bytes: int = 20 * 1024 * 1024
    allow_evasion_decode: bool = True
    guard_response_tool_calls: bool = True
    allowed_destinations: tuple[str, ...] = ()

    config_store: object | None = field(default=None, repr=False, compare=False)
    user_rules: tuple[dict, ...] = ()
    disabled_builtin_rules: frozenset[str] = frozenset()
    content_exceptions: tuple[dict, ...] = ()

    def resolve_action(self, finding_category: str, recommended: Action) -> Action:
        """Resolve effective action for a finding under this policy."""
        configured = (recommended if finding_category == "user_regex"
                      else self.category_actions.get(finding_category, recommended))
        if configured == Action.BLOCK or recommended == Action.BLOCK:
            return Action.BLOCK
        if self.mode == Mode.STRICT_PREVIEW and configured in (Action.TOKENIZE, Action.MASK):
            return Action.REVIEW
        return configured

    def is_destination_allowed(self, destination: str) -> bool:
        """Check destination against allowlist when allowlist is non-empty."""
        if not self.allowed_destinations:
            return True
        return destination in self.allowed_destinations
