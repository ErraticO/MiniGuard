"""Explicit password-assignment detector (irreversible mask, no vault mapping)."""

from __future__ import annotations

import re

from miniguard.detection.extractors import extract_assignments

from miniguard.domain.models import Action, FieldSegment, Finding
from miniguard.domain.planner import PASSWORD_MASK_TOKEN



class PasswordFieldDetector:
    """Detects non-empty explicit password assignments and masks only their values."""

    def __init__(self, *, disabled_rules: frozenset[str] = frozenset()) -> None:
        self.disabled_rules = disabled_rules

    def detect(self, segment: FieldSegment) -> list[Finding]:
        findings: list[Finding] = []
        for candidate in extract_assignments(segment):
            name = candidate.field_name
            core = name.lower() in {"password", "passwd", "pwd", "passphrase", "密码"}
            env = bool(re.fullmatch(r"(?:[A-Z][A-Z0-9]*_){1,15}(?:PASSWORD|PASSWD|PWD|PASSPHRASE)", name))
            chinese = bool(re.fullmatch(r"[一-鿿]{1,32}密码", name))
            if not (core or env or chinese):
                continue
            rule = "password.json_field" if candidate.quoted_field else "password.kv_assignment"
            if rule in self.disabled_rules or candidate.value == PASSWORD_MASK_TOKEN:
                continue
            findings.append(Finding(
                rule_id=rule, category="password", field_path=segment.field_path,
                start=candidate.start, end=candidate.end, canonical_key="password",
                recommended_action=Action.MASK,
                detail="Explicit non-empty password assignment",
                evidence_level=candidate.evidence_level, reason_codes=candidate.reason_codes,
                context_kind=candidate.context_kind,
                can_authorize=candidate.can_authorize,
            ))
        return findings
