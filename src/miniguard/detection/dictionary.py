"""Local exact dictionary and account-identifier detector."""

from __future__ import annotations

import re
from typing import Iterable

from miniguard.detection import bounded_regex
from miniguard.detection.extractors import extract_assignments, is_descriptive_value
from miniguard.domain.models import Action, FieldSegment, Finding


def _is_ascii_ident(value: str) -> bool:
    return all(ch.isascii() and (ch.isalnum() or ch in "_-") for ch in value)


class ExactDictionaryDetector:
    """Detects explicit account fields, exact local account list, and customer dictionary."""

    def __init__(
        self,
        *,
        accounts: Iterable[str] = (),
        customers: Iterable[str] = (),
        disabled_rules: frozenset[str] = frozenset(),
    ) -> None:
        self.disabled_rules = disabled_rules
        self._account_pattern = self._compile_account_pattern(accounts)
        self._customer_patterns = self._compile_customer_patterns(customers)

    @staticmethod
    def _compile_account_pattern(accounts: Iterable[str]) -> bounded_regex.Pattern | None:
        items = sorted({a.strip() for a in accounts if a and a.strip()}, key=len, reverse=True)
        if not items:
            return None
        joined = "|".join(re.escape(item) for item in items)
        return bounded_regex.compile(rf"(?<![A-Za-z0-9_])(?:{joined})(?![A-Za-z0-9_])")

    @staticmethod
    def _compile_customer_patterns(customers: Iterable[str]) -> list[bounded_regex.Pattern]:
        items = sorted({c.strip() for c in customers if c and c.strip()}, key=len, reverse=True)
        # One longest-first alternation: separate ASCII/non-ASCII patterns can
        # otherwise emit a short nested hit alongside the complete customer name.
        alternatives = [
            rf"(?<![A-Za-z0-9_]){re.escape(c)}(?![A-Za-z0-9_])"
            if _is_ascii_ident(c) else re.escape(c)
            for c in items
        ]
        return [bounded_regex.compile("|".join(alternatives))] if alternatives else []

    def detect(self, segment: FieldSegment) -> list[Finding]:
        findings: list[Finding] = []
        account_spans: list[tuple[int, int]] = []
        text = segment.text

        # 1. Explicit scalar account assignments
        for candidate in extract_assignments(segment):
            name = candidate.field_name
            core = name.lower() in {"username", "user_name", "account", "账号"}
            env = bool(re.fullmatch(r"(?:[A-Z][A-Z0-9]*_){1,15}(?:USERNAME|USER_NAME|ACCOUNT)", name))
            chinese = bool(re.fullmatch(r"[一-鿿]{1,32}账号", name))
            if not (core or env or chinese):
                continue
            val = candidate.value
            rule = "account.json_field" if candidate.quoted_field else "account.kv_assignment"
            if rule in self.disabled_rules or (val.startswith("〔") and val.endswith("〕")):
                continue
            account_spans.append((candidate.start, candidate.end))
            # "account": "owner" is usually a role in mock data or docs, not a
            # person's identifier. Downgrade evidence; retain the finding.
            descriptive = is_descriptive_value(val, category="account")
            findings.append(Finding(
                rule_id=rule, category="account", field_path=segment.field_path,
                start=candidate.start, end=candidate.end, canonical_key=val,
                recommended_action=Action.TOKENIZE,
                evidence_level="heuristic_suspect" if descriptive else candidate.evidence_level,
                reason_codes=candidate.reason_codes + ((descriptive,) if descriptive else ()),
                context_kind=candidate.context_kind,
                can_authorize=candidate.can_authorize,
            ))

        # 2. Standalone exact-match account list
        if self._account_pattern is not None:
            for match in self._account_pattern.finditer(text):
                s, e = match.span()
                if any(s >= os_ and e <= oe_ for os_, oe_ in account_spans):
                    continue
                val = match.group(0)
                findings.append(
                    Finding(
                        rule_id="account.local_list",
                        category="account",
                        field_path=segment.field_path,
                        start=s,
                        end=e,
                        canonical_key=val,
                        recommended_action=Action.TOKENIZE,
                    )
                )

        # 3. Local exact customer dictionary
        for pattern in self._customer_patterns:
            for match in pattern.finditer(text):
                val = match.group(0)
                findings.append(
                    Finding(
                        rule_id="dict.customer_name",
                        category="customer_name",
                        field_path=segment.field_path,
                        start=match.start(),
                        end=match.end(),
                        canonical_key=val,
                        recommended_action=Action.TOKENIZE,
                    )
                )

        return findings
