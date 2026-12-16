"""Bounded custom regex matching; budget failures are inspection failures."""
from __future__ import annotations

import time
import regex

from miniguard.detection.base import InspectionError
from miniguard.domain.models import Action, Finding

MAX_INPUT_CHARS = 1_000_000
MAX_MATCHES = 1000
TOTAL_BUDGET_SECONDS = 0.1
RULE_TIMEOUT_SECONDS = 0.02


def validate_pattern(pattern):
    if not isinstance(pattern, str) or not pattern or len(pattern) > 1024:
        raise ValueError("Regex must contain between 1 and 1024 characters")
    try:
        compiled = regex.compile(pattern)
        # Runtime also rejects context-dependent zero-width matches.
        if compiled.search("", timeout=RULE_TIMEOUT_SECONDS) is not None:
            raise ValueError("Zero-width regex is not supported")
        return compiled
    except (regex.error, TimeoutError) as exc:
        raise ValueError("Invalid or excessive regex") from exc


class UserRegexDetector:
    def __init__(self, rules=()):
        self.rules = tuple((rule, validate_pattern(rule["pattern"])) for rule in rules)
        self.started = None
        self.input_chars = 0
        self.match_count = 0

    def begin_inspection(self):
        self.started = time.monotonic()
        self.input_chars = 0
        self.match_count = 0

    def detect(self, segment):
        if not self.rules:
            return []
        if self.started is None:
            self.begin_inspection()
        self.input_chars += len(segment.text)
        if self.input_chars > MAX_INPUT_CHARS:
            raise InspectionError("Custom regex input budget exceeded")
        findings = []
        for rule, compiled in self.rules:
            remaining = TOTAL_BUDGET_SECONDS - (time.monotonic() - self.started)
            if remaining <= 0:
                raise InspectionError("Custom regex execution budget exceeded")
            try:
                for match in compiled.finditer(segment.text, timeout=min(RULE_TIMEOUT_SECONDS, remaining)):
                    if match.start() == match.end():
                        raise InspectionError("Zero-width custom regex match")
                    self.match_count += 1
                    if self.match_count > MAX_MATCHES or time.monotonic() - self.started > TOTAL_BUDGET_SECONDS:
                        raise InspectionError("Custom regex match budget exceeded")
                    findings.append(Finding(rule_id="user.regex." + rule["id"], category="user_regex",
                        field_path=segment.field_path, start=match.start(), end=match.end(),
                        canonical_key=match.group(), recommended_action=Action(rule["action"])))
            except TimeoutError as exc:
                raise InspectionError("Custom regex timeout") from exc
        if time.monotonic() - self.started > TOTAL_BUDGET_SECONDS:
            raise InspectionError("Custom regex execution budget exceeded")
        return findings
