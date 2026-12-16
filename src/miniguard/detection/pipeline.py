"""Fail-closed detection pipeline orchestrating all required detectors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from miniguard.detection.budget import InspectionLimits, checkpoint, current_budget, inspection_scope

from miniguard.detection.base import Detector, EvasionDecoder, InspectionError
from miniguard.detection.dictionary import ExactDictionaryDetector
from miniguard.detection.formats import FormatDetector
from miniguard.detection.password import PasswordFieldDetector
from miniguard.detection.secrets import SecretDetector
from miniguard.domain.models import Action, FieldSegment, Finding


@dataclass(frozen=True)
class InspectionReport:
    findings: tuple[Finding, ...]
    diagnostics: tuple[dict, ...] = ()
    complete: bool = True


class DetectionPipeline:
    """Runs all configured detectors and fails closed on any detector error."""

    def __init__(self, detectors: list[Detector] | None = None, *, allow_evasion_decode: bool = True,
                 limits: InspectionLimits | None = None) -> None:
        self.allow_evasion_decode = allow_evasion_decode
        self.limits = limits or InspectionLimits()
        if detectors is None:
            detectors = [
                SecretDetector(allow_evasion_decode=False),
                PasswordFieldDetector(),
                ExactDictionaryDetector(),
                FormatDetector(),
            ]
        # Do not let explicitly supplied SecretDetectors decode a second time.
        self._detectors = [
            SecretDetector(allow_evasion_decode=False, disabled_rules=d.disabled_rules)
            if isinstance(d, SecretDetector) and d.allow_evasion_decode else d
            for d in detectors
        ]

    @classmethod
    def default(
        cls,
        *,
        accounts: Iterable[str] = (),
        customers: Iterable[str] = (),
        allow_evasion_decode: bool = True,
        user_rules: Iterable[dict] = (),
        disabled_builtin_rules: frozenset[str] = frozenset(),
    ) -> DetectionPipeline:
        """Create the standard 5-tier MiniGuard detection pipeline."""
        from miniguard.detection.user_regex import UserRegexDetector
        return cls(
            allow_evasion_decode=allow_evasion_decode,
            detectors=[
                UserRegexDetector(user_rules),
                SecretDetector(allow_evasion_decode=False, disabled_rules=disabled_builtin_rules),
                PasswordFieldDetector(disabled_rules=disabled_builtin_rules),
                ExactDictionaryDetector(accounts=accounts, customers=customers, disabled_rules=disabled_builtin_rules),
                FormatDetector(disabled_rules=disabled_builtin_rules),
            ]
        )

    def inspect_segments(self, segments: tuple[FieldSegment, ...]) -> list[Finding]:
        """Runtime interface: incomplete inspection never silently allows egress."""
        report = self.inspect_report(segments)
        if not report.complete:
            raise InspectionError("Content structure could not be completely inspected")
        return list(report.findings)

    def inspect_report(self, segments: tuple[FieldSegment, ...]) -> InspectionReport:
        """Preflight interface preserves findings and explicit coverage diagnostics."""
        with inspection_scope(self.limits) as budget:
            budget.consume("input_chars", sum(len(s.text) for s in segments))
            for detector in self._detectors:
                begin = getattr(detector, "begin_inspection", None)
                if begin is not None:
                    begin()
            findings = []
            for segment in segments:
                findings.extend(self._inspect_raw(segment))
                if self.allow_evasion_decode:
                    findings.extend(self.inspect_decoded(segment))
            diagnostics = tuple(budget.diagnostics)
            return InspectionReport(tuple(findings), diagnostics, not diagnostics)

    def _inspect_raw(self, segment: FieldSegment) -> list[Finding]:
        findings: list[Finding] = []
        from miniguard.detection.extractors import extract_assignment_report
        report = extract_assignment_report(segment)
        budget = current_budget()
        if budget is not None and not report.complete:
            for reason in report.diagnostics:
                diagnostic = {"field_path": segment.field_path, "reason": reason}
                if diagnostic not in budget.diagnostics:
                    budget.diagnostics.append(diagnostic)
        for detector in self._detectors:
            try:
                checkpoint()
                hits = detector.detect(segment)
                checkpoint("findings", len(hits))
                findings.extend(hits)
            except Exception as exc:
                raise InspectionError(
                    f"Detector {type(detector).__name__} failed on {segment.field_path}"
                ) from exc
        return findings

    def inspect_decoded(self, segment: FieldSegment) -> list[Finding]:
        """Inspect at most two encoding layers; decoded hits always block raw slices."""
        if current_budget() is None:
            with inspection_scope(self.limits):
                checkpoint("input_chars", len(segment.text))
                return self.inspect_decoded(segment)
        findings: list[Finding] = []
        pending = [(segment.text, 0, len(segment.text), "")]
        seen: set[tuple[int, int, str]] = set()
        emitted: set[tuple[int, int, str, str]] = set()
        for _ in range(2):
            next_layer = []
            for text, start, end, encoding in pending:
                for decoded in EvasionDecoder.extract(text):
                    s = start if encoding else decoded.orig_start
                    e = end if encoding else decoded.orig_end
                    kind = f"{encoding}.{decoded.encoding_kind}" if encoding else decoded.encoding_kind
                    identity = (s, e, decoded.decoded_text)
                    if identity in seen:
                        continue
                    seen.add(identity)
                    # Decoded content is a new representation, not necessarily the
                    # source file's language. Infer its structure independently.
                    child = FieldSegment(segment.field_path, segment.channel, decoded.decoded_text, segment.mutable)
                    for hit in self._inspect_raw(child):
                        if hit.evidence_level == "heuristic_suspect":
                            continue
                        key = (s, e, hit.rule_id, hit.category)
                        if key in emitted:
                            continue
                        emitted.add(key)
                        rule = f"evasion.{kind}.{hit.rule_id}"
                        findings.append(Finding(
                            rule, hit.category, segment.field_path, s, e, rule, Action.BLOCK,
                            detail=f"Detected {kind}-encoded content matching {hit.rule_id}",
                            evidence_level=hit.evidence_level,
                            reason_codes=tuple(dict.fromkeys((*hit.reason_codes, "encoded_content"))),
                            context_kind=hit.context_kind,
                            can_authorize=False,
                        ))
                    next_layer.append((decoded.decoded_text, s, e, kind))
            pending = next_layer
        return findings
