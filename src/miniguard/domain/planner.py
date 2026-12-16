"""Replacement planning: overlap arbitration, collision avoidance, reverse-offset patching."""

from __future__ import annotations

from collections import Counter
from typing import Protocol

from miniguard.domain.models import (
    ACTION_SEVERITY,
    Action,
    FieldSegment,
    Finding,
    Mode,
    PatchOp,
    ReplacementPlan,
    RuleHitSummary,
)
from miniguard.domain.policy import PolicySet

PASSWORD_MASK_TOKEN = "〔密码已移除〕"


class VaultAllocator(Protocol):
    """Protocol implemented by SessionVault for deterministic token assignment."""

    def get_or_allocate(
        self,
        session_id: str,
        category: str,
        canonical_key: str,
        *,
        reserved_literals: set[str],
    ) -> str:
        """Return a collision-free deterministic placeholder for this session."""


def _summarize_hits(findings: list[Finding]) -> tuple[RuleHitSummary, ...]:
    counts = Counter((f.rule_id, f.category) for f in findings)
    return tuple(
        RuleHitSummary(rule_id=rule_id, category=category, count=count)
        for (rule_id, category), count in sorted(counts.items())
    )


def actual_actions(plan: ReplacementPlan) -> list[dict]:
    """Safe post-arbitration summary; callers confirm successful materialization."""
    counts = Counter((patch.rule_id, patch.category,
                      Action.MASK.value if patch.replacement == PASSWORD_MASK_TOKEN else Action.TOKENIZE.value)
                     for patch in plan.patches)
    return [dict(rule_id=rule_id, category=category, action=action, count=count)
            for (rule_id, category, action), count in sorted(counts.items())]


def _apply_reverse_patches(text: str, patches: list[PatchOp]) -> str:
    result = text
    for patch in sorted(patches, key=lambda p: (p.start, p.end), reverse=True):
        result = result[: patch.start] + patch.replacement + result[patch.end :]
    return result


class PlanBuilder:
    """Builds a lossless ReplacementPlan from raw FieldSegments and Findings."""

    @staticmethod
    def build(
        *,
        session_id: str,
        segments: tuple[FieldSegment, ...],
        findings: list[Finding],
        policy: PolicySet,
        vault: VaultAllocator,
        unattended_agent: bool = True,
    ) -> ReplacementPlan:
        """Resolve overlaps, enforce block/review rules, and patch segments."""
        segment_map = {seg.field_path: seg for seg in segments}
        rule_hits = _summarize_hits(findings)

        # Fail fast if any finding targets an unknown or immutable protocol field.
        for finding in findings:
            seg = segment_map.get(finding.field_path)
            if seg is None:
                return ReplacementPlan(
                    decision=Action.BLOCK,
                    patched_texts={},
                    patches=(),
                    rule_hits=rule_hits,
                    reason=f"Finding references unknown field_path: {finding.field_path}",
                    blocked_rule_id=finding.rule_id,
                )
            effective = policy.resolve_action(finding.category, finding.recommended_action)
            if not seg.mutable and effective != Action.ALLOW:
                return ReplacementPlan(
                    decision=Action.BLOCK,
                    patched_texts={},
                    patches=(),
                    rule_hits=rule_hits,
                    reason=(
                        f"Immutable protocol field '{seg.field_path}' matched "
                        f"rule '{finding.rule_id}'"
                    ),
                    blocked_rule_id=finding.rule_id,
                )
            if effective == Action.BLOCK:
                return ReplacementPlan(
                    decision=Action.BLOCK,
                    patched_texts={},
                    patches=(),
                    rule_hits=rule_hits,
                    reason=finding.detail or f"Blocked by rule {finding.rule_id}",
                    blocked_rule_id=finding.rule_id,
                )

        # Preserve hit summaries, but remove exact exceptions before overlap arbitration.
        # BLOCK/immutable checks above deliberately precede exemption handling.
        findings = [finding for finding in findings if not any(
            item["rule_id"] == finding.rule_id and
            item["value"] == segment_map[finding.field_path].text[finding.start:finding.end]
            for item in policy.content_exceptions
        )]

        # In watch mode (and no BLOCK findings above), do not rewrite text.
        if policy.mode == Mode.WATCH:
            return ReplacementPlan(
                decision=Action.ALLOW,
                patched_texts={seg.field_path: seg.text for seg in segments},
                patches=(),
                rule_hits=rule_hits,
                reason="Watch mode: audited without payload modification",
            )

        # Resolve per-field overlaps before allocating session placeholders.
        by_field: dict[str, list[Finding]] = {seg.field_path: [] for seg in segments}
        for finding in findings:
            effective = policy.resolve_action(finding.category, finding.recommended_action)
            if effective != Action.ALLOW:
                by_field[finding.field_path].append(finding)

        resolved_by_field: dict[str, list[tuple[Finding, Action]]] = {}
        for field_path, field_findings in by_field.items():
            resolved, conflict_reason = _resolve_field_overlaps(field_findings, policy)
            if conflict_reason is not None:
                decision = Action.BLOCK if unattended_agent else Action.REVIEW
                return ReplacementPlan(
                    decision=decision,
                    patched_texts={},
                    patches=(),
                    rule_hits=rule_hits,
                    reason=conflict_reason,
                )
            resolved_by_field[field_path] = resolved

        # Check if any resolved finding requires REVIEW (e.g., STRICT_PREVIEW or ambiguous).
        for field_findings in resolved_by_field.values():
            for finding, action in field_findings:
                if action == Action.REVIEW:
                    decision = Action.BLOCK if unattended_agent else Action.REVIEW
                    return ReplacementPlan(
                        decision=decision,
                        patched_texts={},
                        patches=(),
                        rule_hits=rule_hits,
                        reason=finding.detail or f"Review required for {finding.rule_id}",
                        blocked_rule_id=finding.rule_id,
                    )

        # Collect existing placeholder-like literals across all segments to avoid collision.
        reserved_literals = _collect_reserved_literals(segments)

        patched_texts: dict[str, str] = {}
        all_patches: list[PatchOp] = []
        for seg in segments:
            field_patches: list[PatchOp] = []
            for finding, action in resolved_by_field[seg.field_path]:
                if action == Action.MASK:
                    replacement = PASSWORD_MASK_TOKEN
                elif action == Action.TOKENIZE:
                    replacement = vault.get_or_allocate(
                        session_id,
                        finding.category,
                        finding.canonical_key,
                        reserved_literals=reserved_literals,
                    )
                    reserved_literals.add(replacement)
                else:
                    continue
                patch = PatchOp(
                    field_path=seg.field_path,
                    start=finding.start,
                    end=finding.end,
                    replacement=replacement,
                    rule_id=finding.rule_id,
                    category=finding.category,
                )
                field_patches.append(patch)
                all_patches.append(patch)
            patched_texts[seg.field_path] = _apply_reverse_patches(seg.text, field_patches)

        return ReplacementPlan(
            decision=Action.ALLOW,
            patched_texts=patched_texts,
            patches=tuple(all_patches),
            rule_hits=rule_hits,
        )


def _resolve_field_overlaps(
    field_findings: list[Finding], policy: PolicySet
) -> tuple[list[tuple[Finding, Action]], str | None]:
    """Merge or arbitrate overlapping findings within a single text segment."""
    if not field_findings:
        return [], None

    ordered = sorted(
        field_findings,
        key=lambda f: (
            f.start,
            -(f.end - f.start),
            -ACTION_SEVERITY[policy.resolve_action(f.category, f.recommended_action)],
        ),
    )
    accepted: list[tuple[Finding, Action]] = []

    for current in ordered:
        current_action = policy.resolve_action(current.category, current.recommended_action)
        if not accepted:
            accepted.append((current, current_action))
            continue

        prev, prev_action = accepted[-1]
        if current.start >= prev.end:
            accepted.append((current, current_action))
            continue

        # Exact same span or strict containment: keep stricter action / outer span if compatible.
        if current.start >= prev.start and current.end <= prev.end:
            if ACTION_SEVERITY[current_action] > ACTION_SEVERITY[prev_action]:
                return [], (
                    f"Overlapping stricter rule '{current.rule_id}' inside '{prev.rule_id}' "
                    "cannot be cleanly merged"
                )
            continue

        # Partial cross-overlap cannot be losslessly patched without corrupting text.
        return [], (
            f"Partially overlapping findings ({prev.rule_id} and {current.rule_id}) "
            "require review"
        )

    return accepted, None


def _collect_reserved_literals(segments: tuple[FieldSegment, ...]) -> set[str]:
    """Find any existing 〔...〕 tokens in raw segments so generated placeholders never collide."""
    reserved: set[str] = set()
    for seg in segments:
        idx = 0
        text = seg.text
        while True:
            start = text.find("〔", idx)
            if start == -1:
                break
            end = text.find("〕", start + 1)
            if end == -1:
                break
            reserved.add(text[start : end + 1])
            idx = end + 1
    return reserved
