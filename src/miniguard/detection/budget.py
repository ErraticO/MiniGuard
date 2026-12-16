"""Per-inspection resource accounting, isolated across threads and requests."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import time

from miniguard.detection.base import InspectionError


@dataclass(frozen=True)
class InspectionLimits:
    max_input_chars: int = 2_000_000
    max_candidates: int = 50_000
    max_findings: int = 100_000
    max_decoded_slices: int = 2_000
    max_decoded_chars: int = 2_000_000
    max_seconds: float = 5.0
    regex_seconds: float = 0.05

    def __post_init__(self):
        import math
        for name in ('max_input_chars', 'max_candidates', 'max_findings', 'max_decoded_slices', 'max_decoded_chars'):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError('Inspection budgets must be positive integers')
        for value in (self.max_seconds, self.regex_seconds):
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError('Inspection time budgets must be finite and positive')


class InspectionBudget:
    def __init__(self, limits):
        self.limits = limits
        self.deadline = time.monotonic() + limits.max_seconds
        self.counts = {}
        self.assignment_reports = {}  # Cleared at scope exit; never global raw-text caching.
        self.diagnostics = []

    def check(self):
        if time.monotonic() >= self.deadline:
            raise InspectionError('Inspection time budget exceeded')

    def consume(self, kind, amount=1):
        self.check()
        count = self.counts.get(kind, 0) + amount
        if count > getattr(self.limits, 'max_' + kind):
            raise InspectionError('Inspection ' + kind + ' budget exceeded')
        self.counts[kind] = count


_CURRENT = ContextVar('miniguard_inspection_budget', default=None)


def current_budget():
    return _CURRENT.get()


def checkpoint(kind=None, amount=1):
    budget = current_budget()
    if budget is not None:
        if kind:
            budget.consume(kind, amount)
        else:
            budget.check()


@contextmanager
def inspection_scope(limits):
    budget = InspectionBudget(limits)
    token = _CURRENT.set(budget)
    try:
        yield budget
    finally:
        budget.assignment_reports.clear()
        _CURRENT.reset(token)
