"""Timeout-bounded built-in patterns with shared inspection checkpoints."""
import regex
from miniguard.detection.base import InspectionError
from miniguard.detection.budget import current_budget, checkpoint


class Pattern:
    def __init__(self, pattern, flags=0):
        self._pattern = regex.compile(pattern, flags)

    def _timeout(self):
        checkpoint()
        budget = current_budget()
        return budget.limits.regex_seconds if budget else 0.05

    def finditer(self, text, *args):
        try:
            for match in self._pattern.finditer(text, *args, timeout=self._timeout()):
                checkpoint()
                yield match
        except TimeoutError as exc:
            raise InspectionError('Built-in pattern time budget exceeded') from exc

    def search(self, text, *args):
        try:
            return self._pattern.search(text, *args, timeout=self._timeout())
        except TimeoutError as exc:
            raise InspectionError('Built-in pattern time budget exceeded') from exc

    def match(self, text, *args):
        try:
            return self._pattern.match(text, *args, timeout=self._timeout())
        except TimeoutError as exc:
            raise InspectionError('Built-in pattern time budget exceeded') from exc

    def fullmatch(self, text, *args):
        try:
            return self._pattern.fullmatch(text, *args, timeout=self._timeout())
        except TimeoutError as exc:
            raise InspectionError('Built-in pattern time budget exceeded') from exc


def compile(pattern, flags=0):
    return Pattern(pattern, flags)
