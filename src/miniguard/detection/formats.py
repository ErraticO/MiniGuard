"""Format detectors: email addresses and offline CN mobile numbers."""

from __future__ import annotations

import re
from miniguard.detection import bounded_regex

from miniguard.domain.models import Action, FieldSegment, Finding

try:
    import phonenumbers
    from phonenumbers import PhoneNumberFormat, PhoneNumberMatcher, PhoneNumberType
    _HAS_PHONENUMBERS = True
except ImportError:  # pragma: no cover - fallback active when optional dep absent
    phonenumbers = None
    PhoneNumberFormat = None
    PhoneNumberMatcher = None
    PhoneNumberType = None
    _HAS_PHONENUMBERS = False

_EMAIL_RE = bounded_regex.compile(
    r"(?<![A-Za-z0-9._%+@-])[A-Za-z0-9_%+-]+(?:\.[A-Za-z0-9_%+-]+)*@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![A-Za-z0-9_%+@-]|\.[A-Za-z0-9_-])"
)

# Strict CN mobile fallback: prevents slicing 11 digits inside longer continuous numbers.
_CN_MOBILE_FALLBACK_RE = bounded_regex.compile(
    r"(?<!\d)(?:\+86[\s-]?|0086[\s-]?)?(1[3-9]\d[\s-]?\d{4}[\s-]?\d{4})(?!\d)"
)


def phone_backend_name() -> str:
    """Report active phone recognition backend for diagnostics and startup checks."""
    return "phonenumbers-CN" if _HAS_PHONENUMBERS else "builtin-cn-mobile"


class FormatDetector:
    """Detects email addresses and China mainland (CN) mobile phone numbers offline."""

    def __init__(self, *, disabled_rules: frozenset[str] = frozenset()) -> None:
        self.disabled_rules = disabled_rules

    def detect(self, segment: FieldSegment) -> list[Finding]:
        findings: list[Finding] = []
        text = segment.text

        for match in (() if "format.email" in self.disabled_rules else _EMAIL_RE.finditer(text)):
            address = match.group(0)
            if len(address) > 254 or len(address.split("@", 1)[0]) > 64:
                continue
            findings.append(
                Finding(
                    rule_id="format.email",
                    category="email",
                    field_path=segment.field_path,
                    start=match.start(),
                    end=match.end(),
                    canonical_key=match.group(0).lower(),
                    recommended_action=Action.TOKENIZE,
                )
            )

        if "format.phone_cn" in self.disabled_rules:
            return findings

        if _HAS_PHONENUMBERS:
            assert PhoneNumberMatcher is not None
            assert phonenumbers is not None
            assert PhoneNumberType is not None
            assert PhoneNumberFormat is not None
            for match in PhoneNumberMatcher(text, "CN"):
                num = match.number
                if not phonenumbers.is_valid_number_for_region(num, "CN"):
                    continue
                if phonenumbers.number_type(num) != PhoneNumberType.MOBILE:
                    continue
                if _has_adjacent_digit(text, match.start, match.end):
                    continue
                e164 = phonenumbers.format_number(num, PhoneNumberFormat.E164)
                findings.append(
                    Finding(
                        rule_id="format.phone_cn",
                        category="phone",
                        field_path=segment.field_path,
                        start=match.start,
                        end=match.end,
                        canonical_key=e164,
                        recommended_action=Action.TOKENIZE,
                    )
                )
        else:
            for match in _CN_MOBILE_FALLBACK_RE.finditer(text):
                digits_only = re.sub(r"\D", "", match.group(1))
                if len(digits_only) != 11:
                    continue
                findings.append(
                    Finding(
                        rule_id="format.phone_cn",
                        category="phone",
                        field_path=segment.field_path,
                        start=match.start(),
                        end=match.end(),
                        canonical_key=f"+86{digits_only}",
                        recommended_action=Action.TOKENIZE,
                    )
                )

        return findings


def _has_adjacent_digit(text: str, start: int, end: int) -> bool:
    if start > 0 and text[start - 1].isdigit():
        return True
    if end < len(text) and text[end].isdigit():
        return True
    return False
