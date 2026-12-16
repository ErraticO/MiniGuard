"""Base detector protocols and Tier 0.1 evasion pre-decoding."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import re
from typing import Protocol
from urllib.parse import unquote

from miniguard.domain.models import FieldSegment, Finding


class InspectionError(RuntimeError):
    """Fail-closed exception raised when any required detector fails."""


class Detector(Protocol):
    """Detector interface modeled after Presidio Analyzer separation."""

    def detect(self, segment: FieldSegment) -> list[Finding]:
        """Inspect a single FieldSegment and return findings on raw coordinates."""


@dataclass(frozen=True)
class DecodedSlice:
    """In-memory decoded representation mapped back to raw segment coordinates."""

    orig_start: int
    orig_end: int
    encoding_kind: str
    decoded_text: str


_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?)\b")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{14,}={0,2})(?![A-Za-z0-9+/=_-])")
# Include the literal prefix so sparse encodings such as sk%2D... remain intact.
_URL_ENC_RE = re.compile(r"[^\s'\"`<>]+")


def assignment_patterns(keys: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    """Explicit fields only; whitespace around assignments must not cross lines."""
    key = rf"(?:[A-Za-z][A-Za-z0-9]*_)*(?:{keys})"
    space = r"[^\S\r\n]*"
    value = r'''(?:"((?:[^"\\\r\n]|\\[^\r\n])+)"|'((?:[^'\\\r\n]|\\[^\r\n])+)'|([^\s,;，；。！？、：'"`\[\]\{\}]+))'''
    quoted = re.compile(rf'''(?i)(?<![A-Za-z0-9_.-])(?:"{key}"|'{key}'){space}:{space}{value}''')
    kv = re.compile(rf"(?i)(?<![A-Za-z0-9_.-]){key}{space}(?::|：|=(?!=|>)){space}(?![=]){value}")
    return quoted, kv


def assignment_value(match: re.Match[str]) -> tuple[str, int, int]:
    index = next(i for i in (1, 2, 3) if match.group(i) is not None)
    return match.group(index), *match.span(index)


def is_literal_assignment(match: re.Match[str], value: str) -> bool:
    """Exclude obvious code expressions, interpolation and documentation markers.

    Bare identifiers remain ambiguous with real .env credentials and are kept.
    Quoted values are literals except for explicit interpolation/placeholders.
    """
    if re.fullmatch(r"(?i)(?:none|null|true|false|undefined|replace_me|changeme|your_(?:api_?key|token|secret|password))", value):
        return False
    if value.startswith(("$", "${", "{{", "<")) or re.fullmatch(r"%[A-Za-z_][A-Za-z0-9_]*%", value):
        return False
    if match.group(3) is not None:
        if value == "=" or re.match(r'''(?i)[rubf]{1,2}['"]''', match.string[match.start(3):]):
            return False
        if any(char in value for char in "()"):
            return False
        if re.match(r"(?:self|cls|os|request|response|config|settings|payload|args|secrets)\.", value):
            return False
        suffix = match.string[match.end():]
        if re.match(r"[^\S\r\n]*(?:\[|\(|\+|\*|\||\bif\b|\band\b|\bor\b)", suffix):
            return False
    return True


def is_session_credential(value: str) -> bool:
    return bool(re.fullmatch(r"sk-mg-session-[A-Za-z0-9_-]+", value, re.IGNORECASE))


def _try_b64_decode(token: str) -> str | None:
    normalized = token.replace("-", "+").replace("_", "/")
    rem = len(normalized) % 4
    if rem == 1:
        return None
    if rem:
        normalized += "=" * (4 - rem)
    try:
        raw = base64.b64decode(normalized, validate=True)
        decoded = raw.decode("utf-8", errors="strict")
    except Exception:
        return None
    # Require mostly printable ASCII/UTF-8 text to avoid false positives on random hashes.
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if not decoded or printable / len(decoded) < 0.85:
        return None
    return decoded


class EvasionDecoder:
    """Tier 0.1 read-only decoder for Base64, JWT, and URL-encoded evasion segments."""

    @staticmethod
    def extract(text: str) -> list[DecodedSlice]:
        from miniguard.detection.budget import checkpoint
        slices: list[DecodedSlice] = []

        def append_slice(item):
            checkpoint("decoded_slices")
            checkpoint("decoded_chars", len(item.decoded_text))
            slices.append(item)

        covered_spans: list[tuple[int, int]] = []

        for match in _JWT_RE.finditer(text):
            parts = match.group(1).split(".")
            decoded_parts: list[str] = []
            for part in parts[:2]:
                dec = _try_b64_decode(part)
                if dec:
                    decoded_parts.append(dec)
            if decoded_parts:
                for part in decoded_parts:
                    append_slice(DecodedSlice(match.start(1), match.end(1), "jwt", part))
                covered_spans.append((match.start(1), match.end(1)))

        for match in _B64_RE.finditer(text):
            checkpoint()
            s, e = match.span(1)
            if any(s >= cs and e <= ce for cs, ce in covered_spans):
                continue
            decoded = _try_b64_decode(match.group(1))
            if decoded:
                append_slice(
                    DecodedSlice(
                        orig_start=s,
                        orig_end=e,
                        encoding_kind="base64",
                        decoded_text=decoded,
                    )
                )

        for match in _URL_ENC_RE.finditer(text):
            checkpoint()
            raw_slice = match.group(0)
            if "%" not in raw_slice:
                continue
            decoded = unquote(raw_slice)
            if decoded != raw_slice:
                append_slice(
                    DecodedSlice(
                        orig_start=match.start(0),
                        orig_end=match.end(0),
                        encoding_kind="url",
                        decoded_text=decoded,
                    )
                )

        return slices
