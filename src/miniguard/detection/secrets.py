"""High-risk secret and credential detector (including evasion-decoded hits)."""

from __future__ import annotations

import math
import re
from collections import Counter

from miniguard.detection import bounded_regex
from miniguard.detection.base import is_session_credential
from miniguard.detection.extractors import extract_assignments, is_descriptive_value
from miniguard.domain.models import Action, FieldSegment, Finding

# Format references (offline declarations, not credential validation): GitLab
# personal access tokens (docs.gitlab.com/user/profile/personal_access_tokens/),
# Stripe secret/restricted API keys (docs.stripe.com/keys), npm access tokens
# (docs.npmjs.com/about-access-tokens), Hugging Face user access tokens
# (huggingface.co/docs/hub/security-tokens), Google OAuth access tokens
# (developers.google.com/identity/protocols/oauth2). Deliberately do
# not treat provider names or arbitrary prefixes as proof of a credential.
_LEFT = r"(?<![A-Za-z0-9_/-])"
_RIGHT = r"(?![A-Za-z0-9_/-])"
_SECRET_PATTERNS: tuple[tuple[str, str, bounded_regex.Pattern], ...] = (
    ("secret.anthropic_key", "api_key", bounded_regex.compile(_LEFT + r"sk-ant-[A-Za-z0-9_-]{12,256}" + _RIGHT)),
    ("secret.openai_key", "api_key", bounded_regex.compile(_LEFT + r"sk-(?!ant-|mg-session-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{14,256}" + _RIGHT)),
    ("secret.github_token", "api_key", bounded_regex.compile(_LEFT + r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,255}|github_pat_[A-Za-z0-9_]{20,255})" + _RIGHT)),
    ("secret.gitlab_token", "api_key", bounded_regex.compile(_LEFT + r"glpat-[A-Za-z0-9_-]{20}" + _RIGHT)),
    ("secret.stripe_secret", "api_key", bounded_regex.compile(_LEFT + r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,200}" + _RIGHT)),
    ("secret.npm_token", "api_key", bounded_regex.compile(_LEFT + r"npm_[A-Za-z0-9]{36}" + _RIGHT)),
    ("secret.huggingface_token", "api_key", bounded_regex.compile(_LEFT + r"hf_[A-Za-z0-9]{34}" + _RIGHT)),
    ("secret.google_oauth_token", "api_key", bounded_regex.compile(_LEFT + r"ya29\.[A-Za-z0-9_-]{20,2048}" + _RIGHT)),
    ("secret.aws_access_key", "api_key", bounded_regex.compile(_LEFT + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _RIGHT)),
    ("secret.google_api_key", "api_key", bounded_regex.compile(_LEFT + r"AIza[0-9A-Za-z_-]{35}" + _RIGHT)),
    ("secret.slack_token", "api_key", bounded_regex.compile(_LEFT + r"xox[baprs]-[0-9A-Za-z-]{10,256}" + _RIGHT)),
    ("secret.bearer_token", "api_key", bounded_regex.compile(r"(?i)\bBearer[^\S\r\n]{1,16}(?P<value>(?!sk-mg-session-)[A-Za-z0-9._~+/-]{20,2048}={0,2})(?![A-Za-z0-9._~+/=-])")),
)

# RFC 7468 PEM, OpenPGP ASCII armor, and RFC 4716 SSH2 private-key
# envelopes. Match a complete envelope before retaining the header-only fallback.
_PRIVATE_HEADERS = bounded_regex.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{1,32} )?PRIVATE KEY-----"
    r"|-----BEGIN PGP PRIVATE KEY BLOCK-----"
    r"|---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----"
)
_PRIVATE_BLOCKS = (
    bounded_regex.compile(r"-----BEGIN (?P<label>(?:[A-Z0-9 ]{1,32} )?PRIVATE KEY)-----\r?\n(?:[^\r\n]{0,256}\r?\n){1,8192}?-----END (?P=label)-----"),
    bounded_regex.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----\r?\n(?:[^\r\n]{0,256}\r?\n){1,8192}?-----END PGP PRIVATE KEY BLOCK-----"),
    bounded_regex.compile(r"---- BEGIN SSH2 (?P<encrypted>ENCRYPTED )?PRIVATE KEY ----\r?\n(?:[^\r\n]{0,256}\r?\n){1,8192}?---- END SSH2 (?P=encrypted)PRIVATE KEY ----"),
    bounded_regex.compile(r"---- BEGIN SSH2 PRIVATE KEY ----\r?\n(?:[^\r\n]{0,256}\r?\n){1,8192}?---- END SSH2 PRIVATE KEY ----"),
)
_DATABASE_PASSWORD = bounded_regex.compile(
    r"(?i)(?<![A-Za-z0-9+.-])(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|oracle)://"
    r"[^\s/@:'\"<>]{0,256}:(?P<value>[^\s/@'\"<>]{1,2048})@(?=[A-Za-z0-9\[])"
)
_CORE_FIELDS = frozenset({"api_key", "apikey", "secret", "access_token", "auth_token", "client_secret", "private_key", "secret_key", "api_token"})


def _credential_field(name: str) -> tuple[bool, bool]:
    """Core names are explicit; suffixes require ENV naming, not arbitrary prefixes."""
    lowered = name.lower()
    if lowered in _CORE_FIELDS:
        return True, False
    if lowered == "token":
        return False, True
    # Uppercase underscore names are the ENV convention even in pasted text,
    # quoted config dictionaries and Python constants. Mixed/lowercase names
    # are not silently promoted just because they end in a credential suffix.
    if not re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){1,15}", name):
        return False, False
    strong = any(lowered.endswith("_" + key) for key in _CORE_FIELDS)
    return strong, not strong and lowered.endswith("_token")


def _ambiguous_secret(value: str) -> bool:
    if len(value) < 12:
        return False
    classes = sum((any(c.islower() for c in value), any(c.isupper() for c in value),
                   any(c.isdigit() for c in value), any(not c.isalnum() for c in value)))
    entropy = -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())
    return classes >= 2 and entropy >= 3.0


class SecretDetector:
    """Detects access keys and private keys in raw and evasion-decoded slices."""

    def __init__(self, *, allow_evasion_decode: bool = True, disabled_rules: frozenset[str] = frozenset()) -> None:
        self.allow_evasion_decode = allow_evasion_decode
        self.disabled_rules = disabled_rules
        self._patterns = tuple(item for item in _SECRET_PATTERNS if item[0] not in disabled_rules)

    def detect(self, segment: FieldSegment) -> list[Finding]:
        findings: list[Finding] = []
        text = segment.text
        candidates = extract_assignments(segment)

        def add(rule_id: str, category: str, start: int, end: int) -> None:
            if any(start < hit.end and end > hit.start for hit in findings):
                return
            # A recognizable substring of a larger assignment is useful evidence,
            # but must never authorize a different (partial) value by accident.
            can_authorize = category != "private_key" and not any(
                start < c.end and end > c.start
                and (start != c.start or end != c.end or not c.can_authorize)
                for c in candidates
            )
            findings.append(Finding(
                rule_id=rule_id, category=category, field_path=segment.field_path,
                start=start, end=end, canonical_key=rule_id,
                recommended_action=Action.BLOCK,
                detail=f"Detected credential matching {rule_id}",
                evidence_level="strong_format", reason_codes=("credential_format",),
                can_authorize=can_authorize,
            ))

        if "secret.private_key" not in self.disabled_rules:
            for pattern in _PRIVATE_BLOCKS:
                for match in pattern.finditer(text):
                    add("secret.private_key", "private_key", *match.span())
            for match in _PRIVATE_HEADERS.finditer(text):
                add("secret.private_key", "private_key", *match.span())

        for rule_id, category, pattern in self._patterns:
            for match in pattern.finditer(text):
                add(rule_id, category, *match.span("value" if "value" in match.re.groupindex else 0))

        if "secret.database_uri_password" not in self.disabled_rules:
            for match in _DATABASE_PASSWORD.finditer(text):
                add("secret.database_uri_password", "password", *match.span("value"))

        if "secret.generic_assignment" not in self.disabled_rules:
            for candidate in candidates:
                strong, ambiguous = _credential_field(candidate.field_name)
                if not strong and not ambiguous:
                    continue
                value, start, end = candidate.value, candidate.start, candidate.end
                if is_session_credential(value):
                    continue
                if not strong and not _ambiguous_secret(value):
                    continue
                if any(start < hit.end and end > hit.start for hit in findings):
                    continue
                # A plain lowercase phrase such as "ephemeral-token" is far more
                # often a role, label or mock value than an access key. Keep the
                # finding for review, but do not present it as an explicit key.
                descriptive = is_descriptive_value(value, category="api_key")
                evidence = "heuristic_suspect" if descriptive or not strong else candidate.evidence_level
                reasons = (candidate.reason_codes
                           + (("strong_credential_field",) if strong else ("ambiguous_field_entropy",))
                           + ((descriptive,) if descriptive else ()))
                findings.append(Finding(
                    rule_id="secret.generic_assignment", category="api_key",
                    field_path=segment.field_path, start=start, end=end,
                    canonical_key="secret.generic_assignment",
                    recommended_action=Action.BLOCK,
                    detail="Explicit credential assignment",
                    evidence_level=evidence,
                    reason_codes=reasons,
                    context_kind=candidate.context_kind,
                    can_authorize=candidate.can_authorize,
                ))

        if self.allow_evasion_decode:
            # Standalone callers retain decoding; the pipeline passes False and
            # performs one shared bounded traversal for every detector instead.
            from miniguard.detection.pipeline import DetectionPipeline
            findings.extend(DetectionPipeline(
                detectors=[SecretDetector(allow_evasion_decode=False, disabled_rules=self.disabled_rules)],
            ).inspect_decoded(segment))

        return findings
