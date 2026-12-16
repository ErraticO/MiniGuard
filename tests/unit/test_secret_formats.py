"""Offline synthetic credential fixtures; never contact credential providers."""
from __future__ import annotations

import base64
from dataclasses import replace

import pytest

from miniguard.detection.builtin_rules import BUILTIN_RULES
from miniguard.detection.dictionary import ExactDictionaryDetector
from miniguard.detection.password import PasswordFieldDetector
from miniguard.detection.secrets import SecretDetector
from miniguard.domain.models import Action, FieldSegment


FORMATS = (
    ("secret.gitlab_token", "glpat-" + "Ab3_" * 5),
    ("secret.stripe_secret", "sk_test_" + "Ab3d" * 6),
    ("secret.stripe_secret", "rk_live_" + "Ab3d" * 8),
    ("secret.npm_token", "npm_" + "Ab3d" * 9),
    ("secret.huggingface_token", "hf_" + "Ab3d" * 8 + "X9"),
    ("secret.google_oauth_token", "ya29." + "Ab3_" * 12),
)


def segment(text, hint=""):
    return FieldSegment("f", "prompt.input", text, content_hint=hint)


def detect(text):
    return SecretDetector(allow_evasion_decode=False).detect(segment(text))


@pytest.mark.parametrize("rule,value", FORMATS)
@pytest.mark.parametrize("before,after", [("", ""), ('"', '"'), ("(", ")"), ("中文 ", "，说明")])
def test_strong_formats_have_exact_spans(rule, value, before, after):
    text = before + value + after
    hit, = detect(text)
    assert hit.rule_id == rule
    assert text[hit.start:hit.end] == value
    assert hit.evidence_level == "strong_format"
    assert hit.reason_codes == ("credential_format",)
    assert hit.recommended_action == Action.BLOCK


@pytest.mark.parametrize("rule,value", FORMATS)
@pytest.mark.parametrize("before,after", [("x", ""), ("", "x"), ("_", ""), ("", "_"), ("-", ""), ("", "/")])
def test_format_boundaries_do_not_salvage_substrings(rule, value, before, after):
    # Variable-length formats legitimately accept another alphanumeric payload
    # character, but never accept a token that starts inside a larger identifier.
    if not before and ((after == "x" and rule in {"secret.stripe_secret", "secret.google_oauth_token"})
                       or (after == "_" and rule == "secret.google_oauth_token")):
        return
    assert not detect(before + value + after)


@pytest.mark.parametrize("text", [
    "glpat-short", "glpat-" + "A" * 19, "glpat-" + "A" * 21,
    "pk_live_" + "Ab3d" * 8, "pk_test_" + "Ab3d" * 8,
    "sk_live_short", "sk_test_" + "A" * 201,
    "npm_" + "A" * 35, "npm_" + "A" * 37,
    "hf_" + "A" * 33, "hf_" + "A" * 35,
    "ya29.short", "ya29." + "A" * 2049,
    "https://registry.npmjs.org", "https://huggingface.co/synthetic",
])
def test_invalid_and_publishable_formats_are_not_secrets(text):
    assert not detect(text)


@pytest.mark.parametrize("rule,value", FORMATS)
@pytest.mark.parametrize("encoding", ["base64", "url"])
def test_encoded_formats_map_to_original_raw_evidence(rule, value, encoding):
    # Force every character through URL encoding to cover provider prefixes too.
    encoded = base64.b64encode(value.encode()).decode() if encoding == "base64" else "".join(f"%{ord(c):02X}" for c in value)
    text = "prefix " + encoded + " suffix"
    hits = SecretDetector().detect(segment(text))
    hit, = [h for h in hits if h.rule_id.endswith(rule)]
    assert hit.rule_id.startswith("evasion.")
    assert text[hit.start:hit.end] == encoded
    assert hit.recommended_action == Action.BLOCK


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "mysql", "mariadb", "mongodb", "mongodb+srv", "redis", "rediss", "mssql", "oracle"])
def test_database_uri_only_password_span(scheme):
    text = f'connect {scheme}://synthetic:p%40ss:word@db.example.test:5432/catalog?q=1'
    hit, = detect(text)
    assert hit.rule_id == "secret.database_uri_password"
    assert text[hit.start:hit.end] == "p%40ss:word"
    assert hit.evidence_level == "strong_format"


@pytest.mark.parametrize("text", [
    "https://synthetic:pass@db.example.test", "postgres://synthetic@db.example.test",
    "postgres://synthetic:@db.example.test", "postgres://synthetic:pass@",
    "postgres://synthetic:pass/part@db.example.test",
])
def test_database_uri_negatives(text):
    assert not detect(text)


def test_database_uri_empty_username_and_ipv6_host():
    text = "redis://:synthetic@[2001:db8::1]:6379/0"
    hit, = detect(text)
    assert text[hit.start:hit.end] == "synthetic"


PRIVATE_ENVELOPES = (
    ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
    ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"),
    ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----"),
    ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "-----END PGP PRIVATE KEY BLOCK-----"),
    ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", "---- END SSH2 ENCRYPTED PRIVATE KEY ----"),
    ("---- BEGIN SSH2 PRIVATE KEY ----", "---- END SSH2 PRIVATE KEY ----"),
)


@pytest.mark.parametrize("head,tail", PRIVATE_ENVELOPES)
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_complete_private_envelopes_win_over_header_fallback(head, tail, newline):
    block = newline.join((head, "U3ludGhldGljLW5vdC1hLXJlYWwta2V5", tail))
    text = "before " + block + " after"
    hit, = detect(text)
    assert hit.rule_id == "secret.private_key"
    assert text[hit.start:hit.end] == block
    assert not hit.can_authorize


@pytest.mark.parametrize("head,tail", PRIVATE_ENVELOPES)
def test_private_header_fallback_and_mismatched_end(head, tail):
    text = head + "\nsynthetic\n-----END PUBLIC KEY-----"
    hit, = detect(text)
    assert text[hit.start:hit.end] == head
    assert not hit.can_authorize


@pytest.mark.parametrize("head,tail", PRIVATE_ENVELOPES)
def test_encoded_private_keys_remain_non_authorizable(head, tail):
    block = head + "\nU3ludGhldGlj\n" + tail
    encoded = base64.b64encode(block.encode()).decode()
    hits = SecretDetector().detect(segment(encoded))
    hit, = hits
    assert hit.category == "private_key"
    assert hit.rule_id.endswith("secret.private_key")
    assert encoded[hit.start:hit.end] == encoded
    assert not hit.can_authorize


def test_adjacent_private_blocks_remain_separate():
    block = "-----BEGIN PRIVATE KEY-----\nU3ludGhldGlj\n-----END PRIVATE KEY-----"
    text = block + "\n" + block
    assert [text[h.start:h.end] for h in detect(text)] == [block, block]
    assert not detect("-----BEGIN PUBLIC KEY-----\nU3ludGhldGlj\n-----END PUBLIC KEY-----")


@pytest.mark.parametrize("name", ["service_api_key", "not_a_secret", "step_access_token", "owner_token", "id-token", "client-secret", "trigger_service_account"])
def test_arbitrary_prefixed_fields_are_not_strong_credentials(name):
    assert not detect(f'{name}="short"')


@pytest.mark.parametrize("name", ["api_key", "apikey", "secret", "access_token", "auth_token", "client_secret", "private_key", "secret_key", "api_token", "APP_API_KEY"])
def test_core_and_env_credential_names(name):
    hit, = detect(f'{name}="short"')
    assert hit.rule_id == "secret.generic_assignment"
    assert hit.evidence_level == "explicit_literal"


@pytest.mark.parametrize("text", [
    "{'access_token': 'ephemeral-token'}",
    'access_token="ephemeral-token"',
    'API_KEY="placeholder-key"',
])
def test_values_naming_a_credential_kind_are_only_heuristic(text):
    """A phrase that describes the credential type is documentation or mock data."""
    hit, = detect(text)
    assert hit.evidence_level == "heuristic_suspect"
    assert "descriptive_credential_value" in hit.reason_codes
    assert hit.recommended_action == Action.BLOCK


@pytest.mark.parametrize("name", ["owner", "admin", "root", "guest"])
def test_role_words_in_account_fields_are_only_heuristic(name):
    hit, = ExactDictionaryDetector().detect(segment(f'{{"account": "{name}", "status": "ACTIVE"}}'))
    assert hit.category == "account"
    assert hit.evidence_level == "heuristic_suspect"
    assert "role_placeholder_value" in hit.reason_codes


@pytest.mark.parametrize("text,level", [
    ('account=alice', "explicit_literal"),
    ('username="owner2"', "explicit_literal"),
    ('access_token="Ab3dEf4gHi5jKl6m"', "explicit_literal"),
    ('API_KEY="demo-actual-credential-123"', "explicit_literal"),
])
def test_realistic_values_keep_explicit_evidence(text, level):
    found = [h for detector in (SecretDetector(allow_evasion_decode=False), ExactDictionaryDetector())
             for h in detector.detect(segment(text)) if h.category in {"account", "api_key"}]
    assert found and all(hit.evidence_level == level for hit in found)


@pytest.mark.parametrize("text", ['token="sample"', 'APP_TOKEN=sample', 'token="aaaaaaaa11111111"'])
def test_ambiguous_tokens_keep_value_gate(text):
    assert not detect(text)


@pytest.mark.parametrize("text", ['token="Ab3dEf4gHi5jKl6m"', 'APP_TOKEN=Ab3dEf4gHi5jKl6m'])
def test_ambiguous_tokens_remain_heuristic(text):
    hit, = detect(text)
    assert hit.evidence_level == "heuristic_suspect"


@pytest.mark.parametrize("detector,text,value", [
    (PasswordFieldDetector, 'password="a"', "a"),
    (PasswordFieldDetector, 'DB_PASSWORD=a', "a"),
    (ExactDictionaryDetector, 'account="a"', "a"),
    (ExactDictionaryDetector, 'DB_USERNAME=a', "a"),
])
def test_low_entropy_explicit_password_and_account(detector, text, value):
    hit, = detector().detect(segment(text))
    assert text[hit.start:hit.end] == value


@pytest.mark.parametrize("module,detector,text", [
    ("miniguard.detection.secrets", SecretDetector, 'api_key="short"'),
    ("miniguard.detection.password", PasswordFieldDetector, 'password="a"'),
    ("miniguard.detection.dictionary", ExactDictionaryDetector, 'account="a"'),
])
def test_candidate_authorization_is_not_lost(monkeypatch, module, detector, text):
    from miniguard.detection.extractors import extract_assignments
    candidates = tuple(replace(c, can_authorize=False) for c in extract_assignments(segment(text)))
    monkeypatch.setattr(module + ".extract_assignments", lambda _: candidates)
    hit, = detector().detect(segment(text))
    assert not hit.can_authorize


def test_partial_format_in_assignment_cannot_authorize_whole_value():
    value = FORMATS[0][1]
    text = f'api_key="prefix {value} suffix"'
    hit, = detect(text)
    assert hit.rule_id == "secret.gitlab_token"
    assert text[hit.start:hit.end] == value
    assert not hit.can_authorize
    hit, = detect(f'api_key="{value}"')
    assert hit.can_authorize


def test_bearer_span_excludes_scheme_and_duplicate_generic_assignment():
    value = "Ab3dEf4gHi5jKl6mNo7p"
    text = f'auth_token="Bearer {value}"'
    hit, = detect(text)
    assert hit.rule_id == "secret.bearer_token"
    assert text[hit.start:hit.end] == value
    assert not hit.can_authorize


@pytest.mark.parametrize("rule,value", FORMATS)
def test_format_can_be_disabled_without_duplicate_rules(rule, value):
    assert not SecretDetector(allow_evasion_decode=False, disabled_rules=frozenset({rule})).detect(segment(value))


def test_every_catalog_rule_has_a_declaration_and_unique_id():
    assert all(rule.get("declaration", "").strip() for rule in BUILTIN_RULES)
    assert len({rule["id"] for rule in BUILTIN_RULES}) == len(BUILTIN_RULES)
