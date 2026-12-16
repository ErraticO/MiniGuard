"""Offline regression coverage for explicit fields and bounded decoding."""
from __future__ import annotations

import base64
from urllib.parse import quote

import pytest

from miniguard.detection.dictionary import ExactDictionaryDetector
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.detection.secrets import SecretDetector
from miniguard.domain.models import Action, FieldSegment


def segment(text: str) -> FieldSegment:
    return FieldSegment("f", "prompt.input", text)


def hits(text: str, **kwargs):
    return DetectionPipeline.default(**kwargs).inspect_segments((segment(text),))


@pytest.mark.parametrize("text", ["mail me at alice@example.test.", "alice@example.test。"])
def test_sentence_final_email(text):
    found = [h for h in hits(text) if h.category == "email"]
    assert [text[h.start:h.end] for h in found] == ["alice@example.test"]


@pytest.mark.parametrize("text", [
    ".alice@example.test", "alice..x@example.test", "alice.@example.test",
    "alice@-example.test", "alice@example-.test", "alice@example..test",
    "alice@@example.test", "alice@example.test_foo", "alice@example.test.123",
])
def test_invalid_email_is_not_sliced(text):
    assert not [h for h in hits(text) if h.category == "email"]


@pytest.mark.parametrize("key,category", [("password", "password"), ("account", "account")])
@pytest.mark.parametrize("text", ["{key}=\n说明", "{key}\n=oops", "{key}:\r\n说明"])
def test_assignments_do_not_cross_lines(key, category, text):
    assert not [h for h in hits(text.format(key=key)) if h.category == category]


@pytest.mark.parametrize("key,category", [
    ("DB_PASSWORD", "password"), ("REDIS_PASSWORD", "password"),
    ("SSH_PASSPHRASE", "password"), ("passphrase", "password"),
    ("DB_USERNAME", "account"), ("APP_ACCOUNT", "account"),
])
@pytest.mark.parametrize("template", ["{key}=sample，说明保留", "{{'{key}': 'sample'}}", '"{key}": "sample"'])
def test_prefixed_and_quoted_fields(key, category, template):
    text = template.format(key=key)
    found = [h for h in hits(text) if h.category == category]
    assert [text[h.start:h.end] for h in found] == ["sample"]


@pytest.mark.parametrize("punctuation", ["，", "；", "。", "！", "？", "、", "："])
def test_unquoted_values_stop_before_chinese_explanation(punctuation):
    text = f"password=sample{punctuation}这是说明 account=alice{punctuation}不要吞掉"
    found = hits(text)
    assert [text[h.start:h.end] for h in found if h.category in {"password", "account"}] == ["sample", "alice"]


@pytest.mark.parametrize("key", ["api_key", "secret", "APP_API_KEY"])
def test_generic_secrets_require_explicit_assignment(key):
    for text in [f"{key}=sample", f"{{'{key}': 'sample'}}"]:
        found = hits(text)
        assert any(h.rule_id == "secret.generic_assignment" and h.recommended_action == Action.BLOCK for h in found)
    assert not hits(f"the {key} field is described here")
    assert not hits(f"{key}=\nnot_a_value")
    assert not hits(f"'{key}': ''")


@pytest.mark.parametrize("key", ["password", "account", "token", "api_key", "secret"])
@pytest.mark.parametrize("expression", [
    "secrets.token_hex(16)", "os.environ['TOKEN']", "config.token",
    "self.password", "lookup(value)", "value + suffix", "value if ok else other",
    "${TOKEN}", "{{ token }}", "<your-token>", "None", "your_api_key",
])
def test_obvious_source_expressions_and_placeholders_are_not_literals(key, expression):
    assert not hits(f"{key} = {expression}")


@pytest.mark.parametrize("value", ["abcDEF123456789", "abc.def-1234567"])
def test_bare_env_literals_are_still_detected(value):
    assert any(h.rule_id == "secret.generic_assignment" for h in hits(f"APP_TOKEN={value}"))


def test_anthropic_does_not_also_match_openai():
    found = hits("sk-ant-abcdefghijklmnop123456")
    assert [h.rule_id for h in found] == ["secret.anthropic_key"]
    assert not hits("sk-ant-abcdefghijklmnop123456", disabled_builtin_rules=frozenset({"secret.anthropic_key"}))


@pytest.mark.parametrize("wrap", [lambda x: x, lambda x: base64.b64encode(x.encode()).decode(), lambda x: quote(x, safe="")])
@pytest.mark.parametrize("text", ["sk-mg-session-abcdefghijklmnop123456", "Bearer sk-mg-session-abcdefghijklmnop123456", "token=sk-mg-session-abcdefghijklmnop123456"])
def test_local_session_credentials_exempt_in_raw_and_encoded(wrap, text):
    assert not hits(wrap(text))
    assert not SecretDetector().detect(segment(wrap(text)))


@pytest.mark.parametrize("text,category", [
    ("password=sample", "password"), ("account=alice", "account"),
    ("alice@example.test", "email"), ("api_key=abcDEF123456789", "api_key"),
    ("sk-test-abcdefghijklmnop", "api_key"),
])
def test_shared_decode_detects_all_categories_and_raw_spans(text, category):
    encoded = base64.b64encode(text.encode()).decode()
    found = hits(encoded)
    decoded = [h for h in found if h.rule_id.startswith("evasion.") and h.category == category]
    assert len(decoded) == 1
    assert decoded[0].start == 0 and decoded[0].end == len(encoded)
    assert decoded[0].recommended_action == Action.BLOCK
    assert not [h for h in hits(encoded, allow_evasion_decode=False) if h.rule_id.startswith("evasion.")]


@pytest.mark.parametrize("text", ["sk%2Dtest-abcdefghijklmnop", "%73k-test-abcdefghijklmnop", "password%3Dsample", "account=al%69ce"])
def test_sparse_percent_encoding(text):
    assert any(h.rule_id.startswith("evasion.url.") for h in hits(text))


def test_two_layers_are_supported_but_not_unbounded():
    text = "password=sample"
    for _ in range(2):
        text = base64.b64encode(text.encode()).decode()
    assert any(h.rule_id.startswith("evasion.base64.base64.password.") for h in hits(text))
    text = base64.b64encode(text.encode()).decode()
    assert not hits(text)


def test_decoded_jwt_password_and_account():
    def encode(value):
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    token = encode('{"alg":"none"}') + "." + encode('{"password":"sample", "account":"alice"}') + ".signature"
    found = hits(token)
    assert {h.category for h in found if h.rule_id.startswith("evasion.jwt.")} == {"password", "account"}


def test_disabled_rules_apply_to_decoded_values_and_generic_assignments():
    text = base64.b64encode(b"password=sample").decode()
    assert not hits(text, disabled_builtin_rules=frozenset({"password.kv_assignment"}))
    assert not hits("token=sample", disabled_builtin_rules=frozenset({"secret.generic_assignment"}))


def test_quoted_values_preserve_spaces_punctuation_and_escaped_quotes():
    text = '''{'password': 'sample，with spaces', 'account': 'al\\'ice'}'''
    # A quoted value may intentionally contain punctuation; only unquoted prose
    # boundaries terminate the value.
    found = hits(text)
    assert any(text[h.start:h.end] == "sample，with spaces" for h in found if h.category == "password")
    assert any(text[h.start:h.end] == "al\\'ice" for h in found if h.category == "account")


def test_nested_customer_dictionary_prefers_whole_name():
    text = "Acme公司 青禾样例公司 Acme"
    detector = ExactDictionaryDetector(customers=("Acme", "Acme公司", "青禾", "青禾样例公司", "样例"))
    found = detector.detect(segment(text))
    assert [text[h.start:h.end] for h in found] == ["Acme公司", "青禾样例公司", "Acme"]


def test_private_key_header_keeps_non_authorizable_rule():
    text = "-----BEGIN PRIVATE KEY-----"
    assert [h.rule_id for h in hits(text)] == ["secret.private_key"]
    encoded = base64.b64encode(text.encode()).decode()
    found = hits(encoded)
    assert found and all(h.rule_id.startswith("evasion.") for h in found)
    assert all(h.category == "private_key" and h.recommended_action == Action.BLOCK for h in found)
