"""Structured assignment boundaries, raw spans and bounded work regressions."""
from __future__ import annotations

import time

import pytest

from miniguard.detection.extractors import extract_assignments, extract_assignment_report
from miniguard.detection.base import InspectionError
from miniguard.detection.password import PasswordFieldDetector
from miniguard.detection.dictionary import ExactDictionaryDetector
from miniguard.detection.secrets import SecretDetector
from miniguard.domain.models import FieldSegment


def segment(text, hint=''):
    return FieldSegment('f', 'prompt.input', text, content_hint=hint)


@pytest.mark.parametrize('text', [
    'id-token: write', 'service_account=f"{u}@{d}"',
    'owner_token: Text', 'trigger_service_account:str', 'token == null',
    'rewrite(token=token)', 'step_attempt_token=step',
    'token != null', 'token >= other', 'password == value',
    'api_key = f"{value}"', 'account = r"a" + suffix',
])
def test_real_source_false_positives(text):
    s = segment(text)
    assert not SecretDetector().detect(s)
    assert not PasswordFieldDetector().detect(s)
    assert not ExactDictionaryDetector().detect(s)


@pytest.mark.parametrize('hint,text,name,value', [
    ('python', '用户名 = "你好"; password: str = r"ab\\cd123"', 'password', 'ab\\cd123'),
    ('python', 'rewrite(api_key="abc123")', 'api_key', 'abc123'),
    ('json', '{"DB_USERNAME": "demo_user"}', 'DB_USERNAME', 'demo_user'),
    ('toml', '[db]\npassword = "abc123"', 'password', 'abc123'),
    ('env', 'DB_USERNAME=demo_user', 'DB_USERNAME', 'demo_user'),
    ('ini', '[db]\npassword=abc123', 'password', 'abc123'),
    ('yaml', 'id-token: write\npassword: abc123', 'password', 'abc123'),
    ('markdown', '说明\n```python\npassword = "abc123"\n```', 'password', 'abc123'),
])
def test_original_coordinates_and_complete_field(hint, text, name, value):
    candidates = [c for c in extract_assignments(segment(text, hint)) if c.field_name == name]
    assert len(candidates) == 1
    c = candidates[0]
    assert text[c.start:c.end] == c.value == value
    assert text[c.field_start:c.field_end] == name
    assert c.evidence_level == 'explicit_literal'
    assert c.reason_codes


@pytest.mark.parametrize('text', ['token=short', 'APP_TOKEN=sample', 'token="abcdefghijklmnop"', 'token="aaaaaaaa11111111"'])
def test_ambiguous_fields_require_length_and_entropy(text):
    assert not SecretDetector().detect(segment(text))


@pytest.mark.parametrize('text', [
    'token="AbCd1234EfGh5678"', 'APP_TOKEN=AbCd1234EfGh5678',
    'api_key=short', 'secret="short"',
])
def test_credential_field_evidence(text):
    hit, = SecretDetector().detect(segment(text))
    assert hit.evidence_level == ('heuristic_suspect' if 'TOKEN=' in text or text.startswith('token=') else 'explicit_literal')
    assert hit.reason_codes
    assert text[hit.start:hit.end] in {'AbCd1234EfGh5678', 'short'}


@pytest.mark.parametrize('hint', ['python', 'yaml', 'json', ''])
def test_parse_failure_never_suppresses_strong_formats(hint):
    text = 'def broken(:\n# sk-ant-abcdefghijklmnop123456\n'
    hit, = SecretDetector().detect(segment(text, hint))
    assert hit.rule_id == 'secret.anthropic_key'
    assert hit.evidence_level == 'strong_format'


def test_text_password_and_username_have_no_entropy_gate():
    s = segment('username=demo_user/password=abc123')
    password, = PasswordFieldDetector().detect(s)
    account, = ExactDictionaryDetector().detect(s)
    assert s.text[password.start:password.end] == 'abc123'
    assert s.text[account.start:account.end] == 'demo_user'


def test_decoded_ambiguous_token_is_not_upgraded_to_block():
    import base64
    text = base64.b64encode(b'token="AbCd1234EfGh5678"').decode()
    assert not SecretDetector().detect(segment(text))


@pytest.mark.parametrize('key', ['client_secret', 'private_key', 'secret_key', 'api_token'])
def test_explicit_strong_field_names(key):
    hit, = SecretDetector().detect(segment(f'{key}="short"'))
    assert hit.evidence_level == 'explicit_literal'


def test_extraction_is_bounded_on_large_source():
    text = ('# source comment without assignments\n' * 20_000) + 'api_key="short"\n'
    start = time.perf_counter()
    assert SecretDetector(allow_evasion_decode=False).detect(segment(text, 'python'))
    assert time.perf_counter() - start < 3


@pytest.mark.parametrize('hint', ['src/foo.py', 'nested/.env.production'])
def test_path_content_hints(hint):
    candidates = extract_assignments(segment('password="abc123"', hint))
    assert candidates[0].context_kind == ('python' if hint.endswith('.py') else 'env')


def test_source_embedded_assignment_is_not_extracted():
    assert not PasswordFieldDetector().detect(segment('doc = "password=abc123"', 'src/foo.py'))


def test_python_fallback_is_explicit():
    candidates = extract_assignments(segment('def broken(:\npassword="abc123"', 'src/foo.py'))
    assert 'python_parse_fallback' in candidates[0].reason_codes


@pytest.mark.parametrize('hint,text,names', [
    ('', 'password="abc123"\naccount=demo_user\nsecret=\'short\'', ['password', 'account', 'secret']),
    ('python', 'cfg["password"] = "abc123"', ['password']),
    ('javascript', 'cfg["password"] = "abc123";', ['password']),
    ('json', '{"password":123456}', ['password']),
    ('toml', 'password=123456', ['password']),
    ('json', '{"p\\u0061ssword":"same", "db":{"password":"same"}, "password":"other"}', ['password', 'password', 'password']),
    ('toml', '[db]\npassword = """abc\ndef"""\naccount = \'demo\'', ['password', 'account']),
    ('env', '# password=ignored\npassword=abc123 # comment\nsecret=\'x#y\'', ['password', 'secret']),
    ('env', "password='${LITERAL}'", ['password']),
    ('yaml', "password: 'it''s-literal'", ['password']),
    ('toml', '"p\\u0061ssword" = "abc123"', ['password']),
    ('ini', '; password=ignored\npassword=abc123 ; comment\naccount=%(user)s', ['password']),
    ('yaml', 'password: |\n  abc123\n  def456\naccount: demo', ['password', 'account']),
    ('yaml', 'password: >-\n  abc123\n  def456\n', ['password']),
    ('typescript', 'const password: string = "abc123"; obj.secret = `short`; const o={account:"demo"};', ['password', 'secret', 'account']),
    ('markdown', '~~~~python\ncfg["password"] = "abc123"\n~~~~~\n', ['password']),
    ('markdown', '````json\n{"password":"abc123"}\n````\n', ['password']),
])
def test_format_report_raw_spans(hint, text, names):
    report = extract_assignment_report(segment(text, hint))
    assert report.complete, report.diagnostics
    assert [c.field_name for c in report.candidates] == names
    for c in report.candidates:
        assert text[c.start:c.end] == c.value
        assert 0 <= c.field_start < c.field_end <= c.start < c.end <= len(text)


def test_python_implicit_concatenation_is_non_authorizable_union():
    text = 'cfg["password"] = ("abc"\n                   "123")'
    c, = extract_assignments(segment(text, 'python'))
    assert c.field_name == 'password'
    assert c.value == text[c.start:c.end] == '"abc"\n                   "123"'
    assert not c.can_authorize
    assert 'python_implicit_concatenation' in c.reason_codes


@pytest.mark.parametrize('hint,text', [
    ('javascript', 'const password = config.password;'),
    ('typescript', 'let password: string; type token = string;'),
    ('javascript', 'password === "abc123"; password >= "abc123";'),
    ('javascript', 'const password = `abc${suffix}`;'),
    ('javascript', '// password="abc123"\n/* account="demo" */'),
    ('javascript', 'const password = "abc" + suffix;'),
    ('javascript', 'const matcher = /password="abc123"/g;'),
    ('env', 'password= # comment'),
    ('yaml', 'password: # comment'),
    ('env', 'password=${PASSWORD}\naccount={{ user }}'),
    ('ini', 'password=%(secret)s\naccount=${user}'),
    ('python', 'password = config.password\naccount = lookup()'),
])
def test_nonliteral_expressions_are_not_coverage_gaps(hint, text):
    report = extract_assignment_report(segment(text, hint))
    assert not report.candidates
    assert report.complete and not report.diagnostics


@pytest.mark.parametrize('hint,text,reason', [
    ('json', '{"password":"abc123",}', 'json_parse_fallback'),
    ('toml', 'password="abc123"\ninvalid', 'toml_parse_fallback'),
    ('yaml', 'password: *secret', 'yaml_unsupported_alias_or_tag'),
    ('yaml', 'password: !vault abc123', 'yaml_unsupported_alias_or_tag'),
    ('yaml', 'password: [abc123]', 'yaml_unsupported_structure'),
    ('markdown', '~~~env\npassword=abc123', 'markdown_unclosed_fence'),
    ('javascript', 'const password = "unterminated', 'javascript_unterminated_string'),
])
def test_parse_degradation_is_explicit(hint, text, reason):
    report = extract_assignment_report(segment(text, hint))
    assert not report.complete
    assert reason in report.diagnostics
    assert all(not c.can_authorize for c in report.candidates)


@pytest.mark.parametrize('hint,text', [
    ('python', 'password="a" "b"'),
    ('json', '{"password":"a\\nb"}'),
    ('toml', 'password="""\nabc123\n"""'),
    ('yaml', 'password: >\n  abc\n  123\n'),
])
def test_transformed_or_union_spans_cannot_authorize(hint, text):
    c, = extract_assignments(segment(text, hint))
    assert not c.can_authorize
    assert 'non_authorizable_span' in c.reason_codes


def test_input_and_candidate_budgets_fail_closed():
    with pytest.raises(InspectionError, match='input budget'):
        extract_assignment_report(segment('x' * 2_000_001))
    with pytest.raises(InspectionError, match='candidate budget'):
        extract_assignment_report(segment('password=x\n' * 10_001, 'env'))


@pytest.mark.parametrize('hint,text', [
    ('tests/test_example.py', 'example = """\n```json\n{broken\n```\n"""\npassword="abc123"'),
    ('static/app.css', '.x { width: calc(1==2); }'),
    ('messages.proto', 'syntax = "proto3"; // compare x==y'),
    ('requirements-dev.txt', 'some-package==1.2.3\nother-package==2.3.4'),
    ('', 'some_package==1.2.3'),
    ('markdown', '说明源码\nimport 示例不是Python源码\npassword: str\n'),
    ('markdown', '说明\n```env\npassword=abc123\n```\nimport 示例不是Python源码\n'),
])
def test_explicit_formats_and_markdown_prose_do_not_inherit_python(hint, text):
    report = extract_assignment_report(segment(text, hint))
    assert report.complete and not report.diagnostics
    if hint.endswith('.py'):
        assert any(c.field_name == 'password' and c.value == 'abc123' for c in report.candidates)
        assert all(c.context_kind == 'python' for c in report.candidates)


def test_uv_lock_is_toml():
    report = extract_assignment_report(segment('version = 1\n[[package]]\nname="demo"\nversion="1.2.3"', 'uv.lock'))
    assert report.complete
    assert all(c.context_kind == 'toml' for c in report.candidates)


def test_incomplete_python_fence_still_reports_coverage_gap():
    report = extract_assignment_report(segment('```python\ndef incomplete(:\n```', 'markdown'))
    assert not report.complete
    assert 'python_parse_fallback' in report.diagnostics


def test_unhinted_json_prefix_and_prose_are_separate_fragments():
    text = '{"password":"first", "note":"password=not-a-field"} password=second prose'
    report = extract_assignment_report(segment(text))
    assert report.complete and not report.diagnostics
    assert [(c.field_name, c.value) for c in report.candidates] == [
        ('password', 'first'), ('note', 'password=not-a-field'), ('password', 'second')]
    assert all(text[c.start:c.end] == c.value for c in report.candidates)
    strict = extract_assignment_report(segment(text, 'json'))
    assert not strict.complete and 'json_parse_fallback' in strict.diagnostics


def test_scope_cache_does_not_escape_inspection():
    from miniguard.detection.budget import InspectionLimits, inspection_scope
    s = segment('password="abc123"', 'python')
    with inspection_scope(InspectionLimits()) as budget:
        first = extract_assignment_report(s)
        assert extract_assignment_report(s) is first
        assert budget.counts['candidates'] == 1
    assert not budget.assignment_reports


def test_no_hint_source_and_decoded_path_do_not_inherit_python():
    assert not SecretDetector().detect(segment('def run():\n    api_key = config.value\n'))
    s = FieldSegment('project/file.py', 'decoded', 'password=abc123')
    assert PasswordFieldDetector().detect(s)
