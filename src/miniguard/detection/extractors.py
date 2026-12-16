"""Bounded assignment extraction, not a complete configuration-language parser.

Python uses the standard AST (never executes input). Other formats use a small
scalar lexer: expressions, aliases and interpolations are not literal values.
All spans refer to the original, undecoded segment text.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, replace
import io
import json
import re
import tokenize
import tomllib

from miniguard.detection.base import InspectionError
from miniguard.detection.budget import checkpoint, current_budget

from miniguard.domain.models import FieldSegment


@dataclass(frozen=True)
class AssignmentCandidate:
    field_name: str
    field_start: int
    field_end: int
    value: str
    start: int
    end: int
    value_kind: str
    context_kind: str
    evidence_level: str
    reason_codes: tuple[str, ...]
    quoted_field: bool = False
    can_authorize: bool = True


@dataclass(frozen=True)
class AssignmentReport:
    candidates: tuple[AssignmentCandidate, ...]
    diagnostics: tuple[str, ...] = ()
    complete: bool = True


_MAX_INPUT = 2_000_000
_MAX_CANDIDATES = 10_000


# Consume the complete key, including hyphens; never restart at its suffix.
_ASSIGNMENT = re.compile(
    r'''(?<![\w.\-])(?P<key>"[^"\r\n]+"|'[^'\r\n]+'|[\w\-]+)[^\S\r\n]*(?P<op>:(?!=)|=(?!=|>))[^\S\r\n]*'''
)
_STRING = re.compile(r'''(?i)(?:[rubf]{0,2})(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\\\r\n]|\\[^\r\n])*')''')
_BARE = re.compile(r'''[^\s,;，；。！？、：'"`\[\]{}]+''')
_PLACEHOLDER = re.compile(r'(?i)(?:none|null|true|false|undefined|replace_me|changeme|your_(?:api_?key|token|secret|password))\Z')
_SOURCE_TOKEN = re.compile(r'[\w$-]+|===|!==|==|!=|<=|>=|=>|\?\.|&&|\|\||\+\+|--|.')


def _context(segment: FieldSegment) -> str:
    hint = segment.content_hint.lower().replace('\\', '/')
    basename = hint.rsplit('/', 1)[-1]
    if basename == '.env' or basename.startswith('.env.'):
        return 'env'
    if basename in {'uv.lock', 'poetry.lock', 'pdm.lock'}:
        return 'toml'
    for kind, names in (
        ('python', ('python', '.py', 'py')),
        ('json', ('json', '.json')),
        ('toml', ('toml', '.toml')),
        ('yaml', ('yaml', 'yml', '.yaml', '.yml')),
        ('env', ('env', '.env', 'dotenv')),
        ('ini', ('ini', '.ini', '.cfg')),
        ('markdown', ('markdown', 'md', '.md')),
        ('javascript', ('javascript', 'js', '.js', 'typescript', 'ts', '.ts', '.tsx', '.jsx')),
    ):
        if hint in names or any(hint.endswith(name) for name in names if name.startswith('.')):
            return kind
    text = segment.text
    if hint:  # Unknown explicit formats must not inherit source-language heuristics.
        return 'text'
    # A quoted assignment alone is equally valid dotenv; don't infer Python.
    if re.search(r'(?m)^\s*(?:const|let|var|export (?:const|let)|interface|type)\s+', text):
        return 'javascript'
    if re.search(r'''(?m)^\s*[\w.]+\s*\[\s*["'][^"']+["']\s*\]\s*=|["'][ \t]+["']''', text):
        return 'python'
    if re.search(r'(?m)^\s*(?:def |class |import |from \w+ import |async def |@[\w.]+)', text):
        return 'python'
    if re.search(r'''\b\w+\s*\([^\n]*\w+\s*=|\b\w+\s*=\s*[fFrRbBuU]+["']|\b\w+\s*:\s*(?:str|Text|int|Optional|None)\b''', text):
        return 'python'
    if text.lstrip().startswith(('{', '[')):
        if re.match(r'''\s*\{\s*'[^']+'\s*:''', text):
            return 'python'
        return 'json'
    meaningful = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    if len(meaningful) > 1 and all(re.match(r'''\s*(?:export\s+)?[\w.-]+\s*=\s*(?:"[^"\n]*"|'[^'\n]*'|[\w-]+)\s*(?:#.*)?$''', line) for line in meaningful):
        return 'env'
    return 'text'


def _literal(value: str) -> bool:
    return bool(value.strip()) and not _PLACEHOLDER.fullmatch(value) and not (
        value.startswith(('$', '{{', '<', '&', '*', '!'))
        or re.fullmatch(r'%[A-Za-z_][A-Za-z0-9_]*%', value)
        or '${' in value or '{{' in value
    )


def _python(text: str) -> tuple[AssignmentCandidate, ...] | None:
    try:
        tree = ast.parse(text)
        # tokenize distinguishes literal boundaries, including string prefixes.
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (SyntaxError, ValueError, RecursionError, tokenize.TokenError, IndentationError):
        return None
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    def pos(line: int, byte_col: int) -> int:
        return offsets[line - 1] + len(lines[line - 1].encode('utf-8')[:byte_col].decode('utf-8'))

    string_spans = {
        (offsets[t.start[0] - 1] + t.start[1], offsets[t.end[0] - 1] + t.end[1])
        for t in tokens if t.type == tokenize.STRING
    }
    out = []

    def add(key: ast.AST, value: ast.AST, name: str, quoted: bool = False) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        s, e = pos(value.lineno, value.col_offset), pos(value.end_lineno, value.end_col_offset)
        joined = (s, e) not in string_spans
        raw = text[s:e]
        quote = re.search(r"['\"]", raw)
        if quote is None:
            return
        width = 3 if raw[quote.start():].startswith(raw[quote.start()] * 3) else 1
        if not joined:
            s += quote.start() + width
            e -= width
        literal = text[s:e]
        if not _literal(literal):
            return
        ks, ke = pos(key.lineno, key.col_offset), pos(key.end_lineno, key.end_col_offset)
        if isinstance(key, ast.keyword):
            ke = ks + len(name)
        elif isinstance(key, ast.Attribute):
            ks = ke - len(name)
        if quoted:
            key_raw = text[ks:ke]
            key_quote = re.search(r"['\"]", key_raw)
            if key_quote:
                key_width = 3 if key_raw[key_quote.start():].startswith(key_raw[key_quote.start()] * 3) else 1
                ks += key_quote.start() + key_width
                ke -= key_width
        can_authorize = not joined and ('\\' not in literal or 'r' in raw[:quote.start()].lower())
        reasons = ('python_string_literal',) + (('python_implicit_concatenation',) if joined else ())
        if not can_authorize:
            reasons += ('non_authorizable_span',)
        out.append(AssignmentCandidate(name, ks, ke, literal, s, e, 'string_literal',
                                       'python', 'explicit_literal', reasons, quoted, can_authorize))

    for index, node in enumerate(ast.walk(tree)):
        if index % 256 == 0:
            checkpoint()
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, (ast.Name, ast.Attribute)):
                    add(target, node.value, target.id if isinstance(target, ast.Name) else target.attr)
                elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                    add(target.slice, node.value, target.slice.value, True)
        elif isinstance(node, ast.keyword) and node.arg:
            add(node, node.value, node.arg)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    add(key, value, key.value, True)
    return tuple(out)


def _lex(text: str, context: str) -> tuple[AssignmentCandidate, ...]:
    out = []
    for match in _ASSIGNMENT.finditer(text):
        if match.start() and text[match.start() - 1] in '=!<>:':
            continue
        raw_key = match.group('key')
        quoted = raw_key[0] in '\"\''
        name = raw_key[1:-1] if quoted else raw_key
        start = match.end()
        string = _STRING.match(text, start)
        if string:
            raw = string.group()
            q = re.search(r"['\"]", raw).start()
            if 'f' in raw[:q].lower():
                continue
            s, e = start + q + 1, string.end() - 1
            kind = 'string_literal'
            finish = string.end()
        else:
            # Never salvage a string prefix from an incomplete string literal.
            if re.match(r'''(?i)[rubf]{0,2}['"]''', text[start:]):
                continue
            bare = _BARE.match(text, start)
            if not bare:
                continue
            s, e = bare.span()
            separator = re.search(r'/[\w-]+\s*=', text[s:e])
            if separator:
                e = s + separator.start()
            finish = e
            kind = 'config_literal' if context in {'env', 'ini', 'toml', 'yaml', 'json'} else 'bare_literal'
        value = text[s:e]
        if not _literal(value):
            continue
        if kind != 'string_literal':
            if any(c in value for c in '()=') or re.match(r'(?:self|cls|os|request|response|config|settings|payload|args|secrets)\.', value):
                continue
            if context == 'python' or re.fullmatch(r'(?:str|Text|int|bool|bytes|Optional)(?:\[.*)?', value):
                continue
        if re.match(r'[^\S\r\n]*(?:[\[(+*|.]|\bif\b|\band\b|\bor\b)', text[finish:]):
            continue
        ks, ke = match.span('key')
        out.append(AssignmentCandidate(name, ks + int(quoted), ke - int(quoted), value, s, e,
                                       kind, context, 'explicit_literal',
                                       ('scalar_assignment',), quoted))
    return tuple(out)


@dataclass(frozen=True)
class _Token:
    text: str
    start: int
    end: int
    string: bool = False


def _tokens(text: str, context: str) -> tuple[list[_Token], list[str]]:
    """Small source lexer. Deliberately not a JS/TOML interpreter."""
    out: list[_Token] = []
    diagnostics: list[str] = []
    i = 0
    while i < len(text):
        if len(out) % 256 == 0:
            checkpoint()
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if (context == 'toml' and ch == '#') or (context == 'javascript' and text.startswith('//', i)):
            end = text.find('\n', i)
            i = len(text) if end < 0 else end
            continue
        if context == 'javascript' and text.startswith('/*', i):
            end = text.find('*/', i + 2)
            if end < 0:
                diagnostics.append('javascript_unterminated_comment')
                break
            i = end + 2
            continue
        if context == 'javascript' and ch == '/' and (not out or out[-1].text in {'=', '(', ':', ',', 'return', '=>'}):
            # Skip a regex literal, including escaped slashes and character classes.
            j, in_class = i + 1, False
            while j < len(text) and text[j] not in '\r\n':
                if text[j] == '\\':
                    j += 2
                    continue
                if text[j] == '[':
                    in_class = True
                elif text[j] == ']':
                    in_class = False
                elif text[j] == '/' and not in_class:
                    j += 1
                    while j < len(text) and text[j].isalpha():
                        j += 1
                    break
                j += 1
            out.append(_Token(text[i:j], i, j))
            i = j
            continue
        start = i
        if ch in "\"'`":
            quote = ch * (3 if context == 'toml' and text.startswith(ch * 3, i) else 1)
            i += len(quote)
            while i < len(text):
                if text.startswith(quote, i):
                    i += len(quote)
                    break
                if text[i] == '\\' and not (context == 'toml' and ch == "'"):
                    i += 2
                else:
                    i += 1
            else:
                diagnostics.append(f'{context}_unterminated_string')
            out.append(_Token(text[start:i], start, min(i, len(text)), True))
        else:
            match = _SOURCE_TOKEN.match(text, i)
            i += len(match.group())
            out.append(_Token(text[start:i], start, i))
        if len(out) > 150_000:
            raise InspectionError('assignment token budget exceeded')
    return out, diagnostics


def _token_value(token: _Token, context: str) -> tuple[str, int, int]:
    width = 3 if token.text.startswith(('"""', "'''")) else 1
    return token.text[width:-width], token.start + width, token.end - width


def _structured(text: str, context: str) -> AssignmentReport:
    diagnostics: list[str] = []
    try:
        if context == 'json':
            json.loads(text)
        elif context == 'toml':
            tomllib.loads(text)
    except (ValueError, RecursionError):
        diagnostics.append(f'{context}_parse_fallback')
    tokens, lexer_diagnostics = _tokens(text, context)
    diagnostics.extend(lexer_diagnostics)
    out = []
    for i, key in enumerate(tokens[:-2]):
        if not (key.string or re.fullmatch(r'[\w$-]+', key.text)):
            continue
        if context == 'javascript' and i and tokens[i - 1].text == ':' and i > 1 and tokens[i - 2].text not in {'{', ','}:
            continue  # Type names must not become another assignment field.
        op = tokens[i + 1].text
        value_index = i + 2
        computed_property = (context == 'javascript' and key.string and i > 0 and tokens[i - 1].text == '['
                             and i + 3 < len(tokens) and tokens[i + 1].text == ']' and tokens[i + 2].text == '=')
        if computed_property:
            op, value_index = '=', i + 3
        if context == 'javascript' and op == ':':
            # Object property literals use ':'. A type annotation instead ends
            # at '=', allowing `const password: string = "..."`.
            j = value_index
            while j < len(tokens) and tokens[j].text not in {'=', ';', ',', '{', '}'}:
                if tokens[j].string:
                    break
                j += 1
            if j < len(tokens) and tokens[j].text == '=':
                value_index = j + 1
                op = '='
        if op not in ({':'} if context == 'json' else {'='} if context == 'toml' else {':', '='}):
            continue
        if value_index >= len(tokens):
            continue
        value = tokens[value_index]
        if not value.string:
            # Configuration numeric scalars are literals, unlike JS references.
            if context == 'javascript' or not re.fullmatch(r'[+-]?\d[\d_]*', value.text):
                continue
            after = tokens[value_index + 1] if value_index + 1 < len(tokens) else None
            if after and after.text not in {',', '}', ']'} and '\n' not in text[value.end:after.start]:
                continue
            raw, s, e = value.text, value.start, value.end
        else:
            raw, s, e = _token_value(value, context)
        if context == 'javascript':
            if value.text.startswith('`') and '${' in raw:
                continue
            after = tokens[value_index + 1] if value_index + 1 < len(tokens) else None
            if after and after.text not in {',', ';', '}', ']', ')'} and '\n' not in text[value.end:after.start]:
                continue
            # Don't interpret expressions inside computed properties or comparisons.
            before = tokens[i - 1].text if i else ''
            if before in {'==', '===', '!=', '!==', '<', '>', '<=', '>='} or (before == '[' and not computed_property):
                continue
        if not _literal(raw):
            continue
        if key.string:
            name, ks, ke = _token_value(key, context)
            if context == 'json':
                try:
                    name = json.loads(key.text)
                except ValueError:
                    continue
        else:
            name, ks, ke = key.text, key.start, key.end
        if context == 'toml' and key.string:
            try:
                name = next(iter(tomllib.loads(key.text + ' = ""')))
            except ValueError:
                diagnostics.append('toml_key_mapping_fallback')
        can_authorize = '\\' not in raw and not (context == 'toml' and value.text.startswith(('"""', "'''")))
        reasons = (f'{context}_string_literal',) + (() if can_authorize else ('non_authorizable_span',))
        out.append(AssignmentCandidate(name, ks, ke, raw, s, e, 'string_literal', context,
                                       'explicit_literal', reasons, key.string, can_authorize))
    return AssignmentReport(tuple(out), tuple(dict.fromkeys(diagnostics)), not diagnostics)


def _line_config(text: str, context: str) -> AssignmentReport:
    out = []
    diagnostics = []
    lines = text.splitlines(keepends=True)
    offset = 0
    skip_until = 0
    for index, line in enumerate(lines):
        if index % 256 == 0:
            checkpoint()
        base = offset
        offset += len(line)
        if index < skip_until or not line.strip() or line.lstrip().startswith(('#', ';', '[')):
            continue
        pattern = r'''^(?:\s*export\s+|\s*)(?P<key>[\w.-]+)\s*=\s*''' if context == 'env' else (
            r'''^\s*(?P<key>[\w.-]+)\s*[:=]\s*''' if context == 'ini' else
            r'''^\s*(?:-\s+)?(?P<key>"[^"\n]+"|'[^'\n]+'|[\w.-]+)\s*:\s*''')
        match = re.match(pattern, line)
        if not match:
            if context == 'yaml' and re.search(r'(?:^|\s)[!&*][\w]', line):
                diagnostics.append('yaml_unsupported_alias_or_tag')
            continue
        start = match.end()
        value = line[start:].rstrip('\r\n')
        if not value or value.startswith('#') or (context == 'ini' and value.startswith(';')):
            continue
        raw_key = match.group('key')
        quoted = raw_key.startswith(('"', "'"))
        name = raw_key[1:-1] if quoted else raw_key
        ks, ke = match.span('key')
        can_authorize = True
        reasons = [f'{context}_scalar_literal']
        if context == 'yaml' and value.startswith(('!', '&', '*')):
            diagnostics.append('yaml_unsupported_alias_or_tag')
            continue
        if context == 'yaml' and re.fullmatch(r'[|>](?:[+-]?[1-9]?|[1-9][+-]?)(?:\s+#.*)?\s*', value):
            indent = len(line) - len(line.lstrip())
            j = index + 1
            end = offset
            while j < len(lines):
                body = lines[j]
                if body.strip() and len(body) - len(body.lstrip()) <= indent:
                    break
                end += len(body)
                j += 1
            skip_until = j
            s, e = offset, end
            value = text[s:e]
            can_authorize = False
            reasons += ['yaml_block_scalar', 'non_authorizable_span']
        else:
            if context == 'yaml' and value.startswith(('{', '[', '|', '>', '?', ':')):
                diagnostics.append('yaml_unsupported_structure')
                continue
            string = (re.match(r"'(?:[^']|'')*'", value) if context == 'yaml' and value.startswith("'") else _STRING.match(value))
            if string and string.start() == 0:
                s = base + start + 1
                e = base + start + string.end() - 1
                tail = value[string.end():].strip()
                if tail and not tail.startswith(('#', ';') if context == 'ini' else ('#',)):
                    continue
            elif value.startswith(('"', "'")):
                diagnostics.append(f'{context}_unterminated_string')
                continue
            else:
                if context == 'yaml' and (re.search(r':\s', value) or value in {'-', '?', ':', '---', '...'}):
                    diagnostics.append('yaml_unsupported_structure')
                    continue
                comment = re.search(r'\s+[;#]' if context == 'ini' else r'\s+#', value)
                value = value[:comment.start() if comment else len(value)].rstrip()
                s, e = base + start, base + start + len(value)
            value = text[s:e]
        single_quoted_env = context == 'env' and text[base + start:base + start + 1] == "'"
        if single_quoted_env:
            literal = bool(value.strip()) and not _PLACEHOLDER.fullmatch(value)
        else:
            literal = _literal(value)
        if not literal or (context == 'ini' and re.search(r'%\([^)]+\)s', value)):
            continue
        if '\\' in value or (context == 'yaml' and "''" in value):
            can_authorize = False
            reasons.append('non_authorizable_span')
        out.append(AssignmentCandidate(name, base + ks + int(quoted), base + ke - int(quoted), value,
                                       s, e, 'config_literal', context, 'explicit_literal', tuple(reasons), quoted, can_authorize))
    diagnostics = list(dict.fromkeys(diagnostics))
    return AssignmentReport(tuple(out), tuple(diagnostics), not diagnostics)


def _markdown(segment: FieldSegment) -> AssignmentReport:
    text = segment.text
    # Closing fence must use the same character and at least the opening length.
    opening = re.compile(r'(?m)^ {0,3}(`{3,}|~{3,})([^\r\n]*)\r?\n')
    cursor = 0
    out = []
    diagnostics = []
    def prose(body: str, offset: int) -> None:
        # Markdown prose is not a language document merely because it mentions
        # `import`, annotations, or comparisons. Keep its assignment lexer local.
        out.extend(replace(c, start=c.start + offset, end=c.end + offset,
                           field_start=c.field_start + offset, field_end=c.field_end + offset)
                   for c in _lex(body, 'text'))

    while match := opening.search(text, cursor):
        closing = re.compile(r'(?m)^ {0,3}' + re.escape(match[1][0]) + '{' + str(len(match[1])) + r',}[ \t]*(?:\r?\n|$)').search(text, match.end())
        prose(text[cursor:match.start()], cursor)
        parts = [(text[match.end():closing.start() if closing else len(text)], match.end(), match[2].strip())]
        for body, offset, hint in parts:
            report = extract_assignment_report(FieldSegment(segment.field_path, segment.channel, body, content_hint=hint), _in_fence=True)
            diagnostics.extend(report.diagnostics)
            out.extend(replace(c, start=c.start + offset, end=c.end + offset,
                               field_start=c.field_start + offset, field_end=c.field_end + offset) for c in report.candidates)
        if not closing:
            diagnostics.append('markdown_unclosed_fence')
            cursor = len(text)
            break
        cursor = closing.end()
    if cursor < len(text):
        prose(text[cursor:], cursor)
    return AssignmentReport(tuple(out), tuple(dict.fromkeys(diagnostics)), not diagnostics)


def extract_assignment_report(segment: FieldSegment, *, _in_fence: bool = False) -> AssignmentReport:
    """Extract raw spans without execution or cross-request source caches.

    Budget failures raise InspectionError; parse degradation is reported and
    never silently represented as complete coverage.
    """
    budget = current_budget()
    input_limit = min(_MAX_INPUT, budget.limits.max_input_chars) if budget is not None else _MAX_INPUT
    if len(segment.text) > input_limit:
        raise InspectionError('assignment input budget exceeded')
    cache_key = (segment.text, segment.content_hint, _in_fence)
    checkpoint()
    if budget is not None and cache_key in budget.assignment_reports:
        return budget.assignment_reports[cache_key]
    context = _context(segment)
    try:
        if not _in_fence and (context == 'markdown' or (not segment.content_hint and re.search(r'(?m)^ {0,3}(?:`{3,}|~{3,})', segment.text))):
            report = _markdown(segment)
        elif context == 'python':
            parsed = _python(segment.text)
            if parsed is None:
                parsed = tuple(replace(c, can_authorize=False, reason_codes=c.reason_codes + ('python_parse_fallback', 'non_authorizable_span'))
                               for c in _lex(segment.text, context))
                report = AssignmentReport(parsed, ('python_parse_fallback',), False)
            else:
                report = AssignmentReport(parsed)
        elif context == 'json' and not segment.content_hint:
            # A leading JSON object in a log/message does not make its trailing
            # prose invalid JSON. Explicit JSON hints remain strict documents.
            start = len(segment.text) - len(segment.text.lstrip())
            try:
                _, end = json.JSONDecoder().raw_decode(segment.text, start)
            except (ValueError, RecursionError):
                report = _structured(segment.text, context)
            else:
                prefix = _structured(segment.text[:end], 'json')
                tail = extract_assignment_report(FieldSegment(segment.field_path, segment.channel,
                    segment.text[end:]), _in_fence=True) if segment.text[end:].strip() else AssignmentReport(())
                shifted = tuple(replace(c, start=c.start + end, end=c.end + end,
                    field_start=c.field_start + end, field_end=c.field_end + end) for c in tail.candidates)
                diagnostics = tuple(dict.fromkeys(prefix.diagnostics + tail.diagnostics))
                report = AssignmentReport(prefix.candidates + shifted, diagnostics, prefix.complete and tail.complete)
        elif context in {'json', 'toml', 'javascript'}:
            report = _structured(segment.text, context)
        elif context in {'env', 'ini', 'yaml'}:
            report = _line_config(segment.text, context)
        else:
            report = AssignmentReport(_lex(segment.text, context))
    except (RecursionError, MemoryError) as exc:
        raise InspectionError('assignment parser resource budget exceeded') from exc
    if len(report.candidates) > _MAX_CANDIDATES:
        raise InspectionError('assignment candidate budget exceeded')
    if report.diagnostics:
        report = replace(report, candidates=tuple(replace(c, can_authorize=False,
            reason_codes=c.reason_codes + ('non_authorizable_span',)) for c in report.candidates))
    checkpoint('candidates', len(report.candidates) if not _in_fence else 0)
    if budget is not None:
        budget.assignment_reports[cache_key] = report
    return report


def extract_assignments(segment: FieldSegment) -> tuple[AssignmentCandidate, ...]:
    """Compatibility API; consumers needing coverage must use the report API."""
    return extract_assignment_report(segment).candidates


_ROLE_WORDS = frozenset({"owner", "root", "admin", "administrator", "guest", "user",
                         "system", "anonymous", "nobody", "service", "default"})
_CREDENTIAL_NOUNS = frozenset({"token", "secret", "key", "password", "passwd", "credential"})


def is_descriptive_value(value: str, *, category: str) -> str | None:
    """Reason code when a value reads as a label rather than an identifier.

    A credential field whose value is itself a phrase naming the credential kind
    (``access_token: "ephemeral-token"``) or a role placeholder
    (``account: "owner"``) is mock text or documentation. The finding is kept and
    only its evidence is weakened, so real ambiguous values stay visible.
    """
    lowered = value.strip().lower()
    if category == "account" and lowered in _ROLE_WORDS:
        return "role_placeholder_value"
    parts = re.split(r"[-_.\s]+", lowered)
    if len(parts) >= 2 and parts[-1] in _CREDENTIAL_NOUNS and all(p.isalpha() for p in parts):
        return "descriptive_credential_value"
    return None


def field_matches(name: str, keys: str) -> bool:
    """Match explicit underscore prefixes, never an arbitrary key substring."""
    return bool(re.fullmatch(rf'(?:[A-Za-z][A-Za-z0-9]*_)*(?:{keys})', name, re.I)) or bool(
        ('账号' in keys or '密码' in keys)
        and re.fullmatch(rf'[一-鿿]+(?:{"账号" if "账号" in keys else "密码"})', name)
    )
