// Offline management UI tests; the DOM and API are local in-memory fakes.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const dir = path.join(__dirname, '../../src/miniguard/management/static');
const source = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const i18nSource = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');

class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.value = ''; this.attributes = {}; this.listeners = {}; this.disabled = false; this._text = ''; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent ?? String(n)).join(''); }
  setAttribute(key, value) { this.attributes[key] = value; }
  removeAttribute(key) { delete this.attributes[key]; }
  addEventListener(key, fn) { this.listeners[key] = fn; }
  showModal() { this.open = true; }
  close() { this.open = false; this.listeners.close?.(); }
  focus() {}
}
function nodes(root, tag) { return root.children.flatMap(n => n instanceof Element ? [...(n.tagName === tag ? [n] : []), ...nodes(n, tag)] : []); }
function setup() {
  const writes = [], requests = [], elements = new Map();
  const window = { navigator: { languages: ['zh-CN'] }, localStorage: { getItem() {}, setItem(...args) { writes.push(args); } }, addEventListener() {} };
  const context = vm.createContext({ window, Node: Element, setInterval() {}, setTimeout() {}, clearTimeout() {}, console });
  vm.runInContext(i18nSource, context);
  const document = { createElement: tag => new Element(tag), querySelector(selector) { if (!elements.has(selector)) elements.set(selector, new Element()); return elements.get(selector); }, querySelectorAll() { return []; } };
  context.document = document;
  context.fetch = async url => { requests.push(url); if (url === '/api/session') throw new Error('not signed in'); return { ok: true, json: async () => ({ value: 'sensitive-local-value' }) }; };
  vm.runInContext(source, context);
  requests.length = 0;
  return { context, document, writes, requests, I: window.MiniGuardI18n,
    render(items, available = true) { const parent = new Element(); context.renderProjectFindings(parent, items, 'scan', { version: 7 }, available); return parent; },
    scan(scan) { const parent = new Element(); context.renderProjectScan(parent, scan); return parent; } };
}
function finding(changes = {}) { return { id: 'finding-123', rules: ['format.email', 'user.regex.demo'], categories: ['email'], risk: 'review', count: 2, hit_count: 4, occurrences: [{ path: 'src/demo.txt', line: 8 }, { path: 'src/demo.txt', line: 12 }], ...changes }; }
function rows(parent) { return nodes(nodes(parent, 'tbody')[0], 'tr'); }
function action(parent, text) { return nodes(parent, 'button').find(n => n.textContent === text); }

test('findings display safe metadata and independent occurrence/rule counts, never previews or values', () => {
  const app = setup(), parent = app.render([finding({ preview: 'secret-preview', value: 'secret-value' })]);
  for (const text of ['finding-123', 'src/demo.txt:8', 'src/demo.txt:12', '邮箱地址', '要求复核']) assert.ok(parent.textContent.includes(text));
  const cells = nodes(rows(parent)[0], 'td');
  assert.equal(cells[5].textContent, '2');
  assert.equal(cells[6].textContent, '4');
  assert.ok(!parent.textContent.includes('secret-preview'));
  assert.ok(!parent.textContent.includes('secret-value'));
  assert.equal(app.requests.length, 0);
  assert.equal(app.writes.length, 0);
});

test('finding tables wrap ID and source columns and keep stacked locations', () => {
  const app = setup(), parent = app.render([finding()]);
  const table = nodes(parent, 'table')[0];
  assert.equal(table.className, 'wrap-findings');
  const source = nodes(rows(parent)[0], 'td')[1];
  assert.ok(source.textContent.includes('src/demo.txt:8\nsrc/demo.txt:12'));
  const scroller = nodes(source, 'div')[0];
  assert.equal(scroller.className, 'cell-scroll');
  assert.equal(scroller.textContent, 'src/demo.txt:8\nsrc/demo.txt:12');
});

test('local file, rule, category and ID search combines with state and risk filters without fetching', () => {
  const app = setup(), parent = app.render([finding(), finding({ id: 'approved-id', allowlisted: true, risk: 'block' })]);
  const search = nodes(parent, 'input')[0], [status, risk] = nodes(parent, 'select');
  for (const query of ['src/demo.txt', 'USER.REGEX.DEMO', 'email', '邮箱地址', 'finding-123']) {
    search.value = query; search.oninput();
    assert.ok(rows(parent).some(row => row.textContent.includes('finding-123')));
  }
  search.value = 'finding-123'; status.value = 'approved'; status.onchange();
  assert.equal(rows(parent)[0].textContent, '暂无记录');
  search.value = ''; status.value = 'approved'; risk.value = 'block'; risk.onchange();
  assert.equal(rows(parent).length, 1);
  assert.ok(rows(parent)[0].textContent.includes('approved-id'));
  risk.value = 'review'; risk.onchange();
  assert.equal(rows(parent)[0].textContent, '暂无记录');
  assert.equal(app.requests.length, 0);
});

test('expired details disable both actions, approved findings have no add button, weak mapping requires manual confirmation', () => {
  const app = setup(), expired = app.render([finding()], false);
  assert.ok(action(expired, '查看详情').disabled);
  assert.ok(action(expired, '加入项目白名单').disabled);
  assert.ok(expired.textContent.includes('详情不可用，请复扫'));
  const approved = app.render([finding({ allowlisted: true })], false);
  assert.equal(action(approved, '加入项目白名单'), undefined);
  assert.ok(approved.textContent.includes('已授权'));
  const manual = app.render([finding({ can_allowlist: false })]);
  assert.ok(action(manual, '加入项目白名单'));
  assert.ok(manual.textContent.includes('需人工确认'));
  assert.ok(!action(manual, '查看详情').disabled);
  const itemExpired = app.render([finding({ details_available: false })]);
  assert.ok(action(itemExpired, '查看详情').disabled);
  assert.equal(app.requests.length, 0);
});

test('source text is fetched only by explicit detail click and removed on drawer close', async () => {
  const app = setup(), parent = app.render([finding()]);
  assert.equal(app.requests.length, 0);
  const detail = action(parent, '查看详情');
  await detail.listeners.click({ currentTarget: detail });
  assert.deepEqual(app.requests, ['/api/project/details/scan/finding-123']);
  const drawer = app.document.querySelector('#drawer-body');
  assert.equal(nodes(drawer, 'textarea')[0].value, 'sensitive-local-value');
  assert.equal(nodes(drawer, 'textarea')[0].readOnly, true);
  app.document.querySelector('#drawer').close();
  assert.equal(drawer.children.length, 0);
  assert.equal(app.writes.length, 0);
});

test('approval opens without reading plaintext and retains explicit high-risk acknowledgement', async () => {
  const app = setup(), parent = app.render([finding({ categories: ['password'] })]);
  const approve = action(parent, '加入项目白名单');
  await approve.listeners.click({ currentTarget: approve });
  const drawer = app.document.querySelector('#drawer-body');
  assert.ok(drawer.textContent.includes('我明确允许此高危密钥或凭据外发'));
  const confirm = action(drawer, '确认授权');
  await confirm.listeners.click({ currentTarget: confirm });
  assert.equal(app.requests.length, 0);
  assert.equal(nodes(drawer, 'textarea').length, 0);
});

test('scan totals and coverage counts preserve full details and warn about stop reason and expiry', () => {
  const app = setup(), coverage = { scanned: ['a', 'b'], ignored: ['c'], unsupported: ['d'], limited: ['e'], errors: [{ path: 'f', reason: 'read_failed' }], links: ['g'], stop_reason: 'entry_limit', entries_seen: 9 };
  const parent = app.scan({ findings: [finding(), finding({ count: 3, hit_count: 6 })], status: 'partial', coverage, details_available: false });
  assert.ok(parent.textContent.includes('唯一值数：2；出现数：5；规则命中数：10'));
  for (const label of ['已扫描: 2', '已忽略: 1', '不支持: 1', '受限: 1', '错误: 1', '链接: 1']) assert.ok(parent.textContent.includes(label), label);
  assert.ok(parent.textContent.includes('扫描提前停止：entry_limit'));
  assert.ok(parent.textContent.includes('详情不可用，已禁用详情与授权'));
  assert.equal(nodes(parent, 'pre')[0].textContent, JSON.stringify(coverage, null, 2));
});

test('missing backend metadata is not synthesized from occurrences, rules or preview', () => {
  const app = setup(), item = finding({ count: undefined, hit_count: undefined, risk: undefined, categories: [], occurrences: [] });
  const parent = app.render([item]), cells = nodes(rows(parent)[0], 'td');
  for (const index of [1, 3, 4, 5, 6]) assert.equal(cells[index].textContent, '未记录');
  const scan = app.scan({ findings: [item], coverage: {}, status: 'complete' });
  assert.ok(scan.textContent.includes('出现数：未记录；规则命中数：未记录'));
  assert.ok(scan.textContent.includes('已扫描: 未记录'));
  assert.ok(!scan.textContent.includes('扫描提前停止'));
});

test('allowlist retains preview and entry ID while scan review stays explicitly unlinked', async () => {
  const app = setup();
  const responses = {
    project: { workspace: 'local-workspace', version: 7, ignore_patterns: [], entries: [{ id: 'entry-456', preview: 'de***', reason: 'test_data', created_at: '2026-01-01' }] },
    'project/scan': { findings: [finding({ allowlisted: true }), finding({ id: 'pending-789' })], coverage: {}, status: 'complete', details_available: true },
    'project/blocks': { items: [] }, config: { rules: [] }, 'project/history': { items: [] },
  };
  app.context.api = async key => responses[key];
  await app.context.projectPage();
  const content = app.document.querySelector('#content'), review = nodes(content, 'details').find(n => n.textContent.includes('不关联到具体白名单条目'));
  assert.ok(content.textContent.includes('de*** · entry-456'));
  assert.ok(review.textContent.includes('finding-123'));
  assert.ok(review.textContent.includes('src/demo.txt:8'));
  assert.ok(!review.textContent.includes('pending-789'));
  assert.ok(!review.textContent.includes('entry-456'));
  assert.ok(review.textContent.includes('不能通过预览或发现 ID 推测'));
  assert.equal(app.requests.length, 0);
});

test('evidence, contexts and reasons retain mixed item and occurrence metadata without reading source text', () => {
  const app = setup(), parent = app.render([finding({
    evidence_levels: ['strong_format', 'explicit_literal'], context_kinds: ['python'], reason_codes: ['python_string_literal'],
    occurrences: [{ path: 'demo.py', line: 1, evidence_levels: ['heuristic_suspect', 'explicit_literal'], context_kinds: ['text'], reason_codes: ['fallback_match'] }],
    preview: 'hidden-preview', value: 'hidden-value',
  })]);
  const cells = nodes(rows(parent)[0], 'td');
  assert.equal(cells[7].textContent, '强格式匹配\n显式字面量\n启发式疑似（非确认凭据）');
  assert.equal(cells[8].textContent, 'Python\n文本');
  assert.equal(cells[9].textContent, 'python_string_literal\nfallback_match');
  const search = nodes(parent, 'input')[0];
  for (const query of ['STRONG_FORMAT', 'explicit_literal', 'heuristic_suspect', '启发式疑似', 'PYTHON_STRING_LITERAL', 'fallback_match', 'python', 'text', '文本']) {
    search.value = query; search.oninput();
    assert.ok(rows(parent)[0].textContent.includes('finding-123'), query);
  }
  for (const query of ['hidden-preview', 'hidden-value']) {
    search.value = query; search.oninput();
    assert.equal(rows(parent)[0].textContent, '暂无记录');
  }
  assert.equal(app.requests.length, 0);
  assert.equal(app.writes.length, 0);
});

test('evidence filters include mixed findings but heuristic-only excludes them and combines with other filters', () => {
  const app = setup(), parent = app.render([
    finding({ id: 'suspect', categories: ['password'], risk: 'block', evidence_levels: ['heuristic_suspect'] }),
    finding({ id: 'mixed', allowlisted: true, evidence_levels: ['strong_format', 'heuristic_suspect'] }),
    finding({ id: 'literal', occurrences: [{ path: 'demo.env', evidence_levels: ['explicit_literal'] }] }),
    finding({ id: 'legacy' }),
  ]);
  const [status, risk, evidence] = nodes(parent, 'select'), search = nodes(parent, 'input')[0];
  const ids = () => rows(parent).map(row => nodes(row, 'td')[0].textContent);
  for (const [level, expected] of [
    ['heuristic_suspect', ['suspect', 'mixed']], ['heuristic_only', ['suspect']],
    ['strong_format', ['mixed']], ['explicit_literal', ['literal']], ['unknown', ['legacy']],
  ]) {
    evidence.value = level; evidence.onchange(); assert.deepEqual(ids(), expected);
  }
  evidence.value = 'heuristic_suspect'; status.value = 'approved'; risk.value = 'review'; search.value = 'mixed'; search.oninput();
  assert.deepEqual(ids(), ['mixed']);
  risk.value = 'block'; risk.onchange(); assert.equal(rows(parent)[0].textContent, '暂无记录');
  status.value = ''; search.value = ''; evidence.value = 'heuristic_only'; evidence.onchange();
  assert.deepEqual(ids(), ['suspect']);
  assert.ok(nodes(rows(parent)[0], 'td')[7].textContent.includes('非确认凭据'));
  assert.ok(action(parent, '加入项目白名单'));
  assert.equal(app.requests.length, 0);
});

test('legacy and empty evidence remain unrecorded instead of inferred from rules, category or file extension', () => {
  const app = setup();
  for (const metadata of [{}, { evidence_levels: [], context_kinds: [], reason_codes: [] }]) {
    const parent = app.render([finding({ categories: ['password'], rules: ['secret.private_key'], occurrences: [{ path: 'config.json', line: 1 }], ...metadata })]);
    const cells = nodes(rows(parent)[0], 'td');
    for (const index of [7, 8, 9]) assert.equal(cells[index].textContent, '未记录');
  }
  assert.equal(app.requests.length, 0);
});

test('evidence labels and metadata search work in English and Japanese', () => {
  for (const [locale, label, context] of [
    ['en', 'Heuristic suspicion (not a confirmed credential)', 'Environment file'],
    ['ja', 'ヒューリスティックによる疑い（確認済みの認証情報ではありません）', '環境変数ファイル'],
  ]) {
    const app = setup(); app.I.setLanguage(locale);
    const parent = app.render([finding({ evidence_levels: ['heuristic_suspect'], context_kinds: ['env'] })]);
    const cells = nodes(rows(parent)[0], 'td');
    assert.equal(cells[7].textContent, label); assert.equal(cells[8].textContent, context);
    const search = nodes(parent, 'input')[0]; search.value = label; search.oninput();
    assert.ok(rows(parent)[0].textContent.includes('finding-123'));
    search.value = context; search.oninput(); assert.ok(rows(parent)[0].textContent.includes('finding-123'));
    assert.equal(app.requests.length, 0);
  }
});

test('all management message keys have English/Japanese translations and matching interpolation', () => {
  const { I } = setup();
  for (const [, key] of source.matchAll(/m\('([^']+)'/g)) {
    for (const locale of ['en', 'ja']) {
      assert.ok(I.catalogs[locale][key], `${locale}: ${key}`);
      assert.deepEqual((I.catalogs[locale][key].match(/\{\w+\}/g) || []).sort(), (key.match(/\{\w+\}/g) || []).sort());
    }
  }
});
