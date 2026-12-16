const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.join(__dirname, '../../extensions/browser-sidebar/i18n.js'), 'utf8');

function setup(language = 'en-US', saved = 'auto') {
  let changed;
  const writes = [];
  const context = vm.createContext({ chrome: {
    i18n: { getUILanguage: () => language },
    storage: {
      local: { async get() { return { miniguardLanguage: saved }; }, async set(value) { writes.push(value); } },
      onChanged: { addListener(fn) { changed = fn; } },
    },
  } });
  vm.runInContext(source, context);
  return { i18n: context.MiniGuardI18n, writes, change(value) {
    changed({ miniguardLanguage: { newValue: value } }, 'local');
  } };
}

test('offline catalogs have complete matching keys and interpolation slots', async () => {
  const { i18n } = setup();
  await i18n.ready;
  for (const catalog of Object.values(i18n.catalogs)) {
    assert.deepEqual(Object.keys(catalog).sort(), Object.keys(i18n.catalogs.en).sort());
    for (const key of Object.keys(catalog)) {
      assert.deepEqual(catalog[key].match(/\{\w+\}/g), i18n.catalogs.en[key].match(/\{\w+\}/g));
    }
  }
});

test('automatic browser matching, safe fallback, persistence, and storage synchronization', async () => {
  for (const [browser, expected] of [['zh-TW', 'zh-CN'], ['ja-JP', 'ja'], ['en-GB', 'en'], ['fr-FR', 'en']]) {
    const app = setup(browser);
    await app.i18n.ready;
    assert.equal(app.i18n.locale(), expected);
    await app.i18n.setPreference('ja');
    assert.equal(app.writes[0].miniguardLanguage, 'ja');
    app.change('en');
    assert.equal(app.i18n.locale(), 'en');
    app.change('../../untrusted');
    assert.equal(app.i18n.preference, 'auto');
  }
  const restored = setup('en', 'zh-CN');
  await restored.i18n.ready;
  assert.equal(restored.i18n.locale(), 'zh-CN');
});

test('localized receipts remain unconfirmed and native user-derived messages are not translated', async () => {
  const { i18n } = setup();
  await i18n.ready;
  for (const language of ['zh-CN', 'en', 'ja']) {
    const result = i18n.response({ status: 'handed_to_page', message: 'private policy text <PERSON_1>', request_id: 'req_123' }, language);
    assert.ok(result.includes('req_123'));
    assert.ok(!result.includes('private policy'));
    assert.ok(!result.includes('<PERSON_1>'));
    assert.ok(result.includes(i18n.t('handed_to_page', {}, language)));
    assert.notEqual(result, i18n.t('delivered', {}, language));
    const ui = i18n.ui('triggered', { origin: 'https://chatgpt.com', conversationId: '/c/test' }, language);
    assert.ok(ui.message.includes('https://chatgpt.com/c/test'));
    assert.equal(i18n.response(ui, language), ui.message);
  }
});
