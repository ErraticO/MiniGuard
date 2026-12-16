// Offline browser API simulation; no real page or external network is used.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function setup(authorization = 'authorized') {
  let listener;
  const calls = [];
  const tabByWindow = new Map([[1, { id: 7, url: 'https://chatgpt.com/c/test' }]]);
  const queries = [];
  const liveUrls = new Map();
  let afterInspect;
  let disconnected = false;
  const chrome = {
    runtime: {
      onMessage: { addListener(fn) { listener = fn; } },
      getManifest() { return { version: '0.1.0' }; },
      connectNative() {
        return { onDisconnect: { addListener() {} }, onMessage: { addListener() {} }, postMessage() {} };
      },
      async sendNativeMessage(host, payload) {
        calls.push({ kind: 'native', payload });
        if (!payload.op && afterInspect) afterInspect();
        return payload.op === 'consume_web_release'
          ? { status: authorization }
          : { status: 'ready_to_inject', ticket_id: 'ticket_1', redacted_text: 'safe' };
      },
    },
    alarms: { create() {}, onAlarm: { addListener() {} } },
    tabs: {
      async query(scope) { queries.push(scope); return [tabByWindow.get(scope.windowId || 1)]; },
      async sendMessage(id, payload) {
        if (payload.type === 'MINIGUARD_PAGE_CONTEXT') {
          if (disconnected) throw new Error('Receiving end does not exist');
          const tab = [...tabByWindow.values()].find(t => t.id === id);
          const url = new URL(liveUrls.get(id) || tab.url);
          return { origin: url.origin, conversationId: url.pathname };
        }
        calls.push({ kind: 'inject', payload });
        return { sendTriggered: true, delivered: false };
      },
    },
  };
  const source = fs.readFileSync(path.join(__dirname, '../../extensions/browser-sidebar/background.js'), 'utf8');
  const context = vm.createContext({ chrome, URL, setInterval() {}, clearInterval() {} });
  context.importScripts = file => vm.runInContext(fs.readFileSync(path.join(__dirname,
    '../../extensions/browser-sidebar', file), 'utf8'), context);
  vm.runInContext(source, context);
  return {
    calls, queries,
    disconnect(value = true) { disconnected = value; },
    context(windowId = 1) {
      return new Promise(resolve => listener({ type: 'MINIGUARD_GET_CONTEXT', windowId }, {}, resolve));
    },
    navigate(windowId, id, url) { tabByWindow.set(windowId, { id, url }); },
    spaNavigate(id, url) { liveUrls.set(id, url); },
    duringInspection(fn) { afterInspect = fn; },
    send(previewOnly = false, windowId = 1, uiLanguage = 'en') {
      return new Promise(resolve => listener({
        type: 'MINIGUARD_INSPECT_AND_SEND', text: 'synthetic', previewOnly, windowId, uiLanguage,
        sessionId: 'web_7', expectedOrigin: 'https://chatgpt.com',
        expectedConversationId: '/c/test',
      }, {}, resolve));
    },
  };
}

test('missing page script is disconnected, not an unsupported website', async () => {
  for (const origin of ['https://chatgpt.com', 'https://claude.ai']) {
    const app = setup();
    app.navigate(1, 7, origin + '/');
    app.disconnect();
    const ctx = await app.context();
    assert.equal(ctx.supported, true);
    assert.equal(ctx.connected, false);
    assert.equal(ctx.origin, origin);
    assert.equal((await app.send()).status, 'error');
    assert.equal(app.calls.length, 0);
    app.disconnect(false);
    assert.equal((await app.context()).connected, true);
    assert.equal((await app.send()).status, 'handed_to_page');
  }
});

test('unsupported origin remains blocked', async () => {
  const app = setup();
  app.navigate(1, 7, 'https://example.invalid/');
  assert.equal((await app.context()).supported, false);
  assert.equal((await app.send()).status, 'blocked');
  assert.equal(app.calls.length, 0);
});

test('page disconnecting during inspection prevents release and injection', async () => {
  const app = setup();
  app.duringInspection(() => app.disconnect());
  assert.equal((await app.send()).status, 'stale_context');
  assert.equal(app.calls.length, 1);
});

test('consume ticket before DOM handoff, never claim delivery on click', async () => {
  const app = setup();
  const response = await app.send();
  assert.equal(response.status, 'handed_to_page');
  assert.equal(app.calls.length, 3);
  const release = app.calls[1].payload;
  assert.equal(release.op, 'consume_web_release');
  assert.equal(release.tab_id, 7);
  assert.equal(release.session_id, 'web_7');
  assert.equal(release.conversation_id, '/c/test');
  assert.equal(release.redacted_text, 'safe');
  assert.equal(app.calls[2].kind, 'inject');
  assert.equal(app.calls[2].payload.expectedConversationId, '/c/test');
});

test('rejected ticket prevents DOM injection', async () => {
  const app = setup('blocked');
  assert.equal((await app.send()).status, 'blocked');
  assert.equal(app.calls.filter(c => c.kind === 'inject').length, 0);
});

test('preview does not consume ticket or touch page DOM', async () => {
  const app = setup();
  assert.equal((await app.send(true)).status, 'ready_to_inject');
  assert.equal(app.calls.length, 1);
});

test('each click targets the current URL after new chat becomes an existing chat', async () => {
  const app = setup();
  app.navigate(1, 7, 'https://chatgpt.com/');
  await app.send();
  // tabs.query still reports '/' until a tab activation; the live page has
  // already navigated. A second click must work without reselecting the tab.
  app.spaNavigate(7, 'https://chatgpt.com/c/created');
  await app.send();
  const checks = app.calls.filter(c => c.kind === 'native' && !c.payload.op);
  assert.equal(checks[0].payload.expected_conversation_id, '/');
  assert.equal(checks[1].payload.expected_conversation_id, '/c/created');
  assert.equal(app.calls.filter(c => c.kind === 'inject').length, 2);
});

test('switching windows before clicking targets that panels active page, not stale badge', async () => {
  const app = setup();
  app.navigate(2, 22, 'https://chatgpt.com/c/other-window');
  await app.send(false, 1);
  await app.send(false, 2);
  await app.send(false, 1);
  const checks = app.calls.filter(c => c.kind === 'native' && !c.payload.op);
  assert.deepEqual(checks.map(c => c.payload.tab_id), [7, 22, 7]);
  assert.equal(checks[1].payload.expected_conversation_id, '/c/other-window');
  assert.ok(app.queries.every(q => Number.isInteger(q.windowId)));
});

test('preview of the home page does not pin the following send to that page', async () => {
  const app = setup();
  app.navigate(1, 7, 'https://chatgpt.com/');
  await app.send(true);
  app.spaNavigate(7, 'https://chatgpt.com/c/created');
  assert.equal((await app.send()).status, 'handed_to_page');
  const injection = app.calls.find(c => c.kind === 'inject');
  assert.equal(injection.payload.expectedConversationId, '/c/created');
});

test('same-tab conversation navigation during inspection cancels injection', async () => {
  const app = setup();
  app.duringInspection(() => app.spaNavigate(7, 'https://chatgpt.com/c/other'));
  assert.equal((await app.send()).status, 'stale_context');
  assert.equal(app.calls.filter(c => c.kind === 'inject').length, 0);
  assert.equal(app.calls.filter(c => c.payload.op === 'consume_web_release').length, 0);
});

test('panel language reaches content and localized receipt never confirms delivery', async () => {
  for (const [language, fragment] of [['en', 'NOT confirmed'], ['ja', '受信は未確認'], ['zh-CN', '尚未确认站点接收']]) {
    const app = setup();
    const response = await app.send(false, 1, language);
    assert.equal(response.status, 'handed_to_page');
    assert.ok(response.message.includes(fragment));
    assert.equal(app.calls.find(call => call.kind === 'inject').payload.uiLanguage, language);
    assert.ok(app.calls.filter(call => call.kind === 'native').every(call => !('uiLanguage' in call.payload)));
  }
});

test('navigation during inspection cancels instead of sending to the newly selected page', async () => {
  const app = setup();
  app.duringInspection(() => app.navigate(1, 9, 'https://chatgpt.com/c/switched'));
  assert.equal((await app.send()).status, 'stale_context');
  assert.equal(app.calls.filter(c => c.kind === 'inject').length, 0);
});
