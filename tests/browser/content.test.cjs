// Exercise live location reads without contacting any chat service.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
function runContent(source, globals) {
  const context = vm.createContext(globals);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../../extensions/browser-sidebar/i18n.js'), 'utf8'), context);
  vm.runInContext(source, context);
}

test('page context follows SPA conversation changes without reloading the content script', () => {
  let listener;
  const location = { origin: 'https://chatgpt.com', pathname: '/' };
  runContent(fs.readFileSync(path.join(__dirname,
    '../../extensions/browser-sidebar/content.js'), 'utf8'), {
    chrome: { runtime: { onMessage: { addListener(fn) { listener = fn; } } } },
    location,
    document: { querySelector() { throw new Error('stale target must not touch DOM'); } },
  });
  const context = () => {
    let result;
    listener({ type: 'MINIGUARD_PAGE_CONTEXT' }, {}, response => { result = response; });
    return result;
  };
  assert.equal(context().conversationId, '/');
  location.pathname = '/c/created';
  assert.equal(context().conversationId, '/c/created');
  let rejected;
  listener({ type: 'MINIGUARD_INJECT_REDACTED', text: 'synthetic',
    expectedOrigin: location.origin, expectedConversationId: '/' }, {}, response => { rejected = response; });
  assert.equal(rejected.delivered, false);
});

for (const scenario of ['restored', 'new-draft', 'not-sent', 'conversation', 'delayed']) {
  test(`home draft cleanup: ${scenario}`, () => {
    let listener, mutation, navigation;
    let stopped = false;
    const events = [];
    const location = { origin: 'https://chatgpt.com', pathname: '/' };
    const composer = {
      tagName: 'TEXTAREA', value: '', isConnected: true,
      getClientRects: () => [1], closest: () => null, focus() {},
      dispatchEvent(event) { events.push(event.type); },
    };
    const button = { ...composer, disabled: false, click() {} };
    const document = {
      documentElement: {},
      querySelectorAll(sel) { return sel.startsWith('button') ? [button] : [composer]; },
    };
    runContent(fs.readFileSync(path.join(__dirname,
      '../../extensions/browser-sidebar/content.js'), 'utf8'), {
      chrome: { runtime: { onMessage: { addListener(fn) { listener = fn; } } } },
      location, document, Event: class { constructor(type) { this.type = type; } },
      getComputedStyle: () => ({ visibility: 'visible' }), setTimeout: fn => fn(),
      MutationObserver: class {
        constructor(fn) { mutation = fn; }
        observe() {}
        disconnect() { stopped = true; }
      },
      window: { addEventListener() {}, removeEventListener() {}, navigation: {
        addEventListener(_, fn) { navigation = fn; }, removeEventListener() {},
      } },
    });
    listener({ type: 'MINIGUARD_INJECT_REDACTED', text: 'safe',
      expectedOrigin: location.origin, expectedConversationId: '/' }, {}, () => {});
    assert.equal(composer.value, 'safe');
    if (scenario === 'not-sent') {
      mutation();
      assert.equal(composer.value, 'safe');
      return;
    }
    location.pathname = '/c/created';
    navigation();
    if (scenario === 'conversation') {
      mutation();
      assert.equal(composer.value, 'safe');
      return;
    }
    location.pathname = '/';
    if (scenario === 'new-draft') composer.value = 'new user draft';
    if (scenario === 'delayed') {
      composer.value = '';
      navigation();
      assert.equal(stopped, false);
      composer.value = 'safe';
    }
    mutation();
    assert.equal(composer.value, scenario === 'new-draft' ? 'new user draft' : '');
    assert.equal(stopped, true);
    if (scenario !== 'new-draft') assert.deepEqual(events, ['input', 'input']);
  });
}
