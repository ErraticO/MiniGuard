// Offline panel simulation; no real page or external network is used.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('second send resolves current window and refreshes conversation without tab activation', async () => {
  const elements = new Map();
  for (const id of ['contextBadge', 'draftInput', 'sendBtn', 'previewBtn', 'statusBox', 'previewBox', 'languageSelect', 'languageLabel', 'autoLanguage', 'boundaryNote', 'languageStatus']) {
    elements.set(id, { value: '', style: {}, handlers: {},
      setAttribute() {}, addEventListener(event, fn) { this.handlers[event] = fn; } });
  }
  let conversationId = '/';
  let windowId = 1;
  let connected = true;
  const messages = [];
  const chrome = {
    runtime: {
      sendMessage(message, callback) {
        messages.push(message);
        callback(message.type === 'MINIGUARD_GET_CONTEXT'
          ? { supported: true, connected, origin: 'https://chatgpt.com', conversationId }
          : { status: 'handed_to_page', message: 'handoff' });
      },
    },
    windows: { getCurrent(callback) { callback({ id: windowId }); } },
    tabs: { onActivated: { addListener() {} }, onUpdated: { addListener() {} } },
  };
  const context = vm.createContext({ chrome, document: { documentElement: {}, getElementById: id => elements.get(id) },
    crypto: { randomUUID: () => "synthetic-session" }, navigator: { language: "zh-CN" } });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../../extensions/browser-sidebar/i18n.js"), "utf8"), context);
  vm.runInContext(fs.readFileSync(path.join(__dirname,
    '../../extensions/browser-sidebar/sidepanel.js'), 'utf8'), context);
  await context.MiniGuardI18n.ready;
  await Promise.resolve();
  elements.get('draftInput').value = 'synthetic';
  elements.get('sendBtn').handlers.click();
  conversationId = '/c/created';
  // No onActivated/onUpdated event: the next click must refresh on its own.
  elements.get('sendBtn').handlers.click();
  assert.ok(elements.get('contextBadge').textContent.includes('/c/created'));
  const sends = messages.filter(m => m.type === 'MINIGUARD_INSPECT_AND_SEND');
  assert.equal(sends.length, 2);
  assert.ok(sends.every(m => m.windowId === 1 && !('expectedConversationId' in m)));
  assert.equal(sends[0].sessionId, sends[1].sessionId);
  windowId = 2;
  elements.get('sendBtn').handlers.click();
  assert.equal(messages.at(-1).windowId, 2);
  connected = false;
  elements.get('sendBtn').handlers.click();
  assert.ok(elements.get('contextBadge').textContent.includes('页面脚本未连接'));
  assert.ok(!elements.get('contextBadge').textContent.includes('不是 ChatGPT'));
  connected = true;
  elements.get('sendBtn').handlers.click();
  assert.ok(elements.get('contextBadge').textContent.includes('受保护入口已绑定'));
  const redacted = '客户 <PERSON_1> [TOKEN_2] 日本語';
  elements.get('previewBox').textContent = redacted;
  const count = messages.length;
  for (const language of ['en', 'ja', 'zh-CN', 'auto']) {
    await context.MiniGuardI18n.setPreference(language);
    assert.equal(elements.get('draftInput').value, 'synthetic');
    assert.equal(elements.get('previewBox').textContent, redacted);
    assert.equal(messages.length, count, 'language changes must not inspect or send');
  }
});
