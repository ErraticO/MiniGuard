// Offline native-port lifecycle tests; no real registration or external I/O.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');
const root = path.join(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'extensions/browser-sidebar/background.js'), 'utf8');

function setup({ throws = false } = {}) {
  const ports = [], alarms = [], timers = new Map();
  let alarmListener, timerId = 0;
  const runtime = {
    onMessage: { addListener() {} },
    getManifest() { return { version: '0.1.0' }; },
    connectNative(host) {
      assert.equal(host, 'com.miniguard.native_host');
      if (throws) throw new Error('offline');
      const port = {
        messages: [], closed: false,
        onMessage: { addListener(fn) { port.receive = fn; } },
        onDisconnect: { addListener(fn) { port.close = fn; } },
        postMessage(message) { port.messages.push(JSON.parse(JSON.stringify(message))); },
        disconnect() { port.closed = true; },
        remoteDisconnect() { port.closed = true; port.close(); },
      };
      ports.push(port);
      return port;
    },
  };
  const context = vm.createContext({
    URL, Date, chrome: { runtime, alarms: {
      create(name, options) { alarms.push({ name, ...options }); },
      onAlarm: { addListener(fn) { alarmListener = fn; } },
    } },
    setInterval(fn, ms) { assert.equal(ms, 5000); timers.set(++timerId, fn); return timerId; },
    clearInterval(id) { timers.delete(id); },
  });
  context.importScripts = file => vm.runInContext(fs.readFileSync(path.join(root,
    'extensions/browser-sidebar', file), 'utf8'), context);
  vm.runInContext(source, context);
  return { ports, alarms, timers, alarm(name = 'miniguard-presence-reconnect') { alarmListener({ name }); } };
}

test('fixed extension ID, alarms permission and no external/loopback access', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'extensions/browser-sidebar/manifest.json')));
  const hash = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32);
  assert.equal([...hash].map(n => String.fromCharCode(97 + parseInt(n, 16))).join(''), 'ijpflmpiocapobminhnockomklnhaeji');
  assert.equal(manifest.externally_connectable, undefined);
  assert.ok(manifest.permissions.includes('alarms'));
  assert.ok(!manifest.host_permissions.some(value => value.includes('127.0.0.1')));
  assert.ok(!/onMessageExternal|navigator|fetch\(/.test(source));
});

test('worker opens one native port and sends only version/open and five-second ping', () => {
  const app = setup();
  assert.equal(app.ports.length, 1);
  const port = app.ports[0];
  assert.deepEqual(port.messages, [{ op: 'presence_open', version: '0.1.0' }]);
  app.alarm(); app.alarm('unrelated');
  assert.equal(app.ports.length, 1);
  port.receive({ status: 'ok' });
  [...app.timers.values()][0]();
  assert.deepEqual(port.messages[1], { op: 'ping' });
});

test('disconnect clears ping and alarms reconnect with bounded exponential backoff', () => {
  const app = setup();
  for (let n = 0; n < 9; n++) {
    app.ports.at(-1).remoteDisconnect();
    assert.equal(app.timers.size, 0);
    const delay = app.alarms.at(-1).when - Date.now();
    assert.ok(delay <= Math.min(1000 * 2 ** n, 60000));
    assert.ok(delay >= Math.min(1000 * 2 ** n, 60000) - 100);
    app.alarm();
  }
  app.ports.at(-1).receive({ status: 'ok' });
  app.ports.at(-1).remoteDisconnect();
  assert.ok(app.alarms.at(-1).when - Date.now() <= 1000);
});

test('service denial disconnects and initial connect failure schedules retry', () => {
  const app = setup();
  app.ports[0].receive({ status: 'error' });
  assert.equal(app.ports[0].closed, true);
  assert.equal(app.timers.size, 0);
  assert.equal(app.alarms.length, 1);
  assert.equal(setup({ throws: true }).alarms.length, 1);
});
