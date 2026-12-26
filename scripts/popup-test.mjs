// Optional Node 22+ integration test. No browser, native windows or network.
// npm install --no-save --no-package-lock --ignore-scripts jsdom@26.1.0
// node scripts/popup-test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { JSDOM, VirtualConsole } from 'jsdom';
import { IDLE_MS } from '../extension/lib/session.js';
import { unlockVault } from '../extension/lib/vault.js';

const load = file => readFileSync(new URL('../extension/' + file, import.meta.url), 'utf8');
const html = load('popup.html');
const manifest = JSON.parse(load('manifest.json'));
const master = 'popup-test-only-master';
const other = 'unused-new-password';
const backup = 'unused-import-password';
const query = 'not-a-matching-account';
const account = {
  issuer: 'First Test Service', name: 'sample@example.org', secret: 'JBSWY3DPEHPK3PXP',
  algorithm: 'SHA256', digits: 8, period: 45,
};
const changes = {
  issuer: 'Unsaved Test Service', name: 'changed@example.org', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
  algorithm: 'SHA512', digits: 6, period: 60,
};
const sensitive = [master, other, backup, query, account.issuer, account.name, account.secret,
  changes.issuer, changes.name, changes.secret];

// A single worker and two storage areas survive successive short-lived popups.
const data = { local: {}, session: {} };
const listeners = new Set();
const alarms = new Map();
const locks = new Map();
const pending = new Set();
const errors = [];
let receive;
let now = 1_700_000_000_000;
Date.now = () => now;

function storage(area) {
  const bag = data[area];
  function update(values) {
    const changes = {};
    // Check every write, including temporary values later overwritten or removed.
    const serialized = JSON.stringify(values);
    if (sensitive.some(marker => serialized.includes(marker))) {
      errors.push(new Error('Plaintext input in chrome.storage.' + area));
    }
    for (const [key, value] of Object.entries(values)) {
      const oldValue = bag[key];
      if (value === undefined) delete bag[key];
      else bag[key] = structuredClone(value);
      changes[key] = { oldValue, newValue: value };
    }
    for (const fn of listeners) fn(structuredClone(changes), area);
  }
  return {
    async get(key) { return structuredClone(key == null ? bag : { [key]: bag[key] }); },
    async set(values) { update(values); },
    async remove(key) { update({ [key]: undefined }); },
  };
}

const sender = { id: 'a'.repeat(32) };
const getURL = path => 'chrome-extension://' + sender.id + '/' + path;
sender.url = getURL('popup.html');
globalThis.chrome = {
  storage: {
    local: storage('local'), session: storage('session'),
    onChanged: {
      addListener: fn => listeners.add(fn),
      removeListener: fn => listeners.delete(fn),
    },
  },
  alarms: {
    create: async (name, options) => { alarms.set(name, options.when); },
    clear: async name => alarms.delete(name),
    onAlarm: { addListener() {} },
  },
  runtime: {
    id: sender.id, getURL, getManifest: () => manifest,
    onMessage: { addListener(fn) { receive = fn; } },
    sendMessage(message) {
      if ([master, other, backup].some(value => JSON.stringify(message).includes(value))) {
        errors.push(new Error('Password sent in an extension message'));
      }
      const task = new Promise(resolve => {
        if (!receive(structuredClone(message), sender, resolve)) resolve(undefined);
      });
      pending.add(task);
      task.catch(error => errors.push(error)).finally(() => pending.delete(task));
      return task;
    },
  },
};
const request = (name, fn) => {
  const previous = locks.get(name) ?? Promise.resolve();
  const next = previous.then(() => fn({ name }));
  locks.set(name, next.catch(error => errors.push(error)));
  return next;
};
Object.defineProperty(globalThis, 'navigator', { value: { locks: { request } }, configurable: true });
await import('../extension/background.js');

let dom;
let generation = 0;
const find = selector => document.querySelector(selector);
function el(selector) {
  const node = find(selector);
  assert.ok(node, 'Missing ' + selector + ' on popup ' + generation);
  return node;
}
const click = selector => el(selector).click();
function fill(fields) {
  for (const [id, value] of Object.entries(fields)) {
    const input = el('#' + id);
    input.value = String(value);
    input.dispatchEvent(new window.Event('input', { bubbles: true }));
    input.dispatchEvent(new window.Event('change', { bubbles: true }));
  }
}
function expectFields(fields) {
  for (const [id, value] of Object.entries(fields)) {
    assert.equal(el('#' + id).value, String(value), 'Unexpected value for #' + id);
  }
}
function selectText(id, start, end) {
  const input = el('#' + id);
  input.focus();
  input.setSelectionRange(start, end);
  input.dispatchEvent(new window.Event('select', { bubbles: true }));
}
function expectSelection(id, start, end) {
  const input = document.activeElement;
  assert.equal(input.id, id);
  assert.deepEqual([input.selectionStart, input.selectionEnd], [start, end]);
}
async function waitFor(selector) {
  const end = performance.now() + 5000;
  while (!find(selector) || el('#app').inert) {
    assert.ifError(errors[0]);
    if (performance.now() >= end || !el('#alert').hidden) {
      assert.fail('Waiting for ' + selector + ' failed. ' + el('#alert').textContent);
    }
    await delay(5);
  }
}
async function close() {
  if (!dom) return;
  const previous = dom;
  dom = undefined;
  previous.window.dispatchEvent(new previous.window.PageTransitionEvent('pagehide'));
  previous.window.close();
  assert.equal(listeners.size, 0, 'Disposed popup still listening to storage');
  // Allow the real background listener to finish writes even after dismissal.
  await Promise.all([...pending, ...locks.values()]);
  assert.ifError(errors[0]);
}
async function reopen() {
  await close();
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', error => errors.push(error));
  dom = new JSDOM(html, { url: sender.url, pretendToBeVisual: true, virtualConsole });
  const { window } = dom;
  window.HTMLElement.prototype.scrollIntoView = () => {};
  const { document, AbortController, location, HTMLInputElement, HTMLSelectElement } = window;
  // Model the active toolbar window. jsdom has no native focus or layout engine.
  document.hasFocus = () => true;
  Object.assign(globalThis, {
    window, document, AbortController, location, HTMLInputElement, HTMLSelectElement,
    requestAnimationFrame: window.requestAnimationFrame.bind(window),
  });
  // The UI module is new each time. Its dependencies are the production modules.
  await import('../extension/popup.js?instance=' + ++generation);
  assert.ifError(errors[0]);
  assert.equal(el('#alert').hidden, true, el('#alert').textContent);
}
function expectDraft(values) {
  expectFields(values);
  assert.equal(el('#advanced').open, true);
  assert.equal(el('#secret').type, 'password');
  assert.ok(el('#params').textContent.includes(String(values.period)));
  assert.ok(data.session.unlock.draft);
}

try {
  await reopen();
  fill({ password: master, confirm: master });
  await reopen();
  expectFields({ password: '', confirm: '' });
  fill({ password: master, confirm: master });
  click('#enter');
  await waitFor('#empty');
  assert.equal(el('#empty').hidden, false);

  click('#merge');
  fill({ password: backup });
  click('.secure .toggle');
  await reopen();
  expectFields({ password: '', file: '' });
  click('#back');
  click('#empty .add');
  click('#advanced summary');
  const incomplete = { issuer: '  ' + account.issuer, secret: 'otpauth://totp/partial', period: '' };
  fill(incomplete);
  await reopen();
  expectFields(incomplete);
  assert.equal(el('#advanced').open, true);
  // A pasted provisioning URL runs the same preview code as a decoded QR image.
  const { issuer, name, secret, digits, algorithm, period } = changes;
  const params = new URLSearchParams({ issuer, secret, digits, algorithm, period });
  el('#secret').value = 'otpauth://totp/' + encodeURIComponent(name) + '?' + params;
  el('#secret').dispatchEvent(new window.InputEvent('input', {
    inputType: 'insertFromPaste', bubbles: true,
  }));
  expectFields(changes);
  await reopen();
  expectDraft(changes);
  fill(account);
  click('.secure .toggle');
  assert.equal(el('#secret').type, 'text');
  selectText('name', 1, 6);
  el('#app').scrollTop = 123;
  el('#app').dispatchEvent(new window.Event('scroll'));
  await reopen();
  expectDraft(account);
  expectSelection('name', 1, 6);
  assert.equal(el('#app').scrollTop, 123);
  // A passive restoration should not replace the saved selection with a
  // transient caret position from the focus event during rendering.
  await reopen();
  expectSelection('name', 1, 6);
  assert.deepEqual((await unlockVault(master, data.local.vault)).accounts, []);
  click('#save');
  await waitFor('.edit');
  await reopen();
  assert.equal(el('.who h2').textContent, account.issuer);
  assert.deepEqual((await unlockVault(master, data.local.vault)).accounts, [account]);
  click('#filled .add');
  expectFields({ issuer: '', name: '', secret: '', algorithm: 'SHA1', digits: 6, period: 30 });
  fill(changes);
  click('#back');
  await reopen();
  click('#filled .add');
  expectFields({ issuer: '', name: '', secret: '' });
  click('#back');

  fill({ query });
  selectText('query', 3, 3);
  await reopen();
  expectFields({ query });
  expectSelection('query', 3, 3);
  assert.equal(el('#count').textContent, '0');
  assert.equal(el('#missing').hidden, false);
  fill({ query: '' });
  click('.edit');
  click('#advanced summary');
  fill(changes);
  click('.secure .toggle');
  await reopen();
  expectDraft(changes);
  assert.equal(el('#remove').hidden, false);
  click('#remove');
  await reopen();
  el('#destroy');
  click('#cancel');
  expectDraft(changes);
  click('#back');
  await reopen();
  click('.edit');
  expectFields({ ...account, secret: '' });
  click('#back');

  click('#settings');
  await reopen();
  el('#backup');
  click('#merge');
  fill({ password: backup });
  await reopen();
  expectFields({ password: '', file: '' });
  click('#back');
  click('#change');
  fill({ old: master, password: other, confirm: other });
  for (const button of document.querySelectorAll('.secure .toggle')) button.click();
  await reopen();
  expectFields({ old: '', password: '', confirm: '' });
  click('#back');
  el('#backup');
  click('#back');

  click('.edit');
  fill(changes);
  click('#close');
  await reopen();
  expectFields({ password: '' });
  assert.deepEqual(data.session, {});
  assert.equal(alarms.size, 0);
  fill({ password: master });
  click('#enter');
  await waitFor('.edit');
  click('.edit');
  expectFields({ ...account, secret: '' });

  // Synthetic DOM events must not count as trusted user activity. The original
  // login deadline still applies when restoring an unsaved form after sleep.
  const deadline = data.session.unlock.lastActivity + IDLE_MS;
  now = deadline - 1;
  fill(changes);
  await reopen();
  expectFields(changes);
  now = deadline;
  await reopen();
  expectFields({ password: '' });
  assert.deepEqual(data.session, {});
  assert.equal(alarms.size, 0);
  assert.deepEqual((await unlockVault(master, data.local.vault)).accounts, [account]);
} finally {
  await close();
}
console.log('Popup integration passed across ' + generation + ' independent jsdom instances.');
