import assert from 'node:assert/strict';
import test from 'node:test';
import {
  IDLE_MS, LOCK_ALARM, checkAlarm, endLogin, isActive, readLogin, renewLogin, saveDraft, startLogin,
} from '../extension/lib/session.js';
import { openDraft } from '../extension/lib/draft.js';

const start = 1_700_000_000_000;
const login = (id = 'first', salt = 'salt') => startLogin(id, salt, 'test-key', () => true);

// Keep each test independent of the host Node version's navigator and clock.
function browser(t) {
  const state = { now: start, local: { vault: { salt: 'salt' } }, session: {}, alarms: new Map() };
  t.mock.method(Date, 'now', () => state.now);
  function replace(name, value) {
    const saved = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { value, configurable: true });
    t.after(() => {
      if (saved) Object.defineProperty(globalThis, name, saved);
      else delete globalThis[name];
    });
  }
  // A FIFO queue models competing popups and the worker sharing an exclusive lock.
  state.pending = Promise.resolve();
  replace('navigator', {
    locks: {
      request(name, fn) {
        assert.equal(name, 'miaokey-login');
        state.pending = state.pending.then(() => fn({ name }));
        return state.pending;
      },
    },
  });
  replace('chrome', {
    storage: {
      local: { get: async key => ({ [key]: structuredClone(state.local[key]) }) },
      session: {
        get: async key => ({ [key]: structuredClone(state.session[key]) }),
        set: async items => { Object.assign(state.session, structuredClone(items)); },
        remove: async key => { delete state.session[key]; },
      },
    },
    alarms: {
      create: async (name, { when }) => { state.alarms.set(name, when); },
      clear: async name => state.alarms.delete(name),
      onAlarm: { addListener(fn) { state.onAlarm = fn; } },
    },
    runtime: {
      id: 'extension',
      getURL: path => 'chrome-extension://extension/' + path,
      onMessage: { addListener(fn) { state.onMessage = fn; } },
    },
  });
  state.assertLocked = () => {
    assert.deepEqual(state.session, {});
    assert.equal(state.alarms.has(LOCK_ALARM), false);
  };
  return state;
}

test('the idle limit is exactly 30 minutes, excluding the deadline and invalid times', () => {
  assert.equal(IDLE_MS, 1_800_000);
  assert.equal(isActive(start, start), true);
  assert.equal(isActive(start, start + IDLE_MS - 1), true);
  assert.equal(isActive(start, start + IDLE_MS), false);
  for (const value of [undefined, null, '0', NaN, 1.5, -1, start + 1]) {
    assert.equal(isActive(value, start), false);
  }
});

test('reopening reads session memory without extending its deadline, even if the alarm is late', async t => {
  const state = browser(t);
  assert.equal(await login(), start);
  assert.equal(state.alarms.get(LOCK_ALARM), start + IDLE_MS);
  state.now += IDLE_MS - 1;
  assert.deepEqual(await readLogin('salt'), {
    id: 'first', salt: 'salt', key: 'test-key', lastActivity: start,
  });
  state.now++;
  assert.equal(await readLogin('salt'), undefined);
  state.assertLocked();
  assert.deepEqual(state.local, { vault: { salt: 'salt' } });
});

test('only confirmed popup activity resets the deadline, and an early worker alarm rearms exactly', async t => {
  const state = browser(t);
  await import('../extension/background.js');
  await login();
  const sender = { id: chrome.runtime.id, url: chrome.runtime.getURL('popup.html') };
  const touch = { type: 'touch', id: 'first', timestamp: start + 50_000 };
  state.now = touch.timestamp + 20; // Worker dispatch latency must not add idle time.
  for (const wrong of [{ ...sender, id: 'elsewhere' }, { ...sender, url: 'https://example.com/' }]) {
    assert.equal(state.onMessage(touch, wrong, assert.fail), undefined);
  }
  await state.pending;
  assert.equal(state.session.unlock.lastActivity, start);
  const send = message => new Promise(resolve => {
    assert.equal(state.onMessage(message, sender, resolve), true);
  });
  assert.equal(await send(touch), true);
  assert.equal(state.session.unlock.lastActivity, touch.timestamp);
  state.now = start + IDLE_MS;
  state.alarms.delete(LOCK_ALARM); // A one-shot alarm disappears when dispatched.
  state.onAlarm({ name: 'unrelated' });
  await state.pending;
  assert.equal(state.alarms.size, 0);
  state.onAlarm({ name: LOCK_ALARM });
  await state.pending;
  assert.equal(state.alarms.get(LOCK_ALARM), touch.timestamp + IDLE_MS);
  state.now = touch.timestamp + IDLE_MS;
  state.onAlarm({ name: LOCK_ALARM });
  await state.pending;
  state.assertLocked();
  assert.equal(await send(touch), false);
  state.assertLocked();
  await login('second');
  assert.equal(await send({ type: 'lock', id: 'second' }), true);
  state.assertLocked();
});

test('each new interaction grants a full 30 minutes from its own timestamp', async t => {
  const state = browser(t);
  await login();
  for (let i = 0; i < 3; i++) {
    state.now += IDLE_MS - 1;
    assert.equal(await renewLogin('first', state.now), true);
    await checkAlarm();
    assert.equal(state.alarms.get(LOCK_ALARM), state.now + IDLE_MS);
  }
  state.now += IDLE_MS;
  assert.equal(await renewLogin('first', state.now), false);
  state.assertLocked();
});

test('out-of-order touches cannot rewind the deadline or revive a manual lock', async t => {
  const state = browser(t);
  await login();
  state.now += 2000;
  assert.equal(await renewLogin('first', state.now), true);
  assert.equal(await renewLogin('first', state.now - 1), true);
  assert.equal(await renewLogin('first', state.now), true);
  assert.equal(state.session.unlock.lastActivity, state.now);
  state.now++;
  const [, accepted] = await Promise.all([endLogin('first'), renewLogin('first', state.now)]);
  assert.equal(accepted, false);
  await checkAlarm();
  state.assertLocked();
});

test('sleep or queued pre-expiry touches cannot revive a timed-out login before alarm delivery', async t => {
  const state = browser(t);
  for (const offset of [0, 1, 2 * IDLE_MS]) {
    const began = await login();
    state.now = began + IDLE_MS + offset;
    assert.equal(await renewLogin('first', began + IDLE_MS - 1), false);
    state.assertLocked();
  }
  await login();
  state.now += IDLE_MS + 5000;
  await checkAlarm();
  state.assertLocked();
});

test('clock rollback invalidates reads, touches and alarms, and future timestamps are refused', async t => {
  const state = browser(t);
  for (const action of [() => readLogin('salt'), () => renewLogin('first', state.now), checkAlarm]) {
    await login();
    state.now--;
    await action();
    state.assertLocked();
  }
  await login();
  assert.equal(await renewLogin('first', state.now + 1), false);
  assert.ok(!state.session.unlock || state.session.unlock.lastActivity === state.now);
});

test('cancelled popups and changed vault salts cannot start or resume stale logins', async t => {
  const state = browser(t);
  assert.equal(await startLogin('old', 'salt', 'key', () => false), undefined);
  state.assertLocked();
  await login();
  state.local.vault.salt = 'new';
  assert.equal(await readLogin('new'), undefined);
  assert.equal(await login('old', 'salt'), undefined);
  state.assertLocked();
  await login('second', 'new');
  state.now++;
  assert.equal(await readLogin('salt'), undefined);
  await endLogin('first');
  assert.equal(await renewLogin('first', state.now), false);
  assert.equal((await readLogin('new')).id, 'second');
  assert.equal(state.session.unlock.lastActivity, start);
});

test('draft writes are encrypted, ordered, and independent of the inactivity deadline', async t => {
  const state = browser(t);
  const key = Buffer.alloc(32, 5).toString('base64');
  const vault = state.local.vault;
  vault.iv = 'revision-a';
  await startLogin('active', vault.salt, key, () => true);
  state.now += 1000;
  const page = { page: 'home', query: 'last searched label', scrollTop: 100 };
  const save = (stamp, query) => saveDraft('active', vault.iv, { ...page, query }, stamp);
  await Promise.all([save(1, 'first'), save(3, page.query), save(2, 'late')]);
  const login = await readLogin(vault.salt);
  assert.deepEqual(await openDraft(login, vault.iv, login.draft), page);
  assert.equal(login.lastActivity, start);
  assert.equal(state.alarms.get(LOCK_ALARM), start + IDLE_MS);
  assert.equal(JSON.stringify(state.session).includes(page.query), false);
  assert.deepEqual(state.local, { vault: { salt: 'salt', iv: 'revision-a' } });
  state.now++;
  await renewLogin('active', state.now);
  assert.deepEqual(state.session.unlock.draft, login.draft);
  await endLogin('active');
  assert.equal(await save(4, 'after lock'), false);
  state.assertLocked();
});

test('a draft cannot cross a new login or overwrite a newer revision of the vault', async t => {
  const state = browser(t);
  const key = Buffer.alloc(32, 7).toString('base64');
  const vault = state.local.vault;
  const page = { page: 'preferences', scrollTop: 0 };
  vault.iv = 'first';
  await startLogin('active', vault.salt, key, () => true);
  assert.equal(await saveDraft('active', 'first', page, 1), true);
  vault.iv = 'next';
  assert.equal(await saveDraft('active', 'next', page, 2), true);
  assert.equal(await saveDraft('active', 'first', page, 3), false);
  assert.equal(state.session.unlock.draftIV, 'next');
  await startLogin('new', vault.salt, key, () => true);
  assert.equal(await saveDraft('active', 'next', page, 4), false);
  assert.equal(state.session.unlock.draft, undefined);
  state.now += IDLE_MS;
  assert.equal(await saveDraft('new', 'next', page, 5), false);
  state.assertLocked();
});
