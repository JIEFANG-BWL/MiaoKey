import { sealDraft } from './draft.js';

// The only reusable credential is in trusted, browser-session memory.
// Every writer (including the alarm handler) shares this Web Lock. An old
// popup may renew its own login, but can never recreate a revoked one.
export const IDLE_MS = 30 * 60_000;
export const LOCK_ALARM = 'miaokey-idle';
const serialize = task => navigator.locks.request('miaokey-login', task);
const read = async () => (await chrome.storage.session.get('unlock')).unlock;

export function isActive(lastActivity, now = Date.now()) {
  return Number.isSafeInteger(lastActivity) && lastActivity >= 0 &&
    now >= lastActivity && now - lastActivity < IDLE_MS;
}

async function discard() {
  await chrome.storage.session.remove('unlock');
  await chrome.alarms.clear(LOCK_ALARM);
}

function arm(lastActivity) {
  return chrome.alarms.create(LOCK_ALARM, { when: lastActivity + IDLE_MS });
}

export function startLogin(id, salt, key, current) {
  return serialize(async () => {
    const { vault } = await chrome.storage.local.get('vault');
    if (!current() || !salt || vault?.salt !== salt) return;
    const lastActivity = Date.now();
    await arm(lastActivity);
    if (!current()) return;
    await chrome.storage.session.set({ unlock: { id, salt, key, lastActivity } });
    return lastActivity;
  });
}

export function readLogin(salt) {
  return serialize(async () => {
    const login = await read();
    if (!login) return;
    if (!login.id || !isActive(login.lastActivity)) {
      await discard();
      return;
    }
    if (!salt || login.salt !== salt) {
      // A different window may already have completed a password change.
      const { vault } = await chrome.storage.local.get('vault');
      if (!login.salt || vault?.salt !== login.salt) await discard();
      return;
    }
    return login;
  });
}

export function endLogin(id) {
  return serialize(async () => {
    const login = await read();
    if (login && login.id === id) await discard();
  });
}

// Drafts and the session key share one record, so locking cannot leave a
// partially cleared draft behind. Saving UI state never renews the session.
export function saveDraft(id, vaultIV, state, capturedAt) {
  return serialize(async () => {
    const login = await read();
    if (!login || login.id !== id || !Number.isFinite(capturedAt)) return false;
    if (!isActive(login.lastActivity)) {
      await discard();
      return false;
    }
    if (login.draftTime > capturedAt) return true;
    if (login.draftIV !== vaultIV) {
      const { vault } = await chrome.storage.local.get('vault');
      if (!vaultIV || vault?.iv !== vaultIV || vault.salt !== login.salt) return false;
    }
    const draft = await sealDraft(login, vaultIV, state);
    if (!isActive(login.lastActivity)) {
      await discard();
      return false;
    }
    await chrome.storage.session.set({
      unlock: { ...login, draft, draftIV: vaultIV, draftTime: capturedAt },
    });
    return true;
  });
}

export function renewLogin(id, timestamp) {
  return serialize(async () => {
    const login = await read();
    if (!login || login.id !== id) return false;
    // Check the worker's clock first. A queued event must not resurrect an
    // expired login after the device wakes up, even when the alarm is late.
    const now = Date.now();
    if (!isActive(login.lastActivity, now)) {
      await discard();
      return false;
    }
    if (!Number.isSafeInteger(timestamp) || timestamp > now) return false;
    // Messages from two windows may be delivered out of order.
    if (timestamp <= login.lastActivity) return true;
    await chrome.storage.session.set({ unlock: { ...login, lastActivity: timestamp } });
    return true;
  });
}

// An alarm may be delayed during sleep or may reflect an older deadline.
// Always re-check on opening the popup as well as when the alarm fires.
export function checkAlarm() {
  return serialize(async () => {
    const login = await read();
    if (!login) return;
    if (isActive(login.lastActivity)) await arm(login.lastActivity);
    else await discard();
  });
}
