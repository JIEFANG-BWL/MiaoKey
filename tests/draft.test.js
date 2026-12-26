import assert from 'node:assert/strict';
import { createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import test from 'node:test';
import { openDraft, sealDraft } from '../extension/lib/draft.js';
import { createVault, sealVault } from '../extension/lib/vault.js';

const login = { id: randomUUID(), key: randomBytes(32).toString('base64') };
const vaultIV = randomBytes(12).toString('base64');
const home = { page: 'home', scrollTop: 126.5, query: ' 工作  ', focus: { id: 'query', start: 1, end: 3 } };
const edit = {
  page: 'editForm', scrollTop: 45, index: null, advanced: true,
  fields: {
    issuer: ' 示例 ', name: '', secret: 'otpauth://totp/unfinished?secret= A',
    algorithm: 'SHA256', digits: '8', period: '',
  },
  focus: { id: 'secret', start: 0, end: 4 },
};

test('every unlocked page round-trips with only its own state, including incomplete edits', async () => {
  for (const state of [
    home, { page: 'home', scrollTop: 0, query: '', highlight: 999 },
    edit, { ...edit, index: 999, focus: { id: 'algorithm', start: null, end: null } },
    { ...edit, page: 'delete', index: 0 }, { page: 'preferences', scrollTop: 0 },
    { page: 'importForm', scrollTop: 1, back: 'home' },
    { page: 'importForm', scrollTop: 2, back: 'preferences' },
    { page: 'changeForm', scrollTop: 3 },
  ]) {
    const sealed = await sealDraft(login, vaultIV, state);
    assert.deepEqual(Object.keys(sealed).sort(), ['ciphertext', 'iv', 'version']);
    const saved = JSON.parse(JSON.stringify(sealed));
    assert.deepEqual(await openDraft(login, vaultIV, saved), state);
  }
});

test('password, file and cross-page fields are removed before encryption, even when visible', async () => {
  const excluded = { password: 'visible password', confirm: 'again', old: 'previous', file: 'backup.json' };
  for (const state of [
    { page: 'changeForm', scrollTop: 0 },
    { page: 'importForm', scrollTop: 3, back: 'home' },
    { page: 'preferences', scrollTop: 0 },
    { page: 'home', scrollTop: 20, query: '示例' },
    { ...edit, focus: undefined },
  ]) {
    for (const id of Object.keys(excluded)) {
      const input = {
        ...excluded, ...edit, query: 'private', back: 'preferences', ...state,
        fields: { ...edit.fields, ...excluded },
        focus: { id, type: 'text', start: 0, end: 3 },
      };
      const sealed = await sealDraft(login, vaultIV, input);
      // Inspect the authenticated payload independently so filtering only on
      // restore cannot mask accidentally saving a password or file name.
      const decipher = createDecipheriv('aes-256-gcm', Buffer.from(login.key, 'base64'), Buffer.from(sealed.iv, 'base64'));
      decipher.setAAD(Buffer.from(JSON.stringify(['MiaoKey:draft', 1, login.id, vaultIV])));
      const data = Buffer.from(sealed.ciphertext, 'base64');
      decipher.setAuthTag(data.subarray(-16));
      const raw = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]);
      const expected = JSON.parse(JSON.stringify(state));
      assert.deepEqual(JSON.parse(raw.toString('utf8')), expected);
      assert.deepEqual(await openDraft(login, vaultIV, sealed), expected);
    }
  }
});

test('fresh IVs hide edits and a different login or vault revision invalidates a draft', async () => {
  const vault = await createVault('test-only-password');
  const active = { id: randomUUID(), key: vault.unlockKey };
  const first = await sealDraft(active, vault.envelope.iv, edit);
  const second = await sealDraft(active, vault.envelope.iv, edit);
  assert.equal(atob(first.iv).length, 12);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
  for (const value of [active.id, active.key, edit.fields.secret, edit.fields.issuer]) {
    assert.equal(JSON.stringify(first).includes(value), false);
  }
  assert.deepEqual(await openDraft(active, vault.envelope.iv, first), edit);
  const next = await sealVault(vault.session, []);
  await assert.rejects(openDraft(active, next.iv, first));
  await assert.rejects(openDraft({ ...active, id: randomUUID() }, vault.envelope.iv, first));
  await assert.rejects(openDraft({ ...active, key: login.key }, vault.envelope.iv, first));
});

test('tampered, malformed or oversized draft data is rejected', async () => {
  const sealed = await sealDraft(login, vaultIV, home);
  for (const [field, position] of [['iv', 0], ['ciphertext', 0], ['ciphertext', -1]]) {
    const bytes = Buffer.from(sealed[field], 'base64');
    bytes[position === -1 ? bytes.length - 1 : position] ^= 1;
    await assert.rejects(openDraft(login, vaultIV, { ...sealed, [field]: bytes.toString('base64') }));
  }
  for (const invalid of [
    null, {}, { ...sealed, version: 2 }, { ...sealed, iv: '!' },
    { ...sealed, ciphertext: 'A'.repeat(50_000) },
  ]) {
    await assert.rejects(openDraft(login, vaultIV, invalid));
  }
  for (const key of [null, '', login.key.slice(0, -1), randomBytes(16).toString('base64')]) {
    await assert.rejects(openDraft({ ...login, key }, vaultIV, sealed));
    await assert.rejects(sealDraft({ ...login, key }, vaultIV, home));
  }
});

test('state limits reject invalid pages, positions, indexes and field values', async () => {
  for (const invalid of [
    null, [], { ...home, page: 'auth' }, { ...home, scrollTop: -1 },
    { ...home, scrollTop: Infinity }, { ...home, query: 'x'.repeat(4097) },
    { ...home, highlight: -1 }, { ...home, highlight: 1000 }, { ...home, highlight: '0' },
    { ...edit, page: 'delete' }, { ...edit, index: -1 }, { ...edit, index: 1000 },
    { ...edit, index: 0.5 }, { ...edit, advanced: 'yes' }, { ...edit, fields: [] },
    { page: 'importForm', scrollTop: 0, back: 'auth' },
    ...[{ issuer: 'x'.repeat(257) }, { name: null }, { secret: 'x'.repeat(4097) },
      { algorithm: 'SHA3' }, { digits: 6 }, { period: '1'.repeat(33) }]
      .map(delta => ({ ...edit, fields: { ...edit.fields, ...delta } })),
  ]) {
    await assert.rejects(sealDraft(login, vaultIV, invalid));
  }
  const full = {
    ...edit,
    fields: { ...edit.fields, name: '\0'.repeat(256), issuer: '\0'.repeat(256),
      secret: '\0'.repeat(4096), period: '\0'.repeat(32) },
  };
  assert.deepEqual(await openDraft(login, vaultIV, await sealDraft(login, vaultIV, full)), full);
});
