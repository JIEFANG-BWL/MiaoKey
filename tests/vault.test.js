import assert from 'node:assert/strict';
import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
import test from 'node:test';
import { createVault, sealVault, unlockVault } from '../extension/lib/vault.js';

const password = ' 测试 password 🔑 ';
const accounts = [{
  issuer: '示例服务', name: 'demo@example.org', secret: 'JBSWY3DPEHPK3PXP',
  algorithm: 'SHA1', digits: 6, period: 30,
}];

test('only an encrypted JSON envelope is persisted, with fresh salt and IV', async () => {
  const empty = await createVault(password);
  assert.deepEqual((await unlockVault(password, empty.envelope)).accounts, []);
  const { session, envelope } = await createVault(password, accounts);
  assert.equal(session.key.extractable, false);
  assert.deepEqual(session.key.usages.sort(), ['decrypt', 'encrypt']);
  assert.notEqual(empty.envelope.salt, envelope.salt);
  const serialized = JSON.stringify(envelope);
  for (const value of [password, accounts[0].issuer, accounts[0].name, accounts[0].secret]) {
    assert.equal(serialized.includes(value), false);
  }
  const opened = await unlockVault(password, JSON.parse(serialized));
  assert.deepEqual(opened.accounts, accounts);
  assert.deepEqual(opened.envelope, envelope);
  const resealed = await sealVault(opened.session, accounts);
  assert.equal(resealed.salt, envelope.salt);
  assert.notEqual(resealed.iv, envelope.iv);
  assert.notEqual(resealed.ciphertext, envelope.ciphertext);
  assert.deepEqual((await unlockVault(password, resealed)).accounts, accounts);
});

test('version 1 interoperates with the Node crypto API', async () => {
  const { envelope } = await createVault(password, accounts);
  const { format, version, salt, iv, ciphertext } = envelope;
  assert.equal(format, 'MiaoKey');
  assert.equal(version, 1);
  assert.equal(atob(salt).length, 16);
  assert.equal(atob(iv).length, 12);
  const derived = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 600_000, 32, 'sha256');
  const decipher = createDecipheriv('aes-256-gcm', derived, Buffer.from(iv, 'base64'));
  decipher.setAAD(Buffer.from(JSON.stringify(['MiaoKey', 1, salt])));
  const data = Buffer.from(ciphertext, 'base64');
  decipher.setAuthTag(data.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]);
  assert.deepEqual(JSON.parse(plaintext.toString('utf8')), accounts);
});

test('wrong password and damaged salt, IV, ciphertext or tag fail safely', async () => {
  const { envelope } = await createVault(password, accounts);
  const error = { message: '主密码错误或密钥库已损坏。' };
  await assert.rejects(unlockVault(password.trim(), envelope), error);
  for (const [field, offset] of [['salt', 0], ['iv', 0], ['ciphertext', 0], ['ciphertext', -1]]) {
    const bytes = Buffer.from(envelope[field], 'base64');
    bytes[offset === -1 ? bytes.length - 1 : offset] ^= 1;
    await assert.rejects(unlockVault(password, { ...envelope, [field]: bytes.toString('base64') }), error);
  }
});

test('malformed and oversized envelopes are rejected before deriving keys', async () => {
  const { envelope } = await createVault(password);
  for (const value of [
    null, 42, [], {}, 'bad JSON',
    { ...envelope, version: '1' }, { ...envelope, version: 2 },
    { ...envelope, format: 'Unknown' }, { ...envelope, iterations: 1 },
    { ...envelope, salt: '!!' }, { ...envelope, salt: 'AAAA' },
    { ...envelope, iv: null }, { ...envelope, iv: envelope.iv + '\n' },
    { ...envelope, ciphertext: 'AA==' }, { ...envelope, ciphertext: 'A'.repeat(1_400_000) },
  ]) {
    await assert.rejects(unlockVault(password, value), /格式不正确/);
  }
});

test('password limits count Unicode code points and preserve intentional spaces', async () => {
  for (const value of [null, '', ' '.repeat(10), 'a'.repeat(9), '🔑'.repeat(9),
    'a'.repeat(257), 'not-a-valid\npassword', 'invalid-\ud800-utf16']) {
    await assert.rejects(createVault(value), /主密码/);
  }
  const { envelope } = await createVault('🔑'.repeat(10));
  assert.deepEqual((await unlockVault('🔑'.repeat(10), envelope)).accounts, []);
});

test('account count, structure and encoded size are bounded', async () => {
  const { session } = await createVault(password);
  for (const invalid of [null, {}, [null], [[]], ['secret'], Array(1001).fill(accounts[0])]) {
    await assert.rejects(sealVault(session, invalid), /格式|1000/);
  }
  await assert.rejects(sealVault(session, [{ name: '测'.repeat(350_000) }]), /容量/);
  const many = Array(1000).fill(accounts[0]);
  const envelope = await sealVault(session, many);
  assert.deepEqual((await unlockVault(password, envelope)).accounts, many);
});
