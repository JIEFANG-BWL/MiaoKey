import assert from 'node:assert/strict';
import { createDecipheriv, pbkdf2Sync } from 'node:crypto';
import test from 'node:test';
import { createVault, resumeVault, sealVault, unlockVault } from '../extension/lib/vault.js';

const password = ' 测试 password 🔑 ';
const accounts = [{
  issuer: '示例服务', name: 'demo@example.org', secret: 'JBSWY3DPEHPK3PXP',
  algorithm: 'SHA1', digits: 6, period: 30,
}];

test('only an encrypted JSON envelope is persisted, with fresh salt and IV', async () => {
  const empty = await createVault(password);
  assert.deepEqual((await unlockVault(password, empty.envelope)).accounts, []);
  const { session, envelope, unlockKey } = await createVault(password, accounts);
  assert.equal(session.key.extractable, false);
  assert.deepEqual(session.key.usages.sort(), ['decrypt', 'encrypt']);
  assert.notEqual(empty.envelope.salt, envelope.salt);
  const serialized = JSON.stringify(envelope);
  assert.equal('unlockKey' in session, false);
  assert.equal('unlockKey' in envelope, false);
  for (const value of [password, unlockKey, accounts[0].issuer, accounts[0].name, accounts[0].secret]) {
    assert.equal(serialized.includes(value), false);
  }
  const opened = await unlockVault(password, JSON.parse(serialized));
  assert.equal(opened.unlockKey, unlockKey);
  assert.deepEqual(opened.accounts, accounts);
  assert.deepEqual(opened.envelope, envelope);
  const resealed = await sealVault(opened.session, accounts);
  assert.equal(resealed.salt, envelope.salt);
  assert.notEqual(resealed.iv, envelope.iv);
  assert.notEqual(resealed.ciphertext, envelope.ciphertext);
  assert.deepEqual((await unlockVault(password, resealed)).accounts, accounts);
});

test('version 1 interoperates with the Node crypto API', async () => {
  const { envelope, unlockKey } = await createVault(password, accounts);
  const { format, version, salt, iv, ciphertext } = envelope;
  assert.equal(format, 'MiaoKey');
  assert.equal(version, 1);
  assert.equal(atob(salt).length, 16);
  assert.equal(atob(iv).length, 12);
  const derived = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 600_000, 32, 'sha256');
  assert.equal(unlockKey, derived.toString('base64'));
  const decipher = createDecipheriv('aes-256-gcm', derived, Buffer.from(iv, 'base64'));
  decipher.setAAD(Buffer.from(JSON.stringify(['MiaoKey', 1, salt])));
  const data = Buffer.from(ciphertext, 'base64');
  decipher.setAuthTag(data.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]);
  assert.deepEqual(JSON.parse(plaintext.toString('utf8')), accounts);
});

test('the 1.0.0 password-only format opens and remains portable after resuming and saving', async () => {
  // Generated with the 1.0.0 release and the public test data above.
  const legacy = {
    format: 'MiaoKey', version: 1,
    salt: 'qZa+CKilp8YtJSXGC8ykfQ==',
    iv: 'wbCKYfisSNoh9kL4',
    ciphertext: '/LyCWF8W4vGMOGc0O2sSivsqXHDhbyQ/Ff/bdpErkrKWx1iENS4x9VbIlCdRra+gXpsGlmm2gJiHi60Fee7RNpEXtvUVdAQRffzT1EK2aKyeNVDZwQrP52aU8eZIcKTNx9Lsz2PV3+gZrxnFwQ2MF6kARDhUT7Tt6Mh/W4jw3pvhG14JaGHnqyMmag==',
  };
  const opened = await unlockVault(password, legacy);
  assert.deepEqual(opened.accounts, accounts);
  const resumed = await resumeVault(opened.unlockKey, legacy);
  assert.deepEqual(resumed.accounts, accounts);
  assert.deepEqual(resumed.envelope, legacy);
  assert.equal(resumed.session.key.extractable, false);
  assert.equal('unlockKey' in resumed, false);
  const updated = [{ ...accounts[0], name: 'new@example.org' }];
  const saved = await sealVault(resumed.session, updated);
  assert.equal(saved.salt, legacy.salt);
  assert.notEqual(saved.iv, legacy.iv);
  assert.deepEqual((await resumeVault(opened.unlockKey, saved)).accounts, updated);
  assert.deepEqual((await unlockVault(password, JSON.parse(JSON.stringify(saved)))).accounts, updated);
});

test('resumption rejects malformed or stale keys, including after a password change', async () => {
  const { envelope, unlockKey } = await createVault(password, accounts);
  for (const key of [undefined, null, 42, [], '', '!', 'a'.repeat(100), unlockKey.slice(0, -1),
    Buffer.alloc(31).toString('base64'), Buffer.alloc(33).toString('base64')]) {
    await assert.rejects(resumeVault(key, envelope), /格式不正确/);
  }
  const rotated = await createVault(password + 'new', accounts);
  await assert.rejects(resumeVault(unlockKey, rotated.envelope), /错误或密钥库已损坏/);
  await assert.rejects(resumeVault(rotated.unlockKey, envelope), /错误或密钥库已损坏/);
  assert.deepEqual((await resumeVault(rotated.unlockKey, rotated.envelope)).accounts, accounts);
});

test('wrong password and damaged salt, IV, ciphertext or tag fail safely', async () => {
  const { envelope, unlockKey } = await createVault(password, accounts);
  const error = { message: '主密码错误或密钥库已损坏。' };
  await assert.rejects(unlockVault(password.trim(), envelope), error);
  for (const [field, offset] of [['salt', 0], ['iv', 0], ['ciphertext', 0], ['ciphertext', -1]]) {
    const bytes = Buffer.from(envelope[field], 'base64');
    bytes[offset === -1 ? bytes.length - 1 : offset] ^= 1;
    const damaged = { ...envelope, [field]: bytes.toString('base64') };
    await assert.rejects(unlockVault(password, damaged), error);
    await assert.rejects(resumeVault(unlockKey, damaged), error);
  }
});

test('malformed and oversized envelopes are rejected before deriving keys', async () => {
  const { envelope, unlockKey } = await createVault(password);
  for (const value of [
    null, 42, [], {}, 'bad JSON',
    { ...envelope, version: '1' }, { ...envelope, version: 2 },
    { ...envelope, format: 'Unknown' }, { ...envelope, iterations: 1 },
    { ...envelope, salt: '!!' }, { ...envelope, salt: 'AAAA' },
    { ...envelope, iv: null }, { ...envelope, iv: envelope.iv + '\n' },
    { ...envelope, ciphertext: 'AA==' }, { ...envelope, ciphertext: 'A'.repeat(1_400_000) },
  ]) {
    await assert.rejects(unlockVault(password, value), /格式不正确/);
    await assert.rejects(resumeVault(unlockKey, value), /格式不正确/);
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
