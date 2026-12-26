import assert from 'node:assert/strict';
import test from 'node:test';
import { checkGenerator, generateCode, normalizeAccount, normalizeToken, parseOtpAuth } from '../extension/lib/totp.js';

test('offline generator self-check uses fixed public vectors', async () => {
  assert.equal(await checkGenerator(), true);
});

test('offline self-check reports failure if its public fixtures do not match', async t => {
  t.mock.method(crypto.subtle, 'sign', async () => new ArrayBuffer(20));
  assert.equal(await checkGenerator(), false);
});

// Public fixtures from https://www.rfc-editor.org/rfc/rfc6238#appendix-B
// Base32 encodings of the 20, 32 and 64 byte seeds from Appendix A, respectively.
const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const secrets = [seed, seed + 'GEZDGNBVGY3TQOJQGEZA====', seed.repeat(3) + 'GEZDGNA='];
const vectors = [
  [59,          '94287082', '46119246', '90693936'],
  [1111111109,  '07081804', '68084774', '25091201'],
  [1111111111,  '14050471', '67062674', '99943326'],
  [1234567890,  '89005924', '91819424', '93441116'],
  [2000000000,  '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];
for (const [i, algorithm] of ['SHA1', 'SHA256', 'SHA512'].entries()) {
  test('RFC 6238 · ' + algorithm, async () => {
    const account = { issuer: 'RFC', secret: secrets[i], algorithm, digits: 8 };
    for (const row of vectors) {
      assert.equal(await generateCode(account, row[0] * 1000), row[i + 1]);
    }
  });
}

test('six-digit codes change at the configured period and handle 64-bit counters', async () => {
  const account = { name: 'demo', secret: seed };
  assert.equal(await generateCode(account, 0), '755224');
  assert.equal(await generateCode(account, 29999), '755224');
  assert.equal(await generateCode(account, 30000), '287082');
  assert.equal(await generateCode({ ...account, period: 60 }, 59999), '755224');
  assert.equal(await generateCode({ ...account, period: 60 }, 60000), '287082');
  assert.equal(await generateCode(account, (2 ** 32 + 5) * 30000), '250721');
  for (const invalid of [-1, '0', NaN, Infinity, 2 ** 53]) {
    await assert.rejects(generateCode(account, invalid));
  }
});

const secret = 'JBSWY3DPEHPK3PXP'; // Google Authenticator's example key
const account = { issuer: 'Example', name: 'alice', secret, digits: 6, period: 30, algorithm: 'SHA1' };
const uri = 'otpauth://totp/Example:alice?secret=' + secret;

test('manual setup and a GitHub-style QR payload use the same 6-digit TOTP including a leading zero', async () => {
  const manual = { issuer: 'GitHub', name: 'demo', secret: 'jbsw y3dp-ehpk 3pxp' };
  const qr = parseOtpAuth('otpauth://totp/GitHub%3Ademo?secret=' + secret + '&issuer=GitHub');
  assert.deepEqual(normalizeAccount(manual), qr);
  assert.deepEqual(normalizeToken({ secret: manual.secret }), { secret, algorithm: 'SHA1', digits: 6, period: 30 });
  // Independently computed with Python base64.b32decode, hmac and hashlib.sha1.
  for (const item of [manual, qr]) {
    assert.equal(await generateCode(item, 1_111_111_109_999), '071271');
    assert.equal(await generateCode(item, 1_111_111_110_000), '358462');
  }
});

test('manual entry trims labels, normalizes the secret and returns just the account fields', () => {
  assert.deepEqual(normalizeAccount({
    issuer: ' Example ', name: ' alice', secret: 'jbsw-y3dp ehpk 3pxp', unused: true,
  }), account);
  assert.equal(normalizeAccount({ name: 'alice', secret }).issuer, '');
  assert.equal(normalizeAccount({ issuer: 'Example', secret }).name, '');
  for (const period of [5, 300]) assert.equal(normalizeAccount({ ...account, period }).period, period);
});

test('Base32 accepts all legal tail lengths, with or without canonical padding', () => {
  for (const tail of ['', 'MY======', 'MZXQ====', 'MZXW6===', 'MZXW6YQ=']) {
    const expected = secret + tail.replace(/=/g, '');
    for (const input of [secret + tail, expected]) {
      assert.equal(normalizeAccount({ ...account, secret: input }).secret, expected);
    }
  }
});

test('rejects invalid alphabet, padding, truncated keys, and non-zero trailing bits', () => {
  for (const bad of [
    null, [], 1, '', 'A'.repeat(8), 'A'.repeat(1025), 'ß' + secret, '0' + secret,
    secret + '=', secret + 'A', secret + 'AAA', secret + 'AAAAAA', secret + 'MY=',
    secret + 'MZ======', secret + 'MZXW7', secret + '=MZXW6YQ', secret + 'MY==============',
  ]) {
    assert.throws(() => normalizeAccount({ ...account, secret: bad }), /Base32/);
  }
});

test('rejects malformed account records and ambiguous values instead of silently defaulting', () => {
  for (const value of [null, [], 1, 'alice', {}, { secret }, { name: ' ', secret }]) {
    assert.throws(() => normalizeAccount(value));
  }
  for (const [field, values] of Object.entries({
    name: [null, 42, {}, 'a\nb', 'a\u202eb', 'a'.repeat(257)],
    issuer: [true, [], '\u0000', '\u200b'],
    algorithm: [null, ['SHA1'], '', 'SHA3', 'constructor', 'SHA--256'],
    digits: [null, [6], 7, '06', '8.0', '6e0'],
    period: [null, [30], 4, 301, 5.5, '0x1e', '30s', '30 '],
  })) {
    for (const value of values) assert.throws(() => normalizeAccount({ ...account, [field]: value }));
  }
});

test('otpauth accepts encoded labels, explicit parameters and either issuer location', () => {
  assert.deepEqual(parseOtpAuth(uri), account);
  assert.deepEqual(parseOtpAuth(uri.replace('Example:', '') + '&issuer=Example'), account);
  assert.deepEqual(parseOtpAuth(uri.replace('Example:', '')), { ...account, issuer: '' });
  assert.deepEqual(parseOtpAuth(
    'otpauth://totp/示例%20Co%3A%20a+b%40example.org?secret=' + secret +
    '&issuer=示例+Co&digits=8&algorithm=sha-512&period=60&image=https%3A%2F%2Fexample.org',
  ), {
    ...account, issuer: '示例 Co', name: 'a+b@example.org', algorithm: 'SHA512', digits: 8, period: 60,
  });
});

test('malformed or ambiguous provisioning URIs fail without echoing the secret', () => {
  const badUris = [
    null, 1, {}, uri.replace('totp', 'hotp'), uri.replace('otpauth', 'https'),
    uri.replace('totp', 'user@totp'), uri.replace('totp', 'totp:80'),
    uri.replace('alice', ''), uri.replace('alice', 'a:b'), uri.replace('alice', '\n'),
    uri.replace('alice', '../bob'), uri.replace('alice', '%EF'), uri.replace('alice', '%00'),
    uri.replace('alice', 'a'.repeat(4096)), uri.replace('secret=', 'issuer='),
    uri + '#x', uri + '&issuer=Fake', uri + '&issuer=%', uri + '&issuer=Example&issuer=Example',
    uri + '&%73ecret=' + secret, uri + '&SECRET=' + secret, uri + '&counter=0',
    uri + '&algorithm=', uri + '&digits=7', uri + '&period=0', uri + '&digits=6&digits=8',
  ];
  for (const input of badUris) {
    assert.throws(() => parseOtpAuth(input), (error) =>
      /[\p{Script=Han}]/u.test(error.message) && !error.message.includes(secret));
  }
});
