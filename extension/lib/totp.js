const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const hashes = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

function normalizeSecret(input) {
  if (typeof input !== 'string' || input.length > 1024) {
    throw new Error('请提供不超过 1024 个字符的 Base32 密钥。');
  }
  const compact = input.replace(/[ \t\r\n-]/g, '');
  // Check ASCII before case conversion so Unicode lookalikes cannot become valid keys.
  if (!/^[A-Za-z2-7]+={0,6}$/.test(compact)) {
    throw new Error('请检查 Base32 密钥，只能使用字母 A–Z 和数字 2–7。');
  }
  const key = compact.replace(/=+$/, '').toUpperCase();
  if (key.length < 16) throw new Error('密钥过短，请输入至少 16 个 Base32 字符。');

  // RFC 4648 §6. At most four unused bits, all zero. Padding is optional in otpauth.
  const unused = (key.length * 5) % 8;
  if ((key.length !== compact.length && compact.length % 8 !== 0) ||
      unused > 4 || (alphabet.indexOf(key.at(-1)) & ((1 << unused) - 1)) !== 0) {
    throw new Error('Base32 密钥长度或末尾填充无效，请检查是否复制完整。');
  }
  return key;
}

function decodeSecret(key) {
  const bytes = new Uint8Array(Math.floor(key.length * 5 / 8));
  let buffer = 0, bits = 0, index = 0;
  for (const char of key) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[index++] = buffer >>> bits;
      buffer &= (1 << bits) - 1;
    }
  }
  return bytes;
}

function label(value = '') {
  if (typeof value !== 'string' || value.length > 256 ||
      /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}\u200b\ufeff]/u.test(value)) {
    throw new Error('服务名和账号各限 256 个字符，不能含控制字符。');
  }
  return value.trim();
}

function decimal(value) {
  return typeof value === 'string' && /^[1-9][0-9]{0,2}$/.test(value) ? Number(value) : value;
}

export function normalizeAccount(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('账号格式无效。');
  }
  const issuer = label(input.issuer);
  const name = label(input.name);
  if (!issuer && !name) throw new Error('请输入服务名或账号。');

  return { issuer, name, ...normalizeToken(input) };
}

// A setup key can be compared locally before the user has filled in labels.
export function normalizeToken(input) {
  const secret = normalizeSecret(input?.secret);
  const { algorithm = 'SHA1', digits = 6, period = 30 } = input;
  if (typeof algorithm !== 'string' || !/^sha-?(1|256|512)$/i.test(algorithm)) {
    throw new Error('仅支持 SHA-1、SHA-256 和 SHA-512。');
  }
  const size = decimal(digits);
  const seconds = decimal(period);
  if (size !== 6 && size !== 8) throw new Error('仅支持 6 位或 8 位验证码。');
  if (!Number.isInteger(seconds) || seconds < 5 || seconds > 300) {
    throw new Error('刷新周期需为 5 至 300 之间的整数秒。');
  }
  return {
    secret, algorithm: algorithm.toUpperCase().replace('-', ''),
    digits: size, period: seconds,
  };
}

function decode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new Error('配置链接编码无效，请重新复制。');
  }
}

export function parseOtpAuth(uri) {
  if (typeof uri !== 'string' || uri.length > 4096) throw new Error('配置链接无效或过长。');
  // Match the raw path before decoding. URL normalization could silently drop part of a label.
  const match = /^otpauth:\/\/totp\/([^/?#\\]+)\?([^#]+)$/i.exec(uri.trim());
  if (!match || /[\p{Cc}\p{Cs}]/u.test(match[0])) {
    throw new Error('仅支持完整的 otpauth://totp/ 配置链接。');
  }
  const parts = decode(match[1]).split(':');
  const name = label(parts.pop());
  const prefix = label(parts[0]);
  if (!name || parts.length > 1 || (parts.length && !prefix)) {
    throw new Error('请检查配置链接中的服务名和账号。');
  }

  const params = new Map();
  for (const field of match[2].split('&')) {
    const split = field.indexOf('=');
    const key = decode(field.slice(0, split)).toLowerCase();
    if (split <= 0 || !['secret', 'issuer', 'algorithm', 'digits', 'period', 'image'].includes(key)) {
      throw new Error('配置链接含有不支持的参数。');
    }
    if (params.has(key)) throw new Error('配置链接含有重复参数。');
    const value = field.slice(split + 1);
    params.set(key, decode(key === 'issuer' ? value.replace(/\+/g, ' ') : value));
  }
  const issuer = label(params.get('issuer'));
  if (issuer.includes(':') || (params.has('issuer') && (!issuer || (prefix && prefix !== issuer)))) {
    throw new Error('配置链接中的服务名无效或不一致。');
  }
  // Optional icon URLs are deliberately ignored. No service information leaves the browser.
  return normalizeAccount({
    issuer: issuer || prefix, name, secret: params.get('secret'),
    algorithm: params.get('algorithm'), digits: params.get('digits'), period: params.get('period'),
  });
}

export async function generateCode(account, timeMs = Date.now()) {
  if (!Number.isSafeInteger(timeMs) || timeMs < 0) throw new Error('请检查设备时间。');
  const { secret, algorithm, digits, period } = normalizeAccount(account);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(timeMs / (period * 1000))), false);
  const bytes = decodeSecret(secret);
  try {
    const key = await crypto.subtle.importKey(
      'raw', bytes, { name: 'HMAC', hash: hashes[algorithm] }, false, ['sign'],
    );
    const mac = new DataView(await crypto.subtle.sign('HMAC', key, counter));
    const offset = mac.getUint8(mac.byteLength - 1) & 0x0f;
    const value = mac.getUint32(offset, false) & 0x7fffffff;
    return String(value % (10 ** digits)).padStart(digits, '0');
  } finally {
    bytes.fill(0);
  }
}

// Known answers only. Do not read the vault, clipboard, current clock or a
// remote reference service. The three eight-digit cases are RFC 6238 App. B.
export async function checkGenerator() {
  const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const examples = [
    [{ secret: seed, digits: 8 }, 59000, '94287082'],
    [{ secret: seed + 'GEZDGNBVGY3TQOJQGEZA', digits: 8, algorithm: 'SHA256' }, 59000, '46119246'],
    [{ secret: seed.repeat(3) + 'GEZDGNA', digits: 8, algorithm: 'SHA512' }, 59000, '90693936'],
    // Independent SHA-1 fixtures for the default six-digit profile, either
    // side of a refresh. Include a leading zero and grouped manual input.
    [{ secret: 'jbsw y3dp-ehpk 3pxp' }, 1_111_111_109_999, '071271'],
    [{ secret: 'JBSWY3DPEHPK3PXP' }, 1_111_111_110_000, '358462'],
  ];
  return (await Promise.all(examples.map(async ([options, time, expected]) =>
    await generateCode({ name: 'Test', ...options }, time) === expected))).every(Boolean);
}
