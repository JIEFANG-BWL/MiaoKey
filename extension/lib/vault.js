// A version fixes the entire crypto suite. Imported files cannot choose a KDF
// cost, tag length or algorithm. Only the encrypted envelope goes to storage.
const FORMAT = 'MiaoKey';
const VERSION = 1;
const ITERATIONS = 600_000;
const MAX_BYTES = 1024 * 1024;
const MAX_ACCOUNTS = 1000;
const BAD_FORMAT = '密钥库格式不正确或版本不受支持。';
const encoder = new TextEncoder();

function encode64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function decode64(value, min, max = min) {
  if (typeof value !== 'string' || value.length > 4 * Math.ceil(max / 3)) {
    throw new Error(BAD_FORMAT);
  }
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new Error(BAD_FORMAT);
  }
  // Require canonical padding and reject whitespace or ignored trailing bits.
  if (binary.length < min || binary.length > max || btoa(binary) !== value) {
    throw new Error(BAD_FORMAT);
  }
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function checkAccounts(accounts) {
  if (!Array.isArray(accounts)) throw new Error(BAD_FORMAT);
  if (accounts.length > MAX_ACCOUNTS) throw new Error('最多可保存 1000 个账户。');
  for (const item of accounts) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw new Error(BAD_FORMAT);
  }
}

async function makeSession(password, salt) {
  if (typeof password !== 'string' || password.length > 256 ||
      /[\u0000-\u001f\u007f\ud800-\udfff]/u.test(password)) {
    throw new Error('主密码过长或含无效字符。');
  }
  if ([...password].length < 10 || !password.trim()) {
    throw new Error('请设置至少 10 个字符的主密码。');
  }
  const bytes = encoder.encode(password);
  try {
    const material = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
    return Object.freeze({ key, salt: encode64(salt) });
  } finally {
    bytes.fill(0);
  }
}

function gcm(session, iv) {
  const additionalData = encoder.encode(JSON.stringify([FORMAT, VERSION, session.salt]));
  return { name: 'AES-GCM', iv, additionalData, tagLength: 128 };
}

export async function createVault(password, accounts = []) {
  const session = await makeSession(password, crypto.getRandomValues(new Uint8Array(16)));
  const envelope = await sealVault(session, accounts);
  return { session, accounts, envelope };
}

export async function sealVault(session, accounts) {
  checkAccounts(accounts);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const bytes = encoder.encode(JSON.stringify(accounts));
  try {
    if (bytes.length > MAX_BYTES) throw new Error('密钥库容量不足，请减少账户数量。');
    const encrypted = await crypto.subtle.encrypt(gcm(session, iv), session.key, bytes);
    return {
      format: FORMAT,
      version: VERSION,
      salt: session.salt,
      iv: encode64(iv),
      ciphertext: encode64(new Uint8Array(encrypted)),
    };
  } finally {
    bytes.fill(0);
  }
}

export async function unlockVault(password, envelope) {
  const fields = ['format', 'version', 'salt', 'iv', 'ciphertext'];
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) ||
      Object.keys(envelope).length !== fields.length ||
      !fields.every(field => Object.hasOwn(envelope, field)) ||
      envelope.format !== FORMAT || envelope.version !== VERSION) {
    throw new Error(BAD_FORMAT);
  }
  const { format, version, salt, iv, ciphertext } = envelope;
  const saltBytes = decode64(salt, 16);
  const ivBytes = decode64(iv, 12);
  // Smallest plaintext is [] and every ciphertext includes a 16-byte GCM tag.
  const encrypted = decode64(ciphertext, 2 + 16, MAX_BYTES + 16);
  const session = await makeSession(password, saltBytes);
  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(gcm(session, ivBytes), session.key, encrypted));
  } catch {
    throw new Error('主密码错误或密钥库已损坏。');
  }
  let accounts;
  try {
    accounts = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
  } catch {
    throw new Error(BAD_FORMAT);
  } finally {
    plaintext.fill(0);
  }
  // The app normalizes individual account fields before use or import.
  checkAccounts(accounts);
  return { session, accounts, envelope: { format, version, salt, iv, ciphertext } };
}
