// The caller checks the active login and stores only the sealed draft in session
// memory. A login change or any vault write invalidates the previous draft.
const VERSION = 1;
const MAX_BYTES = 32 * 1024; // Includes worst-case JSON escaping for every allowed field.
const encoder = new TextEncoder();
const pages = ['home', 'editForm', 'delete', 'preferences', 'importForm', 'changeForm'];

function check(valid) {
  if (!valid) throw new Error('无法恢复上次的弹窗状态。');
}

function record(value) {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function text(value, limit) {
  check(typeof value === 'string' && value.length <= limit);
  return value;
}

// Construct a new object instead of serializing a form or its DOM controls.
// Preserve unfinished edits exactly. Validate them as TOTP only on submission.
function selectState(input) {
  check(record(input) && pages.includes(input.page));
  check(Number.isFinite(input.scrollTop) && input.scrollTop >= 0);
  const state = { page: input.page, scrollTop: input.scrollTop };
  if (state.page === 'home') {
    state.query = text(input.query, 4096);
    if (input.highlight !== undefined) {
      check(Number.isInteger(input.highlight) && input.highlight >= 0 && input.highlight < 1000);
      state.highlight = input.highlight;
    }
  } else if (state.page === 'importForm') {
    check(['home', 'preferences'].includes(input.back));
    state.back = input.back;
  } else if (state.page === 'editForm' || state.page === 'delete') {
    const { index, fields, advanced } = input;
    check((state.page === 'editForm' && index === null) ||
      (Number.isInteger(index) && index >= 0 && index < 1000));
    check(record(fields) && typeof advanced === 'boolean');
    check(['SHA1', 'SHA256', 'SHA512'].includes(fields.algorithm));
    check(['6', '8'].includes(fields.digits));
    state.index = index;
    state.advanced = advanced;
    state.fields = {
      issuer: text(fields.issuer, 256),
      name: text(fields.name, 256),
      secret: text(fields.secret, 4096),
      algorithm: fields.algorithm,
      digits: fields.digits,
      period: text(fields.period, 32),
    };
  }

  // An input's type can change when the user toggles password visibility.
  // Trust only known control IDs on the matching page, never the input type.
  if (record(input.focus)) {
    const { id, start, end } = input.focus;
    const allowed = state.page === 'home' ? id === 'query' :
      typeof id === 'string' && Object.hasOwn(state.fields ?? {}, id);
    const position = n => n === null || (Number.isInteger(n) && n >= 0 && n <= 4096);
    if (allowed && position(start) && position(end)) state.focus = { id, start, end };
  }
  return state;
}

function encode64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function decode64(input, min, max = min) {
  const binary = atob(text(input, 4 * Math.ceil(max / 3)));
  check(binary.length >= min && binary.length <= max && btoa(binary) === input);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function params(login, vaultIV, iv) {
  check(record(login) && text(login.id, 128) && text(vaultIV, 128));
  // This purpose label is distinct from the vault's authenticated header.
  const additionalData = encoder.encode(JSON.stringify(['MiaoKey:draft', VERSION, login.id, vaultIV]));
  return { name: 'AES-GCM', iv, additionalData, tagLength: 128 };
}

async function importKey(login, usage) {
  const bytes = decode64(login.key, 32);
  try {
    return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, [usage]);
  } finally {
    bytes.fill(0);
  }
}

export async function sealDraft(login, vaultIV, state) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const algorithm = params(login, vaultIV, iv);
  const bytes = encoder.encode(JSON.stringify(selectState(state)));
  try {
    check(bytes.length <= MAX_BYTES);
    const key = await importKey(login, 'encrypt');
    const encrypted = await crypto.subtle.encrypt(algorithm, key, bytes);
    return { version: VERSION, iv: encode64(iv), ciphertext: encode64(new Uint8Array(encrypted)) };
  } finally {
    bytes.fill(0);
  }
}

export async function openDraft(login, vaultIV, sealed) {
  check(record(sealed) && sealed.version === VERSION);
  const algorithm = params(login, vaultIV, decode64(sealed.iv, 12));
  const encrypted = decode64(sealed.ciphertext, 18, MAX_BYTES + 16);
  const key = await importKey(login, 'decrypt');
  const bytes = new Uint8Array(await crypto.subtle.decrypt(algorithm, key, encrypted));
  try {
    return selectState(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)));
  } finally {
    bytes.fill(0);
  }
}
