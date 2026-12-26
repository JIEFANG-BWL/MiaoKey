import { checkGenerator, generateCode, normalizeAccount, normalizeToken, parseOtpAuth } from './lib/totp.js';
import { createVault, unlockVault, resumeVault, sealVault } from './lib/vault.js';
import { isActive, readLogin, startLogin, endLogin, checkAlarm } from './lib/session.js';
import { openDraft } from './lib/draft.js';
import { readQr } from './lib/qr.js';

const $ = (selector, parent = document) => parent.querySelector(selector);
const main = $('main');
const app = $('#app');
const template = id => $('#' + id).content.cloneNode(true);
const PASSWORD_IDLE_MS = 120_000;
const lifetime = new AbortController();
const { signal } = lifetime;
let envelope;
let session;
let loginId;
let accounts = [];
let writing;
let view = 0;
let timer;
let notice;
let generatorTest;
let lastActivity = Date.now();
const accountFields = ['issuer', 'name', 'secret', 'algorithm', 'digits', 'period'];
let route;
let screenIV;
let lastSnapshot;
let restoring = false;

function notify(message) {
  if (signal.aborted) return;
  clearTimeout(notice);
  $('#toast').textContent = message;
  $('#toast').hidden = !message;
  if (message) notice = setTimeout(() => notify(''), 2400);
}

function alertUser(message) {
  if (signal.aborted) return;
  $('#alert').textContent = message;
  $('#alert').hidden = !message;
  if (message) $('#alert').scrollIntoView({ block: 'nearest' });
}

// One operation per view. A late result must not populate a different view
// or re-open a session after an inactivity lock or an external storage change.
async function run(task) {
  if (app.inert) return;
  const start = view;
  app.inert = true;
  alertUser('');
  try {
    await task(() => view === start);
  } catch (error) {
    if (view === start) {
      // Only display localized validation errors, never native parser details.
      alertUser(/^[\u4e00-\u9fff]/.test(error?.message) ? error.message : '操作失败，请检查输入或重新打开秒钥。');
    }
  } finally {
    if (start === view) app.inert = false;
  }
}

function submit(task) {
  $('form').onsubmit = event => {
    event.preventDefault();
    run(task);
  };
}

function wireVisibility(input) {
  const wrap = document.createElement('div');
  wrap.className = 'secure';
  input.replaceWith(wrap);
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'icon toggle';
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  svg.append(use);
  button.append(svg);
  wrap.append(input, button);
  function setVisible(visible) {
    input.type = visible ? 'text' : 'password';
    input.spellcheck = false;
    button.title = (visible ? '隐藏' : '显示') + input.labels[0].textContent;
    button.setAttribute('aria-label', button.title);
    use.setAttribute('href', visible ? '#crossed' : '#eye');
  }
  setVisible(false);
  button.onclick = () => setVisible(input.type === 'password');
}

// Build an explicit description of the active screen. Never serialize forms,
// password controls, file inputs, rendered codes or visibility toggles.
function snapshot() {
  const state = { ...route, scrollTop: Math.max(0, app.scrollTop) };
  if (route.page === 'home') state.query = $('#query').value;
  if (route.page === 'editForm') {
    state.fields = Object.fromEntries(accountFields.map(id => [id, $('#' + id).value]));
    state.advanced = $('#advanced').open;
  }
  const input = document.activeElement;
  if (input && (input.id === 'query' || accountFields.includes(input.id))) {
    state.focus = { id: input.id, start: input.selectionStart ?? null, end: input.selectionEnd ?? null };
  }
  return state;
}

function remember() {
  if (restoring || !session || !loginId || signal.aborted || screenIV !== envelope?.iv || !isActive(lastActivity)) return;
  const state = snapshot();
  const stamp = JSON.stringify(state);
  if (lastSnapshot === stamp) return;
  lastSnapshot = stamp;
  const sentFrom = view;
  const failed = () => {
    if (sentFrom !== view || signal.aborted || lastSnapshot !== stamp) return;
    lastSnapshot = undefined;
    notify('暂时无法保留此页，关闭前请先保存。');
  };
  try {
    chrome.runtime.sendMessage({
      type: 'draft', id: loginId, vaultIV: screenIV, state,
      capturedAt: performance.timeOrigin + performance.now(),
    }).then(ok => { if (!ok) failed(); }, failed);
  } catch {
    failed();
  }
}

function screen(id, title = '', back, detail = {}) {
  view++;
  route = { page: id, ...detail };
  screenIV = envelope?.iv;
  lastSnapshot = undefined;
  clearInterval(timer);
  document.onpaste = null;
  app.inert = false;
  notify('');
  alertUser('');
  for (const field of main.querySelectorAll('input')) field.value = '';
  main.replaceChildren(template(id));
  $('#tools').hidden = !session;
  $('#local').hidden = !!session;
  $('#settings').hidden = id !== 'home';
  $('#bar').hidden = !title;
  $('#bar h1').textContent = title;
  $('#back').onclick = back ?? null;
  main.querySelectorAll('input[type=password]').forEach(wireVisibility);
  app.scrollTop = 0;
  // Wait for the page's synchronous setup, including programmatic values.
  if (session) queueMicrotask(remember);
}

function sameVault(a, b) {
  if (!a || !b) return a === b;
  return ['salt', 'iv', 'ciphertext', 'format', 'version'].every(key => a[key] === b[key]);
}

function externalChange(next) {
  envelope = next;
  auth();
  alertUser('本地数据已在其他窗口更改，请重新打开密钥库。');
}

// Serialize writes from different popup windows. Compare the whole previous
// envelope under the lock, even if onChanged has not yet been delivered.
async function persist(next, current) {
  return navigator.locks.request('miaokey-write', async () => {
    const stored = (await chrome.storage.local.get('vault')).vault;
    if (!current()) return false;
    if (!sameVault(envelope, stored)) {
      externalChange(stored);
      return false;
    }
    writing = next;
    try {
      await chrome.storage.local.set({ vault: next });
      envelope = next;
    } catch {
      throw new Error('无法保存，请检查浏览器的存储空间。');
    } finally {
      writing = undefined;
    }
    if (!current()) {
      auth();
      return false;
    }
    return true;
  });
}

async function save(items, current, message, highlight) {
  const next = await sealVault(session, items);
  if (await persist(next, current) && current()) {
    accounts = items;
    home('', highlight);
    notify(message);
  }
}

function confirmedPassword() {
  const password = $('#password').value;
  if (password !== $('#confirm').value) throw new Error('两次输入的主密码不一致。');
  return password;
}

async function openVault(result, current) {
  const items = result.accounts.map(normalizeAccount);
  const id = crypto.randomUUID();
  loginId = id;
  const started = await startLogin(id, result.session.salt, result.unlockKey, current)
    .catch(() => undefined);
  if (!current()) return;
  if (started === undefined) {
    auth();
    alertUser('密钥库已保存，但未能建立解锁会话。请重新打开扩展并使用当前主密码。');
    return;
  }
  accounts = items;
  session = result.session;
  lastActivity = started;
  home();
}

function auth() {
  if (signal.aborted) return;
  loginId = undefined;
  session = undefined;
  accounts = [];
  screen('auth');
  const first = envelope === undefined;
  $('.welcome h1').textContent = first ? '创建本地密钥库' : '解锁密钥库';
  $('.welcome p').textContent = first
    ? '主密码用于加密本机上的验证密钥，遗忘后无法找回。'
    : '解锁后，连续 30 分钟无操作会自动锁定。';
  $('#again').hidden = !first;
  $('#confirm').disabled = !first;
  $('#enter').textContent = first ? '创建密钥库' : '解锁';
  $('#restore').hidden = !first;
  $('#restore').onclick = () => importBackup(auth);
  $('#help').hidden = first;
  if (!first) $('#password').placeholder = '请输入主密码';
  if (!document.hidden && document.hasFocus()) $('#password').focus();
  submit(async current => {
    if (first) {
      const result = await createVault(confirmedPassword());
      if (await persist(result.envelope, current) && current()) await openVault(result, current);
    } else {
      const result = await unlockVault($('#password').value, envelope);
      if (current()) await openVault(result, current);
    }
  });
}

async function showGeneratorCheck(status) {
  generatorTest ??= checkGenerator().catch(() => false);
  const ok = await generatorTest;
  if (!status.isConnected) return;
  status.textContent = ok ? '算法自检通过' : '算法自检失败';
  status.classList.add(ok ? 'passed' : 'failed');
  if (!ok) alertUser('本机未通过公开样例测试。请暂停使用验证码，检查扩展版本并重新打开。');
}

function home(query = '', highlight) {
  screen('home');
  $('#empty').hidden = accounts.length !== 0;
  $('#filled').hidden = !accounts.length;
  main.querySelectorAll('.add').forEach(button => { button.onclick = () => editAccount(); });
  $('#merge').onclick = () => importBackup(home);
  if (!accounts.length) return;
  void showGeneratorCheck($('.online'));

  let clocks = [];
  const update = () => {
    const now = Date.now();
    for (const clock of clocks) clock(now);
  };
  const filter = () => {
    const search = $('#query').value.trim().toLowerCase();
    const cards = document.createDocumentFragment();
    clocks = [];
    accounts.forEach((item, index) => {
      if (!(item.issuer + ' ' + item.name).toLowerCase().includes(search)) return;
      const card = template('card');
      clocks.push(wireCard(card, item, index));
      cards.append(card);
    });
    $('#count').textContent = clocks.length;
    $('#missing').hidden = clocks.length > 0;
    $('#cards').replaceChildren(cards);
    update();
  };
  // This function is also a Back-button handler, which receives a click event.
  if (typeof query === 'string') $('#query').value = query;
  $('#query').oninput = () => {
    delete route.highlight;
    filter();
  };
  filter();
  if (Number.isInteger(highlight) && !$('#query').value && accounts[highlight]) {
    // The encrypted draft is tied to this vault revision. Store only the
    // account index so a reopened popup can show a freshly calculated code.
    route.highlight = highlight;
    const card = $('#cards').children[highlight];
    card.classList.add('matched');
    const hint = document.createElement('p');
    hint.className = 'instruction';
    hint.setAttribute('role', 'status');
    hint.textContent = '将下方 ' + accounts[highlight].digits + ' 位验证码填回网站的验证框';
    $('.values', card).before(hint);
    card.scrollIntoView({ block: 'nearest' });
  }
  timer = setInterval(update, 250);
}

function wireCard(card, item, index) {
  const label = item.issuer || item.name;
  const subtitle = item.issuer ? item.name : '';
  const heading = $('h2', card);
  heading.title = heading.textContent = label;
  const detail = $('.who div', card);
  detail.title = detail.textContent = subtitle;
  const avatar = $('.avatar', card);
  avatar.textContent = Array.from(label)[0].toUpperCase();
  const tone = Array.from(label).reduce((sum, c) => sum + c.codePointAt(0), 0) % 5;
  avatar.classList.add('tone' + tone);
  const edit = $('.edit', card);
  edit.setAttribute('aria-label', '编辑 ' + label);
  edit.onclick = () => editAccount(index);

  const time = $('.time', card);
  const seconds = $('span', time);
  const arc = $('.arc', time);
  const code = $('.code', card);
  const copy = $('.copy', card);
  const copyText = $('span', copy);
  const copyIcon = $('use', copy);
  if (item.digits === 8) code.classList.add('long');
  copy.setAttribute('aria-label', '复制 ' + label + ' 的验证码');
  const duration = item.period * 1000;
  let step;
  let value;
  let feedback;
  function resetCopy() {
    clearTimeout(feedback);
    copyText.textContent = '复制';
    copyIcon.setAttribute('href', '#copy');
  }
  code.onclick = copy.onclick = async () => {
    // Do not copy a stale code if the interval changed while the UI was idle.
    const before = Date.now();
    if (!value || step !== Math.floor(before / duration)) {
      tick(before);
      notify('验证码刚刚更新，请再点一次。');
      return;
    }
    const copiedStep = step;
    try {
      await navigator.clipboard.writeText(value);
      if (!copy.isConnected) return;
      const after = Date.now();
      if (copiedStep !== Math.floor(after / duration) || copiedStep !== step) {
        tick(after);
        notify('刚复制的验证码已过期，请重新复制。');
        return;
      }
      notify(duration - after % duration <= 5000 ? '验证码即将过期，建议更新后重新复制。' : '');
      resetCopy();
      copyText.textContent = '已复制';
      copyIcon.setAttribute('href', '#tick');
      feedback = setTimeout(resetCopy, 1400);
    } catch {
      if (copy.isConnected) notify('复制失败，请手动输入验证码。');
    }
  };

  async function tick(now) {
    const remaining = duration - (now % duration);
    const left = String(Math.ceil(remaining / 1000));
    if (seconds.textContent !== left) {
      seconds.textContent = left;
      time.title = left + ' 秒后更新';
      time.classList.toggle('soon', remaining <= 5000);
      arc.setAttribute('stroke-dashoffset', 100 - 100 * remaining / duration);
    }
    const next = Math.floor(now / duration);
    if (step === next) return;
    step = next;
    resetCopy();
    value = '';
    copy.disabled = code.disabled = true;
    code.textContent = '··· ···';
    try {
      if (!await generatorTest) {
        if (code.isConnected) code.textContent = '自检失败';
        return;
      }
      if (!code.isConnected || step !== next) return;
      const digits = await generateCode(item, now);
      if (!code.isConnected || step !== next || Math.floor(Date.now() / duration) !== next) return;
      value = digits;
      const half = digits.length / 2;
      // A visual gap only. Native text selection must copy just the digits.
      const tail = document.createElement('span');
      tail.textContent = value.slice(half);
      code.replaceChildren(value.slice(0, half), tail);
      copy.disabled = code.disabled = false;
    } catch {
      if (code.isConnected) code.textContent = '生成失败';
    }
  }
  return tick;
}

function fingerprint(item) {
  return [item.secret, item.algorithm, item.digits, item.period].join('/');
}

function matchToken(token) {
  return accounts.findIndex(saved => saved.secret === token.secret &&
    saved.algorithm === token.algorithm && saved.digits === token.digits && saved.period === token.period);
}

// A restored draft can already contain a complete key. Appending a second
// complete key would often produce valid Base32 for a different account.
function guardPaste(event, field) {
  if (!field.value || field.selectionEnd - field.selectionStart === field.value.length) return;
  const pasted = event.clipboardData?.getData('text/plain');
  if (!pasted) return;
  try {
    const previous = normalizeToken({ secret: field.value });
    const next = /^otpauth:/i.test(pasted.trim()) ? parseOtpAuth(pasted) : normalizeToken({ secret: pasted });
    event.preventDefault();
    if (previous.secret === next.secret && !/^otpauth:/i.test(pasted.trim())) {
      notify('已填入相同的密钥，未重复粘贴。');
      return;
    }
    field.select();
    alertUser('密钥框已有完整内容，已为你选中。再次粘贴可替换。');
  } catch {
    // Incomplete keys can still be entered in parts. Validate before saving.
  }
}

function editAccount(index = null, draft) {
  const existing = accounts[index];
  screen('editForm', existing ? '编辑账户' : '添加账户', home, { index });
  const secret = $('#secret');
  const fields = ['issuer', 'name', 'algorithm', 'digits', 'period'];
  const readFields = () => Object.fromEntries(fields.map(key => [key, $('#' + key).value]));
  const check = $('#bindingCheck');
  const reset = $('#useDefaults');
  const summary = () => {
    const data = readFields();
    $('#params').textContent = data.algorithm.replace('SHA', 'SHA-') +
      ' · ' + data.digits + ' 位 · ' + data.period + ' 秒';
    const github = /^(?:www\.)?github(?:\.com)?$/i.test(data.issuer.trim() || data.name.trim());
    const wrongParams = github && (data.algorithm !== 'SHA1' || data.digits !== '6' || data.period !== '30');
    reset.hidden = !wrongParams;
    let message = '';
    let warn = false;
    let token;
    if (secret.value) {
      try {
        token = normalizeToken({ ...data, secret: secret.value });
      } catch {
        // Do not report partial input as a match. Submission shows validation errors.
      }
    }
    const match = token ? matchToken(token) : -1;
    $('#save').textContent = !existing && match >= 0 ? '查看已有验证码' : '保存账户';
    if (existing && token) {
      if (token.secret !== existing.secret) {
        message = '与此账户保存的密钥不同。保存会替换原密钥。';
        warn = true;
      } else if (match !== index) {
        message = '密钥一致，验证码参数与已保存的不同。';
        warn = true;
      } else {
        message = '密钥和验证码参数均与此账户一致。';
      }
    } else if (match >= 0) {
      const saved = accounts[match];
      message = '密钥和参数已匹配「' + [saved.issuer, saved.name].filter(Boolean).join(' · ') + '」。';
      if (!wrongParams) message += '无需重复添加。';
    } else if (token && accounts.some(item => item.secret === token.secret)) {
      message = '已有相同密钥，但验证码参数不同。请核对绑定页。';
      warn = true;
    } else if (token && accounts.some(item => item.issuer === data.issuer.trim() && item.name === data.name.trim())) {
      message = '同名账户的密钥不同。保存会新增一条，原账户保留。';
      warn = true;
    }
    if (wrongParams) message += '请调整参数，GitHub.com 使用 SHA-1、6 位、30 秒。';
    check.hidden = !message;
    check.classList.toggle('warning', warn || wrongParams);
    $('#bindingHint').textContent = message;
  };
  const fill = item => {
    for (const key of fields) $('#' + key).value = item[key];
  };
  const preview = uri => {
    const account = parseOtpAuth(uri);
    fill(account);
    secret.value = account.secret;
    summary();
    if (secret.type === 'text') $('.toggle', secret.parentElement).click();
    alertUser('');
    remember();
    notify('已读取配置，请核对后保存。');
  };
  $('form').oninput = () => {
    alertUser('');
    summary();
  };
  reset.onclick = () => {
    $('#algorithm').value = 'SHA1';
    $('#digits').value = '6';
    $('#period').value = '30';
    alertUser('');
    summary();
    remember();
  };
  secret.onpaste = event => guardPaste(event, secret);
  $('#addOptions').hidden = !!existing;
  $('#remove').hidden = !existing;
  if (existing) {
    fill(existing);
    $('#secretLabel').textContent = '核对或更换密钥（可选）';
    secret.placeholder = '粘贴当前设置密钥核对，留空不变';
    $('#remove').onclick = () => confirmRemoval(index, snapshot());
  } else {
    secret.required = true;
    const scan = file => run(async current => {
      const uri = await readQr(file, signal);
      if (current()) preview(uri);
    });
    $('#scan').onclick = () => $('#image').click();
    $('#image').onchange = event => {
      const file = event.target.files[0];
      event.target.value = '';
      if (file) scan(file);
    };
    document.onpaste = event => {
      const file = event.clipboardData?.files?.[0];
      if (file) {
        event.preventDefault();
        scan(file);
      }
    };
    secret.oninput = event => {
      if (event.inputType !== 'insertFromPaste') return;
      if (!/^otpauth:\/\//i.test(secret.value.trim()) || !secret.value.includes('?')) return;
      try {
        preview(secret.value);
      } catch {
        // The user may be pasting a partial link. Revalidate on submit.
      }
    };
  }
  if (draft) {
    fill(draft.fields);
    secret.value = draft.fields.secret;
    $('#advanced').open = draft.advanced;
  }
  summary();
  submit(async current => {
    if (!existing && /^otpauth:/i.test(secret.value.trim())) {
      preview(secret.value);
      return;
    }
    const data = { ...readFields(), secret: secret.value || existing?.secret };
    const match = matchToken(normalizeToken(data));
    if (!existing && match >= 0) {
      home('', match);
      return;
    }
    const item = normalizeAccount(data);
    if (match >= 0 && match !== index) {
      throw new Error('这个密钥和验证码配置已存在。');
    }
    const items = [...accounts];
    if (existing) items[index] = item;
    else items.unshift(item);
    await save(items, current, existing ? '账户已更新' : '账户已添加', index ?? 0);
  });
}

function confirmRemoval(index, draft) {
  const item = accounts[index];
  const back = () => editAccount(index, draft);
  screen('delete', '删除这个账户？', back, {
    index, fields: draft.fields, advanced: draft.advanced,
  });
  $('.account').textContent = [item.issuer, item.name].filter(Boolean).join(' · ');
  $('#cancel').onclick = back;
  $('#destroy').onclick = () => run(current =>
    save(accounts.filter((_, i) => i !== index), current, '账户已删除'));
}

function settings() {
  screen('preferences', '设置与备份', home);
  const time = $('#deviceTime');
  const format = new Intl.DateTimeFormat('zh-CN', {
    dateStyle: 'short', timeStyle: 'medium', hourCycle: 'h23',
  });
  const refresh = () => { time.textContent = format.format(Date.now()); };
  refresh();
  timer = setInterval(refresh, 1000);
  $('#version').textContent = 'v' + chrome.runtime.getManifest().version;
  $('#merge').onclick = () => importBackup(settings);
  $('#change').onclick = changePassword;
  $('#backup').onclick = () => {
    const file = new Blob([JSON.stringify(envelope)], { type: 'application/json' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(file);
    link.download = 'MiaoKey-backup-' + new Date().toISOString().slice(0, 10) + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    notify('已请求下载，请妥善保存备份。');
  };
}

function importBackup(back) {
  const merge = !!session;
  screen('importForm', merge ? '导入加密备份' : '恢复密钥库', back, {
    back: back === settings ? 'preferences' : 'home',
  });
  $('main p').textContent = merge
    ? '仅添加新账户。相同的密钥和验证码配置将跳过，当前主密码不变。'
    : '选择之前导出的秒钥备份。恢复后，使用该备份的主密码解锁。';
  submit(async current => {
    const file = $('#file').files[0];
    if (!file || file.size > 2 * 1024 * 1024) throw new Error('请选择不超过 2 MB 的秒钥备份。');
    const password = $('#password').value;
    let data;
    try {
      data = JSON.parse(await file.text());
    } catch {
      throw new Error('无法读取备份，请选择完整的 JSON 文件。');
    }
    if (!current()) return;
    const result = await unlockVault(password, data);
    if (!current()) return;
    const imported = result.accounts.map(normalizeAccount);
    if (!merge) {
      // Start a fresh encryption context and retain only validated fields.
      const restored = await createVault(password, imported);
      if (await persist(restored.envelope, current) && current()) await openVault(restored, current);
      return;
    }
    const seen = new Set(accounts.map(fingerprint));
    const added = imported.filter(item => {
      const key = fingerprint(item);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    if (!added.length) throw new Error('备份中没有可新增的账户。');
    await save([...added, ...accounts], current, '已导入 ' + added.length + ' 个账户');
  });
}

function changePassword() {
  screen('changeForm', '修改主密码', settings);
  submit(async current => {
    const password = confirmedPassword();
    if (password === $('#old').value) throw new Error('新主密码应与原密码不同。');
    await unlockVault($('#old').value, envelope);
    if (!current()) return;
    const next = await createVault(password, accounts);
    if (await persist(next.envelope, current) && current()) {
      await openVault(next, current);
      if (session) notify('主密码已更新，请重新备份。');
    }
  });
}

function lock() {
  const id = loginId;
  auth();
  if (!id) return;
  // Ask the worker to finish even after the popup is gone. Fall back to
  // local revocation if messaging is unavailable during a worker restart.
  chrome.runtime.sendMessage({ type: 'lock', id })
    .catch(() => false)
    .then(ok => ok || endLogin(id))
    .catch(() => alertUser('无法清除登录状态，请完全退出浏览器。'));
}

function checkIdle() {
  const now = Date.now();
  if (session) {
    if (isActive(lastActivity, now)) return true;
    // A suspended view may not have received another popup's latest activity.
    // Hide this view immediately, but expire only a genuinely idle shared login.
    auth();
    void checkAlarm();
    return false;
  }
  if (now >= lastActivity && now - lastActivity < PASSWORD_IDLE_MS) return true;
  if ($('#password')?.value || $('#confirm')?.value || $('#file')?.files.length) {
    auth();
    lastActivity = now;
    return false;
  }
  return true;
}

function activity(event) {
  if (!event.isTrusted) return;
  if (!checkIdle()) {
    event.stopImmediatePropagation();
    event.preventDefault();
    return;
  }
  const timestamp = Date.now();
  if (timestamp === lastActivity) return;
  lastActivity = timestamp;
  if (!session || event.target.closest?.('#close')) return;
  const id = loginId;
  chrome.runtime.sendMessage({ type: 'touch', id, timestamp })
    .catch(() => false)
    .then(ok => {
      if (!ok && id === loginId) lock();
    });
}

for (const event of ['pointerdown', 'click', 'keydown', 'input', 'wheel', 'paste']) {
  document.addEventListener(event, activity, { capture: true, signal });
}
// Persist edits as they happen, since the browser can destroy a toolbar popup
// before a close event is delivered. These events never extend idle time.
for (const event of ['input', 'change', 'focusin', 'keyup', 'pointerup', 'select']) {
  main.addEventListener(event, remember, { signal });
}
main.addEventListener('toggle', remember, { capture: true, signal });
app.addEventListener('scroll', remember, { passive: true, signal });
const idleTimer = setInterval(checkIdle, 500);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) remember();
  else checkIdle();
}, { signal });
$('#close').onclick = lock;
$('#settings').onclick = settings;

function storageChanged(changes, area) {
  if (signal.aborted) return;
  if (area === 'session' && changes.unlock && loginId) {
    const next = changes.unlock.newValue;
    if (next?.id !== loginId) auth();
    else lastActivity = Math.max(lastActivity, next.lastActivity);
    return;
  }
  if (area !== 'local' || !changes.vault) return;
  const next = changes.vault.newValue;
  if (!sameVault(next, envelope) && !(writing && sameVault(next, writing))) externalChange(next);
}
chrome.storage.onChanged.addListener(storageChanged);

// The browser owns the native toolbar window. Never render, resize to the
// login form, or request input focus while the host is dismissing it.
function dispose() {
  remember();
  view++;
  lifetime.abort();
  clearInterval(idleTimer);
  clearInterval(timer);
  clearTimeout(notice);
  document.onpaste = null;
  session = loginId = undefined;
  route = lastSnapshot = undefined;
  accounts = [];
  for (const field of main.querySelectorAll('input')) field.value = '';
  main.replaceChildren();
  app.replaceChildren();
  $('#toast').replaceChildren();
  chrome.storage.onChanged.removeListener(storageChanged);
}
window.addEventListener('pagehide', dispose, { once: true });
window.addEventListener('pageshow', event => {
  if (event.persisted && signal.aborted) location.reload();
});

function resumePage(draft) {
  if (!draft || (draft.index != null && !accounts[draft.index])) return home();
  switch (draft.page) {
    case 'home': home(draft.query, draft.highlight); break;
    case 'editForm': editAccount(draft.index, draft); break;
    case 'delete': confirmRemoval(draft.index, draft); break;
    case 'preferences': settings(); break;
    case 'importForm': importBackup(draft.back === 'preferences' ? settings : home); break;
    case 'changeForm': changePassword(); break;
    default: return home();
  }
  app.scrollTop = draft.scrollTop;
  const focus = draft.focus;
  if (focus && !document.hidden && document.hasFocus()) {
    const field = document.getElementById(focus.id);
    field?.focus({ preventScroll: true });
    if (field?.selectionStart != null && focus.start !== null && focus.end !== null) {
      field.setSelectionRange(focus.start, focus.end);
    }
  }
  // Passive reopening must not replace a newer draft from a different window.
  lastSnapshot = JSON.stringify(snapshot());
}

async function restoreLogin() {
  const initial = view;
  const saved = await readLogin(envelope?.salt).catch(() => undefined);
  if (initial !== view) return;
  if (!saved) return auth();
  loginId = saved.id;
  lastActivity = saved.lastActivity;
  try {
    const result = await resumeVault(saved.key, envelope);
    if (initial !== view) return;
    const draft = saved.draft && saved.draftIV === envelope.iv
      ? await openDraft(saved, envelope.iv, saved.draft).catch(() => undefined)
      : undefined;
    if (initial !== view) return;
    if (!isActive(lastActivity)) {
      auth();
      await checkAlarm();
      return;
    }
    accounts = result.accounts.map(normalizeAccount);
    session = result.session;
    // Restoring focus fires focusin before the original selection is back.
    // Never checkpoint that intermediate state.
    restoring = true;
    try {
      resumePage(draft);
    } finally {
      restoring = false;
    }
  } catch {
    if (initial === view) lock();
  }
}

try {
  envelope = (await chrome.storage.local.get('vault')).vault;
  if (!signal.aborted) await restoreLogin();
} catch {
  alertUser('无法打开本地密钥库。请重新打开扩展，切勿卸载。');
}
