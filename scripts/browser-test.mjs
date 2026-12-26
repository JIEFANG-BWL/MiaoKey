// Optional smoke test. Install playwright-core locally and both desktop browsers first.
// Run with: node scripts/browser-test.mjs
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { chromium } from 'playwright-core';
import { generateCode } from '../extension/lib/totp.js';

const extension = process.argv[2] || fileURLToPath(new URL('../extension/', import.meta.url));
const fixture = fileURLToPath(new URL('../tests/fixtures/totp.png', import.meta.url));
const password = 'MiaoKey smoke test only';
const changed = 'new smoke test password';
// The QR and manual accounts use the public SHA-1 and SHA-256 fixtures from RFC 6238.
const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const example = { issuer: 'Example', secret: seed };
const manual = { issuer: 'Manual', secret: seed + 'GEZDGNBVGY3TQOJQGEZA', algorithm: 'SHA256', digits: 8 };
const idleMs = 30 * 60_000;

async function launch(channel) {
  // An empty profile path creates a disposable profile. CDP uses Playwright's
  // private pipe, without exposing a debugging port or visiting a user profile.
  const context = await chromium.launchPersistentContext('', {
    channel, headless: true, chromiumSandbox: true, acceptDownloads: true,
    ignoreDefaultArgs: ['--disable-extensions'],
    args: ['--enable-unsafe-extension-debugging'],
    viewport: { width: 400, height: 600 },
  });
  try {
    const cdp = await context.browser().newBrowserCDPSession();
    const { id } = await cdp.send('Extensions.loadUnpacked', { path: extension });
    await cdp.detach();
    return { context, id };
  } catch (error) {
    await context.close();
    throw error;
  }
}

function checkNoPlaintext(data) {
  const encoded = JSON.stringify(data);
  for (const text of [password, changed, seed, 'Example', 'alice@example.com', 'Manual',
    'Renamed', 'bob@example.org', '"Test"', '"carol"']) {
    assert.ok(!encoded.includes(text), 'Unexpected plaintext in vault, session or backup');
  }
}

function checkEncrypted(data) {
  assert.ok(JSON.stringify(data).includes('"ciphertext"'), 'Missing encrypted payload');
  checkNoPlaintext(data);
}

async function checkSession(page, lastActivity) {
  await page.waitForFunction(async expected =>
    (await chrome.storage.session.get('unlock')).unlock?.lastActivity === expected, lastActivity);
  const data = await page.evaluate(() => chrome.storage.session.get(null));
  checkNoPlaintext(data);
  assert.equal(data.unlock.lastActivity, lastActivity);
}

async function checkLocked(page) {
  await page.locator('#enter').waitFor();
  assert.equal(await page.locator('.code').count(), 0);
  await page.waitForFunction(async () => Object.keys(await chrome.storage.session.get(null)).length === 0);
}

async function checkCode(page, issuer, expected) {
  const card = page.locator('#cards article').filter({
    has: page.getByRole('heading', { name: issuer, exact: true }),
  });
  const code = card.locator('.code:enabled');
  await code.waitFor();
  assert.equal((await code.textContent()).replace(/\s/g, ''), expected);
}

async function checkToolbarDismissal(context, id) {
  // Only a genuine toolbar popup exercises the browser's native host window.
  const cdp = await context.browser().newBrowserCDPSession();
  const url = 'chrome-extension://' + id + '/popup.html';
  const open = async () => (await cdp.send('Target.getTargets')).targetInfos
    .some(target => target.type === 'page' && target.url === url);
  const expectOpen = async expected => {
    const end = Date.now() + 3500;
    while (await open() !== expected && Date.now() < end) await delay(50);
    assert.equal(await open(), expected, 'Unexpected toolbar popup visibility');
  };
  try {
    for (let i = 0; i < 3; i++) {
      const { targetInfos } = await cdp.send('Target.getTargets', { filter: [{ type: 'tab' }] });
      const tab = targetInfos.find(info => info.type === 'tab');
      await cdp.send('Extensions.triggerAction', { id, targetId: tab.targetId });
      await expectOpen(true);
      const other = await context.newPage();
      await other.bringToFront();
      await expectOpen(false);
      await other.close();
    }
  } finally {
    await cdp.detach();
  }
}

async function smoke(channel) {
  const { context, id } = await launch(channel);
  try {
    const issues = [];
    context.setDefaultTimeout(12_000);
    await context.route(/^https?:/i, route => {
      issues.push('Unexpected network request');
      return route.abort();
    });
    context.on('weberror', error => issues.push(error.error().message));
    context.on('console', message => {
      if (message.type() === 'error') issues.push(message.text());
    });
    context.on('requestfailed', request => {
      if (!request.url().startsWith('blob:')) issues.push(request.failure()?.errorText);
    });
    // The worker and browser alarms use the system clock. Keep the simulated
    // activity at +15 min in the recent past, before testing the deadline.
    const start = Date.now() - 16 * 60_000;
    const exampleCode = await generateCode(example, start);
    const manualCode = await generateCode(manual, start);
    await context.clock.setFixedTime(start);
    await context.addInitScript(() => {
      if (location.protocol !== 'chrome-extension:' || window.testClipboard) return;
      window.violations = [];
      document.addEventListener('securitypolicyviolation', event => {
        window.violations.push(event.effectiveDirective);
      });
      // Never read or write the machine's actual clipboard.
      window.testClipboard = { async writeText(value) { window.copied = value; } };
      Object.defineProperty(navigator, 'clipboard', { value: window.testClipboard, configurable: true });
      document.execCommand = () => { throw new Error('Legacy clipboard access'); };
    });
    const openPopup = async () => {
      const popup = await context.newPage();
      await popup.goto('chrome-extension://' + id + '/popup.html');
      assert.equal(await popup.evaluate(() => chrome.runtime.id), id);
      return popup;
    };
    let page = await openPopup();
    const reopenAt = async time => {
      assert.deepEqual(await page.evaluate(() => window.violations), []);
      await page.close();
      await context.clock.setFixedTime(time);
      page = await openPopup();
    };
    const storage = () => page.evaluate(() => chrome.storage.local.get(null));
    const field = selector => page.locator(selector);
    const submitPassword = async value => {
      await field('#password').fill(value);
      await field('#enter').click();
    };

    await field('#password').fill(password);
    await field('#confirm').fill(password);
    await field('#enter').click();
    await field('#empty button.add').click();
    await field('#image').setInputFiles(fixture);
    await page.waitForFunction(() => document.querySelector('#issuer')?.value === 'Example');
    assert.equal(await field('#name').inputValue(), 'alice@example.com');
    await field('#save').click();
    await checkCode(page, 'Example', exampleCode);
    checkEncrypted(await storage());
    await checkSession(page, start);
    assert.ok(await page.evaluate(() => !!window.testClipboard && navigator.clipboard === window.testClipboard));
    await field('.copy').click();
    await page.waitForFunction(expected => window.copied === expected, exampleCode);

    await field('#close').click();
    await checkLocked(page);
    await page.reload();
    await checkLocked(page);
    await submitPassword('wrong smoke password');
    await field('#alert').waitFor();
    await checkLocked(page);
    await submitPassword(password);
    await checkCode(page, 'Example', exampleCode);
    await checkSession(page, start);

    await field('#settings').click();
    const [download] = await Promise.all([page.waitForEvent('download'), field('#backup').click()]);
    const backup = await readFile(await download.path());
    checkEncrypted(JSON.parse(backup.toString('utf8')));
    await field('#back').click();
    await field('.edit').click();
    await field('#remove').click();
    await field('#destroy').click();
    await field('#empty #merge').click();
    await field('#file').setInputFiles({
      name: 'test-backup.json', mimeType: 'application/json', buffer: backup,
    });
    await field('#password').fill(password);
    await field('#read').click();
    await checkCode(page, 'Example', exampleCode);
    assert.equal(await field('#cards article').count(), 1);

    await field('#filled button.add').click();
    await field('#secret').fill(manual.secret);
    await field('#issuer').fill('Manual');
    await field('#name').fill('bob@example.org');
    await field('#advanced summary').click();
    await field('#algorithm').selectOption('SHA256');
    await field('#digits').selectOption('8');
    await field('#save').click();
    await checkCode(page, 'Manual', manualCode);
    await checkCode(page, 'Example', exampleCode);
    assert.equal(await field('#cards article').count(), 2);
    checkEncrypted(await storage());

    await field('#query').fill('bob@');
    assert.equal(await field('#cards article').count(), 1);
    await field('.edit').click();
    assert.equal(await field('#secret').inputValue(), '');
    await field('#issuer').fill('Renamed');
    await field('#save').click();
    await checkCode(page, 'Renamed', manualCode);

    // Password rotation re-encrypts existing entries. An old backup remains
    // readable with its own password and cannot overwrite local accounts.
    await field('#settings').click();
    await field('#change').click();
    await field('#old').fill(password);
    await field('#password').fill(changed);
    await field('#confirm').fill(changed);
    await field('form .primary').click();
    await checkCode(page, 'Renamed', manualCode);
    await checkSession(page, start);
    await page.reload();
    await checkCode(page, 'Renamed', manualCode);
    await field('#close').click();
    await checkLocked(page);
    await submitPassword(password);
    await field('#alert').waitFor();
    await checkLocked(page);
    await submitPassword(changed);
    await checkCode(page, 'Renamed', manualCode);
    await field('#settings').click();
    await field('#merge').click();
    const before = await storage();
    const upload = async buffer => {
      await field('#file').setInputFiles({ name: 'test.json', mimeType: 'application/json', buffer });
      await field('#password').fill(password);
      await field('#read').click();
    };
    await upload(backup);
    await field('#alert').waitFor();
    assert.match(await field('#alert').textContent(), /没有可新增/);
    assert.deepEqual(await storage(), before);
    await upload(Buffer.from('{'));
    await field('#alert').waitFor();
    assert.match(await field('#alert').textContent(), /JSON/);
    assert.deepEqual(await storage(), before);
    await field('#back').click();
    await field('#back').click();
    await checkCode(page, 'Renamed', manualCode);

    const uri = 'otpauth://totp/Test:carol?secret=' + seed + '&period=60&issuer=Test';
    await field('#filled button.add').click();
    await field('#secret').pressSequentially(uri);
    assert.equal(await field('#secret').inputValue(), uri);
    await field('#save').click();
    assert.equal(await field('#issuer').inputValue(), 'Test');
    assert.equal(await field('#period').inputValue(), '60');
    await field('#save').click();
    await field('#cards article').nth(2).waitFor();

    // Opening another popup restores the session without extending its deadline.
    await checkSession(page, start);
    // Keep the old DOM inspectable after a simulated dismissal. It should
    // neither rebuild the login form nor focus any controls on its way out.
    const disposal = await page.evaluate(async () => {
      const main = document.querySelector('main');
      let focusCount = 0;
      document.addEventListener('focusin', () => { focusCount++; });
      window.dispatchEvent(new PageTransitionEvent('pagehide'));
      await chrome.storage.local.get('vault');
      return { focusCount, remainingChildren: main.childElementCount,
        rendered: document.querySelectorAll('#app input, #app .code').length };
    });
    assert.deepEqual(disposal, { focusCount: 0, remainingChildren: 0, rendered: 0 });
    await checkSession(page, start);
    const resumed = start + 10 * 60_000;
    await reopenAt(resumed);
    await checkCode(page, 'Example', await generateCode(example, resumed));
    await checkSession(page, start);

    // Trusted keystrokes move the deadline. Close the popup and advance beyond
    // the original deadline, stopping 1 ms before the new one.
    const activity = start + 15 * 60_000;
    await context.clock.setFixedTime(activity);
    await field('#query').pressSequentially('alice');
    assert.equal(await field('#cards article').count(), 1);
    await checkSession(page, activity);
    const deadline = activity + idleMs;
    await reopenAt(deadline - 1);
    await checkCode(page, 'Example', await generateCode(example, deadline - 1));
    await checkSession(page, activity);
    await context.clock.setFixedTime(deadline);
    await checkLocked(page);
    await page.reload();
    await checkLocked(page);

    // The popup can also be absent throughout the entire idle interval. A new
    // instance must reject the expired session even if the alarm hasn't run.
    await submitPassword(changed);
    await checkCode(page, 'Renamed', await generateCode(manual, deadline));
    await checkSession(page, deadline);
    await reopenAt(deadline + idleMs);
    await checkLocked(page);

    // An unsubmitted password still clears after two idle minutes.
    await field('#password').fill(changed);
    await context.clock.setFixedTime(deadline + idleMs + 121_000);
    await page.waitForFunction(() => document.querySelector('#password')?.value === '');

    // Reset only the throwaway browser profile, then test first-run recovery.
    await page.evaluate(() => chrome.storage.local.clear());
    await field('#restore').click();
    await upload(backup);
    await field('.code:enabled').waitFor();
    assert.equal(await field('#cards h2').textContent(), 'Example');
    checkEncrypted(await storage());
    assert.deepEqual(await page.evaluate(() => window.violations), []);

    // Leave no extension UI open. Backdate only the disposable test session
    // and fire a real browser alarm, then observe cleanup from outside the UI.
    const worker = context.serviceWorkers().find(w => w.url() === 'chrome-extension://' + id + '/background.js');
    assert.ok(worker, 'Expected an active session worker');
    // The browser's Options entry offers a regular tab without an action bubble.
    await page.close();
    // Chromium otherwise reuses its initial blank tab for the options UI.
    await context.pages()[0].goto('data:text/html,<title>Test host</title>');
    const [tab] = await Promise.all([
      context.waitForEvent('page'),
      worker.evaluate(() => chrome.runtime.openOptionsPage()),
    ]);
    page = tab;
    await field('.code:enabled').waitFor();
    assert.equal(await field('#cards h2').textContent(), 'Example');
    assert.equal(page.url(), 'chrome-extension://' + id + '/popup.html');
    assert.deepEqual(await page.evaluate(() => window.violations), []);
    const hasLogin = () => worker.evaluate(async () => !!(await chrome.storage.session.get('unlock')).unlock);
    await page.evaluate(async ({ past, soon }) => {
      const { unlock } = await chrome.storage.session.get('unlock');
      await chrome.storage.session.set({ unlock: { ...unlock, lastActivity: past } });
      await chrome.alarms.create('miaokey-idle', { when: soon });
    }, { past: Date.now() - idleMs, soon: Date.now() + 1500 });
    await page.close();
    assert.equal(await hasLogin(), true);
    const limit = Date.now() + 8000;
    while (await hasLogin() && Date.now() < limit) await delay(150);
    assert.equal(await hasLogin(), false, 'The background alarm did not expire the session');
    await checkToolbarDismissal(context, id);
    assert.deepEqual(issues, []);
    console.log(channel, context.browser().version(), 'passed');
  } finally {
    await context.close();
  }
}

for (const channel of ['chrome', 'msedge']) {
  try {
    await smoke(channel);
  } catch (error) {
    console.error(channel, error);
    process.exitCode = 1;
  }
}
