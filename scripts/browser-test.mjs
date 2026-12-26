// Optional smoke test. Install playwright-core locally and both desktop browsers first.
// Run with: node scripts/browser-test.mjs
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const extension = process.argv[2] || fileURLToPath(new URL('../extension/', import.meta.url));
const fixture = fileURLToPath(new URL('../tests/fixtures/totp.png', import.meta.url));
const password = 'MiaoKey smoke test only';
// The QR and manual accounts use the public SHA-1 and SHA-256 fixtures from RFC 6238.
const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const instant = new Date(1234567890 * 1000);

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

function checkEncrypted(data) {
  const encoded = JSON.stringify(data);
  assert.ok(encoded.includes('"ciphertext"'), 'Missing encrypted payload');
  for (const text of [password, seed, 'Example', 'alice@example.com', 'Manual', 'bob@example.org']) {
    assert.ok(!encoded.includes(text), 'Unexpected plaintext in vault or backup');
  }
}

async function checkCode(page, issuer, expected) {
  const card = page.locator('#cards article').filter({
    has: page.getByRole('heading', { name: issuer, exact: true }),
  });
  const code = card.locator('.code:enabled');
  await code.waitFor();
  assert.equal((await code.textContent()).replace(/\s/g, ''), expected);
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
    const page = await context.newPage();
    page.on('pageerror', error => issues.push(error.message));
    page.on('console', message => {
      if (message.type() === 'error') issues.push(message.text());
    });
    page.on('requestfailed', request => {
      if (!request.url().startsWith('blob:')) issues.push(request.failure()?.errorText);
    });
    // Freeze Date only, leaving asynchronous rendering, workers and timers running.
    await page.clock.setFixedTime(instant);
    await page.addInitScript(() => {
      window.violations = [];
      document.addEventListener('securitypolicyviolation', event => {
        window.violations.push(event.effectiveDirective);
      });
      // Never read or write the machine's actual clipboard.
      window.testClipboard = { async writeText(value) { window.copied = value; } };
      Object.defineProperty(navigator, 'clipboard', { value: window.testClipboard });
      document.execCommand = () => { throw new Error('Legacy clipboard access'); };
    });
    await page.goto('chrome-extension://' + id + '/popup.html');
    assert.equal(await page.evaluate(() => chrome.runtime.id), id);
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
    await checkCode(page, 'Example', '005924');
    checkEncrypted(await storage());
    assert.ok(await page.evaluate(() => !!window.testClipboard && navigator.clipboard === window.testClipboard));
    await field('.copy').click();
    await page.waitForFunction(() => window.copied === '005924');

    await field('#close').click();
    await field('#password').waitFor();
    assert.equal(await field('.code').count(), 0);
    await submitPassword('wrong smoke password');
    await field('#alert').waitFor();
    assert.equal(await field('.code').count(), 0);
    await submitPassword(password);
    await checkCode(page, 'Example', '005924');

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
    await checkCode(page, 'Example', '005924');
    assert.equal(await field('#cards article').count(), 1);

    await field('#filled button.add').click();
    await field('#secret').fill(seed + 'GEZDGNBVGY3TQOJQGEZA');
    await field('#issuer').fill('Manual');
    await field('#name').fill('bob@example.org');
    await field('#advanced summary').click();
    await field('#algorithm').selectOption('SHA256');
    await field('#digits').selectOption('8');
    await field('#save').click();
    await checkCode(page, 'Manual', '91819424');
    await checkCode(page, 'Example', '005924');
    assert.equal(await field('#cards article').count(), 2);
    checkEncrypted(await storage());

    await field('#query').fill('bob@');
    assert.equal(await field('#cards article').count(), 1);
    await field('.edit').click();
    assert.equal(await field('#secret').inputValue(), '');
    await field('#issuer').fill('Renamed');
    await field('#save').click();
    await checkCode(page, 'Renamed', '91819424');

    // Password rotation re-encrypts existing entries. An old backup remains
    // readable with its own password and cannot overwrite local accounts.
    const changed = 'new smoke test password';
    await field('#settings').click();
    await field('#change').click();
    await field('#old').fill(password);
    await field('#password').fill(changed);
    await field('#confirm').fill(changed);
    await field('form .primary').click();
    await checkCode(page, 'Renamed', '91819424');
    await page.reload();
    await submitPassword(password);
    await field('#alert').waitFor();
    await submitPassword(changed);
    await checkCode(page, 'Renamed', '91819424');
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
    await checkCode(page, 'Renamed', '91819424');

    const uri = 'otpauth://totp/Test:carol?secret=' + seed + '&period=60&issuer=Test';
    await field('#filled button.add').click();
    await field('#secret').pressSequentially(uri);
    assert.equal(await field('#secret').inputValue(), uri);
    await field('#save').click();
    assert.equal(await field('#issuer').inputValue(), 'Test');
    assert.equal(await field('#period').inputValue(), '60');
    await field('#save').click();
    await field('#cards article').nth(2).waitFor();

    await page.clock.setFixedTime(new Date(instant.getTime() + 121000));
    await field('#enter').waitFor();
    assert.equal(await field('.code').count(), 0);
    await field('#password').fill(changed);
    await page.clock.setFixedTime(new Date(instant.getTime() + 242000));
    await page.waitForFunction(() => document.querySelector('#password')?.value === '');

    // Reset only the throwaway browser profile, then test first-run recovery.
    await page.evaluate(() => chrome.storage.local.clear());
    await field('#restore').click();
    await upload(backup);
    await field('.code:enabled').waitFor();
    assert.equal(await field('#cards h2').textContent(), 'Example');
    checkEncrypted(await storage());
    assert.deepEqual(await page.evaluate(() => window.violations), []);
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
