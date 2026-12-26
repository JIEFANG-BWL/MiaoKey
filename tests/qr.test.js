import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { readQr } from '../extension/lib/qr.js';
import { parseOtpAuth } from '../extension/lib/totp.js';

const fixture = readFileSync(new URL('./fixtures/totp.png', import.meta.url));

test('closing a popup cancels the active QR worker and ignores pending image reads', async t => {
  let stopped = 0;
  const original = globalThis.Worker;
  t.after(() => {
    if (original === undefined) delete globalThis.Worker;
    else globalThis.Worker = original;
  });
  const controller = new AbortController();
  globalThis.Worker = class {
    postMessage() { controller.abort(); }
    terminate() { stopped++; }
  };
  await assert.rejects(readQr(new Blob([fixture]), controller.signal));
  assert.equal(stopped, 1);
  await assert.rejects(readQr(new Blob([fixture]), controller.signal), { name: 'AbortError' });
  const reading = new AbortController();
  const pending = readQr(new Blob([fixture]), reading.signal);
  reading.abort();
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(stopped, 1);
});

test('rejects unsupported, mislabeled and truncated files before invoking the decoder', async () => {
  for (const input of [null, new Blob(), new Blob(['<svg/>'], { type: 'image/png' }),
    new Blob([fixture.subarray(0, 24)]), new Blob([Buffer.from('ffd8ffe1000100', 'hex')])]) {
    await assert.rejects(readQr(input), /PNG 或 JPEG/);
  }
});

test('rejects excess encoded bytes, edge length and declared pixel area before decoding', async () => {
  await assert.rejects(readQr(new Blob([new Uint8Array(8 * 1024 * 1024 + 1)])), /8 MB/);
  for (const [width, height] of [[0, 100], [300, 4097], [4000, 3001], [0xffffffff, 3]]) {
    const png = Buffer.from(fixture);
    png.writeUInt32BE(width, 16);
    png.writeUInt32BE(height, 20);
    await assert.rejects(readQr(new Blob([png])), /图片尺寸/);
  }
  // The APP1 metadata embeds a misleading small SOF. The actual image is 8192².
  const jpeg = Buffer.from('ffd8ffe1000cffc00008080010001001ffc20008082000200001', 'hex');
  await assert.rejects(readQr(new Blob([jpeg])), /图片尺寸/);
});

test('the bundled jsQR release matches its published copy', () => {
  const source = readFileSync(new URL('../extension/vendor/jsQR.js', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'),
    'bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859');
});

test('jsQR reads the public RFC 6238 example seed from the test fixture', async () => {
  // This specific fixture has one IDAT, 8-bit grayscale pixels and no row filters.
  const width = fixture.readUInt32BE(16);
  const height = fixture.readUInt32BE(20);
  const pixels = inflateSync(fixture.subarray(41, 41 + fixture.readUInt32BE(33)));
  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const gray = pixels[i + Math.floor(i / width) + 1];
    rgba.set([gray, gray, gray, 255], i * 4);
  }
  // The upstream UMD bundle registers its entry point on the worker's self.
  globalThis.self = {};
  try {
    await import('../extension/vendor/jsQR.js');
    const qr = self.jsQR(rgba, width, height);
    const account = parseOtpAuth(qr.data);
    assert.equal(account.issuer, 'Example');
    assert.equal(account.name, 'alice@example.com');
    assert.equal(account.secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  } finally {
    delete globalThis.self;
  }
});
