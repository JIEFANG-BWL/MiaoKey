const invalidImage = '请使用有效的 PNG 或 JPEG 图片。';
const unreadable = '未能识别二维码，请裁剪到单个清晰的二维码后重试。';
const maxBytes = 8 * 1024 * 1024;
let scanning = false;

function allowedDimensions(width, height) {
  return width > 0 && height > 0 && width <= 4096 && height <= 4096 &&
    width * height <= 12_000_000;
}

// Inspect the actual bytes before asking the browser to allocate a decoded image.
function dimensions(buffer) {
  const view = new DataView(buffer);
  if (buffer.byteLength >= 33 && view.getUint32(0) === 0x89504e47 &&
      view.getUint32(4) === 0x0d0a1a0a && view.getUint32(8) === 13 &&
      view.getUint32(12) === 0x49484452) { // PNG, IHDR
    return [view.getUint32(16), view.getUint32(20)];
  }
  if (buffer.byteLength >= 4 && view.getUint16(0) === 0xffd8) {
    // JPEG segments can contain arbitrary metadata, including embedded thumbnails.
    // Follow segment lengths to the first baseline, extended or progressive frame.
    let i = 2;
    while (i < buffer.byteLength && view.getUint8(i) === 0xff) {
      while (i < buffer.byteLength && view.getUint8(i) === 0xff) i++;
      if (i + 3 > buffer.byteLength) break;
      const marker = view.getUint8(i++);
      const length = view.getUint16(i);
      if (length < 2 || i + length > buffer.byteLength) break;
      if (marker >= 0xc0 && marker <= 0xc2 && length >= 8) {
        return [view.getUint16(i + 5), view.getUint16(i + 3)];
      }
      if (![0xc4, 0xdb, 0xdd, 0xfe].includes(marker) &&
          !(marker >= 0xe0 && marker <= 0xef)) break;
      i += length;
    }
  }
  throw new Error(invalidImage);
}

// A fresh worker bounds CPU time even for a pathological pattern. Transfer the
// bytes we inspected rather than reading the file again after validation.
async function scan(buffer, signal) {
  let worker;
  let timer;
  let abort;
  try {
    worker = new Worker(import.meta.url, { type: 'module' });
    const result = await new Promise((resolve, reject) => {
      abort = () => {
        worker.terminate();
        worker = undefined;
        reject();
      };
      signal?.addEventListener('abort', abort, { once: true });
      timer = setTimeout(reject, 6000);
      worker.onmessage = ({ data }) => resolve(data);
      worker.onerror = worker.onmessageerror = reject;
      worker.postMessage(buffer, [buffer]);
    });
    if (typeof result === 'string' && result.length) return result;
  } catch {
    // Keep browser diagnostics and any embedded URI out of the error message.
  } finally {
    if (abort) signal?.removeEventListener('abort', abort);
    clearTimeout(timer);
    worker?.terminate();
  }
  throw new Error(unreadable);
}

export async function readQr(file, signal) {
  signal?.throwIfAborted();
  if (!(file instanceof Blob) || file.size === 0) throw new Error(invalidImage);
  if (file.size > maxBytes) throw new Error('图片不能超过 8 MB，请先裁剪。');
  if (scanning) throw new Error('正在识别二维码，请稍候。');
  scanning = true;
  try {
    const buffer = await file.arrayBuffer().catch(() => { throw new Error(invalidImage); });
    signal?.throwIfAborted();
    if (!allowedDimensions(...dimensions(buffer))) {
      throw new Error('图片尺寸过大或无效，请裁剪至单边不超过 4096 像素、总计不超过 1200 万像素。');
    }
    return await scan(buffer, signal);
  } finally {
    scanning = false;
  }
}

// Only the isolated decoder worker loads jsQR. Pictures and decoded text are
// never assigned to a URL, sent over the network, or persisted by this module.
if (typeof DedicatedWorkerGlobalScope !== 'undefined' && self instanceof DedicatedWorkerGlobalScope) {
  self.onmessage = async ({ data }) => {
    let image;
    try {
      await import('../vendor/jsQR.js');
      image = await createImageBitmap(new Blob([data]));
      if (!allowedDimensions(image.width, image.height)) throw new Error();
      const scale = Math.min(1, 1600 / Math.max(image.width, image.height));
      const width = Math.max(1, Math.round(image.width * scale));
      const height = Math.max(1, Math.round(image.height * scale));
      // White quiet zone also supports QR codes with transparent backgrounds.
      const canvas = new OffscreenCanvas(width + 32, height + 32);
      const context = canvas.getContext('2d');
      context.fillStyle = '#fff';
      context.fillRect(0, 0, canvas.width, canvas.height);
      context.drawImage(image, 16, 16, width, height);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      self.postMessage(self.jsQR(pixels.data, pixels.width, pixels.height)?.data ?? null);
    } catch {
      self.postMessage(null);
    } finally {
      image?.close();
    }
  };
}
