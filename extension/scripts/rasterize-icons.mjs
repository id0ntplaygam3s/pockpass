#!/usr/bin/env node
/**
 * The icon rasterizer, run 16: turns the one committed icon source, icons/pockpass-icon.svg, into
 * the PNG files the manifest's `icons` entry names - 16, 32, 48 and 128 px, the sizes Chrome uses
 * for the toolbar, the taskbar, the extensions page and the install dialog (Chrome accepts no SVG
 * in a manifest icon field, which is why a rasterizer exists at all).
 *
 * The PNGs are generated output and are gitignored on purpose: the committed-secrets scan refuses
 * to read blobs with a NUL byte in the first 4 KB, so a binary icon would fail the doc gates it
 * ships with. The SVG is the source of truth; this script is how a checkout gets from the source to
 * a browser-visible icon:
 *
 *   POCKPASS_CHROME=/path/to/chrome node extension/scripts/rasterize-icons.mjs
 *
 * Mechanism, dependency-free like the rest of this directory: one headless Chromium (the same
 * binary the browser harness uses, from POCKPASS_CHROME) is launched once with a DevTools port, and
 * for each size the icon's HTML wrapper is loaded into it, two animation frames are awaited, and
 * Page.captureScreenshot returns the composited frame. The PNG is then decoded here (Node has
 * zlib) and checked before it is accepted: the four corner pixels must be the icon's dark field and
 * cyan stroke pixels must exist.
 *
 * Why CDP and not `chrome --screenshot`: both were measured against this Chromium build while the
 * script was being written, and both lied.
 *   - A bare file:// SVG document rendered blank at some window sizes (96 and 128 px here, fine at
 *     16/32/48/64/256), and an <img src> wrapper or --screenshot at exit time caught the surface
 *     mid-paint: a frame with the dark field but no stroke at 16 px, a fully white frame at 128 px.
 *     "chrome exited 0" said nothing about any of it; the first draft reported PASS on blank frames.
 *   - Page.captureScreenshot over CDP asks the compositor for the current frame after the load event
 *     and two animation frames, which is the frame a person would see, and the pixel checks below
 *     fail loudly if a render ever comes back empty again.
 * The wrapper inlines the SVG as markup (not an <img> reference) so the drawing is part of the
 * document's own first paint, with no async subresource to race.
 */

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { chromeBinary } from './browser-harness.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const iconDir = path.resolve(here, '..', 'icons');
const sourceSvg = path.join(iconDir, 'pockpass-icon.svg');
// Chrome's four manifest sizes. 32 is not in the classic trio (16/48/128) but Chrome scales 16 to
// it on 2x-density taskbars, and shipping it avoids the browser inventing a rescale of a 16.
const SIZES = [16, 32, 48, 128];

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const BG = [0x0a, 0x0e, 0x17]; // pockpass_bg: the icon's dark field, every corner pixel must be it

/**
 * Minimal PNG reader: signature, IHDR, concatenated IDAT inflated, the five filter types undone.
 * Enough for the rasterizer's own output (Chrome writes non-interlaced 8-bit RGB or RGBA) and no
 * more - the point is to look at pixels, not to be an image library.
 */
function readPng(file) {
  const buf = fs.readFileSync(file);
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) throw new Error(`${file}: not a PNG (bad signature)`);
  let pos = 8;
  let idat = [];
  let width = 0;
  let height = 0;
  let colorType = 0;
  while (pos + 12 <= buf.length) {
    const length = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString('ascii');
    const data = buf.subarray(pos + 8, pos + 8 + length);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      colorType = data[9];
    } else if (type === 'IDAT') {
      idat.push(data);
    }
    pos += 12 + length;
  }
  if (!width || !height) throw new Error(`${file}: no IHDR`);
  const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : 0;
  if (!channels) throw new Error(`${file}: color type ${colorType} is not RGB/RGBA, which this reader does not unfilter`);
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const out = Buffer.alloc(stride * height);
  let prev = Buffer.alloc(stride);
  let p = 0;
  for (let y = 0; y < height; y += 1) {
    const filter = raw[p];
    p += 1;
    const line = Buffer.from(raw.subarray(p, p + stride));
    p += stride;
    for (let x = 0; x < stride; x += 1) {
      const a = x >= channels ? line[x - channels] : 0;
      const b = prev[x];
      const c = x >= channels ? prev[x - channels] : 0;
      if (filter === 1) line[x] = (line[x] + a) & 0xff;
      else if (filter === 2) line[x] = (line[x] + b) & 0xff;
      else if (filter === 3) line[x] = (line[x] + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) {
        const pp = a + b - c;
        const pa = Math.abs(pp - a);
        const pb = Math.abs(pp - b);
        const pc = Math.abs(pp - c);
        line[x] = (line[x] + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c)) & 0xff;
      } else if (filter !== 0) throw new Error(`${file}: unknown PNG filter ${filter}`);
    }
    line.copy(out, y * stride);
    prev = line;
  }
  return { width, height, channels, data: out, bytes: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex') };
}

const pixelAt = (img, x, y) => {
  const o = (y * img.width + x) * img.channels;
  return [img.data[o], img.data[o + 1], img.data[o + 2]];
};

const near = (px, target, tol = 3) => px.every((v, i) => Math.abs(v - target[i]) <= tol);

/** What a good render of this icon must look like, at any of the four sizes. */
function verifyRender(file, size) {
  const img = readPng(file);
  if (img.width !== size || img.height !== size) {
    throw new Error(`${file}: rendered ${img.width}x${img.height}, wanted ${size}x${size}`);
  }
  for (const [x, y] of [[1, 1], [size - 2, 1], [1, size - 2], [size - 2, size - 2]]) {
    if (!near(pixelAt(img, x, y), BG)) {
      throw new Error(`${file}: corner (${x},${y}) is ${pixelAt(img, x, y)}, the icon's dark field ${BG} - a blank or cropped render`);
    }
  }
  // The cyan stroke, allowing for antialiasing blends with the dark field at the small sizes: at
  // 16 px the stroke never reaches full strength, its brightest measured blend being (28,177,201),
  // so the test is "clearly cyan-tinted and not white", not "equals the palette cyan".
  let cyan = 0;
  for (let o = 0; o < img.data.length; o += img.channels) {
    const [r, g, b] = img.data.subarray(o, o + 3);
    if (b > 140 && g > 110 && r < 100) cyan += 1;
  }
  if (cyan < 4) {
    throw new Error(`${file}: no cyan stroke pixels found (${cyan}); the render is missing the drawing`);
  }
  return img;
}

/** A port nothing is listening on, so the DevTools endpoint we attach to is the browser we started. */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The smallest thing that speaks CDP: send a command, await its reply, subscribe to events. */
function cdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const listeners = new Map();
    ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id !== undefined && pending.has(msg.id)) {
        const { resolve: res, reject: rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(`${msg.error.message}`));
        else res(msg.result);
      } else if (msg.method && listeners.has(msg.method)) {
        for (const cb of listeners.get(msg.method)) cb(msg.params);
      }
    });
    ws.addEventListener('error', (event) => reject(new Error(`cdp websocket error: ${event.message ?? 'unknown'}`)));
    ws.addEventListener('open', () => {
      resolve({
        send(method, params = {}) {
          const id = nextId++;
          return new Promise((res, rej) => {
            pending.set(id, { resolve: res, reject: rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        on(method, cb) {
          if (!listeners.has(method)) listeners.set(method, []);
          listeners.get(method).push(cb);
        },
        close() {
          ws.close();
        },
      });
    });
  });
}

async function main() {
  const bin = chromeBinary(); // POCKPASS_CHROME / CHROME_PATH / CHROME_BIN, same as the harness
  if (!fs.existsSync(sourceSvg)) throw new Error(`missing icon source: ${sourceSvg}`);
  const port = await freePort();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pockpass-icon-'));
  // One wrapper per size, the SVG inlined as markup so it is part of the document's own first paint.
  for (const size of SIZES) {
    fs.writeFileSync(
      path.join(tmp, `icon-${size}.html`),
      `<!DOCTYPE html><html><head><meta charset="utf-8"><style>html,body{margin:0;padding:0;height:100%}svg{display:block;width:100%;height:100%}</style></head><body>${fs.readFileSync(sourceSvg, 'utf8')}</body></html>`,
    );
  }
  const proc = spawn(bin, [
    '--headless=new',
    `--user-data-dir=${path.join(tmp, 'udd')}`,
    `--remote-debugging-port=${port}`,
    '--remote-allow-origins=*',
    '--no-sandbox',
    '--no-zygote',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-component-update',
    '--disable-background-networking',
    'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  const stderr = [];
  proc.stderr.on('data', (chunk) => stderr.push(String(chunk)));

  const results = [];
  try {
    // Wait for the DevTools endpoint, then open one tab and reuse it for every size.
    let version = null;
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/version`);
        version = await res.json();
        break;
      } catch {
        await sleep(250);
      }
    }
    if (!version) throw new Error(`DevTools endpoint never came up: ${stderr.join('').trim()}`);
    const opened = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' });
    const target = await opened.json();
    const cdp = await cdpClient(target.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    for (const size of SIZES) {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width: size, height: size, deviceScaleFactor: 1, mobile: false });
      const loaded = new Promise((resolve) => cdp.on('Page.loadEventFired', resolve));
      await cdp.send('Page.navigate', { url: `file://${tmp}/icon-${size}.html` });
      await loaded;
      // Two frames: the first after the load event, the second after the compositor has one more
      // chance to commit the painted layer. captureScreenshot then returns that committed frame.
      await cdp.send('Runtime.evaluate', {
        expression: 'new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))',
        awaitPromise: true,
      });
      const shot = await cdp.send('Page.captureScreenshot', {
        format: 'png',
        clip: { x: 0, y: 0, width: size, height: size, scale: 1 },
      });
      const file = path.join(iconDir, `icon${size}.png`);
      fs.writeFileSync(file, Buffer.from(shot.data, 'base64'));
      const img = verifyRender(file, size);
      results.push({ size, ...img });
    }
    cdp.close();
  } finally {
    proc.kill('SIGKILL');
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  for (const r of results) {
    console.log(`icon${r.size}.png  ${r.width}x${r.height}  ${r.bytes} bytes  sha256 ${r.sha256}`);
  }
  console.log(`RASTERIZE_ICONS=PASS (${results.length} sizes from ${path.basename(sourceSvg)}; the PNGs are gitignored output - the SVG is the source)`);
}

main().catch((err) => {
  console.error(`RASTERIZE_ICONS=FAIL: ${err.message}`);
  process.exit(1);
});
