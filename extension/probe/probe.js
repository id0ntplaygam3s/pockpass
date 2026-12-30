/**
 * The diagnostics page half of the probe (PROTOCOL.md 12.3).
 *
 * The assertions themselves live in `probe-run.js`, which the service worker runs too. This file only
 * supplies what a page can supply and a worker cannot: a canvas to draw the QR on, the vendored scanner
 * to read the pixels back, and a place to print the result.
 */

import { drawQrToCanvas } from '../protocol/qr-render.js';
import { runProbe } from './probe-run.js';

const out = document.getElementById('out');
const state = { done: false, checks: 0, failed: 0, lines: [] };
window.__probeState = state;

const print = (lines) => {
  state.lines = lines;
  out.textContent = `${lines.join('\n')}\nPROBE checks=${state.checks} failed=${state.failed}`;
};

/** Draw the code at 4 modules per pixel and read the pixels back with the vendored scanner. */
const scanQr = (render) => {
  const canvas = document.getElementById('canvas');
  drawQrToCanvas(render, canvas, { scale: 4 });
  const image = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
  const scan = self.jsQR(image.data, image.width, image.height);
  return scan ? scan.data : null;
};

const report = ({ lines, checks, failed }) => {
  state.checks = checks;
  state.failed = failed;
  state.done = true;
  print(lines);
  document.body.dataset.probe = failed === 0 ? 'PASS' : 'FAIL';
  console.log(`PROBE checks=${checks} failed=${failed}`);
  console.log(failed === 0 ? 'PROBE=PASS' : 'PROBE=FAIL');
};

runProbe({ qrScan: scanQr })
  .then(report)
  .catch((error) => {
    const line = `FAIL probe crashed: ${error && error.message ? error.message : String(error)}`;
    state.checks += 1;
    state.failed += 1;
    state.done = true;
    print([line]);
    console.log(line);
    console.log('PROBE=FAIL');
  });
