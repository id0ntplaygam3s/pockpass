/**
 * QR rendering for the payload text of PROTOCOL.md 4.8.
 *
 * The text produced by protocol/qr.js is pure base64url ASCII, so the matrix carries byte mode
 * only: no numeric mode, no alphanumeric packing, no UTF-8 decision. `format()` on the vendored
 * library returns a text string whose separators are `null`, which is not a matrix a canvas can
 * draw, so the modules are read through `getModuleCount()`/`isDark(row, col)` instead.
 *
 * EC level M and `typeNumber` 0 (the smallest type that fits) are what §4.8's "version 15 or
 * smaller at EC level M" requires. The version the library actually chose is returned, so the
 * caller can refuse an oversized payload instead of silently producing a code the phone cannot
 * scan at arm's length.
 */

import qrcode from '../vendor/qrcode-generator/dist/qrcode.mjs';
import { QR_MIN_PAYLOAD_BYTES, QR_MAX_ORIGIN_BYTES } from './qr.js';
import { utf8, base64UrlDecode } from './bytes.js';

export const QR_ERROR_CORRECTION_LEVEL = 'M';
export const QR_QUIET_ZONE_MODULES = 4; // the 4-module quiet zone §4.8 specifies
/** 4.8: the size table ends at "Version 15 (412 bytes)", so nothing larger may be rendered. */
export const QR_MAX_ALLOWED_VERSION = 15;
/** §4.8: 54..309 payload bytes become 72..412 base64url characters. */
export const QR_MAX_PAYLOAD_BYTES = QR_MIN_PAYLOAD_BYTES + QR_MAX_ORIGIN_BYTES; // 309
export const QR_MAX_TEXT_CHARS = Math.ceil((QR_MAX_PAYLOAD_BYTES * 4) / 3); // 412

export class QrRenderError extends Error {}

const fail = (reason) => {
  throw new QrRenderError(reason);
};

/**
 * Build the dark/light matrix for a payload text.
 *
 * Returns `{ version, moduleCount, totalSize, quietZone, modules, payloadBytes, payloadChars }`
 * where `modules[row][col]` is 1 for dark and 0 for light, and `totalSize` includes both quiet zones.
 */
export function renderQrMatrix(payloadText, { maxVersion = QR_MAX_ALLOWED_VERSION } = {}) {
  if (typeof payloadText !== 'string' || payloadText.length === 0) fail('payload text is empty');
  // 4.8: the QR content is the base64url string. Rendering anything else would produce a code a
  // phone scans, parses, and then refuses, so the refusal happens before a code exists.
  if (!/^[A-Za-z0-9_-]+$/.test(payloadText)) fail('payload text is not a base64url string');
  const payloadChars = payloadText.length;
  if (payloadChars > QR_MAX_TEXT_CHARS) {
    fail(`payload text is ${payloadChars} characters, over the §4.8 limit of ${QR_MAX_TEXT_CHARS}`);
  }
  const qrDataBytes = utf8(payloadText).byteLength; // what the code carries: byte mode, so one byte per character
  // The payload the phone recovers after scanning is the base64url decoding of that text: a smaller
  // number than qrDataBytes, and the one every size figure in PROTOCOL.md 4.8 is quoted in.
  const payloadBytes = base64UrlDecode(payloadText, 'qr payload').byteLength;

  const qr = qrcode(0, QR_ERROR_CORRECTION_LEVEL); // 0 = smallest type number that fits
  qr.addData(payloadText); // 8-bit byte mode
  qr.make();

  const moduleCount = qr.getModuleCount();
  // The library reports modules, not versions: version v has 4v + 17 modules, so a 41-module matrix
  // is version 6, not version 41. The comparison the caller cares about is the version.
  const version = (moduleCount - 17) / 4;
  if (!Number.isInteger(version) || version < 1) fail(`matrix of ${moduleCount} modules is not a QR version`);
  if (version > maxVersion) fail(`payload needs QR version ${version}, over the allowed ${maxVersion}`);
  const modules = [];
  for (let row = 0; row < moduleCount; row++) {
    const line = new Uint8Array(moduleCount);
    for (let col = 0; col < moduleCount; col++) line[col] = qr.isDark(row, col) ? 1 : 0;
    modules.push(line);
  }
  return {
    version,
    moduleCount,
    quietZone: QR_QUIET_ZONE_MODULES,
    totalSize: moduleCount + 2 * QR_QUIET_ZONE_MODULES,
    modules,
    payloadBytes,
    qrDataBytes,
    payloadChars,
    errorCorrectionLevel: QR_ERROR_CORRECTION_LEVEL,
  };
}

/** Row-major 1/0 text of the whole matrix including the quiet zone. Handy in receipts. */
export function qrMatrixText(render) {
  const { modules, moduleCount, quietZone, totalSize } = render;
  const lines = [];
  for (let row = 0; row < totalSize; row++) {
    let line = '';
    for (let col = 0; col < totalSize; col++) {
      const inData = row >= quietZone && row < quietZone + moduleCount && col >= quietZone && col < quietZone + moduleCount;
      line += inData ? String(modules[row - quietZone][col - quietZone]) : '0';
    }
    lines.push(line);
  }
  return lines.join('\n');
}

/**
 * Draw the matrix into anything that exposes `width`, `height` and `getContext('2d')`: a DOM canvas,
 * an OffscreenCanvas, or a test double. The quiet zone is painted as background, which is what a
 * real scanner needs at the edges.
 */
export function drawQrToCanvas(render, target, { scale = 6, background = '#ffffff', foreground = '#000000' } = {}) {
  if (!target || typeof target.getContext !== 'function') fail('target is not a canvas');
  if (!Number.isInteger(scale) || scale <= 0) fail('scale must be a positive integer');
  const size = render.totalSize * scale;
  target.width = size;
  target.height = size;
  const ctx = target.getContext('2d');
  if (!ctx) fail('canvas has no 2d context');
  ctx.fillStyle = background;
  ctx.fillRect(0, 0, size, size);
  ctx.fillStyle = foreground;
  const { modules, moduleCount, quietZone } = render;
  for (let row = 0; row < moduleCount; row++) {
    for (let col = 0; col < moduleCount; col++) {
      if (modules[row][col] === 1) {
        ctx.fillRect((col + quietZone) * scale, (row + quietZone) * scale, scale, scale);
      }
    }
  }
  return { width: size, height: size, scale };
}

/**
 * The same matrix as an SVG string, for a popup that wants a scalable code rather than a bitmap.
 * Built from the matrix here rather than from the library's `createSvgImg`, so both render paths
 * describe the identical modules.
 */
export function qrSvgString(render, { scale = 6 } = {}) {
  if (!Number.isInteger(scale) || scale <= 0) fail('scale must be a positive integer');
  const size = render.totalSize * scale;
  const parts = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">`,
    `<rect width="${size}" height="${size}" fill="#ffffff"/>`,
  ];
  const { modules, moduleCount, quietZone } = render;
  for (let row = 0; row < moduleCount; row++) {
    for (let col = 0; col < moduleCount; col++) {
      if (modules[row][col] === 1) {
        parts.push(`<rect x="${(col + quietZone) * scale}" y="${(row + quietZone) * scale}" width="${scale}" height="${scale}" fill="#000000"/>`);
      }
    }
  }
  parts.push('</svg>');
  return parts.join('');
}
