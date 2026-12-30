/**
 * The QR pairing payload (PROTOCOL.md 4.8).
 *
 * The payload is built and parsed here, from explicit offsets, and the QR *text* is the
 * base64url string of those bytes. The QR rendering library (protocol/qr-render.js) is handed
 * that string and never a protocol structure: a bug in a QR library cannot then corrupt a
 * protocol field, and the byte-mode content the phone scans is ASCII, which every scanner
 * handles without a character-encoding decision.
 *
 * Both directions are implemented: the extension renders the pairing QR and the phone parses
 * it, and extension/test/protocol.test.mjs round-trips every payload through this module
 * against docs/vectors/vectors.json.
 */

import {
  base64UrlDecode,
  base64UrlEncode,
  fromHex,
  readUint32be,
  toHex,
  uint32be,
  utf8,
  utf8Decode,
} from './bytes.js';
import { assertInfoOrigin, assertSessionId } from './info.js';

export const QR_PAYLOAD_VERSION = 0x01;
export const QR_MIN_PAYLOAD_BYTES = 54; // 1 + 16 + 32 + 1 + 0 + 4
export const QR_MAX_ORIGIN_BYTES = 255;
export const QR_PUBLIC_KEY_BYTES = 32;
export const QR_SESSION_ID_BYTES = 16;
export const QR_MAX_TTL_SECONDS = 120; // 5.2 row G is a spec constant
export const QR_CLOCK_TOLERANCE_SECONDS = 30;
export const QR_MAX_FUTURE_SECONDS = QR_MAX_TTL_SECONDS + QR_CLOCK_TOLERANCE_SECONDS; // 150

export class QrPayloadError extends Error {}

const fail = (reason) => {
  throw new QrPayloadError(reason);
};

/**
 * Build the binary payload: version, 16-byte session id, 32-byte extension public key,
 * origin length + canonical origin, big-endian uint32 expiry.
 */
export function buildPairingPayload({ sessionIdHex, publicKeyHex, origin, expiryUnix }) {
  assertSessionId(sessionIdHex);
  const sessionId = fromHex(sessionIdHex, 'session_id');
  const publicKey = fromHex(publicKeyHex, 'public_key');
  if (publicKey.byteLength !== QR_PUBLIC_KEY_BYTES) fail('public_key must be 32 bytes');
  assertInfoOrigin(origin);
  const originBytes = utf8(origin); // canonical origins are ASCII, so length is unambiguous
  if (originBytes.byteLength > QR_MAX_ORIGIN_BYTES) fail(`origin_len exceeds ${QR_MAX_ORIGIN_BYTES}`);
  if (!Number.isInteger(expiryUnix) || expiryUnix < 0 || expiryUnix > 0xffffffff) {
    fail(`expiry ${expiryUnix} does not fit in an unsigned 32-bit second`);
  }
  const out = new Uint8Array(QR_MIN_PAYLOAD_BYTES + originBytes.byteLength);
  out[0] = QR_PAYLOAD_VERSION;
  out.set(sessionId, 1);
  out.set(publicKey, 17);
  out[49] = originBytes.byteLength;
  out.set(originBytes, 50);
  out.set(uint32be(expiryUnix), 50 + originBytes.byteLength);
  return out;
}

/**
 * Strict parse of the binary payload, steps 2-6 and 9 of 4.8. Step 7 (canonicalise the
 * origin) is left to the caller so this module does not need the label grammar, and step 8
 * (the clock window) is `checkExpiryWindow` below.
 */
export function parsePairingPayload(bytes) {
  if (!(bytes instanceof Uint8Array)) fail('payload is not a byte string');
  if (bytes.byteLength < QR_MIN_PAYLOAD_BYTES) fail(`payload shorter than ${QR_MIN_PAYLOAD_BYTES} bytes`);
  if (bytes[0] !== QR_PAYLOAD_VERSION) fail(`payload version 0x${bytes[0].toString(16).padStart(2, '0')} is not 0x01`);
  const originLen = bytes[49];
  if (originLen > QR_MAX_ORIGIN_BYTES) fail('origin_len exceeds 255');
  const expected = QR_MIN_PAYLOAD_BYTES + originLen;
  if (bytes.byteLength !== expected) {
    fail(`payload is ${bytes.byteLength} bytes, origin_len says ${expected} (no trailing data is allowed)`);
  }
  const originBytes = bytes.subarray(50, 50 + originLen);
  let origin;
  try {
    origin = utf8Decode(originBytes);
  } catch {
    fail('origin is not valid UTF-8');
  }
  return {
    version: bytes[0],
    sessionIdHex: toHex(bytes.subarray(1, 17)),
    publicKeyHex: toHex(bytes.subarray(17, 17 + QR_PUBLIC_KEY_BYTES)),
    origin,
    originLengthBytes: originLen,
    expiryUnix: readUint32be(bytes, 50 + originLen),
  };
}

/** base64url of the payload, which is what the QR encodes and what the relay QR text is. */
export function encodePairingQrText(args) {
  return base64UrlEncode(buildPairingPayload(args));
}

/** Steps 1-6 and 9 of 4.8 over a scanned QR string. */
export function decodePairingQrText(text) {
  return parsePairingPayload(base64UrlDecode(text, 'qr text'));
}

/**
 * Step 8 of 4.8: accept iff `now - 30 <= expiry <= now + 120 + 30`. The window is what stops
 * a captured QR text from being replayed after its session has expired, and stops a phone with
 * a wrong clock from accepting a pairing that outlives the relay's own session lifetime.
 */
export function checkExpiryWindow({ expiryUnix, nowUnix, maxTtlSeconds = QR_MAX_TTL_SECONDS, toleranceSeconds = QR_CLOCK_TOLERANCE_SECONDS }) {
  if (!Number.isInteger(expiryUnix) || !Number.isInteger(nowUnix)) {
    return { ok: false, reason: 'expiry and now must be integer Unix seconds' };
  }
  if (nowUnix - toleranceSeconds > expiryUnix) return { ok: false, reason: 'expired' };
  if (expiryUnix > nowUnix + maxTtlSeconds + toleranceSeconds) return { ok: false, reason: 'expiry too far in the future' };
  return { ok: true, reason: null };
}

/** The 4.8 size table, recomputed rather than asserted from the document. */
export function qrSizeFor(originLengthBytes) {
  const binary = QR_MIN_PAYLOAD_BYTES + originLengthBytes;
  const qrContentChars = Math.ceil((binary * 4) / 3);
  return { binaryBytes: binary, qrContentChars };
}
