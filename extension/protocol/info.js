/**
 * The HPKE `info` parameter (PROTOCOL.md 4.3) and the expiry encoding of 4.8.
 *
 * info = SHA-256("pockpass-v1" || len32be(session_id) || session_id
 *               || len32be(origin)   || origin
 *               || len32be(expiry)   || expiry)
 *
 * Each `len32be` counts the ASCII characters of the field it precedes, and the field follows
 * as those same ASCII bytes: the session id is 32 lowercase hex characters, the origin is a
 * canonical origin, and the expiry is 8 lowercase hex characters. A canonical origin is pure
 * ASCII by construction (protocol/origin.js), so character count and byte count are the same
 * number for every origin this code accepts, which is what keeps the Kotlin side
 * (docs/vectors/jvm/OriginCanonicalise.java) byte-identical to this one.
 */

import { fromHex, isPrintableAscii, len32be, sha256, utf8 } from './bytes.js';

export const PROTOCOL_VERSION_LABEL = 'pockpass-v1'; // 11 bytes, PROTOCOL.md 4.3
export const SESSION_ID_BYTES = 16;
export const SESSION_ID_HEX_CHARS = 32;
export const EXPIRY_HEX_CHARS = 8;
export const EXPORTER_CONTEXT = 'pockpass-ack-exporter'; // PROTOCOL.md 4.7
export const ACK_AAD = 'pockpass-ack'; // PROTOCOL.md 4.7

export class InfoError extends Error {}

const fail = (reason) => {
  throw new InfoError(reason);
};

/** A session id is exactly 16 random bytes, carried as 32 lowercase hex characters. */
export function assertSessionId(sessionIdHex) {
  let bytes;
  try {
    bytes = fromHex(sessionIdHex, 'session_id');
  } catch (e) {
    fail(`session_id: ${e.message}`);
  }
  if (bytes.byteLength !== SESSION_ID_BYTES) fail(`session_id must be ${SESSION_ID_HEX_CHARS} hex characters`);
  return bytes;
}

/**
 * The origin that goes into `info` must already be canonical (PROTOCOL.md 7.4) and ASCII, and
 * it must not carry a path, query or fragment: those are not part of an origin and would give
 * the phone and the extension different `info` values for the same credential.
 */
export function assertInfoOrigin(origin) {
  if (typeof origin !== 'string' || origin.length === 0) fail('origin: empty');
  if (!isPrintableAscii(origin)) fail('origin: non-ASCII input');
  // A canonical origin (PROTOCOL.md 7.4) is lowercase throughout: scheme, host (punycode when it
  // was unicode) and any port. An uppercase spelling is a different byte string, so it would hash
  // to a different `info` than the one the phone computes from the same page.
  if (!/^[a-z][a-z0-9+.-]*:\/\/[a-z0-9.\[\]:_-]+$/.test(origin)) fail('origin: not a lowercase scheme://authority');
  if (/[/?#]/.test(origin.slice(origin.indexOf('://') + 3))) fail('origin: path, query or fragment present');
  return origin;
}


/** Unix seconds -> 8 lowercase hex characters (PROTOCOL.md 4.8 `expiry`). */
export function expiryHexFromUnix(unixSeconds) {
  if (!Number.isInteger(unixSeconds) || unixSeconds < 0 || unixSeconds > 0xffffffff) {
    fail(`expiry ${unixSeconds} does not fit in an unsigned 32-bit second`);
  }
  return unixSeconds.toString(16).padStart(EXPIRY_HEX_CHARS, '0');
}

export function unixFromExpiryHex(expiryHex) {
  if (typeof expiryHex !== 'string' || expiryHex.length !== EXPIRY_HEX_CHARS || !/^[0-9a-f]+$/.test(expiryHex)) {
    fail(`expiry must be ${EXPIRY_HEX_CHARS} lowercase hex characters`);
  }
  return Number.parseInt(expiryHex, 16);
}

/** The unhashed `info` input, exposed so a test can compare it against a vector byte for byte. */
export async function buildInfoRaw({ sessionIdHex, origin, expiryHex }) {
  assertSessionId(sessionIdHex);
  assertInfoOrigin(origin);
  if (typeof expiryHex !== 'string' || expiryHex.length !== EXPIRY_HEX_CHARS || !/^[0-9a-f]+$/.test(expiryHex)) {
    fail(`expiry must be ${EXPIRY_HEX_CHARS} lowercase hex characters`);
  }
  const parts = [
    utf8(PROTOCOL_VERSION_LABEL),
    len32be(sessionIdHex.length),
    utf8(sessionIdHex),
    len32be(origin.length),
    utf8(origin),
    len32be(expiryHex.length),
    utf8(expiryHex),
  ];
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const raw = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    raw.set(p, at);
    at += p.byteLength;
  }
  return raw;
}

/** The 32-byte HPKE `info`. */
export async function buildInfo(args) {
  return sha256(await buildInfoRaw(args));
}
