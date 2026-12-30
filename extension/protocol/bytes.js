/**
 * Byte primitives for the Pockpass wire format.
 *
 * Every protocol module in this directory builds or parses bytes with these helpers and
 * nothing else, so the length prefixes of PROTOCOL.md 4.3, the fixed table of 7.1 and the
 * base64url text of 4.8 are constructed in exactly one place.
 *
 * No dependency is imported here: `globalThis.crypto` is what a Chromium service worker
 * (Chrome 116+) and Node 22 both provide.
 */

const LOWER_HEX = /^[0-9a-f]+$/;

/** Lowercase hex, the only hex form the protocol accepts (PROTOCOL.md 4.3, 4.8). */
export function toHex(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/**
 * Strict lowercase hex. Uppercase, odd length or non-hex characters are rejected rather
 * than silently coerced: the session id and the expiry are hashed into the HPKE `info`, so a
 * value that survived a sloppy parse would change the key (PROTOCOL.md 4.3).
 */
export function fromHex(value, label) {
  if (typeof value !== 'string' || value.length % 2 !== 0 || !LOWER_HEX.test(value)) {
    throw new TypeError(`${label}: expected lowercase hex, got ${JSON.stringify(value).slice(0, 68)}`);
  }
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function utf8(text) {
  return new TextEncoder().encode(text);
}

export function utf8Decode(bytes) {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

/** True when every byte of `text` is printable ASCII (0x21..0x7e). */
export function isPrintableAscii(text) {
  return typeof text === 'string' && !/[^\x21-\x7e]/.test(text);
}

export function concat(...parts) {
  let total = 0;
  for (const p of parts) total += p.byteLength;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.byteLength;
  }
  return out;
}

/** `len32be(n)`: 4-byte big-endian unsigned length prefix (PROTOCOL.md 4.3). */
export function len32be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`length ${n} does not fit in 32 bits`);
  }
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

/** 4-byte big-endian unsigned integer (PROTOCOL.md 4.8 `expiry`). */
export function uint32be(n) {
  return len32be(n);
}

export function readUint32be(bytes, offset) {
  if (offset + 4 > bytes.byteLength) throw new RangeError('uint32 read past end of payload');
  return (bytes[offset] * 0x1000000) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3];
}

/** base64url without padding, as PROTOCOL.md 4.8 requires. */
export function base64UrlEncode(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, Math.min(i + 8192, bytes.length)));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Strict base64url decode. Padding, the base64 `+`/`/` alphabet and any character outside
 * the URL-safe alphabet are rejected: this is the parse of a bearer secret a phone scanned,
 * so an accepting parser would accept a mangled QR (PROTOCOL.md 4.8, 6.3).
 */
export function base64UrlDecode(text, label) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new TypeError(`${label}: empty base64url`);
  }
  if (!/^[A-Za-z0-9_-]+$/.test(text)) {
    throw new TypeError(`${label}: characters outside the base64url alphabet`);
  }
  if (text.length % 4 === 1) {
    throw new TypeError(`${label}: base64url length ${text.length} cannot decode`);
  }
  const padded = text.replace(/-/g, '+').replace(/_/g, '/');
  const filled = padded + '='.repeat((4 - (padded.length % 4)) % 4);
  const binary = atob(filled);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** CSPRNG bytes. Used for session ids, ephemeral key seeds and ack nonces. */
export function randomBytes(byteLength) {
  return globalThis.crypto.getRandomValues(new Uint8Array(byteLength));
}

/** Random 128-bit session id as 32 lowercase hex characters (PROTOCOL.md 5.2). */
export function newSessionId() {
  return toHex(randomBytes(16));
}

export function constantTimeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** SHA-256 over `data` (PROTOCOL.md 4.3). */
export async function sha256(data) {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', data));
}
