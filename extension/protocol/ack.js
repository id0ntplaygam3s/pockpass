/**
 * The acknowledgment of PROTOCOL.md 4.7: the one frame the extension sends back to the phone.
 *
 * It is not HPKE-encrypted. It is AES-256-GCM under the key the HPKE exporter derived
 * (`export("pockpass-ack-exporter", 32)` on the recipient context, protocol/hpke.js), with a
 * random 96-bit nonce and the fixed AAD "pockpass-ack", and it travels through the relay as an
 * opaque binary frame `nonce || ciphertext || tag`.
 *
 * The 31-byte plaintext layout is the one the shared cross-implementation case builder uses
 * (docs/vectors/cross-impl-lib.mjs:98 `buildAckPlaintext`), because PROTOCOL.md 4.7 specifies the
 * AEAD wrapper but not the inner table. Both reference stacks seal and open that table, so the
 * extension mirrors it; the gap is recorded rather than invented around.
 *
 *   offset 0      status      1 byte   0x00 = credential filled, 0x01 = the extension failed
 *   offset 1..4   session     4 bytes  the first four bytes of the session id, so a phone that
 *                                      holds several sessions can tell which one this ack answers
 *   offset 5      error_code  1 byte   0x00: no non-zero code is defined by the protocol
 *   offset 6..30  reserved    25 bytes zero, and a non-zero byte is a rejected ack
 */

import { ACK_AAD, assertSessionId } from './info.js';
import { AEAD_TAG_BYTES } from './frames.js';
import { constantTimeEqual, fromHex, randomBytes, toHex, utf8 } from './bytes.js';

export const ACK_PLAINTEXT_BYTES = 31;
export const ACK_NONCE_BYTES = 12;
export const ACK_FRAME_BYTES = ACK_NONCE_BYTES + ACK_PLAINTEXT_BYTES + AEAD_TAG_BYTES; // 59
export const ACK_STATUS_SUCCESS = 0x00;
export const ACK_STATUS_FAILURE = 0x01;
export const ACK_ERROR_CODE_NONE = 0x00;
export const ACK_SESSION_PREFIX_BYTES = 4;
export const ACK_RESERVED_BYTES = 25;

export class AckError extends Error {}

const fail = (reason) => {
  throw new AckError(reason);
};

/** The 31-byte ack plaintext. */
export function buildAckPlaintext(sessionIdHex, status = ACK_STATUS_SUCCESS, errorCode = ACK_ERROR_CODE_NONE) {
  const sessionId = assertSessionId(sessionIdHex);
  if (status !== ACK_STATUS_SUCCESS && status !== ACK_STATUS_FAILURE) fail(`ack status ${status} is not 0x00 or 0x01`);
  if (errorCode !== ACK_ERROR_CODE_NONE) fail('no non-zero ack error_code is defined by the protocol');
  const pt = new Uint8Array(ACK_PLAINTEXT_BYTES);
  pt[0] = status;
  pt.set(sessionId.subarray(0, ACK_SESSION_PREFIX_BYTES), 1);
  pt[5] = errorCode;
  return pt;
}

/** Parse and validate the ack plaintext a phone would read. */
export function parseAckPlaintext(bytes) {
  if (!(bytes instanceof Uint8Array)) fail('ack plaintext is not a byte string');
  if (bytes.byteLength !== ACK_PLAINTEXT_BYTES) fail(`ack plaintext is ${bytes.byteLength} bytes, not ${ACK_PLAINTEXT_BYTES}`);
  if (bytes[0] !== ACK_STATUS_SUCCESS && bytes[0] !== ACK_STATUS_FAILURE) fail(`ack status 0x${bytes[0].toString(16).padStart(2, '0')} is undefined`);
  if (bytes[5] !== ACK_ERROR_CODE_NONE) fail(`ack error_code 0x${bytes[5].toString(16).padStart(2, '0')} is undefined`);
  for (let i = 6; i < ACK_PLAINTEXT_BYTES; i++) {
    if (bytes[i] !== 0x00) fail(`reserved ack byte at ${i} is not zero`);
  }
  return {
    status: bytes[0],
    sessionPrefixHex: toHex(bytes.subarray(1, 1 + ACK_SESSION_PREFIX_BYTES)),
    errorCode: bytes[5],
  };
}

const importAckKey = (keyBytes, usage) =>
  globalThis.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [usage]);

/**
 * Seal an ack (the extension side). `nonceBytes` is optional so a vector test can pin the nonce;
 * production always passes a CSPRNG one.
 */
export async function sealAck({ sessionIdHex, status = ACK_STATUS_SUCCESS, ackKeyBytes, nonceBytes = null }) {
  const key = asBytes(ackKeyBytes, 'ack key');
  if (key.byteLength !== 32) fail('ack key must be 32 bytes');
  const nonce = nonceBytes === null ? randomBytes(ACK_NONCE_BYTES) : asBytes(nonceBytes, 'ack nonce');
  if (nonce.byteLength !== ACK_NONCE_BYTES) fail(`ack nonce must be ${ACK_NONCE_BYTES} bytes`);
  const plaintext = buildAckPlaintext(sessionIdHex, status);
  const cryptoKey = await importAckKey(key, 'encrypt');
  const cipherText = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: utf8(ACK_AAD), tagLength: 128 },
      cryptoKey,
      plaintext,
    ),
  );
  // SubtleCrypto returns ciphertext || tag, which is the order the frame layout wants.
  const body = cipherText.subarray(0, cipherText.byteLength - AEAD_TAG_BYTES);
  const tag = cipherText.subarray(cipherText.byteLength - AEAD_TAG_BYTES);
  const frame = new Uint8Array(ACK_FRAME_BYTES);
  frame.set(nonce, 0);
  frame.set(body, ACK_NONCE_BYTES);
  frame.set(tag, ACK_NONCE_BYTES + body.byteLength);
  return { frame, nonce, ciphertext: body, tag, plaintext };
}

/** Open an ack (the phone side, and the ack gate in extension/test/). */
export async function openAck({ frameBytes, ackKeyBytes, sessionIdHex }) {
  const frame = asBytes(frameBytes, 'ack frame');
  const key = asBytes(ackKeyBytes, 'ack key');
  if (key.byteLength !== 32) fail('ack key must be 32 bytes');
  if (frame.byteLength !== ACK_FRAME_BYTES) fail(`ack frame is ${frame.byteLength} bytes, not ${ACK_FRAME_BYTES}`);
  const nonce = frame.subarray(0, ACK_NONCE_BYTES);
  const body = frame.subarray(ACK_NONCE_BYTES, frame.byteLength - AEAD_TAG_BYTES);
  const tag = frame.subarray(frame.byteLength - AEAD_TAG_BYTES);
  const cryptoKey = await importAckKey(key, 'decrypt');
  let plain;
  try {
    plain = new Uint8Array(
      await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: utf8(ACK_AAD), tagLength: 128 },
        cryptoKey,
        concatBytes(body, tag),
      ),
    );
  } catch {
    fail('ack did not authenticate under the exporter key and the "pockpass-ack" AAD');
  }
  const parsed = parseAckPlaintext(plain);
  if (sessionIdHex !== undefined) {
    const want = assertSessionId(sessionIdHex).subarray(0, ACK_SESSION_PREFIX_BYTES);
    if (!constantTimeEqual(want, fromHex(parsed.sessionPrefixHex, 'session prefix'))) {
      fail('ack answers a different session than the one it was checked against');
    }
  }
  return parsed;
}

const concatBytes = (a, b) => {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
};

function asBytes(value, label) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return fromHex(value, label);
  fail(`${label} is neither bytes nor lowercase hex`);
}
