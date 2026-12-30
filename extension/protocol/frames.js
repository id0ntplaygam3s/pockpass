/**
 * Binary frame layout (PROTOCOL.md 5.4.3, 4.5, 4.6, 7.1).
 *
 * The relay carries E2E frames as opaque bytes: it reads no field inside them and it caps how
 * many may cross a session (`e2eFrameCap = 2`, relay/session.go). The two legal shapes are
 * directional, and the direction is what makes a length check meaningful:
 *
 *   phone -> extension  enc (32) || AES-256-GCM ciphertext (512) || tag (16)  = 560 bytes
 *   extension -> phone  nonce (12) || AES-256-GCM ciphertext (31) || tag (16)  =  59 bytes
 *
 * 512 is the fixed credential table of 7.1 and 31 is the fixed ack plaintext of protocol/ack.js,
 * so each direction has exactly one legal frame length. A frame that arrives at the extension
 * with the ack's length is a protocol violation - the extension does not receive acks - and it is
 * rejected before any cryptographic work happens.
 */

import { CREDENTIAL_BYTES } from './credential.js';
import { fromHex } from './bytes.js';

export const HPKE_ENC_BYTES = 32; // serialized X25519 encapsulation, PROTOCOL.md 4.5
export const AEAD_TAG_BYTES = 16; // AES-256-GCM tag
export const CREDENTIAL_FRAME_BYTES = HPKE_ENC_BYTES + CREDENTIAL_BYTES + AEAD_TAG_BYTES; // 560
export const RELAY_MAX_BINARY_FRAME_BYTES = 10_000; // relay/config.go maxBinaryFrameBytes
export const RELAY_MIN_BINARY_FRAME_BYTES = 1;
export const RELAY_E2E_FRAME_CAP = 2; // relay/config.go e2eFrameCap

export class FrameError extends Error {}

const fail = (reason) => {
  throw new FrameError(reason);
};

/**
 * Split an inbound binary frame into the encapsulation and the ciphertext-with-tag.
 *
 * Exact length is required: 560 bytes is the only length a credential frame can have, and a
 * phone that sends 559 or 561 bytes has either truncated the table or appended data the protocol
 * does not define.
 */
export function parseCredentialFrame(bytes) {
  const frame = asBytes(bytes, 'binary frame');
  if (frame.byteLength < RELAY_MIN_BINARY_FRAME_BYTES) fail('binary frame is empty');
  if (frame.byteLength > RELAY_MAX_BINARY_FRAME_BYTES) {
    fail(`binary frame is ${frame.byteLength} bytes, over the relay's ${RELAY_MAX_BINARY_FRAME_BYTES}-byte limit`);
  }
  if (frame.byteLength !== CREDENTIAL_FRAME_BYTES) {
    fail(`inbound binary frame is ${frame.byteLength} bytes; a credential frame is exactly ${CREDENTIAL_FRAME_BYTES}`);
  }
  return {
    enc: frame.subarray(0, HPKE_ENC_BYTES),
    ciphertextWithTag: frame.subarray(HPKE_ENC_BYTES),
  };
}

/** Assemble a credential frame. Used by the phone simulator that stands in for the app. */
export function buildCredentialFrame({ encBytes, ciphertextWithTag }) {
  const enc = asBytes(encBytes, 'enc');
  const ct = asBytes(ciphertextWithTag, 'ciphertext');
  if (enc.byteLength !== HPKE_ENC_BYTES) fail(`enc is ${enc.byteLength} bytes, not ${HPKE_ENC_BYTES}`);
  if (ct.byteLength !== CREDENTIAL_BYTES + AEAD_TAG_BYTES) {
    fail(`ciphertext is ${ct.byteLength} bytes, not ${CREDENTIAL_BYTES + AEAD_TAG_BYTES}`);
  }
  const frame = new Uint8Array(CREDENTIAL_FRAME_BYTES);
  frame.set(enc, 0);
  frame.set(ct, HPKE_ENC_BYTES);
  return frame;
}

/** Split an outbound ack frame the relay will forward untouched. */
export function buildAckFrame({ nonceBytes, ciphertextWithTag }) {
  const nonce = asBytes(nonceBytes, 'nonce');
  const ct = asBytes(ciphertextWithTag, 'ciphertext');
  if (ct.byteLength < AEAD_TAG_BYTES) fail('ciphertext is shorter than the AEAD tag');
  const frame = new Uint8Array(nonce.byteLength + ct.byteLength);
  frame.set(nonce, 0);
  frame.set(ct, nonce.byteLength);
  return frame;
}

function asBytes(value, label) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return fromHex(value, label);
  fail(`${label} is neither bytes nor lowercase hex`);
}
