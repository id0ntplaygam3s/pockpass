/**
 * The fixed 512-byte credential table (PROTOCOL.md 7.1).
 *
 * The extension only ever parses this table - the phone seals it - but the parse is written
 * against the same table the phone builds, because a lenient reader is what turns a hostile
 * phone into a credential injection: a non-zero pad, a length byte past its maximum, or a
 * reserved type byte is a rejected credential, not a credential with a surprising field.
 *
 * The origin is NOT a field of this table. It is bound into the HPKE `info` (protocol/info.js)
 * and re-checked against the page at fill time (PROTOCOL.md 7.3).
 */

import { utf8, utf8Decode } from './bytes.js';

export const CREDENTIAL_BYTES = 512;
export const CREDENTIAL_TYPE_USERNAME_PASSWORD = 0x01;
export const CREDENTIAL_FIELD_MAX_BYTES = 127;
export const USERNAME_LENGTH_OFFSET = 1;
export const USERNAME_OFFSET = 2;
export const PASSWORD_LENGTH_OFFSET = 132; // "username_pad ... to align to offset 132"
export const PASSWORD_OFFSET = 133;
export const TRAILING_PAD_OFFSET = 262; // "password_pad ... to align to offset 262"

export class CredentialError extends Error {}

const fail = (reason) => {
  throw new CredentialError(reason);
};

/** Build the 512-byte plaintext. Used by tests and by the phone-side simulator, not by the UI. */
export function buildCredential({ username, password }) {
  const user = utf8(username);
  const pass = utf8(password);
  if (user.byteLength > CREDENTIAL_FIELD_MAX_BYTES || pass.byteLength > CREDENTIAL_FIELD_MAX_BYTES) {
    fail(`username and password are each limited to ${CREDENTIAL_FIELD_MAX_BYTES} UTF-8 bytes`);
  }
  const cred = new Uint8Array(CREDENTIAL_BYTES); // zero-filled: both pads and the tail
  cred[0] = CREDENTIAL_TYPE_USERNAME_PASSWORD;
  cred[USERNAME_LENGTH_OFFSET] = user.byteLength;
  cred.set(user, USERNAME_OFFSET);
  cred[PASSWORD_LENGTH_OFFSET] = pass.byteLength;
  cred.set(pass, PASSWORD_OFFSET);
  return cred;
}

/**
 * Parse and validate the 512-byte plaintext.
 *
 * Rejections: wrong size, a reserved type byte, a length byte above 127, a non-zero pad byte
 * anywhere in the two pad regions or the 250-byte tail, or a field that is not valid UTF-8.
 */
export function parseCredential(bytes) {
  if (!(bytes instanceof Uint8Array)) fail('credential is not a byte string');
  if (bytes.byteLength !== CREDENTIAL_BYTES) fail(`credential must be exactly ${CREDENTIAL_BYTES} bytes`);
  if (bytes[0] !== CREDENTIAL_TYPE_USERNAME_PASSWORD) {
    fail(`credential type 0x${bytes[0].toString(16).padStart(2, '0')} is reserved`);
  }
  const userLen = bytes[USERNAME_LENGTH_OFFSET];
  const passLen = bytes[PASSWORD_LENGTH_OFFSET];
  if (userLen > CREDENTIAL_FIELD_MAX_BYTES) fail('username_len exceeds 127');
  if (passLen > CREDENTIAL_FIELD_MAX_BYTES) fail('password_len exceeds 127');

  // Every byte the spec calls a pad must be 0x00: the username pad runs from the end of the
  // username to offset 132, the password pad to 262, and the tail pads the block to 512.
  for (let i = USERNAME_OFFSET + userLen; i < PASSWORD_LENGTH_OFFSET; i++) {
    if (bytes[i] !== 0x00) fail(`username_pad byte at ${i} is not zero`);
  }
  for (let i = PASSWORD_OFFSET + passLen; i < CREDENTIAL_BYTES; i++) {
    if (bytes[i] !== 0x00) fail(`padding byte at ${i} is not zero`);
  }

  let username;
  let password;
  try {
    username = utf8Decode(bytes.subarray(USERNAME_OFFSET, USERNAME_OFFSET + userLen));
    password = utf8Decode(bytes.subarray(PASSWORD_OFFSET, PASSWORD_OFFSET + passLen));
  } catch {
    fail('credential field is not valid UTF-8');
  }
  return { type: bytes[0], username, password };
}
