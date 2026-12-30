/**
 * Pockpass HPKE Test Vector Generator v3.3
 *
 * Generates reproducible HPKE test vectors for the pockpass protocol spec v3.3.
 *
 * Info parameter:
 *   info = SHA-256(version_label || len32be(session_id) || session_id
 *                                || len32be(origin)     || origin
 *                                || len32be(expiry)     || expiry)
 *
 * Credential format (512 bytes, UTF-8 length-prefixed, NO origin field):
 *   type (1B) | username_len (1B) | username (UTF-8) | pad |
 *   password_len (1B) | password (UTF-8) | pad |
 *   origin_len (1B) | origin (UTF-8) | pad to 512B
 *
 * QR binary layout:
 *   version (1B) | session_id (16B) | public_key (32B) | origin_len (1B) | origin | expiry (4B)
 *   = 54 + origin_len bytes
 *
 * Ack plaintext (31 bytes):
 *   status (1B) | session_id_prefix (4B) | error_code (1B) | reserved (25B)
 *
 * Ephemeral key: derived deterministically from a seed via KEM.deriveKeyPair(),
 * passed to createSenderContext as the `ekm` parameter (hpke-js test-only mode).
 * When ekm is a CryptoKeyPair, hpke-js uses it directly as the ephemeral key,
 * so enc == serializePublicKey(ekm.publicKey).
 *
 * Exporter context: passed as explicit UTF-8 bytes (not a string).
 *
 * RFC 9180 §7.1.3: deriveKeyPair(ikm) — derives a keypair from input keying material.
 * hpke-js §createSenderContext: ekm parameter (testing only).
 *
 * Usage:
 *   cd docs/vectors
 *   node gen-vectors.js
 *
 * Dependencies:
 *   npm install @hpke/core@1.10.1 @hpke/dhkem-x25519@1.8.1
 */

import {
  Aes256Gcm,
  CipherSuite,
  HkdfSha256,
} from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

// ── Helpers ──────────────────────────────────────────────────────────────────

function bytesToHex(b) {
  return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(h) {
  const bytes = new Uint8Array(h.length / 2);
  for (let i = 0; i < h.length; i += 2) {
    bytes[i / 2] = parseInt(h.substring(i, i + 2), 16);
  }
  return bytes;
}

function asciiToBytes(s) {
  return new TextEncoder().encode(s);
}

function utf8ToBytes(s) {
  return new TextEncoder().encode(s);
}

function lenPrefix32be(s) {
  const raw = asciiToBytes(s);
  const result = new Uint8Array(4 + raw.byteLength);
  result[0] = (raw.byteLength >>> 24) & 0xff;
  result[1] = (raw.byteLength >>> 16) & 0xff;
  result[2] = (raw.byteLength >>> 8) & 0xff;
  result[3] = raw.byteLength & 0xff;
  result.set(raw, 4);
  return result;
}

function base64urlEncode(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256(data) {
  const hashBuf = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(hashBuf);
}

function hexDump(bytes, lineLen = 16) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += lineLen) {
    const chunk = bytes.slice(i, i + lineLen);
    const hex = Array.from(chunk).map((x) => x.toString(16).padStart(2, "0")).join(" ");
    lines.push(hex.padEnd(lineLen * 3 - 1));
  }
  return lines.join("\n");
}

// ── Fixed inputs (for reproducibility) ───────────────────────────────────────

const EXT_SEED_HEX = "7357bc70e6c39c9fb33488b6378c36a628fd5beef3c8b8d9d6e3f35e5f6bb624";
const EPHEMERAL_SEED_HEX = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2";

const SESSION_ID_HEX = "a3a4a5a6a7a8a9aaabacadaeafb0b1b2";
const SESSION_ID_BYTES = hexToBytes(SESSION_ID_HEX);
const ORIGIN = "https://bank.example.com";
const EXPIRY_UNIX = 1735689600; // 2025-01-01T00:00:00Z
const EXPIRY_HEX = "67748580";

// ── Build info (SHA-256 of length-prefixed fields) ───────────────────────────

const versionLabel = "pockpass-v1";
const infoRaw = new Uint8Array([
  ...asciiToBytes(versionLabel),
  ...lenPrefix32be(SESSION_ID_HEX),
  ...lenPrefix32be(ORIGIN),
  ...lenPrefix32be(EXPIRY_HEX),
]);
const infoBytes = await sha256(infoRaw);

// ── QR binary payload ────────────────────────────────────────────────────────

const originBytes = utf8ToBytes(ORIGIN);

// The QR binary payload builder (§4.8) is factored out so the step-8 expiry-window
// vectors below build real, otherwise-identical payloads instead of a second copy of
// the layout that could drift from this one.
const EXT_PUBLIC_KEY_HEX = "475a431e5e0f7a19112dc2fa1ffd2371ecd38f54af46814bf0b27e1ebd6a0d58";

function expiryToBytes32be(unix) {
  return new Uint8Array([(unix >>> 24) & 0xff, (unix >>> 16) & 0xff, (unix >>> 8) & 0xff, unix & 0xff]);
}

function buildQrPayloadBinary(origin, expiryUnix) {
  const originBin = utf8ToBytes(origin);
  const payload = new Uint8Array(54 + originBin.byteLength);
  let offset = 0;
  payload[offset++] = 0x01; // version
  payload.set(SESSION_ID_BYTES, offset); offset += 16;
  payload.set(hexToBytes(EXT_PUBLIC_KEY_HEX), offset); offset += 32;
  payload[offset++] = originBin.byteLength;
  payload.set(originBin, offset); offset += originBin.byteLength;
  payload.set(expiryToBytes32be(expiryUnix), offset); offset += 4;
  return payload;
}

const qrPayload = buildQrPayloadBinary(ORIGIN, EXPIRY_UNIX);
const qrBase64url = base64urlEncode(qrPayload);

// ── Step-8 clock-window vectors (PROTOCOL.md 4.8) ────────────────────────────
// The phone accepts an expiry iff now - tolerance <= expiry <= now + max_ttl + tolerance.
// Every vector below is a well-formed payload whose only unusual field is expiry.
const QR_MAX_TTL_SECONDS = 120;
const QR_CLOCK_TOLERANCE_SECONDS = 30;

const expiryWindowVectors = [
  { now: 1709683200, expiry: 1709683170, reason: "exactly now - tolerance, the past-side boundary" },
  { now: 1709683200, expiry: 1709683169, reason: "1 s older than the tolerance window" },
  { now: 1709683200, expiry: 1709683200, reason: "expiry == now, no tolerance consumed" },
  { now: 1709683200, expiry: 1709683350, reason: "exactly now + max_ttl + tolerance, the future-side boundary" },
  { now: 1709683200, expiry: 1709683351, reason: "1 s beyond the maximum lifetime" },
  { now: 1709683200, expiry: 4294967295, reason: "maximum encodable uint32 expiry, far beyond the window" },
].map((v) => {
  const payload = buildQrPayloadBinary(ORIGIN, v.expiry);
  const accepted =
    v.expiry >= v.now - QR_CLOCK_TOLERANCE_SECONDS && v.expiry <= v.now + QR_MAX_TTL_SECONDS + QR_CLOCK_TOLERANCE_SECONDS;
  return {
    ...v,
    expect_reject: !accepted,
    payload_hex: bytesToHex(payload),
    payload_size_bytes: payload.byteLength,
    payload_base64url: base64urlEncode(payload),
  };
});

// ── Credential plaintext (512 bytes, UTF-8 length-prefixed, NO origin) ───────

const username = "admin";
const password = "xK9#mP2$vL5nQ8wR";
const usernameBytes = utf8ToBytes(username);
const passwordBytes = utf8ToBytes(password);

// Layout:
//   0:        type (1B) = 0x01 (not ASCII "1" which is 0x31)
//   1:        username_len (1B)
//   2..N:     username (UTF-8)
//   N+2..131: username_pad (null bytes to offset 132)
//   132:      password_len (1B)
//   133..M:   password (UTF-8)
//   M+1..261: password_pad (null bytes to offset 262)
//   262:      padding (250B) — origin is NOT stored anywhere in this layout (§7.1)
//   263..511: padding (null bytes to 512)
//
// NOTE: Origin is removed from the credential plaintext because it is already
// bound via the HPKE info parameter (§4.3). The phone verifies origin from the
// QR code; the extension verifies origin from the QR code. No redundant copy
// is needed in the credential.
//
// Username and password are limited to 127 bytes each (length byte is uint8).
// The phone MUST refuse to store credentials with username or password exceeding
// 127 bytes.

const credType = new Uint8Array([0x01]);
const usernamePadLen = 132 - (2 + usernameBytes.byteLength);
const passwordPadLen = 262 - (133 + passwordBytes.byteLength);

const credential = new Uint8Array(512);
let credOffset = 0;

credential[credOffset++] = 0x01; // type (0x01, not ASCII "1" = 0x31)
credential[credOffset++] = usernameBytes.byteLength;
credential.set(usernameBytes, credOffset); credOffset += usernameBytes.byteLength;
credential.fill(0x00, credOffset, credOffset + usernamePadLen); credOffset += usernamePadLen;
credential[credOffset++] = passwordBytes.byteLength;
credential.set(passwordBytes, credOffset); credOffset += passwordBytes.byteLength;
credential.fill(0x00, credOffset, credOffset + passwordPadLen); credOffset += passwordPadLen;
// offset 262: the first padding byte (§7.1 reserves 262..511 for padding)
credential[credOffset++] = 0x00;
// remaining padding
credential.fill(0x00, credOffset, 512);

// ── Cipher suite ─────────────────────────────────────────────────────────────

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

// ── Derive extension keypair (deterministic) ─────────────────────────────────

const extSeed = hexToBytes(EXT_SEED_HEX);
const ephemeralSeed = hexToBytes(EPHEMERAL_SEED_HEX);

const extKeypair = await suite.kem.deriveKeyPair(extSeed.buffer);

const extPubKey = new Uint8Array(await suite.kem.serializePublicKey(extKeypair.publicKey));
const extPrivKey = new Uint8Array(await suite.kem.serializePrivateKey(extKeypair.privateKey));

// ── Derive deterministic ephemeral keypair ───────────────────────────────────

const ephemeralKeypair = await suite.kem.deriveKeyPair(ephemeralSeed.buffer);
const expectedEnc = new Uint8Array(
  await suite.kem.serializePublicKey(ephemeralKeypair.publicKey)
);

// ── HPKE Base mode encryption ────────────────────────────────────────────────

const sender = await suite.createSenderContext({
  recipientPublicKey: extKeypair.publicKey,
  info: infoBytes.buffer,
  ekm: ephemeralKeypair,
});

const ciphertext = await sender.seal(credential);

const encBytes = new Uint8Array(sender.enc);
const ctBytes = new Uint8Array(ciphertext);

// ── HPKE Base mode decryption ────────────────────────────────────────────────

const recipient = await suite.createRecipientContext({
  recipientKey: extKeypair.privateKey,
  enc: new Uint8Array(sender.enc).buffer,
  info: infoBytes.buffer,
});

const decrypted = await recipient.open(ciphertext);
const decryptedBytes = new Uint8Array(decrypted);

// ── Exporter secret ──────────────────────────────────────────────────────────

const exporterContextBytes = utf8ToBytes("pockpass-ack-exporter");
const exporterSecret = await recipient.export(exporterContextBytes, 32);

// ── Ack plaintext (31 bytes) ────────────────────────────────────────────────

// Layout:
//   0:        status (1B) = 0x00 (success)
//   1..4:     session_id_prefix (4B) — first 4 bytes of session ID
//   5:        error_code (1B) = 0x00 (none)
//   6..30:    reserved (25B) — zeroed
// Total: 31 bytes

const ackPlaintext = new Uint8Array(31);
ackPlaintext[0] = 0x00; // status = success
ackPlaintext.set(SESSION_ID_BYTES.slice(0, 4), 1);
ackPlaintext[5] = 0x00; // error_code = none
// reserved bytes already zeroed

// ── Rejection tests ──────────────────────────────────────────────────────────

const wrongInfoRaw = new Uint8Array([
  ...asciiToBytes(versionLabel),
  ...lenPrefix32be(SESSION_ID_HEX),
  ...lenPrefix32be("https://evil.com"),
  ...lenPrefix32be(EXPIRY_HEX),
]);
const wrongInfoBytes = await sha256(wrongInfoRaw);

let infoMismatchResult = "FAIL";
try {
  const r2 = await suite.createRecipientContext({
    recipientKey: extKeypair.privateKey,
    enc: sender.enc,
    info: wrongInfoBytes.buffer,
  });
  await r2.open(ciphertext);
} catch (e) {
  infoMismatchResult = "Correctly rejected";
}

const wrongSeed = new Uint8Array(32).fill(0xff);
const wrongKeypair = await suite.kem.deriveKeyPair(wrongSeed.buffer);

let wrongKeyResult = "FAIL";
try {
  const r3 = await suite.createRecipientContext({
    recipientKey: wrongKeypair.privateKey,
    enc: sender.enc,
    info: infoBytes.buffer,
  });
  await r3.open(ciphertext);
} catch (e) {
  wrongKeyResult = "Correctly rejected";
}

// ── Print all output ─────────────────────────────────────────────────────────

console.log("=== QR Binary Payload ===");
console.log(`  origin = "${ORIGIN}" (${originBytes.byteLength} bytes)`);
console.log(`  binary_size = ${qrPayload.byteLength} bytes`);
console.log(`  binary_hex = ${bytesToHex(qrPayload)}`);
console.log(`  base64url = "${qrBase64url}" (${qrBase64url.length} characters)`);
console.log(`  base64url_hex = ${bytesToHex(new Uint8Array(qrBase64url.split("").map(c => c.charCodeAt(0))))}`);
console.log(`  hex_dump:`);
console.log(hexDump(qrPayload));

console.log("\n=== QR Expiry Boundary Vectors ===");
const now = 1735689600; // 2025-01-01T00:00:00Z
console.log(`  now = ${now}`);
console.log(`  expiry = ${EXPIRY_UNIX}`);
console.log(`  expiry - now = ${EXPIRY_UNIX - now} seconds (should be 0, within tolerance)`);
console.log(`  Boundary 1: now > expiry + 30 => ${now} > ${EXPIRY_UNIX + 30} => ${now > EXPIRY_UNIX + 30} (should be false)`);
console.log(`  Boundary 2: expiry > now + 120 + 30 => ${EXPIRY_UNIX} > ${now + 150} => ${EXPIRY_UNIX > now + 150} (should be false)`);
console.log(`  Reject if now > expiry + 30 (expired with 30s tolerance)`);
console.log(`  Reject if expiry > now + 120 + 30 (too far in future: max TTL 120s + 30s tolerance)`);

// Test boundary: 5 minutes after expiry (should reject)
const fiveMinAfter = EXPIRY_UNIX + 300;
console.log(`\n  Test: 5 minutes after expiry`);
console.log(`    now = ${fiveMinAfter}, expiry = ${EXPIRY_UNIX}`);
console.log(`    now > expiry + 30 => ${fiveMinAfter} > ${EXPIRY_UNIX + 30} => ${fiveMinAfter > EXPIRY_UNIX + 30} (should be true => reject)`);

// Test boundary: 200 seconds in future (should reject, > 120+30=150)
const twoHundredSecFuture = now + 200;
console.log(`\n  Test: 200 seconds in future`);
console.log(`    now = ${now}, expiry = ${twoHundredSecFuture}`);
console.log(`    expiry > now + 150 => ${twoHundredSecFuture} > ${now + 150} => ${twoHundredSecFuture > now + 150} (should be true => reject)`);

// Test boundary: 100 seconds in future (should NOT reject, <= 120+30=150)
const oneHundredSecFuture = now + 100;
console.log(`\n  Test: 100 seconds in future`);
console.log(`    now = ${now}, expiry = ${oneHundredSecFuture}`);
console.log(`    expiry > now + 150 => ${oneHundredSecFuture} > ${now + 150} => ${oneHundredSecFuture > now + 150} (should be false => accept)`);

console.log("\n=== Credential Plaintext (512 bytes, no origin) ===");
console.log(`  type = 0x01 (not 0x31 = ASCII "1")`);
console.log(`  username = "${username}" (${usernameBytes.byteLength} bytes)`);
console.log(`  password = "${password}" (${passwordBytes.byteLength} bytes)`);
console.log(`  origin = NOT STORED in credential (bound via HPKE info §4.3)`);
console.log(`  total_size = ${credential.byteLength} bytes`);
console.log(`  credential_hex = ${bytesToHex(credential)}`);
console.log(`  credential_first_64_bytes_hex = ${bytesToHex(credential.slice(0, 64))}`);
console.log(`  credential_hex_dump (first 128 bytes):`);
console.log(hexDump(credential.slice(0, 128)));

console.log("\n=== Ack Plaintext (31 bytes) ===");
console.log(`  status = 0x00 (success)`);
console.log(`  session_id_prefix = ${bytesToHex(SESSION_ID_BYTES.slice(0, 4))}`);
console.log(`  error_code = 0x00 (none)`);
console.log(`  reserved = ${bytesToHex(ackPlaintext.slice(6, 31))} (25 bytes, zeroed)`);
console.log(`  total_size = ${ackPlaintext.byteLength} bytes (1 + 4 + 1 + 25)`);
console.log(`  ack_hex = ${bytesToHex(ackPlaintext)}`);
console.log(`  ack_hex_dump:`);
console.log(hexDump(ackPlaintext));
console.log(`  encrypted_ack_format = nonce(12B) || encrypted_31B || tag(16B) = 59 bytes total`);

console.log("\n=== Info ===");
console.log(`  version_label = "${versionLabel}"`);
console.log(`  session_id_hex = ${SESSION_ID_HEX}`);
console.log(`  origin = "${ORIGIN}"`);
console.log(`  expiry_hex = ${EXPIRY_HEX}`);
console.log(`  info_raw_hex = ${bytesToHex(infoRaw)}`);
console.log(`  info_raw_length = ${infoRaw.byteLength} bytes`);
console.log(`  info_hex = ${bytesToHex(infoBytes)}`);

console.log("\n=== Keys ===");
console.log(`  ext_seed_hex = ${EXT_SEED_HEX}`);
console.log(`  ext_public_key_hex = ${bytesToHex(extPubKey)}`);
console.log(`  ext_private_key_hex = ${bytesToHex(extPrivKey)}`);
console.log(`  ephemeral_seed_hex = ${EPHEMERAL_SEED_HEX}`);
console.log(`  ephemeral_public_key_hex = ${bytesToHex(expectedEnc)}`);

console.log("\n=== HPKE Encryption ===");
console.log(`  enc_hex = ${bytesToHex(encBytes)}`);
console.log(`  ciphertext_hex = ${bytesToHex(ctBytes)}`);
console.log(`  full_message_hex = ${bytesToHex(new Uint8Array([...encBytes, ...ctBytes]))}`);
console.log(`  enc_length = ${encBytes.byteLength} bytes`);
console.log(`  ciphertext_length = ${ctBytes.byteLength} bytes`);

const encAsHex = bytesToHex(encBytes);
const expectedEncHex = bytesToHex(expectedEnc);
const encMatches = encAsHex === expectedEncHex;
console.log(`  enc == ephemeral pubkey from seed: ${encMatches}`);
if (!encMatches) {
  console.log(`  ERROR: enc (${encAsHex}) != expected (${expectedEncHex})`);
  process.exit(1);
}

console.log("\n=== HPKE Decryption ===");
console.log(`  decrypted_length = ${decryptedBytes.byteLength} bytes`);
console.log(`  matches_credential = ${bytesToHex(decryptedBytes) === bytesToHex(credential)}`);
console.log(`  decrypted_type = 0x${decryptedBytes[0].toString(16)}`);
console.log(`  decrypted_username = "${new TextDecoder().decode(decryptedBytes.slice(2, 2 + decryptedBytes[1]))}"`);
console.log(`  decrypted_password = "${new TextDecoder().decode(decryptedBytes.slice(133, 133 + decryptedBytes[132]))}"`);

console.log("\n=== Exporter ===");
console.log(`  exporter_context_hex = ${bytesToHex(exporterContextBytes)}`);
console.log(`  exporter_context_utf8 = "pockpass-ack-exporter"`);
console.log(`  exporter_context_length = ${exporterContextBytes.byteLength} bytes`);
console.log(`  exporter_secret_hex = ${bytesToHex(new Uint8Array(exporterSecret))}`);
console.log(`  exporter_secret_length = 32 bytes`);

console.log("\n=== Rejection Tests ===");
console.log(`  info_mismatch: ${infoMismatchResult}`);
console.log(`  wrong_key: ${wrongKeyResult}`);

// ── Structured JSON output ───────────────────────────────────────────────────

const output = {
  spec_version: "3.3.0-draft",
  ciphersuite: "DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM",
  kem_id: "0x0020",
  kdf_id: "0x0001",
  aead_id: "0x0002",
  mode: "Base (RFC 9180 Section 3.1)",
  info_format: "SHA-256(version_label || len32be(session_id) || session_id || len32be(origin) || origin || len32be(expiry))",
  credential_format: "512-byte fixed-size, UTF-8 length-prefixed fields (type 1B + username_len 1B + username + pad + password_len 1B + password + pad + origin_len 1B + pad). Origin is NOT stored in credential; it is bound via HPKE info (§4.3).",
  credential_limits: "username and password are limited to 127 bytes each (length byte is uint8). The phone MUST refuse to store credentials exceeding 127 bytes for either field.",
  inputs: {
    session_id_hex: SESSION_ID_HEX,
    session_id_bytes_hex: bytesToHex(SESSION_ID_BYTES),
    origin: ORIGIN,
    origin_length_bytes: originBytes.byteLength,
    expiry_unix: EXPIRY_UNIX,
    expiry_hex: EXPIRY_HEX,
    version_label: versionLabel,
    info_raw_hex: bytesToHex(infoRaw),
    info_raw_length_bytes: infoRaw.byteLength,
    info_hex: bytesToHex(infoBytes),
    info_length_bytes: infoBytes.byteLength,
    ext_seed_hex: EXT_SEED_HEX,
    ephemeral_seed_hex: EPHEMERAL_SEED_HEX,
    exporter_context_utf8: "pockpass-ack-exporter",
    exporter_context_hex: bytesToHex(exporterContextBytes),
    exporter_context_length: exporterContextBytes.byteLength,
  },
  keys: {
    ext_public_key_hex: bytesToHex(extPubKey),
    ext_private_key_hex: bytesToHex(extPrivKey),
    ephemeral_public_key_hex: bytesToHex(expectedEnc),
  },
  qr: {
    binary_size_bytes: qrPayload.byteLength,
    binary_hex: bytesToHex(qrPayload),
    base64url: qrBase64url,
    base64url_length_chars: qrBase64url.length,
    expiry_window: {
      max_ttl_seconds: QR_MAX_TTL_SECONDS,
      clock_tolerance_seconds: QR_CLOCK_TOLERANCE_SECONDS,
      accept_rule: "accept iff now - clock_tolerance_seconds <= expiry <= now + max_ttl_seconds + clock_tolerance_seconds",
      vectors: expiryWindowVectors,
    },
  },
  credential: {
    type: "0x01",
    username: username,
    password: password,
    origin_stored: false,
    origin_bound_via: "HPKE info (§4.3)",
    total_size_bytes: credential.byteLength,
    credential_hex: bytesToHex(credential),
    credential_first_64_hex: bytesToHex(credential.slice(0, 64)),
  },
  encryption: {
    enc_hex: bytesToHex(encBytes),
    ciphertext_hex: bytesToHex(ctBytes),
    full_message_hex: bytesToHex(new Uint8Array([...encBytes, ...ctBytes])),
    enc_length_bytes: encBytes.byteLength,
    ciphertext_length_bytes: ctBytes.byteLength,
    tag_length_bytes: 16,
  },
  decryption: {
    decrypted_length_bytes: decryptedBytes.byteLength,
    matches_credential: bytesToHex(decryptedBytes) === bytesToHex(credential),
    decrypted_type: `0x${decryptedBytes[0].toString(16)}`,
    decrypted_username: new TextDecoder().decode(decryptedBytes.slice(2, 2 + decryptedBytes[1])),
    decrypted_password: new TextDecoder().decode(decryptedBytes.slice(133, 133 + decryptedBytes[132])),
  },
  exporter: {
    exporter_context_hex: bytesToHex(exporterContextBytes),
    exporter_length: 32,
    exporter_secret_hex: bytesToHex(new Uint8Array(exporterSecret)),
  },
  ack: {
    status: "0x00 (success)",
    session_id_hex: bytesToHex(SESSION_ID_BYTES.slice(0, 4)),
    error_code: "0x00 (none)",
    plaintext_hex: bytesToHex(ackPlaintext),
    plaintext_length_bytes: 31,
    encrypted_format: "nonce(12B) || encrypted_31B || tag(16B) = 59 bytes total",
  },
  rejection_tests: {
    info_mismatch: infoMismatchResult,
    wrong_key: wrongKeyResult,
  },
};

console.log("\n=== JSON output ===");
console.log(JSON.stringify(output, null, 2));

// ── Write output files ───────────────────────────────────────────────────────

const outDir = path.dirname(fileURLToPath(import.meta.url));
fs.writeFileSync(path.join(outDir, "vectors.json"), JSON.stringify(output, null, 2) + "\n");
fs.writeFileSync(path.join(outDir, "qr-binary.bin"), qrPayload);
fs.writeFileSync(path.join(outDir, "qr-base64url.txt"), qrBase64url);
