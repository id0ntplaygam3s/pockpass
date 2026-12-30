/**
 * HPKE wiring for the cipher suite PROTOCOL.md 4.4 pins:
 * DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM (id 0x0020).
 *
 * The suite is the vendored `@hpke/core` + `@hpke/dhkem-x25519` pair
 * (extension/vendor/PINS.json), which is the same library docs/vectors/cross-impl-lib.mjs uses
 * to generate the cross-implementation gate, and the same RFC 9180 base mode the JVM Bouncy
 * Castle side recomputes. X25519 is implemented in JavaScript inside `@hpke/dhkem-x25519`, so
 * the extension needs no browser X25519 support; every AES-GCM and SHA-256 call goes through
 * `globalThis.crypto.subtle`, which Chrome 116 and Node 22 both provide.
 *
 * The extension is always the HPKE RECIPIENT: it holds the per-session ephemeral keypair the QR
 * advertises (PROTOCOL.md 10.6), the phone seals the credential to it, and the extension opens
 * it. The sender side exists here only as `sealCredential`, which the phone simulator in
 * extension/test/ uses to produce frames the extension side must open; the shipped UI never
 * seals a credential.
 */

import { Aes256Gcm, CipherSuite, HkdfSha256 } from '../vendor/@hpke/core/esm/mod.js';
import { DhkemX25519HkdfSha256 } from '../vendor/@hpke/dhkem-x25519/esm/mod.js';
import { fromHex, randomBytes, toHex, utf8 } from './bytes.js';
import { EXPORTER_CONTEXT } from './info.js';

export const CIPHERSUITE_ID_HEX = '0020'; // kem 0x20, kdf 0x01, aead 0x02 (PROTOCOL.md 4.4)
export const KEM_PUBLIC_KEY_BYTES = 32;
export const KEM_PRIVATE_KEY_BYTES = 32;
export const SEED_BYTES = 32;
export const EXPORTER_KEY_BYTES = 32;

export class HpkeError extends Error {}

const fail = (reason) => {
  throw new HpkeError(reason);
};

/** A fresh suite instance. One instance per session: it owns the per-context sequence numbers. */
export function createSuite() {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
}

const serializePublicKey = async (suite, publicKey) =>
  new Uint8Array(await suite.kem.serializePublicKey(publicKey));

/**
 * The recipient keypair of one pairing (PROTOCOL.md 4.5, 10.6).
 *
 * The seed is CSPRNG, it is zeroed after deriveKeyPair, and the private key is returned only as
 * the library key handle: nothing in this module serializes it to a string, so there is no byte
 * sequence to log or to persist by accident.
 */
export async function generateRecipientKeyPair() {
  const suite = createSuite();
  const seed = randomBytes(SEED_BYTES);
  try {
    return await keyPairFromSeed(suite, seed);
  } finally {
    seed.fill(0);
  }
}

/**
 * Same derivation from a fixed seed. Used by the vector gates, which must reproduce the keys
 * docs/vectors/vectors.json and docs/vectors/cross-impl-lib.mjs publish; never called by the UI.
 */
export async function deriveRecipientKeyPair(seedHex) {
  const suite = createSuite();
  const seed = fromHex(seedHex, 'seed');
  if (seed.byteLength !== SEED_BYTES) fail(`seed must be ${SEED_BYTES} bytes`);
  try {
    return await keyPairFromSeed(suite, seed);
  } finally {
    seed.fill(0);
  }
}

async function keyPairFromSeed(suite, seed) {
  const keyPair = await suite.kem.deriveKeyPair(seed);
  const publicKey = await serializePublicKey(suite, keyPair.publicKey);
  if (publicKey.byteLength !== KEM_PUBLIC_KEY_BYTES) {
    fail(`serialized public key is ${publicKey.byteLength} bytes, not ${KEM_PUBLIC_KEY_BYTES}`);
  }
  return { suite, keyPair, publicKey, publicKeyHex: toHex(publicKey) };
}

/**
 * The ephemeral (sender-side) keypair of 4.5, from a fixed seed.
 *
 * The shipped extension never seals a credential, so this exists for the phone simulator in
 * extension/test/, which has to reproduce the ephemeral keys the published vectors name. `suite`
 * is passed in so the sender context and the KEM agree on one instance. The private handle is
 * returned as the library object only; this module never turns it into bytes or text.
 */
export async function deriveEphemeralKeyPair(suite, seedHex) {
  const seed = fromHex(seedHex, 'ephemeral seed');
  if (seed.byteLength !== SEED_BYTES) fail(`ephemeral seed must be ${SEED_BYTES} bytes`);
  try {
    return await keyPairFromSeed(suite, seed);
  } finally {
    seed.fill(0);
  }
}

/** The recipient context of 4.6: `enc` from the frame, `info` from protocol/info.js. */
export async function createRecipientContext({ suite, keyPair, encBytes, infoBytes }) {
  const enc = asBytes(encBytes, 'enc');
  if (enc.byteLength !== KEM_PUBLIC_KEY_BYTES) {
    fail(`enc is ${enc.byteLength} bytes, not the ${KEM_PUBLIC_KEY_BYTES}-byte X25519 encapsulation`);
  }
  const info = asBytes(infoBytes, 'info');
  if (info.byteLength !== 32) fail(`info is ${info.byteLength} bytes, not 32`);
  return suite.createRecipientContext({ recipientKey: keyPair.privateKey, enc, info });
}

/**
 * Open one sealed credential (PROTOCOL.md 4.6).
 *
 * No AAD is passed: the credential AEAD has no associated data (4.6 as implemented by both
 * reference stacks and as the cross-implementation gate exercises it). The library enforces the
 * per-context sequence number, so opening the same frame twice on the same context fails, which
 * is the replay defence the gate names `neg_replay_second_open`.
 */
export async function openCredential(recipientContext, ciphertextWithTag) {
  const ct = asBytes(ciphertextWithTag, 'ciphertext');
  if (ct.byteLength < 16) fail('ciphertext is shorter than the 16-byte GCM tag');
  return new Uint8Array(await recipientContext.open(ct));
}

/** Seal one credential. Phone-side (and test-side) direction of 4.5/4.6. */
export async function createSenderContext({ suite, recipientPublicKey, infoBytes, ephemeralKeyPair }) {
  const info = asBytes(infoBytes, 'info');
  const recipientPublicKeyBytes = asBytes(recipientPublicKey, 'recipient public key');
  if (recipientPublicKeyBytes.byteLength !== KEM_PUBLIC_KEY_BYTES) fail('recipient public key must be 32 bytes');
  const sender = await suite.createSenderContext({
    recipientPublicKey: await suite.kem.deserializePublicKey(recipientPublicKeyBytes),
    info,
    ekm: ephemeralKeyPair,
  });
  // `@hpke/core` hands the encapsulation back as an ArrayBuffer (senderContext.js:26), not a
  // Uint8Array. It is normalized here so no caller has to know that, and so a frame builder never
  // sees a type it would have to guess at.
  const encapsulation = asBytes(sender.enc, 'encapsulation');
  if (encapsulation.byteLength !== KEM_PUBLIC_KEY_BYTES) {
    fail(`encapsulation is ${encapsulation.byteLength} bytes, not ${KEM_PUBLIC_KEY_BYTES}`);
  }
  return { sender, encapsulation, encapsulationHex: toHex(encapsulation) };
}

export async function sealCredential(sender, plaintext) {
  // `seal` also returns an ArrayBuffer: ciphertext || tag, 512 + 16 bytes for a credential.
  return asBytes(await sender.seal(asBytes(plaintext, 'plaintext')), 'sealed credential');
}

/**
 * The ack key of 4.7: `export("pockpass-ack-exporter", 32)` on the RECIPIENT context, called
 * before the private key is wiped.
 */
export async function exportAckKey(recipientContext) {
  const key = new Uint8Array(await recipientContext.export(utf8(EXPORTER_CONTEXT), EXPORTER_KEY_BYTES));
  if (key.byteLength !== EXPORTER_KEY_BYTES) fail(`exporter key is ${key.byteLength} bytes, not ${EXPORTER_KEY_BYTES}`);
  return key;
}

/** Any exporter derivation, exposed so the export gate can reproduce both documented contexts. */
export async function exportValue(recipientContext, contextText, lengthBytes) {
  return new Uint8Array(await recipientContext.export(utf8(contextText), lengthBytes));
}

function asBytes(value, label) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return fromHex(value, label);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  fail(`${label} is neither bytes nor lowercase hex`);
}
