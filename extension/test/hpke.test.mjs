/**
 * HPKE interop gate for the extension (PROTOCOL.md 12.3).
 *
 * The crypto the extension ships is extension/protocol/hpke.js, on the vendored @hpke/core and
 * @hpke/dhkem-x25519 pair of extension/vendor/PINS.json. This gate runs that module against the two
 * halves of the interop corpus: docs/vectors/cross-impl.json, which publishes the seeds and the
 * expected bytes, and docs/vectors/cross-impl-bc.json, which is what the Bouncy Castle harness of
 * docs/vectors/jvm/HpkeInterop.java wrote back after reading docs/vectors/jvm/hpke-cases.tsv. Every
 * key, encapsulation, ciphertext, exporter value and ack frame is recomputed here from the published
 * seeds, and the result is compared with the frames the JVM stack itself produced.
 *
 * Suites:
 *   ciphersuite  the suite this module builds is the one 4.4 pins (kem 0x0020, kdf 0x0001, aead 0x0002)
 *   keys         both keypairs of every case, public and private, derived from the published seeds
 *   seal         the 560-byte credential frame of every case, sealed then opened back to the table
 *   exports      all ten exporter derivations of 4.7
 *   ack          the 31-byte ack plaintext, its 59-byte frame, and the open back
 *   jvm-seal     the Bouncy Castle frames: sealed byte-for-byte here, and its frames opened here
 *   negatives    the nine named refusals of cross-impl.json, each also refused by the JVM run
 *   interop-corpus the JVM half of the corpus, including its RFC 9180 Appendix A run
 *   documented   the single documented case of docs/vectors/vectors.json, end to end
 *
 * One fact this gate had to measure rather than assume: HPKE takes as `info` the 32-byte SHA-256 hash
 * of the 87-byte raw material of 4.3, not the raw material itself. protocol/info.js exposes both
 * halves (buildInfoRaw and buildInfo) and protocol/hpke.js refuses an info that is not 32 bytes, so a
 * context cannot be built from the wrong one by accident.
 *
 * Run it with:
 *
 *   node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON extension/test/hpke.test.mjs
 *
 * The flag is needed because the @hpke tarballs carry no "type" field, so Node warns once per
 * vendored file; the warning is about package metadata, not about this code.
 *
 * No test framework, and nothing imported that is not already vendored: the evidence is the printed
 * per-suite counts plus the exit code, which is the shape the CI jobs and the receipts already use.
 */

import nodeAssert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { fromHex, toHex, utf8 } from '../protocol/bytes.js';
import { ACK_AAD, EXPORTER_CONTEXT, buildInfo, buildInfoRaw } from '../protocol/info.js';
import { CREDENTIAL_BYTES, buildCredential, parseCredential } from '../protocol/credential.js';
import { AEAD_TAG_BYTES, CREDENTIAL_FRAME_BYTES, HPKE_ENC_BYTES, buildAckFrame, buildCredentialFrame, parseCredentialFrame } from '../protocol/frames.js';
import { ACK_FRAME_BYTES, ACK_NONCE_BYTES, ACK_PLAINTEXT_BYTES, ACK_STATUS_FAILURE, ACK_STATUS_SUCCESS, buildAckPlaintext, openAck, sealAck } from '../protocol/ack.js';
import {
  CIPHERSUITE_ID_HEX,
  EXPORTER_KEY_BYTES,
  KEM_PUBLIC_KEY_BYTES,
  SEED_BYTES,
  createRecipientContext,
  createSenderContext,
  createSuite,
  deriveEphemeralKeyPair,
  deriveRecipientKeyPair,
  exportAckKey,
  exportValue,
  generateRecipientKeyPair,
  openCredential,
  sealCredential,
} from '../protocol/hpke.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const readJson = (relative) => JSON.parse(fs.readFileSync(path.join(here, '..', '..', relative), 'utf8'));
const vectors = readJson('docs/vectors/vectors.json');
const cross = readJson('docs/vectors/cross-impl.json');
// cross-impl-bc.json is what the Bouncy Castle harness of docs/vectors/jvm/HpkeInterop.java wrote
// back after reading docs/vectors/jvm/hpke-cases.tsv: the frames that stack sealed and opened, and
// the refusals it produced. It is the JVM half of the same corpus, so this gate compares against it
// rather than trusting the JavaScript side's own numbers.
const bc = readJson('docs/vectors/cross-impl-bc.json');
const casesById = new Map(cross.cases.map((c) => [c.id, c]));
const bcSealById = new Map(bc.seal_cases.map((r) => [r.id, r]));
const bcAckById = new Map(bc.ack_cases.map((r) => [r.id, r]));
const bcOpenById = new Map(bc.open_cases.map((r) => [r.id, r]));
const bcExportById = new Map(bc.export_cases.map((r) => [r.id, r]));
const bcNegById = new Map(bc.negative_cases.map((r) => [r.id, r]));

const results = [];
let checksRun = 0;

// Every check in this file goes through the `assert` wrapper below or through one of the two
// rejection helpers, and each of them increments `measured`. The printed number is a measurement of
// the assertions actually executed, not a tally that has to be kept in step with the code by hand.
let measured = 0;
const bump = () => { measured += 1; };
const assert = {
  AssertionError: nodeAssert.AssertionError,
  ok: (...args) => { nodeAssert.ok(...args); bump(); },
  equal: (...args) => { nodeAssert.equal(...args); bump(); },
  strictEqual: (...args) => { nodeAssert.strictEqual(...args); bump(); },
  notStrictEqual: (...args) => { nodeAssert.notStrictEqual(...args); bump(); },
  deepStrictEqual: (...args) => { nodeAssert.deepStrictEqual(...args); bump(); },
  match: (...args) => { nodeAssert.match(...args); bump(); },
  throws: (...args) => { nodeAssert.throws(...args); bump(); },
  rejects: async (...args) => { await nodeAssert.rejects(...args); bump(); },
};

async function suite(name, fn) {
  measured = 0;
  try {
    await fn();
    checksRun += measured;
    results.push({ name, checks: measured, ok: true });
    console.log(`ok   ${name}: ${measured} checks`);
  } catch (error) {
    checksRun += measured;
    results.push({ name, checks: measured, ok: false, error });
    console.log(`FAIL ${name}: after ${measured} checks: ${error && error.message ? error.message : String(error)}`);
  }
}

// A refusal has to look like one: a protocol error class, a TypeError or RangeError from the byte
// helpers, or the DOMException Web Crypto throws when an AEAD tag, nonce or AAD does not match. A
// silent success is the failure mode this is guarding against.
const refusalLike = (error) =>
  error instanceof TypeError
  || error instanceof RangeError
  || (typeof error.name === 'string' && (error.name.endsWith('Error') || error.name.endsWith('Exception')));

const throwsWith = (fn, label) => {
  let threw = false;
  let value;
  try {
    value = fn();
  } catch (error) {
    threw = true;
    if (!refusalLike(error)) {
      throw new assert.AssertionError({ message: `${label}: threw ${error.constructor.name}, not a protocol error` });
    }
  }
  if (value instanceof Promise) {
    value.catch(() => {});
    throw new assert.AssertionError({ message: `${label}: returns a promise, so use rejectsWith` });
  }
  assert.ok(threw, `${label}: expected a rejection`);
};

const rejectsWith = async (fn, label) => {
  let threw = false;
  try {
    await fn();
  } catch (error) {
    threw = true;
    if (!refusalLike(error)) {
      throw new assert.AssertionError({ message: `${label}: threw ${error.constructor.name}, not a protocol error` });
    }
  }
  assert.ok(threw, `${label}: expected a rejection`);
};

// --- shared case machinery ----------------------------------------------------------------------

/**
 * The raw scalar behind a library key handle.
 *
 * This exists only because cross-impl.json publishes skRm and skEm and the gate has to prove this
 * stack derives the same scalars from the same seeds as the JVM stack does. Nothing in the shipped
 * extension asks for it: protocol/hpke.js keeps the private handle as the library object and never
 * turns it into text.
 */
const privateKeyBytes = (keyPair, label) => {
  const raw = keyPair.privateKey && keyPair.privateKey.key;
  if (!(raw instanceof Uint8Array)) throw new Error(`${label}: the library private handle carries no byte string to compare`);
  return raw;
};

const contextCache = new Map();

/**
 * Everything one cross-impl case needs, derived once: recipient keypair from the published seed,
 * ephemeral keypair from the published ikme, the info hash from the published inputs, and the frame
 * the sender side seals.
 *
 * Each open makes its own recipient context, because the library keeps a per-context sequence number
 * and reusing a context would turn a protocol refusal into a sequence-number refusal.
 */
async function caseContext(caseId) {
  if (contextCache.has(caseId)) return contextCache.get(caseId);
  const c = casesById.get(caseId);
  if (!c) throw new Error(`cross-impl case ${caseId} is not in the corpus`);
  const recipient = await deriveRecipientKeyPair(c.recipient_seed_hex);
  const suiteInstance = recipient.suite;
  const ephemeral = await deriveEphemeralKeyPair(suiteInstance, c.ikmE_hex);
  const infoRaw = await buildInfoRaw({
    sessionIdHex: c.inputs.session_id_hex,
    origin: c.inputs.origin,
    expiryHex: c.inputs.expiry_hex,
  });
  // What HPKE takes as `info` is the SHA-256 hash of the raw material: that is the 32-byte value the
  // corpus publishes as info_hex, and protocol/hpke.js refuses any other length so raw material can
  // never reach a context by accident.
  const info = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', infoRaw));
  const sender = await createSenderContext({
    suite: suiteInstance,
    recipientPublicKey: recipient.publicKey,
    infoBytes: info,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const sealed = await sealCredential(sender.sender, fromHex(c.plaintext_hex, 'credential plaintext'));
  const frame = buildCredentialFrame({ encBytes: sender.encapsulation, ciphertextWithTag: sealed });
  const built = {
    c,
    suite: suiteInstance,
    recipient,
    recipientPublicKeyHex: recipient.publicKeyHex,
    recipientPrivateHex: toHex(privateKeyBytes(recipient.keyPair, 'recipient private key')),
    ephemeralPublicKeyHex: ephemeral.publicKeyHex,
    ephemeralPrivateHex: toHex(privateKeyBytes(ephemeral.keyPair, 'ephemeral private key')),
    infoHex: toHex(info),
    infoRawHex: toHex(infoRaw),
    infoRawBytes: infoRaw.byteLength,
    sender,
    sealed,
    frame,
    frameHex: toHex(frame),
    plaintextHex: toHex(sealed),
    open: async ({ encBytes, ciphertextWithTag, infoBytes } = {}) => {
      const again = await deriveRecipientKeyPair(c.recipient_seed_hex);
      const context = await createRecipientContext({
        suite: again.suite,
        keyPair: again.keyPair,
        encBytes: encBytes !== undefined ? encBytes : frame.subarray(0, HPKE_ENC_BYTES),
        infoBytes: infoBytes !== undefined ? infoBytes : info,
      });
      return openCredential(context, ciphertextWithTag !== undefined ? ciphertextWithTag : frame.subarray(HPKE_ENC_BYTES));
    },
    recipientContext: async () => {
      const again = await deriveRecipientKeyPair(c.recipient_seed_hex);
      return createRecipientContext({
        suite: again.suite,
        keyPair: again.keyPair,
        encBytes: frame.subarray(0, HPKE_ENC_BYTES),
        infoBytes: info,
      });
    },
  };
  contextCache.set(caseId, built);
  return built;
}

// --- suites -------------------------------------------------------------------------------------

async function suiteCipherSuite() {
  const instance = createSuite();
  assert.strictEqual(instance.kem.id, Number.parseInt(cross.ciphersuite.kem_id, 16), 'kem id matches the corpus header');
  assert.strictEqual(instance.kdf.id, Number.parseInt(cross.ciphersuite.kdf_id, 16), 'kdf id matches the corpus header');
  assert.strictEqual(instance.aead.id, Number.parseInt(cross.ciphersuite.aead_id, 16), 'aead id matches the corpus header');
  assert.strictEqual(instance.kem.id, Number.parseInt(vectors.kem_id, 16), 'kem id matches docs/vectors/vectors.json');
  assert.strictEqual(instance.kdf.id, Number.parseInt(vectors.kdf_id, 16), 'kdf id matches docs/vectors/vectors.json');
  assert.strictEqual(instance.aead.id, Number.parseInt(vectors.aead_id, 16), 'aead id matches docs/vectors/vectors.json');
  assert.strictEqual(instance.kem.id, Number.parseInt(CIPHERSUITE_ID_HEX, 16), 'protocol/hpke.js names the same kem id');
  assert.strictEqual(instance.kem.encSize, KEM_PUBLIC_KEY_BYTES, 'X25519 encapsulation is 32 bytes');
  assert.strictEqual(instance.kem.publicKeySize, KEM_PUBLIC_KEY_BYTES, 'X25519 public key is 32 bytes');
  assert.strictEqual(instance.kem.privateKeySize, KEM_PUBLIC_KEY_BYTES, 'X25519 private scalar is 32 bytes');
  assert.strictEqual(instance.kem.secretSize, SEED_BYTES, 'the KEM secret a seed derives is 32 bytes');
  assert.strictEqual(instance.aead.keySize, EXPORTER_KEY_BYTES, 'AES-256-GCM wants the 32-byte exporter key');
  assert.strictEqual(instance.aead.nonceSize, ACK_NONCE_BYTES, 'AES-256-GCM nonce is the 12 bytes the ack frame carries');
  assert.strictEqual(instance.aead.tagSize, AEAD_TAG_BYTES, 'AES-256-GCM tag is 16 bytes');
  assert.strictEqual(instance.kdf.hashSize, 32, 'HKDF-SHA256 hashes to 32 bytes, which is the info hash width');
  assert.strictEqual(cross.ciphersuite.mode, 0, 'the corpus runs HPKE base mode, mode 0');
  assert.ok(vectors.mode.startsWith('Base'), 'docs/vectors/vectors.json names the same mode');
  assert.strictEqual(cross.protocol_version, vectors.spec_version, 'both corpora name the same protocol version');
  assert.strictEqual(instance.kem.id, 0x0020, 'the suite is DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM');
  assert.strictEqual(cross.ciphersuite.mode_name, 'base', 'base mode: no pre-shared key is passed anywhere in this code');
}

async function suiteKeys() {
  for (const c of cross.cases) {
    const ctx = await caseContext(c.id);
    assert.strictEqual(ctx.recipientPublicKeyHex, c.pkRm, `${c.id}: recipient public key from the published seed`);
    assert.strictEqual(ctx.recipientPrivateHex, c.skRm, `${c.id}: recipient private scalar from the published seed`);
    assert.strictEqual(ctx.ephemeralPublicKeyHex, c.pkEm, `${c.id}: ephemeral public key from the published ikme`);
    assert.strictEqual(ctx.ephemeralPrivateHex, c.skEm, `${c.id}: ephemeral private scalar from the published ikme`);
    assert.strictEqual(c.skRm.length, 64, `${c.id}: the published skRm is 32 bytes of hex`);
    assert.strictEqual(c.recipient_seed_hex.length, SEED_BYTES * 2, `${c.id}: the published recipient seed is 32 bytes of hex`);
  }
  // A fresh CSPRNG-generated pairing key must not repeat: two calls give different keys.
  const first = await generateRecipientKeyPair();
  const second = await generateRecipientKeyPair();
  assert.notStrictEqual(first.publicKeyHex, second.publicKeyHex, 'two generated pairing keypairs are different keys');
  assert.strictEqual(first.publicKeyHex.length, KEM_PUBLIC_KEY_BYTES * 2, 'a generated public key serializes to 32 bytes');
  assert.strictEqual(first.keyPair.privateKey.key.length, KEM_PUBLIC_KEY_BYTES, 'a generated private handle carries a 32-byte scalar');
  await rejectsWith(() => deriveRecipientKeyPair(undefined), 'deriveRecipientKeyPair called without a seed');
  await rejectsWith(() => deriveRecipientKeyPair('abcd'), 'deriveRecipientKeyPair called with a short seed');
}

async function suiteSeal() {
  for (const c of cross.cases) {
    const ctx = await caseContext(c.id);
    assert.strictEqual(ctx.infoHex, c.inputs.info_hex, `${c.id}: info hash of the published inputs`);
    assert.strictEqual(ctx.sender.encapsulationHex, c.enc_hex, `${c.id}: encapsulation the sender publishes`);
    assert.strictEqual(ctx.plaintextHex, c.ciphertext_hex, `${c.id}: ciphertext || tag the sender seals`);
    assert.strictEqual(ctx.sealed.byteLength, c.ciphertext_length_bytes, `${c.id}: sealed credential length`);
    assert.strictEqual(ctx.sealed.byteLength, CREDENTIAL_BYTES + AEAD_TAG_BYTES, `${c.id}: 512-byte table plus the 16-byte tag`);
    assert.strictEqual(ctx.frameHex, c.frame_hex, `${c.id}: the whole 560-byte credential frame`);
    assert.strictEqual(ctx.frame.byteLength, c.frame_length_bytes, `${c.id}: frame length the corpus publishes`);
    assert.strictEqual(ctx.frame.byteLength, CREDENTIAL_FRAME_BYTES, `${c.id}: the frame is the frames.js constant`);

    // The table that was sealed is the table protocol/credential.js builds from the same fields.
    assert.strictEqual(toHex(buildCredential({ username: c.inputs.username, password: c.inputs.password })), c.plaintext_hex, `${c.id}: credential.js builds the published plaintext`);

    const parts = parseCredentialFrame(ctx.frame);
    assert.strictEqual(toHex(parts.enc), c.enc_hex, `${c.id}: frame parser returns the encapsulation`);
    assert.strictEqual(toHex(parts.ciphertextWithTag), c.ciphertext_hex, `${c.id}: frame parser returns the ciphertext`);

    const opened = await ctx.open();
    assert.strictEqual(toHex(opened), c.plaintext_hex, `${c.id}: the recipient side opens the frame back to the table`);
    const parsed = parseCredential(opened);
    assert.strictEqual(parsed.type, 0x01, `${c.id}: credential type 1`);
    assert.strictEqual(parsed.username, c.inputs.username, `${c.id}: username round trip`);
    assert.strictEqual(parsed.password, c.inputs.password, `${c.id}: password round trip`);

    // The JVM half of the corpus: Bouncy Castle was handed this frame and opened it.
    const bcOpen = bcOpenById.get(c.id);
    assert.ok(bcOpen, `${c.id}: the JVM run published an open record for this frame`);
    assert.strictEqual(bcOpen.enc_matches, true, `${c.id}: the JVM run read the encapsulation this stack wrote`);
    assert.strictEqual(bcOpen.plaintext_matches, true, `${c.id}: the JVM run opened this frame to the same table`);
    assert.strictEqual(bcOpen.opened_plaintext_hex, c.plaintext_hex, `${c.id}: the table the JVM run recovered`);
    assert.strictEqual(bcOpen.ciphertext_length_bytes, c.ciphertext_length_bytes, `${c.id}: the JVM run saw the same ciphertext length`);
  }
}

async function suiteExports() {
  for (const e of cross.export_cases) {
    const ctx = await caseContext(e.case);
    const context = await ctx.recipientContext();
    const exported = await exportValue(context, e.exporter_context_utf8, e.export_length_bytes);
    assert.strictEqual(toHex(exported), e.exported_value_hex, `${e.id}: exporter value of ${e.export_length_bytes} bytes`);
    assert.strictEqual(exported.byteLength, e.export_length_bytes, `${e.id}: exporter length`);
    assert.strictEqual(
      e.exporter_context_hex,
      e.exporter_context_utf8.length === 0 ? '' : toHex(utf8(e.exporter_context_utf8)),
      `${e.id}: the exporter context is the UTF-8 bytes of the label`,
    );
    if (e.exporter_context_utf8 === EXPORTER_CONTEXT) {
      const ackKey = await exportAckKey(await ctx.recipientContext());
      assert.strictEqual(toHex(ackKey), e.exported_value_hex, `${e.id}: exportAckKey derives the same key as the documented context`);
      const bcExport = bcExportById.get(e.id);
      assert.ok(bcExport, `${e.id}: the JVM run published a record for this export`);
      assert.strictEqual(bcExport.exported_value_hex, e.exported_value_hex, `${e.id}: Bouncy Castle exports the same ack key`);
    }
  }
  // The two contexts really are two different keys: the empty-context export must not be the ack key.
  const ctx = await caseContext(cross.cases[0].id);
  const ackKey = toHex(await exportAckKey(await ctx.recipientContext()));
  const emptyKey = toHex(await exportValue(await ctx.recipientContext(), '', 32));
  assert.notStrictEqual(ackKey, emptyKey, 'the ack key and the empty-context export are different keys');
  assert.strictEqual(ackKey, cross.ack_cases[0].exporter_key_hex, 'the ack key of the first ack case is the exporter of "pockpass-ack-exporter"');
}

async function suiteAck() {
  for (const a of cross.ack_cases) {
    const c = casesById.get(a.case);
    const ctx = await caseContext(a.case);
    const context = await ctx.recipientContext();
    const ackKey = await exportAckKey(context);
    assert.strictEqual(toHex(ackKey), a.exporter_key_hex, `${a.id}: ack key is the exporter of "${EXPORTER_CONTEXT}"`);
    assert.strictEqual(ackKey.byteLength, EXPORTER_KEY_BYTES, `${a.id}: 32-byte ack key`);

    const plaintext = buildAckPlaintext(c.inputs.session_id_hex, ACK_STATUS_SUCCESS);
    assert.strictEqual(toHex(plaintext), a.plaintext_hex, `${a.id}: the 31-byte ack plaintext the corpus publishes`);
    assert.strictEqual(plaintext.byteLength, a.plaintext_length_bytes, `${a.id}: plaintext length the corpus publishes`);
    assert.strictEqual(plaintext.byteLength, ACK_PLAINTEXT_BYTES, `${a.id}: plaintext length is the ack.js constant`);

    const sealed = await sealAck({ sessionIdHex: c.inputs.session_id_hex, ackKeyBytes: ackKey, nonceBytes: fromHex(a.nonce_hex, 'ack nonce') });
    assert.strictEqual(toHex(sealed.ciphertext), a.ciphertext_hex, `${a.id}: ack ciphertext under the "${ACK_AAD}" AAD`);
    assert.strictEqual(toHex(sealed.tag), a.tag_hex, `${a.id}: ack tag`);
    assert.strictEqual(toHex(sealed.frame), a.frame_hex, `${a.id}: the whole 59-byte ack frame`);
    assert.strictEqual(sealed.frame.byteLength, a.frame_length_bytes, `${a.id}: frame length the corpus publishes`);
    assert.strictEqual(sealed.frame.byteLength, ACK_FRAME_BYTES, `${a.id}: frame length is the ack.js constant`);

    // The same frame assembled by the frame builder the worker uses, byte for byte.
    const rebuilt = buildAckFrame({ nonceBytes: sealed.nonce, ciphertextWithTag: concatBytes(sealed.ciphertext, sealed.tag) });
    assert.strictEqual(toHex(rebuilt), a.frame_hex, `${a.id}: buildAckFrame assembles the same frame`);

    // The Bouncy Castle half of the same case: the key, nonce, AAD and plaintext the JVM harness was
    // given come from docs/vectors/jvm/hpke-cases.tsv, so the two stacks must land on one frame.
    const bcAck = bcAckById.get(`${a.case}__ack`);
    assert.ok(bcAck, `${a.id}: the JVM run published an ack record for this case`);
    assert.strictEqual(bcAck.frame_matches, true, `${a.id}: the JVM run agreed with the published ack frame`);
    assert.strictEqual(bcAck.open_plaintext_matches, true, `${a.id}: the JVM run opened the published ack frame`);
    assert.strictEqual(bcAck.key_length_bytes, ackKey.byteLength, `${a.id}: both stacks use a 32-byte ack key`);
    assert.strictEqual(bcAck.nonce_length_bytes, ACK_NONCE_BYTES, `${a.id}: both stacks use a 12-byte nonce`);
    assert.strictEqual(bcAck.ciphertext_with_tag_length_bytes, sealed.ciphertext.byteLength + sealed.tag.byteLength, `${a.id}: both stacks produce the same ciphertext-plus-tag length`);
    assert.strictEqual(bcAck.frame_length_bytes, ACK_FRAME_BYTES, `${a.id}: the JVM-side frame is 59 bytes`);
    assert.strictEqual(bcAck.ciphertext_with_tag_hex, toHex(concatBytes(sealed.ciphertext, sealed.tag)), `${a.id}: Bouncy Castle sealed this ack to the same bytes`);
    const openedJvmAck = await openAck({
      frameBytes: fromHex(a.nonce_hex + bcAck.ciphertext_with_tag_hex, 'JVM ack frame'),
      ackKeyBytes: ackKey,
      sessionIdHex: c.inputs.session_id_hex,
    });
    assert.strictEqual(openedJvmAck.status, ACK_STATUS_SUCCESS, `${a.id}: the ack Bouncy Castle sealed opens on this side`);
    assert.strictEqual(openedJvmAck.sessionPrefixHex, c.inputs.session_id_hex.slice(0, 8), `${a.id}: the JVM-side ack names this session`);

    const opened = await openAck({ frameBytes: sealed.frame, ackKeyBytes: ackKey, sessionIdHex: c.inputs.session_id_hex });
    assert.strictEqual(opened.status, ACK_STATUS_SUCCESS, `${a.id}: success ack opens as success`);
    assert.strictEqual(opened.sessionPrefixHex, c.inputs.session_id_hex.slice(0, 8), `${a.id}: the ack names this session`);
    assert.strictEqual(opened.errorCode, 0x00, `${a.id}: no error code`);

    // A failure ack is a legal frame with a different status byte, and it still authenticates.
    const failure = await sealAck({ sessionIdHex: c.inputs.session_id_hex, status: ACK_STATUS_FAILURE, ackKeyBytes: ackKey, nonceBytes: fromHex(a.nonce_hex, 'ack nonce') });
    assert.strictEqual(failure.plaintext[0], ACK_STATUS_FAILURE, `${a.id}: failure ack carries status 0x01`);
    const openedFailure = await openAck({ frameBytes: failure.frame, ackKeyBytes: ackKey, sessionIdHex: c.inputs.session_id_hex });
    assert.strictEqual(openedFailure.status, ACK_STATUS_FAILURE, `${a.id}: failure ack opens as failure`);
    assert.notStrictEqual(toHex(failure.frame), a.frame_hex, `${a.id}: a failure ack is not the success frame`);

    // The ack is keyed to its own session: opening it against another session's id is refused.
    const otherSession = casesById.get(cross.cases.find((x) => x.id !== c.id).id);
    await rejectsWith(
      () => openAck({ frameBytes: sealed.frame, ackKeyBytes: ackKey, sessionIdHex: otherSession.inputs.session_id_hex }),
      `${a.id}: an ack checked against a different session`,
    );
  }
}

async function suiteJvmSeal() {
  for (const j of cross.jvm_seal_cases) {
    const c = casesById.get(j.opens_case);
    const bc = bcSealById.get(j.id);
    assert.ok(c, `${j.id}: the case it names exists`);
    assert.ok(bc, `${j.id}: the Bouncy Castle run published a seal record for it`);
    assert.strictEqual(j.info_hex, c.inputs.info_hex, `${j.id}: the JVM harness hashes the same info`);
    assert.strictEqual(j.plaintext_hex, c.plaintext_hex, `${j.id}: the JVM harness seals the same credential table`);
    assert.strictEqual(j.recipient_seed_hex, c.recipient_seed_hex, `${j.id}: the JVM harness derives the recipient key from the same seed`);
    assert.strictEqual(bc.ciphertext_length_bytes, c.ciphertext_length_bytes, `${j.id}: the JVM-side ciphertext is the same length`);
    assert.strictEqual(bc.frame_length_bytes, c.frame_length_bytes, `${j.id}: the JVM-side frame is the same length`);
    assert.strictEqual(bc.self_open_matches, true, `${j.id}: the JVM side opens the frame it sealed`);

    // The two-way half of the interop claim: the seeds the JVM harness was given are handed to this
    // JavaScript stack, and it must reach the exact encapsulation and ciphertext Bouncy Castle reached.
    const recipient = await deriveRecipientKeyPair(j.recipient_seed_hex);
    assert.strictEqual(recipient.publicKeyHex, j.pkRm, `${j.id}: recipient public key the JVM harness publishes`);
    assert.strictEqual(toHex(privateKeyBytes(recipient.keyPair, j.id)), j.skRm, `${j.id}: recipient private scalar the JVM harness publishes`);
    const ephemeral = await deriveEphemeralKeyPair(recipient.suite, j.ikmE_hex);
    const sender = await createSenderContext({
      suite: recipient.suite,
      recipientPublicKey: recipient.publicKey,
      infoBytes: fromHex(j.info_hex, 'info'),
      ephemeralKeyPair: ephemeral.keyPair,
    });
    const sealed = await sealCredential(sender.sender, fromHex(j.plaintext_hex, 'credential plaintext'));
    const frame = buildCredentialFrame({ encBytes: sender.encapsulation, ciphertextWithTag: sealed });
    assert.strictEqual(sender.encapsulationHex, bc.enc_hex, `${j.id}: this stack encapsulates the bytes Bouncy Castle published`);
    assert.strictEqual(toHex(sealed), bc.ciphertext_hex, `${j.id}: this stack seals to the ciphertext Bouncy Castle published`);
    assert.strictEqual(toHex(frame), bc.enc_hex + bc.ciphertext_hex, `${j.id}: the whole 560-byte frame agrees with the JVM stack`);

    // The reverse direction: the frame Bouncy Castle produced opens on the extension side.
    const again = await deriveRecipientKeyPair(j.recipient_seed_hex);
    const context = await createRecipientContext({
      suite: again.suite,
      keyPair: again.keyPair,
      encBytes: fromHex(bc.enc_hex, 'JVM encapsulation'),
      infoBytes: fromHex(j.info_hex, 'info'),
    });
    const opened = await openCredential(context, fromHex(bc.ciphertext_hex, 'JVM ciphertext'));
    assert.strictEqual(toHex(opened), j.plaintext_hex, `${j.id}: the frame Bouncy Castle sealed opens to the published table`);
    const parsed = parseCredential(opened);
    assert.strictEqual(parsed.username, c.inputs.username, `${j.id}: username of the frame the JVM side sealed`);
    assert.strictEqual(parsed.password, c.inputs.password, `${j.id}: password of the frame the JVM side sealed`);
  }
}

async function suiteNegatives() {
  for (const n of cross.negative_cases) {
    // Both stacks are handed the same bad input, so both must refuse it. A refusal this side invents
    // while the JVM side accepts is a protocol disagreement, and it is a failure of this gate.
    const bcNeg = bcNegById.get(n.id);
    assert.ok(bcNeg, `${n.id}: the JVM run published a refusal record for this case`);
    assert.strictEqual(bcNeg.variant, n.variant, `${n.id}: both stacks run the same variant`);
    assert.strictEqual(bcNeg.rejected, true, `${n.id}: Bouncy Castle refused this input too`);

    if (n.variant === 'ack_wrong_aad') {
      // The recorded frame is the genuine one, sealed under the "pockpass-ack" AAD. Opening it the
      // way the protocol opens acks must work; decrypting the same bytes under the recorded AAD must
      // not. The control is what makes the refusal below about the AAD and not about the frame.
      const frame = fromHex(n.nonce_hex + n.ct_hex, 'ack frame');
      const opened = await openAck({ frameBytes: frame, ackKeyBytes: fromHex(n.key_hex, 'ack key') });
      assert.strictEqual(opened.status, ACK_STATUS_SUCCESS, `${n.id}: the genuine ack opens under the "${ACK_AAD}" AAD (control)`);
      assert.notStrictEqual(n.aad_hex, toHex(utf8(ACK_AAD)), `${n.id}: the AAD the corpus names is not the protocol AAD`);
      await rejectsWith(async () => {
        const cryptoKey = await globalThis.crypto.subtle.importKey('raw', fromHex(n.key_hex, 'ack key'), { name: 'AES-GCM' }, false, ['decrypt']);
        return globalThis.crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: fromHex(n.nonce_hex, 'nonce'), additionalData: fromHex(n.aad_hex, 'aad'), tagLength: 128 },
          cryptoKey,
          fromHex(n.ct_hex, 'ciphertext'),
        );
      }, `${n.id}: ${n.reason}`);
      continue;
    }
    if (n.variant === 'ack_wrong_key') {
      const frame = fromHex(n.nonce_hex + n.ct_hex, 'ack frame');
      const ackCaseContext = await caseContext(cross.ack_cases[0].case);
      const genuineKey = await exportAckKey(await ackCaseContext.recipientContext());
      const opened = await openAck({ frameBytes: frame, ackKeyBytes: genuineKey });
      assert.strictEqual(opened.status, ACK_STATUS_SUCCESS, `${n.id}: the frame opens under its own exporter key (control)`);
      await rejectsWith(
        () => openAck({ frameBytes: frame, ackKeyBytes: fromHex(n.key_hex, 'ack key') }),
        `${n.id}: ${n.reason}`,
      );
      continue;
    }

    const enc = fromHex(n.enc_hex, 'enc');
    const ciphertext = fromHex(n.ct_hex, 'ciphertext');
    const info = fromHex(n.info_hex, 'info');
    const seedHex = n.recipient_seed_hex;

    if (n.variant === 'wrong_info_origin') {
      // Same key, same encapsulation, same ciphertext: only the origin hashed into info differs.
      const ctx = await caseContext(cross.cases[0].id);
      assert.strictEqual(toHex(enc), ctx.c.enc_hex, `${n.id}: the encapsulation is the case's own`);
      assert.strictEqual(toHex(ciphertext), ctx.c.ciphertext_hex, `${n.id}: the ciphertext is the case's own`);
      assert.notStrictEqual(toHex(info), ctx.c.inputs.info_hex, `${n.id}: the info really is a different origin`);
      await rejectsWith(() => openFromSeed(seedHex, enc, ciphertext, info), `${n.id}: ${n.reason}`);
      const opened = await openFromSeed(seedHex, enc, ciphertext, fromHex(ctx.c.inputs.info_hex, 'info'));
      assert.strictEqual(toHex(opened), ctx.c.plaintext_hex, `${n.id}: the same frame opens under the info it was sealed for (control)`);
      continue;
    }
    if (n.variant === 'wrong_key') {
      assert.notStrictEqual(seedHex, cross.cases[0].recipient_seed_hex, `${n.id}: the wrong key really is a different key`);
      await rejectsWith(() => openFromSeed(seedHex, enc, ciphertext, info), `${n.id}: ${n.reason}`);
      const opened = await openFromSeed(cross.cases[0].recipient_seed_hex, enc, ciphertext, info);
      assert.strictEqual(toHex(opened), cross.cases[0].plaintext_hex, `${n.id}: the same frame opens under the right key (control)`);
      continue;
    }
    if (n.variant === 'replay_open') {
      const keyPair = await deriveRecipientKeyPair(seedHex);
      const first = await createRecipientContext({ suite: keyPair.suite, keyPair: keyPair.keyPair, encBytes: enc, infoBytes: info });
      const opened = await openCredential(first, ciphertext);
      assert.strictEqual(toHex(opened), cross.cases[0].plaintext_hex, `${n.id}: the first open succeeds`);
      await rejectsWith(() => openCredential(first, ciphertext), `${n.id}: ${n.reason}`);
      continue;
    }
    // tampered_ct / truncated_ct / extended_ct / foreign_enc: one frame mutation, one refusal.
    const base = cross.cases[0];
    if (n.variant === 'tampered_ct') assert.notStrictEqual(n.ct_hex, base.ciphertext_hex, `${n.id}: the ciphertext really is modified`);
    if (n.variant === 'truncated_ct') assert.strictEqual(ciphertext.byteLength, base.ciphertext_length_bytes - 1, `${n.id}: exactly one byte is missing`);
    if (n.variant === 'extended_ct') assert.strictEqual(ciphertext.byteLength, base.ciphertext_length_bytes + 1, `${n.id}: exactly one byte is appended`);
    if (n.variant === 'foreign_enc') assert.notStrictEqual(n.enc_hex, base.enc_hex, `${n.id}: the encapsulation really is from another session`);
    if (n.variant === 'truncated_ct' || n.variant === 'extended_ct') {
      // Before the cipher suite is even consulted, the frame layer of the extension refuses a
      // credential frame whose length is not exactly 560 bytes.
      throwsWith(() => buildCredentialFrame({ encBytes: enc, ciphertextWithTag: ciphertext }), `${n.id}: buildCredentialFrame refuses a ciphertext that is not 512 + 16 bytes`);
      throwsWith(() => parseCredentialFrame(concatBytes(enc, ciphertext)), `${n.id}: parseCredentialFrame refuses a frame that is not exactly ${CREDENTIAL_FRAME_BYTES} bytes`);
    }
    await rejectsWith(() => openFromSeed(seedHex, enc, ciphertext, info), `${n.id}: ${n.reason}`);
    const control = await openFromSeed(base.recipient_seed_hex, fromHex(base.enc_hex, 'enc'), fromHex(base.ciphertext_hex, 'ct'), fromHex(base.inputs.info_hex, 'info'));
    assert.strictEqual(toHex(control), base.plaintext_hex, `${n.id}: the unmodified frame opens (control)`);
  }
}

async function suiteDocumented() {
  const input = vectors.inputs;
  const infoRaw = await buildInfoRaw({ sessionIdHex: input.session_id_hex, origin: input.origin, expiryHex: input.expiry_hex });
  const info = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', infoRaw));
  assert.strictEqual(infoRaw.byteLength, input.info_raw_length_bytes, 'the documented info_raw is 87 bytes of raw material');
  assert.strictEqual(toHex(infoRaw), input.info_raw_hex, 'the documented raw material');
  assert.strictEqual(info.byteLength, input.info_length_bytes, 'documented info length');
  assert.strictEqual(toHex(info), input.info_hex, 'documented info hash');
  assert.strictEqual((await buildInfo({ sessionIdHex: input.session_id_hex, origin: input.origin, expiryHex: input.expiry_hex })).byteLength, 32, 'buildInfo returns the 32-byte hash HPKE takes as info');
  assert.strictEqual(input.version_label, 'pockpass-v1', 'the documented version label');
  assert.strictEqual(input.version_label.length, 11, 'the version label is counted in characters, 11 of them');

  const recipient = await deriveRecipientKeyPair(input.ext_seed_hex);
  assert.strictEqual(recipient.publicKeyHex, vectors.keys.ext_public_key_hex, 'documented extension public key');
  assert.strictEqual(toHex(privateKeyBytes(recipient.keyPair, 'documented extension key')), vectors.keys.ext_private_key_hex, 'documented extension private scalar');
  const ephemeral = await deriveEphemeralKeyPair(recipient.suite, input.ephemeral_seed_hex);
  assert.strictEqual(ephemeral.publicKeyHex, vectors.keys.ephemeral_public_key_hex, 'documented ephemeral public key');

  const sender = await createSenderContext({
    suite: recipient.suite,
    recipientPublicKey: recipient.publicKey,
    infoBytes: info,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const credential = buildCredential({ username: vectors.credential.username, password: vectors.credential.password });
  assert.strictEqual(toHex(credential), vectors.credential.credential_hex, 'the documented credential table');
  assert.strictEqual(credential.byteLength, vectors.credential.total_size_bytes, 'the documented credential is 512 bytes');
  const sealed = await sealCredential(sender.sender, credential);
  assert.strictEqual(sender.encapsulationHex, vectors.encryption.enc_hex, 'documented encapsulation');
  assert.strictEqual(toHex(sealed), vectors.encryption.ciphertext_hex, 'documented ciphertext || tag');
  assert.strictEqual(sealed.byteLength, vectors.encryption.ciphertext_length_bytes, 'documented ciphertext length includes the tag');
  assert.strictEqual(vectors.encryption.tag_length_bytes, AEAD_TAG_BYTES, 'documented tag length');
  const frame = buildCredentialFrame({ encBytes: sender.encapsulation, ciphertextWithTag: sealed });
  assert.strictEqual(toHex(frame), vectors.encryption.full_message_hex, 'documented enc || ciphertext || tag');
  assert.strictEqual(frame.byteLength, CREDENTIAL_FRAME_BYTES, 'the documented frame is the 560-byte constant');

  const opened = await openFromSeed(input.ext_seed_hex, sender.encapsulation, sealed, info);
  assert.strictEqual(opened.byteLength, vectors.decryption.decrypted_length_bytes, 'documented decrypted length');
  assert.strictEqual(toHex(opened), vectors.credential.credential_hex, 'the documented frame opens back to the documented table');
  const parsed = parseCredential(opened);
  assert.strictEqual(parsed.username, vectors.decryption.decrypted_username, 'documented username round trip');
  assert.strictEqual(parsed.password, vectors.decryption.decrypted_password, 'documented password round trip');

  const context = await (await caseContext('cred_bank_example')).recipientContext();
  const exported = await exportValue(context, input.exporter_context_utf8, vectors.exporter.exporter_length);
  assert.strictEqual(toHex(exported), vectors.exporter.exporter_secret_hex, 'documented exporter secret');
  assert.strictEqual(toHex(utf8(input.exporter_context_utf8)), input.exporter_context_hex, 'the exporter context is the UTF-8 label bytes');

  const ackPlaintext = buildAckPlaintext(input.session_id_hex, ACK_STATUS_SUCCESS);
  assert.strictEqual(toHex(ackPlaintext), vectors.ack.plaintext_hex, 'documented ack plaintext');
  assert.strictEqual(ackPlaintext[0], 0x00, 'documented ack status byte');
  assert.strictEqual(toHex(ackPlaintext.subarray(1, 5)), vectors.ack.session_id_hex, 'documented ack session prefix');
  assert.strictEqual(ackPlaintext[5], 0x00, 'documented ack error code');
  assert.strictEqual(ACK_FRAME_BYTES, 59, 'documented ack frame is 59 bytes');

  // The two refusals docs/vectors/vectors.json names, run against this same documented frame. The
  // wrong-origin info is hashed the same way, so the refusal below is about the origin and not about
  // the length of what was passed in.
  const otherInfo = await buildInfo({ sessionIdHex: input.session_id_hex, origin: 'https://other.example.com', expiryHex: input.expiry_hex });
  assert.strictEqual(otherInfo.byteLength, 32, 'the mismatching info is still a 32-byte hash');
  assert.notStrictEqual(toHex(otherInfo), input.info_hex, 'the mismatching info really is a different hash');
  await rejectsWith(
    () => openFromSeed(input.ext_seed_hex, sender.encapsulation, sealed, otherInfo),
    `rejection_tests.info_mismatch: ${vectors.rejection_tests.info_mismatch}`,
  );
  const wrongSeed = toHex(new Uint8Array(input.ext_seed_hex.length / 2).map((_, i) => (i + 1) % 256));
  await rejectsWith(
    () => openFromSeed(wrongSeed, sender.encapsulation, sealed, info),
    `rejection_tests.wrong_key: ${vectors.rejection_tests.wrong_key}`,
  );
}

async function suiteInteropCorpus() {
  // The corpus is itself the record of two runs. This suite reads what the JVM run said about itself
  // and re-derives the same numbers here, so a corpus that was edited by hand, or a JVM half that
  // drifted away from the JavaScript half, fails the gate.
  assert.strictEqual(bc.protocol_version, cross.protocol_version, 'both halves of the corpus name the same protocol version');
  assert.strictEqual(bc.case_file, 'docs/vectors/jvm/hpke-cases.tsv', 'the JVM half names the case file it read');
  assert.strictEqual(bc.status, 'PASS', 'the JVM run reported PASS');
  assert.strictEqual(bc.summary.failed, 0, 'the JVM run reported no failed check');
  assert.ok(bc.summary.checks > 0, 'the JVM run reported the number of checks it ran');
  assert.strictEqual(bc.runtime.bouncycastle_jar_sha256, cross.reference_jvm_expected.jar_sha256, 'the JVM run used the Bouncy Castle jar the corpus pins');
  assert.strictEqual(bc.runtime.bouncycastle_jar, 'lib/bcprov-jdk18on-1.87.jar', 'the JVM run used bcprov-jdk18on 1.87');
  assert.strictEqual(bc.open_cases.length, cross.cases.length, 'one JVM open record per credential case');
  assert.strictEqual(bc.export_cases.length, cross.export_cases.length, 'one JVM export record per export case');
  assert.strictEqual(bc.ack_cases.length, cross.ack_cases.length, 'one JVM ack record per ack case');
  assert.strictEqual(bc.seal_cases.length, cross.jvm_seal_cases.length, 'one JVM seal record per JVM seal case');
  assert.strictEqual(bc.negative_cases.length, cross.negative_cases.length, 'one JVM refusal record per negative case');

  for (const e of cross.export_cases) {
    const record = bcExportById.get(e.id);
    assert.ok(record, `${e.id}: the JVM run published an export record for it`);
    assert.strictEqual(record.value_matches, true, `${e.id}: the JVM run agreed with the published exporter value`);
    assert.strictEqual(record.exported_value_hex, e.exported_value_hex, `${e.id}: the JVM exporter value equals the one derived here`);
    assert.strictEqual(record.exporter_context_hex, e.exporter_context_hex, `${e.id}: both stacks export under the same context`);
    assert.strictEqual(record.export_length_bytes, e.export_length_bytes, `${e.id}: both stacks export the same length`);
  }

  // RFC 9180 Appendix A, run by the JVM stack: the clamped-scalar question the erratum settled.
  assert.strictEqual(bc.rfc_vectors.length, 2, 'the JVM run checked both X25519 Appendix A suites');
  for (const r of bc.rfc_vectors) {
    assert.strictEqual(r.pkRm_matches, true, `${r.id}: the JVM side reproduces the published public key`);
    assert.strictEqual(r.enc_matches, true, `${r.id}: the JVM side reproduces the published encapsulation`);
    assert.strictEqual(r.sequential_seals_matched, r.sequential_seals, `${r.id}: every sequential seal the JVM run made matched`);
    assert.strictEqual(r.sequential_opens_matched, r.sequential_opens, `${r.id}: every sequential open the JVM run made matched`);
    assert.strictEqual(r.exports_matched, r.exports, `${r.id}: every exporter call the JVM run made matched`);
    assert.strictEqual(r.skRm_rfc_text.length, 64, `${r.id}: the pre-clamp scalar the RFC prints is 32 bytes`);
    assert.strictEqual(r.skRm_bc_serialization.length, 64, `${r.id}: the clamped scalar BC serializes is 32 bytes`);
    assert.notStrictEqual(r.skRm_rfc_text, r.skRm_bc_serialization, `${r.id}: clamping really changes the scalar, which is what erratum 7121 records`);
  }
}

// --- helpers used by the suites -----------------------------------------------------------------

const openFromSeed = async (seedHex, encBytes, ciphertextWithTag, infoBytes) => {
  const derived = await deriveRecipientKeyPair(seedHex);
  const context = await createRecipientContext({
    suite: derived.suite,
    keyPair: derived.keyPair,
    encBytes,
    infoBytes,
  });
  return openCredential(context, ciphertextWithTag);
};

const concatBytes = (a, b) => {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
};

// --- run ----------------------------------------------------------------------------------------

await suite('ciphersuite', suiteCipherSuite);
await suite('keys', suiteKeys);
await suite('seal', suiteSeal);
await suite('exports', suiteExports);
await suite('ack', suiteAck);
await suite('jvm-seal', suiteJvmSeal);
await suite('negatives', suiteNegatives);
await suite('interop-corpus', suiteInteropCorpus);
await suite('documented', suiteDocumented);

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${checksRun}`);
if (failed.length > 0) {
  for (const f of failed) {
    console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  }
  console.log('HPKE_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('HPKE_GATE=PASS');
}
