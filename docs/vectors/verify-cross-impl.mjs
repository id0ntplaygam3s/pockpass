#!/usr/bin/env node
/**
 * The cross-implementation gate.
 *
 *   docs/vectors/cross-impl.json      what the Node hpke-js reference produced
 *   docs/vectors/cross-impl-bc.json   what Bouncy Castle produced from the same inputs
 *   docs/vectors/rfc9180-vectors.json the RFC 9180 vectors both are measured against
 *
 * This file does not trust either artifact: it re-runs the Node reference over the
 * recorded inputs, re-runs Node over the RFC vectors, opens the frames Bouncy Castle
 * sealed, and then compares every value byte for byte. It also confirms that both
 * libraries refused every negative case. Anything that does not match is a failure,
 * not a difference to be documented.
 *
 * Usage:
 *   cd docs/vectors && node verify-cross-impl.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROTOCOL_VERSION, buildCases, hex, runNodeCases, suite, unhex } from './cross-impl-lib.mjs';
import { clampX25519, x25519PublicKey } from './x25519-clamp.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const read = (name) => JSON.parse(fs.readFileSync(path.join(here, name), 'utf8'));

const nodeArtifact = read('cross-impl.json');
const bc = read('cross-impl-bc.json');
const rfc = read('rfc9180-vectors.json');
const errata = read('rfc9180-errata.json');

/** The correction RFC 9180 erratum 7121 publishes for one Appendix A value, if it publishes one. */
function erratumCorrection(section, key) {
  const hit = errata.appendix_a.clamp_recomputations.find((c) => c.section === section && c.key === key);
  return hit ? hit.corrected_by_erratum : null;
}

let checks = 0;
let failed = 0;
const problems = [];

function check(condition, label) {
  checks++;
  if (!condition) {
    failed++;
    problems.push(label);
  }
  return condition;
}

function compare(label, actual, expected) {
  return check(actual === expected, `${label}: ${short(expected)} != ${short(actual)}`);
}

const short = (s) => (typeof s !== 'string' ? String(s) : s.length > 24 ? `${s.slice(0, 12)}..${s.slice(-6)}` : s);

/* ---------------------------------------------------------------- header sanity */

check(nodeArtifact.protocol_version === PROTOCOL_VERSION, 'cross-impl.json protocol_version');
check(bc.protocol_version === PROTOCOL_VERSION, 'cross-impl-bc.json protocol_version');
check(nodeArtifact.ciphersuite.aead_id === '0x0002', 'cross-impl.json aead_id is AES-256-GCM');
check(bc.summary && bc.summary.failed === 0, `Bouncy Castle reported ${bc.summary && bc.summary.failed} failures`);
check(
  bc.runtime && bc.runtime.bouncycastle_jar_sha256 === nodeArtifact.reference_jvm_expected.jar_sha256,
  'Bouncy Castle jar sha256 does not match the pin recorded in cross-impl.json'
);
check(
  bc.runtime && bc.runtime.bouncycastle_jar === 'lib/bcprov-jdk18on-1.87.jar',
  'Bouncy Castle artifact is not the pinned bcprov-jdk18on 1.87'
);

/* --------------------------------------------- 1. Node reference is deterministic */

const cases = await buildCases();
const node = await runNodeCases(cases);

for (const c of nodeArtifact.cases) {
  const fresh = cases.openCases.find((x) => x.id === c.id);
  if (!fresh) {
    check(false, `${c.id}: missing from a regenerated case set`);
    continue;
  }
  compare(`${c.id} enc`, c.enc_hex, fresh.enc_hex);
  compare(`${c.id} ciphertext`, c.ciphertext_hex, fresh.ciphertext_hex);
  compare(`${c.id} frame length`, c.frame_length_bytes, 32 + fresh.ciphertext_length_bytes);
  compare(`${c.id} credential length`, c.plaintext_length_bytes, 512);
  compare(`${c.id} info length`, c.inputs.info_hex.length / 2, 32);
}
for (const sealed of node.sealed) {
  const c = nodeArtifact.cases.find((x) => x.id === sealed.id);
  compare(`${sealed.id} regenerated enc`, sealed.enc_hex, c.enc_hex);
  compare(`${sealed.id} regenerated ciphertext`, sealed.ct_hex, c.ciphertext_hex);
}
for (const e of nodeArtifact.export_cases) {
  compare(`${e.id} regenerated export`, node.exports.find((x) => x.id === e.id).value_hex, e.exported_value_hex);
}
for (const a of nodeArtifact.ack_cases) {
  compare(`${a.id} regenerated ack frame`, node.acks.find((x) => x.id === a.id).ct_hex, a.ciphertext_hex + a.tag_hex);
  compare(`${a.id} ack frame length`, a.frame_length_bytes, 59);
}

/* ---------------------------------------------------------- 2. Node opens JVM frames */

const s = suite(2);
for (const jvm of bc.seal_cases) {
  const spec = nodeArtifact.jvm_seal_cases.find((x) => x.id === jvm.id);
  if (!spec) {
    check(false, `${jvm.id}: JVM sealed a case the Node reference never described`);
    continue;
  }
  check(hex(new Uint8Array(await s.kem.serializePublicKey(
    await s.kem.deserializePublicKey(unhex(spec.pkRm))
  ))) === spec.pkRm, `${jvm.id}: recipient public key round trip`);
  const recipientKey = await s.kem.deserializePrivateKey(unhex(spec.skRm), unhex(spec.pkRm));
  const ctx = await s.createRecipientContext({
    recipientKey,
    enc: unhex(jvm.enc_hex),
    info: unhex(spec.info_hex),
  });
  let opened = null;
  try {
    opened = hex(new Uint8Array(await ctx.open(unhex(jvm.ciphertext_hex))));
  } catch (e) {
    check(false, `${jvm.id}: Node refused the Bouncy Castle frame (${e.constructor.name})`);
  }
  if (opened !== null) {
    compare(`${jvm.id} opens to the credential Node expects`, opened, spec.plaintext_hex);
  }
  check(jvm.self_open_matches === true, `${jvm.id}: Bouncy Castle could not open its own frame`);
  check(jvm.ciphertext_length_bytes === 528, `${jvm.id}: ciphertext is not 512 + 16`);
}

/* ------------------------------------------- 3. byte-for-byte agreement on everything */

for (const c of nodeArtifact.cases) {
  const bcCase = bc.open_cases.find((x) => x.id === c.id);
  if (!bcCase) {
    check(false, `${c.id}: Bouncy Castle did not report it`);
    continue;
  }
  check(bcCase.plaintext_matches === true, `${c.id}: Bouncy Castle opened a different plaintext`);
  compare(`${c.id} plaintext both opened`, bcCase.opened_plaintext_hex, c.plaintext_hex);
  compare(`${c.id} plaintext length both`, bcCase.plaintext_length_bytes, c.plaintext_length_bytes);
  check(bcCase.enc_matches === true, `${c.id}: Bouncy Castle encapsulated something else`);
  compare(`${c.id} ciphertext Node sealed == Bouncy Castle sealed`, bcCase.resealed_ciphertext_hex, c.ciphertext_hex);
  compare(`${c.id} ciphertext length both`, bcCase.ciphertext_length_bytes, c.ciphertext_length_bytes);
}

for (const e of nodeArtifact.export_cases) {
  const bcExport = bc.export_cases.find((x) => x.id === e.id);
  if (!bcExport) {
    check(false, `${e.id}: Bouncy Castle did not report it`);
    continue;
  }
  check(bcExport.value_matches === true, `${e.id}: Bouncy Castle exported a different value`);
  compare(`${e.id} exported value`, bcExport.exported_value_hex, e.exported_value_hex);
  compare(`${e.id} export length`, bcExport.export_length_bytes, e.export_length_bytes);
}

for (const a of nodeArtifact.ack_cases) {
  const bcAck = bc.ack_cases.find((x) => x.id === a.id);
  if (!bcAck) {
    check(false, `${a.id}: Bouncy Castle did not report it`);
    continue;
  }
  check(bcAck.frame_matches === true, `${a.id}: Bouncy Castle produced a different ack frame`);
  check(bcAck.open_plaintext_matches === true, `${a.id}: Bouncy Castle could not open its own ack`);
  compare(`${a.id} ack frame`, bcAck.ciphertext_with_tag_hex, a.ciphertext_hex + a.tag_hex);
  compare(`${a.id} ack frame length`, bcAck.frame_length_bytes, a.frame_length_bytes);
  compare(`${a.id} ack ciphertext+tag length`, bcAck.ciphertext_with_tag_length_bytes, 47);
  compare(`${a.id} ack key length`, bcAck.key_length_bytes, 32);
  compare(`${a.id} ack nonce length`, bcAck.nonce_length_bytes, 12);
}

/* ------------------------------------------------ 4. both refuse the same bad frames */

for (const n of nodeArtifact.negative_cases) {
  const bcNeg = bc.negative_cases.find((x) => x.id === n.id);
  if (!bcNeg) {
    check(false, `${n.id}: Bouncy Castle did not test it`);
    continue;
  }
  check(bcNeg.rejected === true, `${n.id}: Bouncy Castle accepted a frame it must reject`);
  const nodeNeg = node.rejected.find((x) => x.id === n.id);
  check(nodeNeg && nodeNeg.rejected === true, `${n.id}: Node accepted a frame it must reject`);
}

/* --------------------------------- 5. both reproduce the RFC 9180 vectors independently */

for (const v of rfc.vectors) {
  const suiteFor = suite(v.aead_id);
  let recipientKey;
  try {
    recipientKey = await suiteFor.kem.deserializePrivateKey(unhex(v.skRm), unhex(v.pkRm));
  } catch (err) {
    check(false, `${v.id}: hpke-js refused the fixture private key (${err?.name ?? 'deserialize failed'})`);
    continue;
  }
  const recipientPublicKey = await suiteFor.kem.deriveKeyPair(unhex(v.ikmR));
  compare(`${v.id} deriveKeyPair(ikmR) public key`, hex(new Uint8Array(await suiteFor.kem.serializePublicKey(recipientPublicKey.publicKey))), v.pkRm);
  compare(
    `${v.id} serialized recipient public key round trip`,
    hex(new Uint8Array(await suiteFor.kem.serializePublicKey(await suiteFor.kem.deserializePublicKey(unhex(v.pkRm))))),
    v.pkRm
  );

  const ephemeral = await suiteFor.kem.deriveKeyPair(unhex(v.ikmE));
  const sender = await suiteFor.createSenderContext({
    recipientPublicKey: await suiteFor.kem.deserializePublicKey(unhex(v.pkRm)),
    info: unhex(v.info),
    ekm: ephemeral,
  });
  compare(`${v.id} encapsulation`, hex(new Uint8Array(sender.enc)), v.enc);
  for (const e of v.encryptions) {
    const ct = new Uint8Array(await sender.seal(unhex(e.pt), unhex(e.aad)));
    compare(`${v.id} seal seq ${e.seq}`, hex(ct), e.ct);
  }

  const recipient = await suiteFor.createRecipientContext({
    recipientKey,
    enc: unhex(v.enc),
    info: unhex(v.info),
  });
  for (const e of v.encryptions) {
    // A bad AES-GCM tag surfaces as an OpenError rather than as a failed compare. Caught here so the gate
    // reports which sequence number stopped opening instead of ending the run with a library stack trace.
    try {
      const pt = new Uint8Array(await recipient.open(unhex(e.ct), unhex(e.aad)));
      compare(`${v.id} open seq ${e.seq}`, hex(pt), e.pt);
    } catch (err) {
      check(false, `${v.id} open seq ${e.seq}: ${err?.name ?? 'open failed'} (the published ciphertext no longer opens)`);
    }
  }
  const exportCtx = await suiteFor.createRecipientContext({
    recipientKey,
    enc: unhex(v.enc),
    info: unhex(v.info),
  });
  for (const e of v.exports) {
    const value = new Uint8Array(await exportCtx.export(unhex(e.exporter_context), e.L));
    compare(`${v.id} export ${e.exporter_context || 'empty'} ${e.L}`, hex(value), e.exported_value);
  }

  const bcRfc = bc.rfc_vectors.find((x) => x.id === v.id);
  if (!bcRfc) {
    check(false, `${v.id}: Bouncy Castle did not report the vector`);
    continue;
  }
  check(bcRfc.pkRm_matches === true, `${v.id}: Bouncy Castle derived a different recipient public key`);
  check(bcRfc.enc_matches === true, `${v.id}: Bouncy Castle encapsulated a different value`);
  compare(`${v.id} sequential seals matched`, bcRfc.sequential_seals_matched, bcRfc.sequential_seals);
  compare(`${v.id} sequential opens matched`, bcRfc.sequential_opens_matched, bcRfc.sequential_opens);
  compare(`${v.id} exports matched`, bcRfc.exports_matched, bcRfc.exports);
  compare(`${v.id} exporter secret`, bcRfc.exporter_secret_rfc_text, v.exporter_secret);

  // What the library does with the published private key, measured instead of quoted. RFC 9180 Appendix A
  // prints the derived scalar; RFC 9180 section 7.1.2 requires SerializePrivateKey to clamp it (RFC 7748
  // section 5); erratum 7121 says the published vectors should have printed the clamped form. Bouncy Castle
  // clamps, and for the anchor vector its output is byte for byte what the erratum publishes - so the
  // erratum describes this library, and the vectors the library is measured against are the unclamped ones.
  compare(`${v.id} the fixture and the JVM input agree on skRm`, bcRfc.skRm_rfc_text, v.skRm);
  compare(`${v.id} Bouncy Castle serializes the RFC 7748 clamped form of the published scalar`,
    bcRfc.skRm_bc_serialization, clampX25519(v.skRm));
  const correctedSkRm = erratumCorrection('A.1.1', 'skRm');
  if (v.id === 'rfc9180_a11_x25519_hkdf_sha256_aes128gcm_base' && correctedSkRm !== null) {
    compare('A.1.1 skRm: erratum 7121 publishes the value Bouncy Castle computes',
      bcRfc.skRm_bc_serialization, correctedSkRm);
  }
}

/* ------------------------------------------------------------------- shape invariants */

compare('case count', nodeArtifact.counts.cases, nodeArtifact.cases.length);
compare('export case count', nodeArtifact.counts.export_cases, nodeArtifact.export_cases.length);
compare('ack case count', nodeArtifact.counts.ack_cases, nodeArtifact.ack_cases.length);
compare('jvm seal case count', nodeArtifact.counts.jvm_seal_cases, bc.seal_cases.length);
compare('negative case count', nodeArtifact.counts.negative_cases, bc.negative_cases.length);
compare('rfc vector count', rfc.vectors.length, bc.rfc_vectors.length);
for (const n of nodeArtifact.negative_cases) {
  check(typeof n.reason === 'string' && n.reason.length > 0, `${n.id}: negative case has no stated reason`);
}

/* --------------------------------------------------- RFC 9180 Appendix A provenance */

// rfc9180-vectors.json is derived from the CFRG machine readable vector set; the reference that
// derivation was checked against is the published RFC text, parsed by docs/vectors/rfc9180-rfc-text.mjs.
// Both files are committed, so the anchor comparison is re-derived here rather than trusted from the
// generation run: a published Appendix A value that disagrees with the fixture, or either source digest
// having moved, fails this gate. No value in this block is hand-typed: the pinned digests below are the
// only literals, and they name the two documents the fixture claims to come from.
const PINNED_RFC_TEXT_SHA256 = 'f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6';
const PINNED_CFRG_VECTORS_SHA256 = '61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6';

const rfcText = read('rfc9180-rfc-text.json');
check(rfcText.source.sha256 === PINNED_RFC_TEXT_SHA256,
  `rfc9180-rfc-text.json was parsed from ${rfcText.source.sha256}, not the pinned RFC 9180 text`);
check(rfc.source.sha256 === PINNED_CFRG_VECTORS_SHA256,
  `rfc9180-vectors.json was extracted from ${rfc.source.sha256}, not the pinned CFRG vector set`);
check(rfcText.generated_by === 'docs/vectors/rfc9180-rfc-text.mjs', 'rfc9180-rfc-text.json generator');

const anchorVector = rfc.vectors[0];
check(anchorVector.id === 'rfc9180_a11_x25519_hkdf_sha256_aes128gcm_base', 'the fixture anchor is the A.1.1 vector');
compare('anchor vector identifiers',
  `${anchorVector.kem_id}/${anchorVector.kdf_id}/${anchorVector.aead_id}`,
  `${rfcText.setup.kem_id}/${rfcText.setup.kdf_id}/${rfcText.setup.aead_id}`);

const ANCHOR_SETUP_KEYS = [
  'mode', 'kem_id', 'kdf_id', 'aead_id', 'info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm',
  'enc', 'shared_secret', 'key_schedule_context', 'secret', 'key', 'base_nonce', 'exporter_secret',
];
for (const key of ANCHOR_SETUP_KEYS) compare(`rfc A.1.1 ${key}`, anchorVector[key], rfcText.setup[key]);

const publishedBySeq = new Map(anchorVector.rfc_published_encryptions.map((e) => [e.seq, e]));
compare('A.1.1.1 published sequence numbers', publishedBySeq.size, rfcText.encryptions.length);
for (const published of rfcText.encryptions) {
  const got = publishedBySeq.get(published.seq);
  if (!check(got !== undefined, `fixture does not carry A.1.1.1 sequence number ${published.seq}`)) continue;
  for (const key of ['pt', 'aad', 'nonce', 'ct']) {
    compare(`rfc A.1.1.1 seq ${published.seq} ${key}`, got[key], published[key]);
  }
}
compare('A.1.1.2 exported value count', anchorVector.exports.length, rfcText.exports.length);
rfcText.exports.forEach((expected, i) => {
  const got = anchorVector.exports[i];
  for (const key of ['exporter_context', 'L', 'exported_value']) {
    compare(`rfc A.1.1.2 export ${i} ${key}`, got[key], expected[key]);
  }
});
compare('fixture anchor compared_values', rfc.anchor.compared_values,
  ANCHOR_SETUP_KEYS.length + rfcText.encryptions.length * 4 + rfcText.exports.length * 3);

/* -------------------------------------------------- RFC 9180 errata record */

// The anchor above comes from a published document, and a published document is not the last word on
// itself. RFC 9180 carries errata, one of which rewrites the Appendix A private keys, so the RFC Editor
// record is committed and parsed too. This block re-derives the conclusion from the two committed files
// instead of trusting what the generation run wrote into the fixture: the corrections are recomputed here
// with the RFC 7748 clamping operations, and the anchor public keys are re-derived here with node:crypto.
const PINNED_ERRATA_SHA256 = 'b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c';
check(errata.source.sha256 === PINNED_ERRATA_SHA256,
  `rfc9180-errata.json was parsed from ${errata.source.sha256}, not the pinned errata page ${PINNED_ERRATA_SHA256}`);
check(errata.generated_by === 'docs/vectors/rfc9180-errata.mjs', 'rfc9180-errata.json generator');
check(errata.rfc_text.sha256 === PINNED_RFC_TEXT_SHA256,
  'the errata record was checked against a different RFC text than the one the fixture was derived from');

for (const [label, declared] of Object.entries(errata.declared_group_counts)) {
  compare(`errata ${label} count`, errata.status_counts[label] ?? 0, declared);
}

const appendixErrata = errata.errata.filter((e) => e.touches_appendix_a);
compare('errata naming Appendix A', appendixErrata.length, 1);
const erratum = errata.appendix_a;
check(erratum.erratum_id === appendixErrata[0]?.id && erratum.status === 'Verified',
  `the Appendix A erratum is ${appendixErrata[0]?.id} in status ${appendixErrata[0]?.status}`);

const x25519Sections = Object.keys(rfcText.appendix_a.subsection_kem)
  .filter((s) => rfcText.appendix_a.subsection_kem[s] === 'X25519').sort();
compare('erratum covers exactly the X25519 Appendix A subsections',
  erratum.clamp_recomputations.map((c) => c.section).filter((s, i, a) => a.indexOf(s) === i).sort().join(' '),
  x25519Sections.join(' '));

// Every correction has to be exactly what RFC 7748 clamping produces from the published value, and the
// published value has to be what the committed RFC text still prints.
const clampBySection = {};
for (const c of erratum.clamp_recomputations) {
  clampBySection[c.section] = clampBySection[c.section] ?? {};
  clampBySection[c.section][c.key] = c;
}
for (const [section, keys] of Object.entries(clampBySection)) {
  for (const [key, c] of Object.entries(keys)) {
    compare(`erratum ${erratum.erratum_id} ${section} ${key} is clamping output`,
      c.corrected_by_erratum, clampX25519(c.published));
    if (rfcText.setup[key] !== undefined && section === 'A.1.1') {
      compare(`A.1.1 ${key} in the published RFC text is the uncorrected value the erratum quotes`,
        c.published, rfcText.setup[key]);
    }
  }
}

// The anchor's public keys are what both implementations actually exchange. Deriving them here from both
// scalars shows the erratum moves the private key without moving anything a peer sees.
for (const c of errata.anchor_vector_invariance.cases) {
  const fromPublished = x25519PublicKey(c.published_scalar);
  const fromCorrected = x25519PublicKey(c.erratum_corrected_scalar);
  compare(`A.1.1 public key from the published ${c.key}`, fromPublished, c.published_public_key);
  compare(`A.1.1 public key from the erratum-corrected ${c.key}`, fromCorrected, c.published_public_key);
}

/* --------------------------------------------------------------------------- verdict */

for (const p of problems) {
  console.log(`FAIL ${p}`);
}
if (failed === 0) {
  console.log(`CROSS-IMPL PASS ${checks} checks, 0 failed`);
  console.log(
    `  node hpke-js and bouncycastle agree on ${nodeArtifact.cases.length} credential frames, ` +
      `${nodeArtifact.export_cases.length} exports, ${nodeArtifact.ack_cases.length} acks, ` +
      `${bc.seal_cases.length} JVM-sealed frames Node opened, ${nodeArtifact.negative_cases.length} rejections, ` +
      `${rfc.vectors.length} RFC 9180 vectors in both directions, ` +
      `and ${rfc.anchor.compared_values} Appendix A values re-checked against the parsed RFC text, ` +
      `plus ${errata.errata.length} RFC 9180 errata (erratum ${errata.appendix_a.erratum_id} corrects ` +
      `${errata.appendix_a.values} published keys, both scalars derive the anchor public keys, and Bouncy Castle's ` +
      `own serialization of the published scalar is the clamped form the erratum publishes)`
  );
} else {
  console.log(`CROSS-IMPL FAIL ${checks} checks, ${failed} failed`);
  process.exit(1);
}
