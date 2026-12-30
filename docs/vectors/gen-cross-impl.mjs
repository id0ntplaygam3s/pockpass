#!/usr/bin/env node
/**
 * Generates the cross-implementation gate artifacts:
 *
 *   docs/vectors/cross-impl.json        every case, its inputs, and what the Node
 *                                       reference (hpke-js) produced for it
 *   docs/vectors/jvm/hpke-cases.tsv     the same cases in the flat form the JVM
 *                                       harness reads
 *
 * The JVM side (docs/vectors/jvm/HpkeInterop.java, Bouncy Castle HPKE) works from
 * the TSV and writes docs/vectors/cross-impl-bc.json; docs/vectors/verify-cross-impl.mjs
 * then checks that the two implementations produced byte-identical results and that
 * both refused everything they are supposed to refuse.
 *
 * Usage:
 *   cd docs/vectors && node gen-cross-impl.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PROTOCOL_VERSION, buildCases, hex, runNodeCases } from './cross-impl-lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(here, 'cross-impl.json');
const tsvPath = path.join(here, 'jvm', 'hpke-cases.tsv');
const rfcPath = path.join(here, 'rfc9180-vectors.json');

const rfc = JSON.parse(fs.readFileSync(rfcPath, 'utf8'));
const cases = await buildCases();
const node = await runNodeCases(cases);

// The recorded expectations are the Node reference's own output, so re-deriving
// them here is a self-check that the generator is deterministic: a second run has
// to produce the same hex, otherwise the JVM comparison is meaningless.
const mismatches = [];
for (const sealed of node.sealed) {
  const c = cases.openCases.find((x) => x.id === sealed.id);
  if (c.enc_hex !== sealed.enc_hex) mismatches.push(`${sealed.id} enc`);
  if (c.ciphertext_hex !== sealed.ct_hex) mismatches.push(`${sealed.id} ct`);
}
for (const opened of node.opened) {
  const c = cases.openCases.find((x) => x.id === opened.id);
  if (c.plaintext_hex !== opened.pt_hex) mismatches.push(`${opened.id} plaintext`);
}
for (const e of node.exports) {
  const c = cases.exportCases.find((x) => x.id === e.id);
  if (c.exported_value_hex !== e.value_hex) mismatches.push(`${e.id} export`);
}
for (const a of node.acks) {
  const c = cases.ackCases.find((x) => x.id === a.id);
  if (c.plaintext_hex !== a.pt_hex) mismatches.push(`${a.id} ack plaintext`);
  if (c.ciphertext_hex + c.tag_hex !== a.ct_hex) mismatches.push(`${a.id} ack ct`);
}
if (mismatches.length) {
  console.error('FAIL generator is not self-consistent: ' + mismatches.join(', '));
  process.exit(1);
}

const artifact = {
  generated_by: 'docs/vectors/gen-cross-impl.mjs',
  protocol_version: PROTOCOL_VERSION,
  purpose:
    'prove that two independent HPKE implementations produce identical pockpass credential, ack and export frames',
  ciphersuite: {
    kem_id: '0x0020',
    kdf_id: '0x0001',
    aead_id: '0x0002',
    kem: 'DHKEM(X25519, HKDF-SHA256)',
    kdf: 'HKDF-SHA256',
    aead: 'AES-256-GCM',
    mode: 0,
    mode_name: 'base',
  },
  reference_node: {
    runtime: 'Node 22 (pinned CI image node:22.23.4)',
    libraries: ['@hpke/core 1.10.1', '@hpke/dhkem-x25519 1.8.1', '@hpke/common 1.13.0'],
  },
  reference_jvm_expected: {
    artifact: 'org.bouncycastle:bcprov-jdk18on:1.87',
    jar_sha256: '12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa',
    harness: 'docs/vectors/jvm/HpkeInterop.java',
    jdk_image:
      'eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44',
  },
  rfc_reference: {
    file: 'docs/vectors/rfc9180-vectors.json',
    anchor: rfc.anchor.published_reference,
    compared_values: rfc.anchor.compared_values,
  },
  shapes: {
    credential_frame: 'enc (32 bytes) || AES-256-GCM ciphertext || 16-byte tag',
    credential_plaintext: '512 bytes fixed (PROTOCOL.md 7.1), origin is not a field',
    ack_frame: 'nonce (12) || ciphertext (31) || tag (16) = 59 bytes, exporter-keyed AES-256-GCM (4.7)',
    info: 'SHA-256("pockpass-v1" || len32be||session_id || len32be||origin || len32be||expiry) = 32 bytes (4.3)',
  },
  cases: cases.openCases,
  export_cases: cases.exportCases,
  ack_cases: cases.ackCases,
  jvm_seal_cases: cases.sealCases,
  negative_cases: cases.negativeCases,
  counts: {
    cases: cases.openCases.length,
    export_cases: cases.exportCases.length,
    ack_cases: cases.ackCases.length,
    jvm_seal_cases: cases.sealCases.length,
    negative_cases: cases.negativeCases.length,
  },
};

fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2) + '\n');

// Flat case file for the JVM harness. Tab separated, one record per line,
// '#' lines are comments. Empty fields are legal and meaningful.
const rows = [];
rows.push('# pockpass cross-implementation case file for docs/vectors/jvm/HpkeInterop.java');
rows.push('# every hex field is lowercase hex; empty means zero length');
rows.push('# RFC\tid\tkem_id\tkdf_id\taead_id\tinfo\tikmE\tikmR\tskRm\tpkRm\tenc\texporter_secret\tseq0.aad.pt.ct;seq1...  \tctx.L.value;...');
for (const v of rfc.vectors) {
  rows.push(
    [
      'RFC',
      v.id,
      v.kem_id,
      v.kdf_id,
      v.aead_id,
      v.info,
      v.ikmE,
      v.ikmR,
      v.skRm,
      v.pkRm,
      v.enc,
      v.exporter_secret,
      v.encryptions.map((e) => `${e.aad}.${e.pt}.${e.ct}`).join(';'),
      v.exports.map((e) => `${e.exporter_context}.${e.L}.${e.exported_value}`).join(';'),
    ].join('\t')
  );
}
rows.push('# OPEN\tid\tskRm\tpkRm\tenc\tinfo\tpt_expected\tct\tikmE');
for (const c of cases.openCases) {
  rows.push(
    [
      'OPEN',
      c.id,
      c.skRm,
      c.pkRm,
      c.enc_hex,
      c.inputs.info_hex,
      c.plaintext_hex,
      c.ciphertext_hex,
      c.ephemeral_seed_hex,
    ].join('\t')
  );
}
rows.push('# EXPORT\tid\tskRm\tpkRm\tenc\tinfo\texporter_context_hex\tL\texpected_hex');
for (const e of cases.exportCases) {
  rows.push(['EXPORT', e.id, caseOf(e.case).skRm, caseOf(e.case).pkRm, caseOf(e.case).enc_hex, caseOf(e.case).inputs.info_hex, e.exporter_context_hex, e.export_length_bytes, e.exported_value_hex].join('\t'));
}
rows.push('# ACK\tid\tkey\tnonce\taad\tpt\tct_with_tag');
for (const a of cases.ackCases) {
  rows.push(['ACK', a.id, a.exporter_key_hex, a.nonce_hex, a.aad_hex, a.plaintext_hex, a.ciphertext_hex + a.tag_hex].join('\t'));
}
rows.push('# SEAL\tid\tskRm\tpkRm\tikmE\tinfo\tpt   (JVM seals with deriveKeyPair(ikmE), Node opens)');
for (const s of cases.sealCases) {
  rows.push(['SEAL', s.id, s.skRm, s.pkRm, s.ikmE_hex, s.info_hex, s.plaintext_hex].join('\t'));
}
rows.push('# NEGHK\tid\tvariant\tskRm\tpkRm\tenc\tinfo\tct   (must be rejected)');
for (const n of cases.negativeCases) {
  if (n.variant === 'ack_wrong_aad' || n.variant === 'ack_wrong_key') continue;
  rows.push(['NEGHK', n.id, n.variant, n.skRm, n.pkRm, n.enc_hex, n.info_hex, n.ct_hex].join('\t'));
}
rows.push('# NEGACK\tid\tvariant\tkey\tnonce\taad\tpt\tct_with_tag   (must be rejected)');
for (const n of cases.negativeCases) {
  if (n.variant !== 'ack_wrong_aad' && n.variant !== 'ack_wrong_key') continue;
  rows.push(['NEGACK', n.id, n.variant, n.key_hex, n.nonce_hex, n.aad_hex, n.pt_hex, n.ct_hex].join('\t'));
}
fs.writeFileSync(tsvPath, rows.join('\n') + '\n');

function caseOf(id) {
  const c = cases.openCases.find((x) => x.id === id);
  if (!c) throw new Error(`unknown case ${id}`);
  return c;
}

console.log(`node ${process.version}`);
console.log(
  `cases ${artifact.counts.cases} exports ${artifact.counts.export_cases} acks ${artifact.counts.ack_cases} jvm_seals ${artifact.counts.jvm_seal_cases} negative ${artifact.counts.negative_cases}`
);
for (const c of cases.openCases) {
  console.log(`  ${c.id}: frame ${c.frame_length_bytes} bytes (enc 32 + ct ${c.ciphertext_length_bytes})`);
}
for (const a of cases.ackCases) {
  console.log(`  ${a.id}: ack frame ${a.frame_length_bytes} bytes`);
}
console.log(`wrote ${path.relative(process.cwd(), outPath)} and ${path.relative(process.cwd(), tsvPath)}`);
