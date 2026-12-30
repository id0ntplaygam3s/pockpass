#!/usr/bin/env node
/**
 * Extracts the RFC 9180 base-mode test vectors this project needs into
 * docs/vectors/rfc9180-vectors.json, the fixture both HPKE implementations are
 * measured against (PROTOCOL.md 4.3, 4.6, 4.7):
 *
 *   kem_id 0x0020 DHKEM(X25519, HKDF-SHA256)
 *   kdf_id 0x0001 HKDF-SHA256
 *   aead_id 0x0002 AES-256-GCM      <- the pockpass ciphersuite
 *   mode 0 Base
 *
 * plus the AES-128-GCM base vector for the same KEM/KDF, which is the anchor:
 * its values appear verbatim in RFC 9180 Appendix A.1.1, so matching them
 * proves the input file is the published vector set and not an approximation.
 *
 * Source of the input file (RFC 9180 Appendix A is generated from it):
 *   https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json
 *   sha256 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6 (128 vectors)
 *   retrieved 2026-11-30 with: curl -sL -o test-vectors.json <the URL above>
 *
 * Usage:
 *   node docs/vectors/rfc9180-extract.mjs --source ./test-vectors.json
 *
 * The extracted fixture is committed, so verify-cross-impl.mjs and CI need no
 * network access. Re-running this script against the source file must reproduce
 * the committed fixture byte for byte.
 *
 * Only the first three encryptions of each vector are kept: the published vectors
 * enumerate sequence numbers 0..256 and both target implementations seal
 * sequentially, so 0, 1, 2 is what a library can be asked to reproduce without
 * exposing its sequence counter.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(here, 'rfc9180-vectors.json');

const SOURCE_URL =
  'https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json';
const SOURCE_SHA256 = '61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6';

/**
 * The independent published reference: RFC 9180 Appendix A.1.1, A.1.1.1 and A.1.1.2 parsed out of
 * the RFC Editor text by docs/vectors/rfc9180-rfc-text.mjs. Nothing in this script is transcribed
 * by hand. It consumes the parsed result and fails if the machine readable vector set disagrees
 * with it. The digest of the RFC text the reference was parsed from is pinned below, so a
 * regenerated reference file cannot quietly be based on a different document.
 */
const RFC_TEXT_SHA256 = 'f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6';
const rfcTextPath = path.join(here, 'rfc9180-rfc-text.json');
if (!fs.existsSync(rfcTextPath)) {
  fail(`missing ${path.relative(process.cwd(), rfcTextPath)}; run node docs/vectors/rfc9180-rfc-text.mjs ` +
       `--source docs/receipts/rfc9180/rfc9180.txt first`);
}
const RFC_9180_A11 = JSON.parse(fs.readFileSync(rfcTextPath, 'utf8'));
if (RFC_9180_A11.source.sha256 !== RFC_TEXT_SHA256) {
  fail(`rfc9180-rfc-text.json was parsed from ${RFC_9180_A11.source.sha256}, not the pinned RFC text ${RFC_TEXT_SHA256}`);
}
if (RFC_9180_A11.generated_by !== 'docs/vectors/rfc9180-rfc-text.mjs') {
  fail('rfc9180-rfc-text.json was not produced by docs/vectors/rfc9180-rfc-text.mjs');
}

/**
 * A published document is not the last word on itself. RFC 9180 carries errata, and one of them rewrites
 * the Appendix A private keys the anchor below is taken from, so docs/vectors/rfc9180-errata.mjs parses the
 * RFC Editor record and its result is required here: the fixture states what has been corrected, from a
 * parsed source, rather than from whoever last read the errata page.
 */
const RFC_ERRATA_SHA256 = 'b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c';
const errataPath = path.join(here, 'rfc9180-errata.json');
if (!fs.existsSync(errataPath)) {
  fail(`missing ${path.relative(process.cwd(), errataPath)}; run node docs/vectors/rfc9180-errata.mjs ` +
       `--source docs/receipts/rfc9180/rfc9180-errata.html first`);
}
const RFC_ERRATA = JSON.parse(fs.readFileSync(errataPath, 'utf8'));
if (RFC_ERRATA.source.sha256 !== RFC_ERRATA_SHA256) {
  fail(`rfc9180-errata.json was parsed from ${RFC_ERRATA.source.sha256}, not the pinned errata page ${RFC_ERRATA_SHA256}`);
}
if (RFC_ERRATA.generated_by !== 'docs/vectors/rfc9180-errata.mjs') {
  fail('rfc9180-errata.json was not produced by docs/vectors/rfc9180-errata.mjs');
}
if (RFC_ERRATA.rfc_text.sha256 !== RFC_TEXT_SHA256) {
  fail(`the errata record was checked against ${RFC_ERRATA.rfc_text.sha256}, not the pinned RFC text`);
}
const appendixErratum = RFC_ERRATA.appendix_a;
for (const c of appendixErratum.clamp_recomputations) {
  if (c.corrected_by_erratum !== c.recomputed_by_clamping) {
    fail(`erratum ${appendixErratum.erratum_id} ${c.section} ${c.key}: published ${c.published}, ` +
         `erratum ${c.corrected_by_erratum}, clamping gives ${c.recomputed_by_clamping}`);
  }
}
for (const c of RFC_ERRATA.anchor_vector_invariance.cases) {
  if (!c.public_keys_identical || c.public_key_from_published !== c.published_public_key) {
    fail(`A.1.1 ${c.key}: the erratum changes the public key (${c.public_key_from_published} vs ${c.public_key_from_corrected})`);
  }
}

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

function fail(msg) {
  console.error('FAIL ' + msg);
  process.exit(1);
}

const sourcePath = arg('--source');
if (!sourcePath) fail('usage: node rfc9180-extract.mjs --source <test-vectors.json>');

const raw = fs.readFileSync(sourcePath);
const sourceHash = crypto.createHash('sha256').update(raw).digest('hex');
if (sourceHash !== SOURCE_SHA256) {
  fail(`source sha256 ${sourceHash} != expected ${SOURCE_SHA256}; refusing to extract from an unexpected file`);
}

const all = JSON.parse(raw.toString('utf8'));
if (!Array.isArray(all)) fail('source file is not the top-level array of 128 vectors');

function pick(kemId, kdfId, aeadId) {
  const matches = all.filter(
    (v) => v.mode === 0 && v.kem_id === kemId && v.kdf_id === kdfId && v.aead_id === aeadId
  );
  if (matches.length !== 1) fail(`expected exactly one base-mode vector for ${kemId}/${kdfId}/${aeadId}, found ${matches.length}`);
  return matches[0];
}

const anchor = pick(32, 1, 1);
const target = pick(32, 1, 2);

// 1. The machine readable source must match the published RFC text value for value.
let anchorChecks = 0;
const comparedSetup = [
  'mode', 'kem_id', 'kdf_id', 'aead_id', 'info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm',
  'enc', 'shared_secret', 'key_schedule_context', 'secret', 'key', 'base_nonce', 'exporter_secret',
];
for (const key of comparedSetup) {
  if (anchor[key] !== RFC_9180_A11.setup[key]) {
    fail(`anchor ${key}: source ${anchor[key]} != RFC 9180 A.1.1 ${RFC_9180_A11.setup[key]}`);
  }
  anchorChecks++;
}
// A.1.1.1 publishes sequence numbers 0, 1, 2, 4, 255 and 256; the source enumerates 0..256.
// Every published one has to agree with the source entry of the same sequence number.
const bySeq = new Map(anchor.encryptions.map((e, i) => [i, e]));
for (const expected of RFC_9180_A11.encryptions) {
  const got = bySeq.get(expected.seq);
  if (!got) fail(`anchor has no encryption with sequence number ${expected.seq} (A.1.1.1 publishes it)`);
  for (const key of ['pt', 'aad', 'nonce', 'ct']) {
    if (got[key] !== expected[key]) {
      fail(`anchor encryption seq ${expected.seq} ${key}: source ${got[key]} != RFC 9180 A.1.1.1 ${expected[key]}`);
    }
    anchorChecks++;
  }
}
RFC_9180_A11.exports.forEach((expected, i) => {
  const got = anchor.exports[i];
  if (!got) fail(`anchor has no exported value ${i} (A.1.1.2 publishes ${RFC_9180_A11.exports.length})`);
  for (const key of ['exporter_context', 'L', 'exported_value']) {
    if (got[key] !== expected[key]) {
      fail(`anchor export ${i} ${key}: source ${got[key]} != RFC 9180 A.1.1.2 ${expected[key]}`);
    }
    anchorChecks++;
  }
});

// 2. Both vectors are reduced to the fields an implementation can reproduce.
const publishedSeqs = RFC_9180_A11.encryptions.map((e) => e.seq);
function reduce(v, id, note, keepPublishedSeqs = []) {
  return {
    id,
    note,
    mode: v.mode,
    mode_name: 'base',
    kem_id: v.kem_id,
    kdf_id: v.kdf_id,
    aead_id: v.aead_id,
    ciphersuite: `0x${v.kem_id.toString(16).padStart(4, '0')} 0x${v.kdf_id.toString(16).padStart(4, '0')} 0x${v.aead_id.toString(16).padStart(4, '0')}`,
    info: v.info,
    ikmE: v.ikmE,
    pkEm: v.pkEm,
    skEm: v.skEm,
    ikmR: v.ikmR,
    pkRm: v.pkRm,
    skRm: v.skRm,
    enc: v.enc,
    shared_secret: v.shared_secret,
    key_schedule_context: v.key_schedule_context,
    secret: v.secret,
    key: v.key,
    base_nonce: v.base_nonce,
    exporter_secret: v.exporter_secret,
    encryptions: v.encryptions.slice(0, 3).map((e, i) => ({ seq: i, pt: e.pt, aad: e.aad, nonce: e.nonce, ct: e.ct })),
    rfc_published_encryptions: keepPublishedSeqs.map((seq) => {
      const e = v.encryptions[seq];
      return { seq, pt: e.pt, aad: e.aad, nonce: e.nonce, ct: e.ct };
    }),
    exports: v.exports.map((e) => ({ exporter_context: e.exporter_context, L: e.L, exported_value: e.exported_value })),
  };
}

const fixture = {
  generated_by: 'docs/vectors/rfc9180-extract.mjs',
  protocol_version: '3.3.0-draft',
  retrieved: '2026-11-30',
  source: {
    url: SOURCE_URL,
    sha256: sourceHash,
    vectors_in_source: all.length,
    published_as: 'RFC 9180 Appendix A test vectors (Appendix A.1 for the anchor below)',
    retrieved_with: 'curl -sSL -o docs/receipts/rfc9180/test-vectors.json ' +
      'https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/master/test-vectors.json',
    branch_note: 'the CFRG draft repository publishes this file on its default branch, master; there is no main branch ' +
      '(https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/main/test-vectors.json returns 404)',
  },
  anchor: {
    published_reference: 'RFC 9180 Appendix A.1.1, A.1.1.1, A.1.1.2 (https://www.rfc-editor.org/rfc/rfc9180.txt)',
    reference_derivation: 'docs/vectors/rfc9180-rfc-text.mjs parsed that text into docs/vectors/rfc9180-rfc-text.json ' +
      `(digest ${RFC_9180_A11.source.sha256}); no value in this comparison was typed by hand`,
    rfc_text_sha256: RFC_9180_A11.source.sha256,
    compared_values: anchorChecks,
    compared: {
      setup_keys: comparedSetup.length,
      published_encryptions: RFC_9180_A11.encryptions.length,
      published_encryption_fields: RFC_9180_A11.encryptions.length * 4,
      exported_values: RFC_9180_A11.exports.length * 3,
    },
    result: 'the machine readable source matches the published RFC text value for value',
    errata: {
      source: {
        url: RFC_ERRATA.source.url,
        sha256: RFC_ERRATA.source.sha256,
        parsed_by: 'docs/vectors/rfc9180-errata.mjs',
      },
      status_counts: RFC_ERRATA.status_counts,
      appendix_a: {
        erratum_id: appendixErratum.erratum_id,
        status: appendixErratum.status,
        date_verified: appendixErratum.date_verified,
        values_corrected: appendixErratum.values,
        x25519_subsections_in_the_rfc: appendixErratum.x25519_subsections_in_the_rfc,
        note: appendixErratum.note,
      },
      anchor: RFC_ERRATA.anchor_vector_invariance.cases.map((c) => ({
        key: c.key,
        published_scalar: c.published_scalar,
        erratum_corrected_scalar: c.erratum_corrected_scalar,
        public_key_from_either_scalar: c.public_key_from_published,
      })),
      effect_on_pockpass: 'none measured: the fixture keeps the values both published sources print, and the ' +
        'erratum-corrected scalars derive the same public keys, so neither implementation computes anything different',
    },
  },
  notes: [
    'key and base_nonce are recorded for reference: neither target library exposes them, so implementations are judged on the ciphertexts they produce for sequence numbers 0, 1, 2 (which proves key and base_nonce agreement) and on the exported values (which prove exporter_secret agreement).',
    'encryptions are truncated to the first three entries because both libraries seal sequentially from sequence number 0.',
    'rfc_published_encryptions carries exactly the sequence numbers RFC 9180 A.1.1.1 prints (' + publishedSeqs.join(', ') + '), taken from the machine readable source after they were confirmed against the RFC text. It exists so the gate can re-check the published ones without re-fetching anything.',
    'the anchor was confirmed against the published RFC text parsed by docs/vectors/rfc9180-rfc-text.mjs, and against the RFC Editor errata record parsed by docs/vectors/rfc9180-errata.mjs. Both source digests are recorded above, and no value here was transcribed by hand.',
    'skEm, skRm and skSm are the values the published sources print, which are the derived scalars rather than SerializePrivateKey() output. Erratum ' + appendixErratum.erratum_id + ' replaces them with the RFC 7748 clamped form; the correction was recomputed here and changes no public key (anchor.errata), so both target libraries are measured against the published values.',
  ],
  vectors: [
    reduce(anchor, 'rfc9180_a11_x25519_hkdf_sha256_aes128gcm_base', 'RFC 9180 A.1.1; provenance anchor', publishedSeqs),
    reduce(target, 'rfc9180_x25519_hkdf_sha256_aes256gcm_base', 'the pockpass ciphersuite, mode base'),
  ],
};

fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2) + '\n');
console.log(`anchor values matched against RFC 9180 A.1.1: ${anchorChecks}`);
console.log(`vectors written: ${fixture.vectors.map((v) => v.id).join(', ')}`);
console.log(`wrote ${path.relative(process.cwd(), outPath)}`);
