#!/usr/bin/env node
/**
 * Parses RFC 9180 Appendix A.1.1 out of the published RFC text and writes it to
 * docs/vectors/rfc9180-rfc-text.json.
 *
 * This file exists to replace hand transcription. docs/vectors/rfc9180-extract.mjs takes the
 * machine readable vector set (the CFRG test-vectors.json) as its input, and until now the
 * "independent published reference" it compared that input against was a block of values copied
 * into a JavaScript source file by hand - which is only as trustworthy as the copy. Parsing the
 * RFC's own text means the reference is the document itself, and a mismatch between the two
 * sources fails the build instead of failing a reader's comparison.
 *
 * What is parsed:
 *   A.1.1     base setup information          (mode, ids, ikm/pk/sk for E and R, enc, key,
 *                                             base_nonce, exporter_secret)
 *   A.1.1.1   encryptions                     every published sequence number, with pt/aad/nonce/ct
 *   A.1.1.2   exported values                 exporter_context, L, exported_value
 *
 * Usage:
 *   node docs/vectors/rfc9180-rfc-text.mjs --source docs/receipts/rfc9180/rfc9180.txt
 *
 * The input is committed under docs/receipts/rfc9180/ so CI re-parses it without network access.
 * Re-running this script must reproduce the committed JSON byte for byte.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(here, 'rfc9180-rfc-text.json');

const SOURCE_URL = 'https://www.rfc-editor.org/rfc/rfc9180.txt';
// The RFC text is an immutable published document; pinning its digest means a changed input
// (truncated download, a different revision) cannot silently become the reference.
const SOURCE_SHA256 = 'f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6';

// A.1.1 keys that appear in the setup block. Integers are the ones a vector file names by id.
const INT_KEYS = new Set(['mode', 'kem_id', 'kdf_id', 'aead_id', 'L', 'sequence number']);
const HEX_KEYS = new Set([
  'info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm', 'enc', 'shared_secret',
  'key_schedule_context', 'secret', 'key', 'base_nonce', 'exporter_secret',
  'pt', 'aad', 'nonce', 'ct', 'exporter_context', 'exported_value',
]);

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

function fail(msg) {
  console.error('FAIL ' + msg);
  process.exit(1);
}

function sectionBounds(lines, heading, nextHeading) {
  // The heading appears twice: once in the table of contents, once as the section itself.
  // The section body is the occurrence that is not indented (the TOC line is indented).
  const starts = [];
  lines.forEach((line, i) => {
    if (line.trim() === heading && line === line.trimStart()) starts.push(i);
  });
  if (starts.length === 0) fail(`no section heading ${JSON.stringify(heading)} found in the RFC text`);
  const start = starts[starts.length - 1];
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (lines[i].trim() === nextHeading && lines[i] === lines[i].trimStart()) {
      end = i;
      break;
    }
  }
  return lines.slice(start + 1, end);
}

/**
 * Parses `key: value` lines, where a long value continues on the following lines (RFC 9180's text
 * wraps hex strings at 72 columns). A continuation line is unlabelled and holds only hex digits.
 */
function parseKeyValues(body, label) {
  const entries = [];
  let current = null;
  for (const raw of body) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    const m = line.trim().match(/^([a-zA-Z_]+|[a-z_ ]+):(.*)$/);
    if (m) {
      const key = m[1].trim();
      const rest = m[2].trim();
      if (!INT_KEYS.has(key) && !HEX_KEYS.has(key)) fail(`${label}: unexpected key ${JSON.stringify(key)}`);
      current = { key, parts: rest ? [rest] : [] };
      entries.push(current);
      continue;
    }
    // continuation of the previous value
    if (!current) fail(`${label}: unattached continuation line ${JSON.stringify(line)}`);
    const value = line.trim();
    if (!/^[0-9a-fA-F]+$/.test(value)) fail(`${label}: continuation ${JSON.stringify(line)} is not hex`);
    current.parts.push(value);
  }
  const out = {};
  for (const e of entries) {
    const joined = e.parts.join('');
    if (INT_KEYS.has(e.key)) {
      if (!/^\d+$/.test(joined)) fail(`${label}: ${e.key} = ${JSON.stringify(joined)} is not an integer`);
      out[e.key] = Number(joined);
    } else {
      if (joined && !/^[0-9a-f]+$/.test(joined)) fail(`${label}: ${e.key} = ${JSON.stringify(joined)} is not lowercase hex`);
      if (joined.length % 2) fail(`${label}: ${e.key} has an odd number of hex digits`);
      out[e.key] = joined;
    }
  }
  return out;
}

function splitBlocks(body) {
  const blocks = [];
  let cur = [];
  for (const line of body) {
    if (!line.trim()) {
      if (cur.length) blocks.push(cur);
      cur = [];
    } else {
      cur.push(line);
    }
  }
  if (cur.length) blocks.push(cur);
  return blocks;
}

const sourcePath = arg('--source');
if (!sourcePath) fail('usage: node rfc9180-rfc-text.mjs --source <rfc9180.txt>');

const raw = fs.readFileSync(sourcePath);
const sha256 = crypto.createHash('sha256').update(raw).digest('hex');
if (sha256 !== SOURCE_SHA256) {
  fail(`RFC text sha256 ${sha256} != pinned ${SOURCE_SHA256}; refusing to parse an unexpected file`);
}

const text = raw.toString('utf8');
if (!/^RFC 9180$/m.test(text) && !text.includes('Hybrid Public Key Encryption')) {
  fail('the input is not the RFC 9180 document (title not found)');
}
const lines = text.split(/\r?\n/);

const setupBody = sectionBounds(lines, 'A.1.1.  Base Setup Information', 'A.1.1.1.  Encryptions');
const encBody = sectionBounds(lines, 'A.1.1.1.  Encryptions', 'A.1.1.2.  Exported Values');
const expBody = sectionBounds(lines, 'A.1.1.2.  Exported Values', 'A.1.2.  PSK Setup Information');

const setup = parseKeyValues(setupBody, 'A.1.1');
for (const k of ['mode', 'kem_id', 'kdf_id', 'aead_id', 'info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm', 'enc', 'key', 'base_nonce', 'exporter_secret']) {
  if (!(k in setup)) fail(`A.1.1 did not yield ${k}`);
}

// Encryptions: one block per sequence number.
const encryptions = [];
for (const block of splitBlocks(encBody)) {
  const rec = parseKeyValues(block, 'A.1.1.1');
  if (!('sequence number' in rec)) fail(`A.1.1.1 block without a sequence number: ${block[0]}`);
  for (const k of ['pt', 'aad', 'nonce', 'ct']) {
    if (!(k in rec)) fail(`A.1.1.1 seq ${rec['sequence number']} missing ${k}`);
  }
  encryptions.push({
    seq: rec['sequence number'],
    pt: rec.pt,
    aad: rec.aad,
    nonce: rec.nonce,
    ct: rec.ct,
  });
}
// Appendix A.1.1.1 publishes a representative subset of the sequence numbers (0, 1, 2, 4, 255, 256),
// not all 257 the machine readable vector set contains. So the published numbers must be strictly
// increasing and unique, and they must cover the ones this project measures implementations against.
if (encryptions.length < 3) fail(`A.1.1.1 yielded only ${encryptions.length} encryptions`);
encryptions.forEach((e, i) => {
  if (i > 0 && e.seq <= encryptions[i - 1].seq) {
    fail(`A.1.1.1 sequence numbers are not strictly increasing (${encryptions[i - 1].seq} then ${e.seq})`);
  }
  // AES-128-GCM (aead_id 1, which is what A.1.1 uses) has a 12-byte nonce.
  if (e.nonce.length !== 24) fail(`A.1.1.1 seq ${e.seq}: nonce ${e.nonce} is not 12 bytes (AES-128-GCM)`);
  if (setup.aead_id === 1 && e.ct.length < 2 * 16) fail(`A.1.1.1 seq ${e.seq}: ciphertext shorter than the 16-byte tag`);
});
for (const need of [0, 1, 2]) {
  if (!encryptions.some((e) => e.seq === need)) fail(`A.1.1.1 does not publish sequence number ${need}`);
}

const exports_ = [];
for (const block of splitBlocks(expBody)) {
  const rec = parseKeyValues(block, 'A.1.1.2');
  if (!('L' in rec) || !('exported_value' in rec)) fail(`A.1.1.2 block is incomplete: ${block[0]}`);
  exports_.push({
    exporter_context: rec.exporter_context ?? '',
    L: rec.L,
    exported_value: rec.exported_value,
  });
}
exports_.forEach((e) => {
  if (e.exported_value.length / 2 !== e.L) fail(`A.1.1.2: exported_value is ${e.exported_value.length / 2} bytes but L=${e.L}`);
});

// Appendix A is organised as A.N.* per ciphersuite, and only the parent heading names the KEM.
// Recording that mapping here is what lets docs/vectors/rfc9180-errata.mjs work out which published
// private keys X25519 clamping applies to, rather than assuming it.
const suites = {};
lines.forEach((line, i) => {
  const m = line.match(/^(A\.(\d+))\.  (DHKEM\((X\d+|P-\d+), [A-Za-z0-9-]+\), [A-Za-z0-9-]+, .+)$/);
  if (!m) return;
  suites[m[1]] = { heading: m[3].trim(), kem: m[4] };
});
const subsectionKem = {};
lines.forEach((line) => {
  const m = line.match(/^(A\.(\d+)\.\d+)\.  /);
  if (!m) return;
  const parent = `A.${m[2]}`;
  if (!suites[parent]) fail(`${m[1]} has no parent heading naming a ciphersuite`);
  subsectionKem[m[1]] = suites[parent].kem;
});
if (Object.keys(suites).length < 7) fail(`only ${Object.keys(suites).length} Appendix A ciphersuites parsed`);
for (const [group, info] of Object.entries(suites)) {
  const n = Object.keys(subsectionKem).filter((s) => s.startsWith(`${group}.`)).length;
  if (n !== 4) fail(`${group} (${info.heading}) has ${n} subsections, expected 4`);
}

const fixture = {
  generated_by: 'docs/vectors/rfc9180-rfc-text.mjs',
  retrieved: '2026-11-30',
  source: {
    url: SOURCE_URL,
    sha256,
    bytes: raw.length,
    published_as: 'RFC 9180 (August 2021), RFC Editor, https://www.rfc-editor.org/rfc/rfc9180.txt',
    retrieved_with: 'curl -sS -o docs/receipts/rfc9180/rfc9180.txt https://www.rfc-editor.org/rfc/rfc9180.txt',
  },
  parsed: {
    sections: ['A.1.1', 'A.1.1.1', 'A.1.1.2'],
    note: 'no value in this file was transcribed by hand; every value below was parsed out of the RFC text whose digest is recorded above.',
  },
  setup,
  encryptions,
  exports: exports_,
  appendix_a: {
    note: 'ciphersuite of each Appendix A group, taken from the group heading; subsection entries say which KEM each published key belongs to',
    groups: suites,
    subsection_kem: subsectionKem,
  },
  counts: {
    setup_keys: Object.keys(setup).length,
    encryptions: encryptions.length,
    exports: exports_.length,
    appendix_a_groups: Object.keys(suites).length,
    appendix_a_subsections: Object.keys(subsectionKem).length,
  },
};

const serialized = JSON.stringify(fixture, null, 2) + '\n';
if (process.argv.includes('--check')) {
  // CI mode: the committed file must be exactly what this script produces from the committed RFC
  // text. Nothing is written, and nothing is fetched.
  const committed = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : '';
  if (committed !== serialized) {
    fail(`${path.relative(process.cwd(), outPath)} does not match what this script derives from ` +
      `${path.relative(process.cwd(), sourcePath)}; regenerate it instead of editing it`);
  }
  console.log(`RFC_TEXT_PARSE_REPRODUCES committed ${path.relative(process.cwd(), outPath)} byte for byte`);
  console.log(`parsed ${fixture.counts.setup_keys} setup keys, ${encryptions.length} encryptions, ${exports_.length} exported values`);
  process.exit(0);
}

fs.writeFileSync(outPath, serialized);
console.log(`parsed ${fixture.counts.setup_keys} setup keys, ${encryptions.length} encryptions, ${exports_.length} exported values`);
console.log(`A.1.1 identifiers: mode ${setup.mode} kem_id ${setup.kem_id} kdf_id ${setup.kdf_id} aead_id ${setup.aead_id}`);
console.log(`wrote ${path.relative(process.cwd(), outPath)}`);
