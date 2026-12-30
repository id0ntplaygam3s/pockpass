#!/usr/bin/env node
/**
 * Parses the RFC Editor errata record for RFC 9180 out of the committed page and writes
 * docs/vectors/rfc9180-errata.json.
 *
 * Why this exists: docs/vectors/rfc9180-rfc-text.mjs makes the published RFC text the reference the
 * HPKE fixture is checked against. A published document is not the last word on itself - RFC 9180 has
 * errata, and one Verified erratum rewrites the Appendix A private keys this project reads. Ignoring
 * that would mean treating a snapshot as authoritative without checking what has been corrected, so the
 * errata record is parsed here and measured against the RFC text:
 *
 *   1. every erratum is listed with its status, and the counts are checked against the page's own group
 *      headers rather than asserted from memory;
 *   2. the erratum that touches Appendix A is identified programmatically (it is the only one whose
 *      Section field names Appendix A);
 *   3. its "says" values are confirmed to be the values still printed in the published RFC text, which
 *      is what proves the published text has not absorbed the correction;
 *   4. its "it should say" values are recomputed here with the RFC 7748 clamping operations and
 *      compared with the erratum, so the correction is understood rather than quoted;
 *   5. which published keys clamping even applies to is derived from the Appendix A group headings
 *      (X25519 vs P-256 / P-521), and the erratum's coverage is compared with that set;
 *   6. for the anchor vector, the X25519 public key is derived from both the published private scalar
 *      and the erratum's clamped one, and both are compared with the published public key. That is the
 *      measurement behind the claim that the erratum cannot change what our implementations compute.
 *
 * Usage:
 *   node docs/vectors/rfc9180-errata.mjs --source docs/receipts/rfc9180/rfc9180-errata.html
 *   node docs/vectors/rfc9180-errata.mjs --source docs/receipts/rfc9180/rfc9180-errata.html --check
 *
 * The page is committed under docs/receipts/rfc9180/ so CI re-parses it without network access, and the
 * input digest is pinned: if the RFC Editor changes the record, the gate fails and a human re-fetches.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { clampX25519, x25519PublicKey } from './x25519-clamp.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(here, 'rfc9180-errata.json');
const rfcTextPath = path.join(here, 'rfc9180-rfc-text.json');

const SOURCE_URL = 'https://www.rfc-editor.org/errata_search.php?rfc=9180&rec=50';
const SOURCE_SHA256 = 'b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c';

// Single-value fields of one erratum record, as the page labels them.
const SINGLE_FIELDS = new Map([
  ['Errata-ID:', 'id'],
  ['Status:', 'status'],
  ['Type:', 'type'],
  ['Reported By:', 'reported_by'],
  ['Date Reported:', 'date_reported'],
  ['Verified by:', 'verified_by'],
  ['Date Verified:', 'date_verified'],
  ['Held for Document Update by:', 'held_by'],
  ['Date Held for Document Update:', 'date_held'],
  ['Rejected by:', 'rejected_by'],
  ['Date Rejected:', 'date_rejected'],
]);

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

function unescapeText(s) {
  return s.replace(/&(amp|lt|gt|quot|apos|nbsp|#x?[0-9A-Fa-f]+);/g, (whole, entity) => {
    const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0' };
    if (named[entity] !== undefined) return named[entity];
    const code = entity[1] === 'x' ? parseInt(entity.slice(2), 16) : parseInt(entity.slice(1), 10);
    return Number.isNaN(code) ? whole : String.fromCodePoint(code);
  });
}

/** Turns the errata page into the sequence of labelled text lines its records are made of. */
function pageLines(html) {
  const stripped = html
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ')
    .replace(/<[^>]*>/g, '\n');
  return unescapeText(stripped)
    .split('\n')
    .map((l) => l.replace(/\s+/g, ' ').trim())
    .filter((l) => l.length > 0);
}

/** Splits the page into erratum records, each with the text blocks it publishes. */
function parseRecords(lines) {
  const records = [];
  let cur = null;
  let block = null; // 'says' | 'should_say' | 'notes' | other field collecting until the next label
  let group = null;
  for (const line of lines) {
    const groupMatch = line.match(/^(Verified|Reported|Held for Document Update|Rejected) \((\d+)\)$/);
    if (groupMatch) {
      group = { label: groupMatch[1], declared: Number(groupMatch[2]) };
      cur = null;
      continue;
    }
    if (line === 'Errata-ID:') {
      cur = { id: null, status_group: group ? group.label : null, says: [], should_say: [], notes: [] };
      records.push(cur);
      block = null;
      continue;
    }
    if (!cur) continue;

    const section = line.match(/^Sections? (.+?) (?:says|say):$/);
    if (section) {
      cur.section = section[1].trim();
      block = 'says';
      continue;
    }
    if (line === 'It should say:') {
      block = 'should_say';
      continue;
    }
    if (line === 'Notes:') {
      block = 'notes';
      continue;
    }
    if (SINGLE_FIELDS.has(line)) {
      cur[SINGLE_FIELDS.get(line)] = null; // the value is the next line
      block = null;
      continue;
    }
    if (line === 'Publication Formats:' || line === 'Publication Format:' || line === 'Source of RFC:') {
      block = null;
      continue;
    }
    // A field value line: fill the single-value field that is still empty, else append to the block.
    const open = [...SINGLE_FIELDS.values()].find((f) => f in cur && cur[f] === null);
    if (open) {
      cur[open] = line;
      block = null;
      continue;
    }
    if (block) cur[block].push(line);
  }
  return records;
}

/**
 * The Appendix A erratum publishes pairs of hex values under a subsection label, e.g.
 *   A.1.1 / skEm / 52c4...  / skRm / 4612...
 * Reads that shape out of a text block.
 */
function parseAppendixPairs(block, label) {
  const out = {};
  let section = null;
  let pendingKey = null;
  for (const line of block) {
    const s = line.match(/^(A\.\d+\.\d+)\.?$/);
    if (s) {
      section = s[1];
      out[section] = {};
      pendingKey = null;
      continue;
    }
    if (!section) continue;
    if (/^sk[A-Z]m$/.test(line)) {
      pendingKey = line;
      continue;
    }
    if (pendingKey && /^[0-9a-f]{64,}$/i.test(line)) {
      out[section][pendingKey] = line.toLowerCase();
      pendingKey = null;
      continue;
    }
    if (line.trim()) {
      fail(`${label}: unexpected line ${JSON.stringify(line.slice(0, 80))} in an Appendix A value block`);
    }
  }
  return out;
}

const sourcePath = arg('--source');
if (!sourcePath) fail('usage: node rfc9180-errata.mjs --source <errata page> [--check]');

const raw = fs.readFileSync(sourcePath);
const sha256 = crypto.createHash('sha256').update(raw).digest('hex');
if (sha256 !== SOURCE_SHA256) {
  fail(`errata page sha256 ${sha256} != pinned ${SOURCE_SHA256}; re-fetch it and re-check the record before updating the pin`);
}
const text = raw.toString('utf8');
if (!/RFC Errata/i.test(text) || !/\b9180\b/.test(text)) {
  fail('the input is not the RFC 9180 errata record');
}

if (!fs.existsSync(rfcTextPath)) {
  fail(`missing ${path.relative(process.cwd(), rfcTextPath)}; run node docs/vectors/rfc9180-rfc-text.mjs first`);
}
const rfcText = JSON.parse(fs.readFileSync(rfcTextPath, 'utf8'));
if (rfcText.generated_by !== 'docs/vectors/rfc9180-rfc-text.mjs') {
  fail('rfc9180-rfc-text.json was not produced by docs/vectors/rfc9180-rfc-text.mjs');
}

const lines = pageLines(raw.toString('utf8'));
const records = parseRecords(lines);
if (records.length === 0) fail('no erratum record parsed out of the page');
for (const r of records) {
  if (!r.id || !r.status) fail(`erratum record without an id or status: ${JSON.stringify(r).slice(0, 120)}`);
}

// The page groups its records with a header naming the count; the parsed records have to agree with it.
const declaredGroups = {};
lines.forEach((l) => {
  const m = l.match(/^(Verified|Reported|Held for Document Update|Rejected) \((\d+)\)$/);
  if (m) declaredGroups[m[1]] = Number(m[2]);
});
const statusCounts = {};
for (const r of records) statusCounts[r.status] = (statusCounts[r.status] ?? 0) + 1;
for (const label of new Set([...Object.keys(declaredGroups), ...Object.keys(statusCounts)])) {
  const declared = declaredGroups[label] ?? 0;
  const parsed = statusCounts[label] ?? 0;
  if (declared !== parsed) {
    fail(`the page declares ${declared} ${label} errata but ${parsed} records parsed`);
  }
}

// Which errata touch the test vectors this project consumes?
const appendixErrata = records.filter((r) => r.section && /Appendix A/.test(r.section));
if (appendixErrata.length !== 1) {
  fail(`${appendixErrata.length} errata name Appendix A, expected 1 (${appendixErrata.map((r) => r.id).join(', ') || 'none'})`);
}
const erratum = appendixErrata[0];
const published = parseAppendixPairs(erratum.says, `erratum ${erratum.id} says`);
const corrected = parseAppendixPairs(erratum.should_say, `erratum ${erratum.id} should say`);

const sections = Object.keys(published);
if (sections.length < 12) fail(`erratum ${erratum.id} yields only ${sections.length} Appendix A subsections`);
if (JSON.stringify(Object.keys(corrected)) !== JSON.stringify(sections)) {
  fail(`erratum ${erratum.id} corrects a different set of subsections than it quotes`);
}

// Clamping only makes sense for X25519 keys. Which subsections those are comes from the RFC text.
const subsectionKem = rfcText.appendix_a.subsection_kem;
const x25519Sections = Object.keys(subsectionKem).filter((s) => subsectionKem[s] === 'X25519');
if (JSON.stringify([...sections].sort()) !== JSON.stringify([...x25519Sections].sort())) {
  fail(`erratum ${erratum.id} covers ${sections.sort().join(', ')} but the Appendix A headings name ` +
    `X25519 in ${x25519Sections.sort().join(', ')}`);
}

const clampChecks = [];
for (const section of sections) {
  for (const key of Object.keys(published[section])) {
    const got = published[section][key];
    const want = corrected[section][key];
    if (!want) fail(`erratum ${erratum.id} quotes ${section} ${key} but publishes no correction for it`);
    if (got.length !== want.length) fail(`${section} ${key}: correction changes the key length`);
    const recomputed = clampX25519(got);
    if (recomputed !== want) {
      fail(`${section} ${key}: clamping the published value gives ${recomputed}, the erratum publishes ${want}`);
    }
    if (rfcText.appendix_a.subsection_kem[section] !== 'X25519') {
      fail(`${section} is not an X25519 group, clamping must not be applied to it`);
    }
    clampChecks.push({ section, key, published: got, corrected_by_erratum: want, recomputed_by_clamping: recomputed });
  }
}

// The published RFC text still prints the uncorrected values, which is what makes the RFC text the
// thing the fixture has to agree with. Confirm that for the anchor vector, and show that the erratum
// changes no public key, and therefore nothing an implementation computes from a key pair.
const anchor = rfcText.setup;
const anchorChecks = [];
for (const [skKey, pkKey] of [['skEm', 'pkEm'], ['skRm', 'pkRm']]) {
  const publishedSk = published['A.1.1'][skKey];
  if (publishedSk !== anchor[skKey]) {
    fail(`erratum ${erratum.id} quotes A.1.1 ${skKey} as ${publishedSk} but the published RFC text prints ${anchor[skKey]}`);
  }
  const correctedSk = corrected['A.1.1'][skKey];
  const pubFromPublished = x25519PublicKey(publishedSk);
  const pubFromCorrected = x25519PublicKey(correctedSk);
  if (pubFromPublished !== anchor[pkKey] || pubFromCorrected !== anchor[pkKey]) {
    fail(`A.1.1 ${skKey}: X25519 public key ${pubFromPublished} / ${pubFromCorrected} does not match the published ${pkKey}`);
  }
  anchorChecks.push({
    key: skKey,
    published_scalar: publishedSk,
    erratum_corrected_scalar: correctedSk,
    public_key_from_published: pubFromPublished,
    public_key_from_corrected: pubFromCorrected,
    published_public_key: anchor[pkKey],
    public_keys_identical: pubFromPublished === pubFromCorrected,
  });
}

const fixture = {
  generated_by: 'docs/vectors/rfc9180-errata.mjs',
  retrieved: '2026-11-30',
  source: {
    url: SOURCE_URL,
    sha256,
    bytes: raw.length,
    published_as: 'RFC Editor errata record for RFC 9180',
    retrieved_with: 'curl -sSL -o docs/receipts/rfc9180/rfc9180-errata.html "https://www.rfc-editor.org/errata_search.php?rfc=9180&rec=50"',
  },
  rfc_text: {
    file: 'docs/vectors/rfc9180-rfc-text.json',
    sha256: rfcText.source.sha256,
  },
  status_counts: statusCounts,
  declared_group_counts: declaredGroups,
  errata: records.map((r) => ({
    id: r.id,
    status: r.status,
    type: r.type,
    section: r.section ?? null,
    reported_by: r.reported_by ?? null,
    date_reported: r.date_reported ?? null,
    verified_by: r.verified_by ?? r.held_by ?? null,
    date_verified: r.date_verified ?? r.date_held ?? null,
    touches_appendix_a: r === erratum,
  })),
  appendix_a: {
    erratum_id: erratum.id,
    status: erratum.status,
    date_verified: erratum.date_verified ?? null,
    note: `The published Appendix A private keys are the derived scalars, not SerializePrivateKey() output. ` +
      `Erratum ${erratum.id} replaces each X25519 skXm with the RFC 7748 clamped form. The set of subsections it ` +
      `covers equals the set of Appendix A groups whose heading names DHKEM(X25519, ...), and every correction ` +
      `equals clamping recomputed here. No P-256 or P-521 key is touched.`,
    subsections: sections.length,
    values: clampChecks.length,
    x25519_subsections_in_the_rfc: x25519Sections.length,
    clamp_recomputations: clampChecks,
  },
  anchor_vector_invariance: {
    note: 'measured with node:crypto X25519: the published and the erratum-corrected private scalars produce the same public key, so the erratum cannot change what either implementation computes',
    cases: anchorChecks,
  },
};

const serialized = JSON.stringify(fixture, null, 2) + '\n';
if (process.argv.includes('--check')) {
  const committed = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : '';
  if (committed !== serialized) {
    fail(`${path.relative(process.cwd(), outPath)} does not match what this script derives from ` +
      `${path.relative(process.cwd(), sourcePath)}; regenerate it instead of editing it`);
  }
  console.log(`ERRATA_PARSE_REPRODUCES committed ${path.relative(process.cwd(), outPath)} byte for byte`);
  console.log(`errata: ${Object.entries(statusCounts).map(([k, v]) => `${v} ${k}`).join(', ')}`);
  console.log(`erratum ${erratum.id} (${erratum.status}, verified ${erratum.date_verified}): ${sections.length} Appendix A subsections, ${clampChecks.length} clamped values recomputed, anchor public keys identical`);
  process.exit(0);
}

fs.writeFileSync(outPath, serialized);
console.log(`parsed ${records.length} errata: ${Object.entries(statusCounts).map(([k, v]) => `${v} ${k}`).join(', ')}`);
console.log(`erratum ${erratum.id} (${erratum.status}, verified ${erratum.date_verified}): ${sections.length} Appendix A subsections, ${clampChecks.length} clamped values recomputed`);
console.log(`A.1.1 public key from the published scalar and from the corrected scalar: ${anchorChecks.every((c) => c.public_keys_identical) ? 'identical' : 'DIFFERENT'}`);
console.log(`wrote ${path.relative(process.cwd(), outPath)}`);
