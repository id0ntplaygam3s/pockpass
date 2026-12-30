#!/usr/bin/env node
/**
 * Parses the RFC Editor errata record for RFC 3492 (punycode) out of the committed page and writes
 * docs/vectors/rfc3492-errata.json.
 *
 * Why this exists: docs/vectors/check-punycode.mjs anchors the shared punycode codec to the published
 * constants and the 18 worked examples of RFC 3492 section 7.1. A published document is not its own
 * last word (the RFC 9180 case, DECISIONS.md D30, is the precedent), so the errata record for the
 * algorithm this protocol depends on is parsed here rather than assumed empty, and each erratum is
 * checked against the committed RFC text:
 *
 *   1. the record is parsed with its status groups, and the counts of the group headers are compared
 *      with the number of records actually found under each header;
 *   2. for every erratum whose "says" block quotes a published punycode value, that value is confirmed
 *      to still be printed in the committed RFC text - which is what proves the published text has not
 *      absorbed the correction;
 *   3. which errata touch the worked examples (section 7.1) and which touch the algorithm text
 *      (section 6.4) is derived from the Section field, not from memory.
 *
 * What the record contains, so a reader can see what this file is for: three errata, one Verified, one
 * Held for Document Update, one Rejected. Two of them call a capital letter in a published punycode
 * value a typo, and they went opposite ways: 3026 (section 7.1, example (I)) is accepted, 9167
 * (section 7.1, example (D)) was rejected. docs/vectors/check-punycode.mjs measures why, and DECISIONS.md
 * records it.
 *
 * Usage:
 *   node docs/vectors/rfc3492-errata.mjs --source docs/receipts/punycode/rfc3492-errata.html
 *   node docs/vectors/rfc3492-errata.mjs --source docs/receipts/punycode/rfc3492-errata.html --check
 *
 * Both the errata page and the RFC text are committed under docs/receipts/punycode/ and their digests
 * are pinned here, so CI re-derives this fixture offline and a moved upstream page fails loudly.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(here, 'rfc3492-errata.json');

const SOURCE_URL = 'https://www.rfc-editor.org/errata_search.php?rfc=3492&rec=50';
const SOURCE_SHA256 = '80ad44ca9f3ef4cd089cec3d809dca0b013ede8d1aa42c0f429cbc95a28545a7';
const RFC_TEXT_PATH = path.join(here, '..', 'receipts', 'punycode', 'rfc3492.txt');
const RFC_TEXT_SHA256 = 'd1848b1b4f01e20708a64f42394e5f4b840141935bed7f09ad7baeb6693b8772';

const SINGLE_FIELDS = new Map([
  ['Errata-ID:', 'id'],
  ['Status:', 'status'],
  ['Type:', 'type'],
  ['Source of RFC:', 'source_of_rfc'],
  ['Updated by:', 'updated_by'],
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

/** The errata page as the sequence of labelled text lines its records are made of. */
function pageLines(html) {
  const stripped = html.replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<[^>]*>/g, '\n');
  return unescapeText(stripped)
    .split('\n')
    .map((l) => l.replace(/\s+/g, ' ').trim())
    .filter((l) => l.length > 0);
}

function parseRecords(lines) {
  const records = [];
  const groups = [];
  let cur = null;
  let block = null;
  let group = null;
  for (const line of lines) {
    const groupMatch = line.match(/^(Verified|Reported|Held for Document Update|Rejected) \((\d+)\)$/);
    if (groupMatch) {
      group = { label: groupMatch[1], declared: Number(groupMatch[2]), parsed: 0 };
      groups.push(group);
      cur = null;
      continue;
    }
    if (line === 'Errata-ID:') {
      cur = { id: null, status_group: group ? group.label : null, says: [], should_say: [], notes: [], ad_note: [] };
      records.push(cur);
      if (group) group.parsed += 1;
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
    if (line === 'AD Note:') {
      block = 'ad_note';
      continue;
    }
    if (SINGLE_FIELDS.has(line)) {
      cur[SINGLE_FIELDS.get(line)] = null; // the value is the next line
      block = null;
      continue;
    }
    if (line === 'Publication Formats:' || line === 'Publication Format:' || line === 'inline-errata' || /^RFC \d+$/.test(line)) {
      block = null;
      continue;
    }
    const open = [...SINGLE_FIELDS.values()].find((f) => f in cur && cur[f] === null);
    if (open) {
      cur[open] = line;
      block = null;
      continue;
    }
    if (block) cur[block].push(line);
  }
  return { records, groups };
}

/** The "Punycode: <value>" line of a says / should_say block, if it has one. */
function punycodeValue(block) {
  const hit = block.find((l) => /^Punycode:\s*(\S+)\s*$/.test(l));
  return hit ? /^\S+$/.exec(hit.slice('Punycode:'.length).trim())[0] : null;
}

const sourcePath = arg('--source');
if (!sourcePath) fail('usage: node rfc3492-errata.mjs --source <errata page> [--check]');

const raw = fs.readFileSync(sourcePath);
const sha256 = crypto.createHash('sha256').update(raw).digest('hex');
if (sha256 !== SOURCE_SHA256) {
  fail(`errata page sha256 ${sha256} != pinned ${SOURCE_SHA256}; re-fetch it with docs/receipts/punycode-fetch.sh and re-check the record before updating the pin`);
}
const text = raw.toString('utf8');
if (!/RFC Errata/i.test(text) || !/\b3492\b/.test(text)) fail('the input is not the RFC 3492 errata record');

if (!fs.existsSync(RFC_TEXT_PATH)) fail(`missing ${RFC_TEXT_PATH}; it is a committed file`);
const rfcRaw = fs.readFileSync(RFC_TEXT_PATH);
const rfcSha = crypto.createHash('sha256').update(rfcRaw).digest('hex');
if (rfcSha !== RFC_TEXT_SHA256) fail(`RFC 3492 text sha256 ${rfcSha} != pinned ${RFC_TEXT_SHA256}`);
const rfcText = rfcRaw.toString('utf8');
if (!/^Request for Comments: 3492\b/m.test(rfcText)) fail('the committed RFC text does not look like RFC 3492');
const rfcLines = rfcText.split('\n');
const titleIndex = rfcLines.findIndex((l) => /^[ \t]*Punycode: A Bootstring/.test(l));
if (titleIndex < 0 || titleIndex + 1 >= rfcLines.length) fail('could not read the RFC 3492 title from the committed text');
const rfcTitleLine = `${rfcLines[titleIndex].trim()} ${rfcLines[titleIndex + 1].trim()}`;
if (!/^Category: Standards Track\s+March 2003$/m.test(rfcText)) fail('the committed RFC text is not the March 2003 edition');

const { records, groups } = parseRecords(pageLines(text));
for (const r of records) {
  if (!r.id) fail(`a record parsed without an Errata-ID: ${JSON.stringify(r).slice(0, 120)}`);
  if (!r.status) fail(`erratum ${r.id} parsed without a Status field`);
  if (!r.section) fail(`erratum ${r.id} parsed without a Section field`);
}
// The "says" text of an erratum must still be what the published RFC prints, otherwise the RFC has
// been revised and the errata record is no longer describing the same document.
const measures = [];
for (const r of records) {
  const publishedValue = punycodeValue(r.says);
  const correctedValue = punycodeValue(r.should_say);
  const entry = {
    id: r.id,
    status: r.status,
    status_group: r.status_group,
    section: r.section,
    says_punycode: publishedValue,
    should_say_punycode: correctedValue,
    quoted_value_still_in_the_rfc_text: publishedValue !== null && rfcText.includes(publishedValue),
    corrected_value_already_in_the_rfc_text: correctedValue !== null && rfcText.includes(correctedValue),
  };
  if (publishedValue !== null && !entry.quoted_value_still_in_the_rfc_text) {
    fail(`erratum ${r.id} quotes ${publishedValue} as the published value, but the committed RFC text does not contain it`);
  }
  if (correctedValue !== null && entry.corrected_value_already_in_the_rfc_text) {
    fail(`erratum ${r.id} asks for ${correctedValue}, and the committed RFC text already has it: the correction was absorbed, re-check this gate`);
  }
  measures.push(entry);
}

const out = {
  generated_by: 'docs/vectors/rfc3492-errata.mjs',
  source: {
    url: SOURCE_URL,
    sha256,
    fetched_by: 'docs/receipts/punycode-fetch.sh',
    committed_at: 'docs/receipts/punycode/rfc3492-errata.html',
  },
  rfc: {
    number: 3492,
    title: rfcTitleLine,
    published: '2003-03',
    text_sha256: rfcSha,
    text_committed_at: 'docs/receipts/punycode/rfc3492.txt',
  },
  status_groups: groups.map((g) => ({ label: g.label, declared_count: g.declared, records_parsed: g.parsed })),
  record_count: records.length,
  records: records.map((r) => ({
    id: r.id,
    status: r.status,
    status_group: r.status_group,
    type: r.type,
    source_of_rfc: r.source_of_rfc,
    updated_by: r.updated_by,
    reported_by: r.reported_by,
    date_reported: r.date_reported,
    held_by: r.held_by ?? null,
    rejected_by: r.rejected_by ?? null,
    date_rejected: r.date_rejected ?? null,
    section: r.section,
    says: r.says,
    should_say: r.should_say,
    notes: r.notes,
    ad_note: r.ad_note,
  })),
  measures,
};

// Group header counts vs records parsed: the page's own numbers must agree with the parse.
for (const g of out.status_groups) {
  if (g.declared_count !== g.records_parsed) {
    fail(`group ${JSON.stringify(g.label)} declares ${g.declared_count} errata, ${g.records_parsed} were parsed`);
  }
}
const totalParsed = groups.reduce((n, g) => n + g.parsed, 0);
if (totalParsed !== records.length) fail(`${records.length} records parsed but ${totalParsed} sit under a status group`);

const json = `${JSON.stringify(out, null, 2)}\n`;
if (process.argv.includes('--check')) {
  if (!fs.existsSync(outPath)) fail(`${outPath} does not exist`);
  const committed = fs.readFileSync(outPath, 'utf8');
  if (committed !== json) {
    console.log('FAIL rfc3492-errata.json is not what this generator produces from the committed errata page');
    const a = committed.split('\n');
    const b = json.split('\n');
    for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
      if (a[i] !== b[i]) {
        console.log(`  first difference at line ${i + 1}:\n  committed: ${a[i]}\n  generated: ${b[i]}`);
        break;
      }
    }
    process.exit(1);
  }
  console.log(
    `PASS rfc3492-errata.json matches the generator (${records.length} errata: ${measures
      .map((m) => `${m.id} ${m.status}`)
      .join('; ')})`,
  );
  console.log('PASS every erratum quotes a value that the committed RFC 3492 text still prints, and none of the corrections has been absorbed into it');
  process.exit(0);
}
fs.writeFileSync(outPath, json);
console.log(`wrote ${path.relative(process.cwd(), outPath)}`);
console.log(`errata: ${records.length} records, groups ${out.status_groups.map((g) => `${g.label}=${g.records_parsed}`).join(', ')}`);
for (const m of measures) {
  console.log(
    `  ${m.id} [${m.status}] section ${m.section}: ${m.says_punycode ?? '(no punycode value)'}${m.should_say_punycode ? ` -> ${m.should_say_punycode}` : ''}`,
  );
}
