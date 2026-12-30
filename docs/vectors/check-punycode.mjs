#!/usr/bin/env node
/**
 * Gate: the shared punycode codec of docs/vectors/punycode.mjs is checked against published
 * values and against a third implementation, never against itself.
 *
 *   1. RFC 3492, committed as docs/receipts/punycode/rfc3492.txt (digest pinned by
 *      docs/receipts/punycode-fetch.sh). Its algorithm constants and the 18 worked examples of
 *      section 7.1 are published numbers, so a wrong DAMP or a wrong adapt() cannot pass here.
 *   2. The RFC Editor errata record for RFC 3492, committed beside it and distilled by
 *      docs/vectors/rfc3492-errata.mjs: two errata call a capital letter in a published punycode
 *      value a typo and went opposite ways, and each is measured against the codec below.
 *   3. The WHATWG URL parser available in Node, which punycodes host labels itself: a third
 *      implementation of "encode these code points and pick the canonical encoding".
 *   4. A seeded encode/decode round trip over four regions of Unicode.
 *
 * Node's own `punycode` module is deliberately NOT imported anywhere in this repository
 * (DEP0040, deprecated). The third opinion here comes from URL itself, which is the parser the
 * spec names.
 *
 * Run: node docs/vectors/check-punycode.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BASE,
  TMIN,
  TMAX,
  SKEW,
  DAMP,
  INITIAL_BIAS,
  INITIAL_N,
  MAX_INT,
  DELIMITER,
  punycodeDecode,
  punycodeEncode,
  codePointsToString,
  checkALabel,
  readLabelClasses,
} from './punycode.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const RFC3492_PATH = path.join(here, '..', 'receipts', 'punycode', 'rfc3492.txt');

let pass = 0;
let fail = 0;
const ok = (name, want, got) => {
  if (want === got) {
    pass += 1;
  } else {
    fail += 1;
    console.log(`FAIL ${name}\n  want: ${JSON.stringify(want)}\n  got:  ${JSON.stringify(got)}`);
  }
};
const hex = (list) => list.map((c) => c.toString(16).toUpperCase().padStart(4, '0')).join(' ');

// --- 1. the published constants ----------------------------------------------

const rfcText = fs.readFileSync(RFC3492_PATH, 'utf8');
const enumLine = /enum \{([^}]*)\}/.exec(rfcText);
if (!enumLine) {
  console.log('FAIL could not find the "enum { ... }" constant block in the committed RFC 3492 text');
  process.exit(1);
}
const published = {};
for (const m of enumLine[1].matchAll(/([a-z_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)/g)) {
  published[m[1]] = m[2].startsWith('0x') ? Number.parseInt(m[2], 16) : Number.parseInt(m[2], 10);
}
const constants = {
  base: BASE,
  tmin: TMIN,
  tmax: TMAX,
  skew: SKEW,
  damp: DAMP,
  initial_bias: INITIAL_BIAS,
  initial_n: INITIAL_N,
  delimiter: DELIMITER,
};
for (const [name, mine] of Object.entries(constants)) {
  ok(`RFC 3492 constant ${name}`, published[name], mine);
}

// --- 2. the 18 published worked examples of section 7.1 ----------------------

// Shape in the RFC text: "(A) Arabic (Egyptian):", then a code-point line, then
// "Punycode: <value>", where a long value wraps with a trailing backslash.
const exampleRe = /\(([A-Z])\) ([^\n]*)\n((?:\s+[uU]\+[0-9A-Fa-f]{4})+)\n\s*Punycode:\s*([^\n]*\\\n[^\n]*|[^\n]*)/g;
const examples = [...rfcText.matchAll(exampleRe)];
if (examples.length < 18) {
  console.log(`FAIL parsed ${examples.length} worked examples from the committed RFC 3492 text, expected at least 18`);
  process.exit(1);
}

let decodeAgree = 0;
let encodeExact = 0;
let caseFoldOnly = [];
const publishedExamples = new Map(); // letter -> { name, cps, enc }
for (const [, letter, name, cpsRaw, encRaw] of examples) {
  const cps = [...cpsRaw.matchAll(/[uU]\+([0-9A-Fa-f]{4})/g)].map((m) => Number.parseInt(m[1], 16));
  const enc = encRaw.replace(/\\\s*\n\s*/g, '').trim();
  publishedExamples.set(letter, { name: name.trim(), cps, enc });
  const label = `(${letter}) ${name.trim().slice(0, 26)}`;

  let decoded = null;
  try {
    decoded = punycodeDecode(enc);
  } catch (err) {
    decoded = null;
  }
  const decodedOk = decoded !== null && decoded.length === cps.length && decoded.every((c, i) => c === cps[i]);
  if (decodedOk) decodeAgree += 1;
  ok(`${label}: decode(${JSON.stringify(enc)})`, hex(cps), decoded === null ? 'THREW' : hex(decoded));

  let mine = null;
  try {
    mine = punycodeEncode(cps);
  } catch {
    mine = null;
  }
  if (mine === enc) encodeExact += 1;
  else caseFoldOnly.push(`${label}: published ${enc} vs ${mine}`);
  // RFC 3492 makes the digits of the encoding part case-insensitive, and the RFC's own examples
  // keep the case of the basic code points, so the comparison the published text supports is
  // case-folded. Byte-exact agreement is reported separately below.
  ok(`${label}: encode(published code points) case-folds to the published value`, enc.toLowerCase(), mine === null ? 'THREW' : mine.toLowerCase());
}

// One published value is not byte-exact, and the reason is worth pinning: RFC 3492 example (I)
// spells part of its encoding part with a capital D ("...gefbaDotcwatmq..."). Case matters to
// PROTOCOL.md 7.4 rule 5, which compares the canonical re-encoding of the lowercased label, so
// the as-published spelling and the canonical spelling are different A-labels under this spec.
ok('published examples that encode byte-exactly', 17, encodeExact);
{
  const ranges = readLabelClasses(fs.readFileSync(path.join(here, 'unicode-label-classes.tsv'), 'utf8'));
  const publishedSpelling = 'xn--b1abfaaepdrnnbgefbaDotcwatmq2g4l';
  const canonicalSpelling = publishedSpelling.toLowerCase();
  ok('RFC 3492 (I) as published is not a valid A-label (rule 5 is case-sensitive)', 'punycode_shape', checkALabel(publishedSpelling, ranges));
  ok('RFC 3492 (I) canonical lowercase spelling is a valid A-label', null, checkALabel(canonicalSpelling, ranges));
  ok(
    'both spellings decode to the same code points',
    hex(punycodeDecode('b1abfaaepdrnnbgefbadotcwatmq2g4l')),
    hex(punycodeDecode('b1abfaaepdrnnbgefbaDotcwatmq2g4l')),
  );
}

console.log(`RFC 3492 worked examples: ${examples.length} parsed, ${decodeAgree} decode matches, ${encodeExact} byte-exact encodes`);
if (caseFoldOnly.length) {
  for (const line of caseFoldOnly) console.log(`  case-fold only: ${line}`);
}

// A-label spellings this repository cites in PROTOCOL.md 7.4, checked for canonical round trip.
const cited = ['tda', 'mnchen-3ya', 'fiqs8s', '80ak6aa92e', 'e28h', 'a-ecaa', 'e182hba', 'zug', '266c'];
for (const body of cited) {
  let back = null;
  try {
    back = punycodeEncode(punycodeDecode(body));
  } catch {
    back = null;
  }
  ok(`canonical round trip of the cited A-label xn--${body}`, body, back);
}

// --- 3. the WHATWG URL parser as a third implementation ----------------------

// The URL parser punycodes host labels itself, and it is the parser PROTOCOL.md 7.4 names, so its
// output is a second implementation to compare against. Two of its steps have to be kept apart:
//
//   the mapping step lowercases the host and applies the IDNA case mappings (Å -> å, ǆ -> dž,
//     U+02B0 -> h, ligatures -> their letters). PROTOCOL.md 7.4 does the same thing, which is why
//     rule 5 runs on the already-lowercased host;
//   the encoding step, which is punycode proper.
//
// This gate compares encoding steps. Where the mapping step left the label unchanged the comparison
// is direct: the codec must produce the same A-label the parser produced. Where the parser mapped
// the label to other code points, the comparison runs on the A-label the parser produced: the codec
// must decode it to the code points it stands for and re-encode it byte-for-byte (RFC 3492 6.2:
// "there is therefore only one encoded string that can represent a given sequence of integers").
// The mapping itself is reported as a measured fact below, not hidden inside a passing count.
const texts = [
  'münchen', '中国', 'ü', '日本語', 'аррӏе', 'naïve', 'абв', 'αβ', '한글', 'テスト',
  '例子', 'עברית', 'ʰꓐ', 'ϗ', '҅ы', '\u00A5\u00A5a', '\u{1F600}', 'istanbul', 'ß',
  'Å', 'ǆ', 'ﬃ', 'ﬀ', 'ﬄ', 'ү', 'år', '珒', '日本', 'үз', 'пример', '例子.com', '中文',
];
const rangesForUrl = readLabelClasses(fs.readFileSync(path.join(here, 'unicode-label-classes.tsv'), 'utf8'));
let direct = 0;
const mappedLabels = [];
for (const text of texts) {
  let hostname;
  try {
    hostname = new URL(`https://${text}.example/`).hostname;
  } catch {
    continue;
  }
  const label = hostname.split('.')[0];
  if (!label.startsWith('xn--')) continue; // the parser had no reason to punycode this label
  const body = label.slice(4);
  const textCps = [...text].map((c) => c.codePointAt(0));

  // (a) the shared grammar accepts what the other implementation produced.
  ok(`shared grammar accepts the WHATWG A-label ${label}`, null, checkALabel(label, rangesForUrl));
  // (b) the codec decodes that A-label and reproduces its canonical encoding byte-for-byte.
  const fromDecoded = punycodeEncode(punycodeDecode(body));
  ok(`codec re-encodes the WHATWG A-label ${label}`, body, fromDecoded);

  const fromText = punycodeEncode(textCps);
  const decoded = punycodeDecode(body);
  const mappingIsIdentity = decoded.length === textCps.length && decoded.every((c, i) => c === textCps[i]);
  if (mappingIsIdentity) {
    direct += 1;
    // (c) direct encoding comparison: same code points in, same A-label out.
    ok(`codec encodes ${JSON.stringify(text)} (${hex(textCps)}) as the WHATWG parser does`, label, `xn--${fromText}`);
  } else {
    mappedLabels.push(`${JSON.stringify(text)} ${hex(textCps)} -> ${label} ${hex(decoded)}`);
  }
}
console.log(`WHATWG comparisons: ${direct} labels encoded directly, ${mappedLabels.length} labels the parser mapped first`);
for (const line of mappedLabels) console.log(`  mapping step: ${line}`);
ok('at least 15 labels compared against the WHATWG parser without a mapping step', true, direct >= 15);
ok('the mapping step is exercised, not skipped', true, mappedLabels.length >= 3);

// --- 4. seeded round trip ---------------------------------------------------

let seed = 20261201;
const rand = () => {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return seed / 0x7fffffff;
};
let rtChecked = 0;
let rtBroken = 0;
for (let i = 0; i < 500; i += 1) {
  const codePoints = [];
  const len = 1 + Math.floor(rand() * 8);
  for (let j = 0; j < len; j += 1) {
    const pick = rand();
    if (pick < 0.4) codePoints.push(0x20 + Math.floor(rand() * 0x5f)); // ASCII basic
    else if (pick < 0.65) codePoints.push(0x80 + Math.floor(rand() * 0x700)); // Latin-1 and friends
    else if (pick < 0.9) codePoints.push(0x4e00 + Math.floor(rand() * 0x2000)); // CJK
    else codePoints.push(0x10000 + Math.floor(rand() * 0xf00)); // supplementary plane
  }
  let body = null;
  let back = null;
  try {
    body = punycodeEncode(codePoints);
    back = punycodeDecode(body);
  } catch {
    back = null;
  }
  rtChecked += 1;
  const same = back !== null && back.length === codePoints.length && back.every((c, k) => c === codePoints[k]);
  if (!same) {
    rtBroken += 1;
    if (rtBroken <= 3) {
      console.log(`FAIL round trip ${JSON.stringify(body ?? 'encode threw')}\n  want: ${hex(codePoints)}\n  got:  ${back === null ? 'decode threw' : hex(back)}`);
    }
  }
}
ok(`seeded encode/decode round trip over ${rtChecked} labels`, 0, rtBroken);

// The published decoder failure conditions of RFC 3492 section 6.2 must produce a rejection
// rather than a wrong value. Each of these is a real corpus reject reason.
// The published decoder failure conditions of RFC 3492 section 6.2 must produce a rejection rather
// than a wrong value: "The only error conditions are invalid code points, unexpected end-of-input,
// overflow, and basic code points encoded using deltas instead of appearing literally." Each case
// below is one of those conditions, and each is a real reject reason in the corpus.
const failureModes = [
  ['4ae1', 'punycode_truncated'], // unexpected end-of-input inside a generalized variable-length integer
  ['999999999999999999999999999999', 'punycode_overflow'], // overflow of the insertion point
  ['a-!', 'punycode_invalid_digit'], // a code point with no digit-value
  ['aä-b', 'punycode_not_basic'], // a non-basic code point where the basic part is copied verbatim
];
for (const [body, want] of failureModes) {
  let got = 'accepted';
  try {
    const cps = punycodeDecode(body);
    got = `accepted ${hex(cps)}`;
  } catch (err) {
    got = err.message;
  }
  ok(`RFC 3492 6.2 invalid decoder input ${JSON.stringify(body)}`, want, got);
}

// --- 5. the errata record for this algorithm ---------------------------------

// docs/vectors/rfc3492-errata.mjs transcribes the RFC Editor record for RFC 3492 out of the
// committed page; the numbers below are what the codec does with each of those three errata.
const errataFixture = JSON.parse(fs.readFileSync(path.join(here, 'rfc3492-errata.json'), 'utf8'));
const errataById = new Map(errataFixture.records.map((r) => [r.id, r]));
const measureById = new Map(errataFixture.measures.map((m) => [m.id, m]));
ok('RFC 3492 errata record: three errata', 3, errataFixture.record_count);
for (const [id, wantStatus] of [['265', 'Verified'], ['3026', 'Held for Document Update'], ['9167', 'Rejected']]) {
  const rec = errataById.get(id);
  ok(`erratum ${id} status`, wantStatus, rec ? rec.status : 'absent from the record');
  ok(`erratum ${id} section`, rec ? (id === '265' ? '6.4' : '7.1') : null, rec ? rec.section : null);
}

{
  const ranges = readLabelClasses(fs.readFileSync(path.join(here, 'unicode-label-classes.tsv'), 'utf8'));

  // Erratum 3026 (Held for Document Update, reported 2011-11-11 by Mathias Bynens) says the capital
  // D in example (I) is a typo. Measured here: the codec produces the corrected spelling, the two
  // spellings decode to the identical code points (RFC 3492 appendix A: a capital letter in the
  // encoding part is a case annotation, and "these annotations do not alter the code points returned
  // by decoders"), and only the corrected spelling is a legal A-label under rule 5.
  const m3026 = measureById.get('3026');
  const exampleI = publishedExamples.get('I');
  ok('erratum 3026 quotes the value the committed RFC text prints for example (I)', exampleI.enc, m3026.says_punycode);
  ok('erratum 3026: the codec encodes example (I) as the erratum says it should', m3026.should_say_punycode, punycodeEncode(exampleI.cps));
  ok('erratum 3026: the as-published spelling is what the RFC text still prints', true, m3026.quoted_value_still_in_the_rfc_text);
  ok('erratum 3026: the correction has not been absorbed into the published text', false, m3026.corrected_value_already_in_the_rfc_text);
  ok(
    'erratum 3026: both spellings decode to the same code points',
    hex(punycodeDecode(m3026.should_say_punycode)),
    hex(punycodeDecode(m3026.says_punycode)),
  );
  ok('erratum 3026: the as-published spelling is not an A-label (rule 5 wants a lowercase encoding part)', 'punycode_shape', checkALabel(`xn--${m3026.says_punycode}`, ranges));
  ok('erratum 3026: the corrected spelling is an A-label', null, checkALabel(`xn--${m3026.should_say_punycode}`, ranges));
  ok('erratum 3026 explains the only published example the codec does not reproduce byte-for-byte', 1, caseFoldOnly.length);

  // Erratum 9167 (Rejected 2026-09-15) asked example (D) to be lowercased for the same reason. It was
  // rejected, and the measurement shows why that is the right answer for this spec: here the capital
  // letter is a *basic code point*, which the decoder copies verbatim, so the spelling the erratum
  // asked for decodes to a different label (U+0070, not U+0050). It is a different host name, not a
  // canonical spelling of the same one.
  const m9167 = measureById.get('9167');
  const exampleD = publishedExamples.get('D');
  ok('erratum 9167 quotes the value the committed RFC text prints for example (D)', exampleD.enc, m9167.says_punycode);
  ok('erratum 9167: the codec reproduces the published example (D) byte-for-byte', m9167.says_punycode, punycodeEncode(exampleD.cps));
  ok(
    'erratum 9167: the spelling it asked for decodes with U+0070',
    'U+0070',
    `U+${punycodeDecode(m9167.should_say_punycode)[0].toString(16).toUpperCase().padStart(4, '0')}`,
  );
  ok(
    'erratum 9167: the published spelling decodes with U+0050',
    'U+0050',
    `U+${exampleD.cps[0].toString(16).toUpperCase().padStart(4, '0')}`,
  );
  ok('erratum 9167: the mixed-case spelling is not an A-label under rule 5', 'punycode_shape', checkALabel(`xn--${m9167.says_punycode}`, ranges));
  ok('erratum 9167: the lowercase spelling is a valid A-label of its own', null, checkALabel(`xn--${m9167.should_say_punycode}`, ranges));
  // And what the canonicalisation of an origin actually does with it: the host is lowercased before
  // rule 5 runs, so the annotation is gone and the two inputs map to one origin. Recorded in the corpus.
  const corpus = JSON.parse(fs.readFileSync(path.join(here, 'origins.json'), 'utf8'));
  const mixed = corpus.cases.find((c) => c.input === 'https://xn--Proprostnemluvesky-uyb24dma41a.example/' && c.allow_http === false);
  const lower = corpus.cases.find((c) => c.input === 'https://xn--proprostnemluvesky-uyb24dma41a.example/' && c.allow_http === false);
  ok('the corpus records both spellings as accepted, canonicalised to the same origin', mixed?.expect, lower?.expect);

  // Erratum 265 (Verified, from RFC 5891) corrects the definition of maxint in section 6.4. The
  // published wording now matches what the in-repo codec does: a stated maximum value of the integer
  // the algorithm uses, 2^31 - 1, which is the value both reference stacks use. Section 6.4 also
  // states the bound that makes the choice safe, and the accepted corpus agrees with it.
  ok('erratum 265 wording is the wording the codec follows (a stated maximum, 2^31 - 1)', 0x7fffffff, MAX_INT);
  const sample = /maxint is the maximum value of a punycode_uint variable/.test(rfcText);
  ok('RFC 3492 appendix C sample implementation defines maxint as the maximum of its unsigned type', true, sample);
  ok('RFC 3492 6.4 states that 26-bit integers suffice for all valid IDNA labels', true, /26-bit unsigned integers are sufficient/.test(rfcText));
  const acceptedLabels = corpus.cases
    .filter((c) => !c.expect_reject)
    .flatMap((c) => new URL(c.expect).hostname.split('.'))
    .filter((l) => l.startsWith('xn--'));
  const longestEncoding = Math.max(...acceptedLabels.map((l) => l.length - 4));
  const longestLabel = Math.max(...acceptedLabels.map((l) => l.length));
  ok('every accepted corpus A-label fits the 63-character label limit the 26-bit argument rests on', true, longestLabel <= 63);
  console.log(`erratum 265 context: ${acceptedLabels.length} accepted corpus A-labels, longest label ${longestLabel} characters, longest encoding part ${longestEncoding}`);
}

console.log(
  `punycode codec: ${examples.length} published examples, ${cited.length} cited A-labels, ${direct + mappedLabels.length} WHATWG labels compared (${direct} direct, ${mappedLabels.length} mapped first), ${rtChecked} round trips, ${errataFixture.record_count} errata`,
);
console.log(fail === 0 ? `PASS ${pass} checks, 0 failed` : `FAILED ${fail} of ${pass + fail} checks`);
process.exit(fail === 0 ? 0 : 1);
