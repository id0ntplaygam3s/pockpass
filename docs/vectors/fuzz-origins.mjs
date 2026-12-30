#!/usr/bin/env node
/**
 * Seeded differential fuzz for the shared A-label grammar of PROTOCOL.md 7.4 rule 5.
 *
 * 7.4 rule 5 only works if the TypeScript transcription (docs/vectors/punycode.mjs)
 * and the Java/Kotlin transcription (the codec block in
 * docs/vectors/jvm/OriginCanonicalise.java) actually decide labels the same way.
 * This program generates a bounded, reproducible set of `xn--` labels, runs the Node
 * grammar over them, runs the JVM grammar over the same labels in the pinned
 * eclipse-temurin image, and fails on any label where the two verdicts or reject
 * reasons differ.
 *
 * The generated set is deliberately three-flavoured:
 *
 *   valid     labels built by encoding random code point sequences with the Node
 *             codec, so the round trip (decode, code point classes, label form, NFC
 *             re-encode) is exercised end to end;
 *   mutated   single-character edits of those labels (delete, duplicate, swap,
 *             truncate, prepend/append the delimiter), which is where a codec
 *             transcription usually drifts;
 *   noise     random ASCII over [a-z0-9-] plus fixed shapes such as "", "-", "a-",
 *             "--", a 63-character label, and the A-labels already in the corpus.
 *
 * Everything is seeded (default seed 20261130), so CI re-runs the exact same cases.
 * The random alphabet is drawn from code points the pinned table does not disallow,
 * across all three planes, bounded to 1..6 code points per label.
 *
 * Usage:
 *   node docs/vectors/fuzz-origins.mjs                 # Docker JVM side
 *   node docs/vectors/fuzz-origins.mjs --count 5000 --seed 7
 *   node docs/vectors/fuzz-origins.mjs --jvm-cmd 'java OriginCorpus --punycode punycode-cases.tsv'
 *
 * A container that is running Node cannot start a second container, so CI runs the same
 * differential in three steps against one shared directory (see .github/workflows/ci.yml):
 *
 *   node docs/vectors/fuzz-origins.mjs --emit-jvm-cases <dir>/punycode-cases.tsv
 *       writes the case list and copies the JVM driver sources and the pinned code point
 *       table beside it, then stops; the case list is a function of the seed alone, so the
 *       third step regenerates exactly the same labels.
 *   <pinned JDK image> javac OriginCanonicalise.java OriginCorpus.java &&
 *       java OriginCorpus --punycode punycode-cases.tsv > jvm-verdicts.tsv
 *   node docs/vectors/fuzz-origins.mjs --jvm-results <dir>/jvm-verdicts.tsv
 *       compares, with no Docker involved.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkALabel, punycodeEncode, readLabelClasses } from './punycode.mjs';
import { displayPath } from './portable-path.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const jvmDir = path.join(here, 'jvm');
const labelClassesPath = path.join(here, 'unicode-label-classes.tsv');

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

const SEED = Number(arg('--seed', '20261130'));
const COUNT = Math.min(Number(arg('--count', '1500')) || 1500, 20000);
const buildDir =
  arg('--jvm-build-dir') ?? process.env.POCKPASS_JVM_BUILD_DIR ?? path.join(process.env.HOME ?? '/tmp', '.cache', 'pockpass-fuzz');
// The case list is derived from the seed alone, so it stays in the scratch build
// directory instead of being committed as a 1500-line generated artifact.
const casesTsv = path.join(buildDir, 'punycode-cases.tsv');

// Deterministic PRNG (mulberry32): the case list is a function of the seed alone.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rand = rng(SEED);
const pick = (arr) => arr[Math.floor(rand() * arr.length)];

const ranges = readLabelClasses(fs.readFileSync(labelClassesPath, 'utf8'));

const disallowed = (cp) => {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cp < ranges[mid][0]) hi = mid - 1;
    else if (cp > ranges[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
};

// --- 1. label generation ------------------------------------------------------

// An alphabet spread over the three planes, so supplementary code points and
// surrogate-adjacent ranges are covered, plus plain ASCII basic code points.
const alphabet = [];
for (let cp = 0x80; cp <= 0x10ffff; cp++) {
  if (disallowed(cp)) continue;
  alphabet.push(cp);
}
const stride = Math.max(1, Math.floor(alphabet.length / 220));
const SAMPLED = alphabet.filter((_, i) => i % stride === 0);
const BASIC = [...'abcdefghijklmnopqrstuvwxyz0123456789'].map((ch) => ch.codePointAt(0));

const validLabels = new Set();
const add = (label) => {
  if (label.length > 63) return;
  validLabels.add(label);
};

while (validLabels.size < Math.max(1, Math.floor(COUNT / 6))) {
  const len = 1 + Math.floor(rand() * 6);
  const codePoints = [];
  for (let j = 0; j < len; j++) {
    // Mix one basic code point in most of the time: punycode's basic-code-point
    // handling (and the delimiter that follows it) is the part most likely to drift.
    codePoints.push(rand() < 0.4 ? pick(BASIC) : pick(SAMPLED));
  }
  try {
    add('xn--' + punycodeEncode(codePoints));
  } catch {
    // A generated sequence the codec refuses is not a case; draw again.
  }
}

const DIGITS_ALPHA = [...'abcdefghijklmnopqrstuvwxyz0123456789-'];
const labels = [];
const seen = new Set();
const push = (label) => {
  if (label.length > 63 || seen.has(label)) return;
  seen.add(label);
  labels.push(label);
};

// corpus A-labels first: the inputs the shipped corpus actually contains
for (const name of ['origins.json', 'origins-candidates.json']) {
  const doc = JSON.parse(fs.readFileSync(path.join(here, name), 'utf8'));
  const inputs = doc.cases.map((c) => c.input);
  for (const input of inputs) {
    for (const label of input.toLowerCase().split(/[/:?#@.]/)) {
      if (label.startsWith('xn--')) push(label);
    }
  }
}

// valid + mutated + noise
const valid = [...validLabels];
for (const label of valid) {
  if (labels.length >= COUNT) break;
  push(label);
  const body = [...label.slice(4)];
  if (!body.length) continue;
  const at = Math.floor(rand() * body.length);
  const mutations = [
    body.filter((_, i) => i !== at), // delete
    [...body.slice(0, at), body[at], ...body.slice(at)], // duplicate
    [...body].map((ch, i) => (i === at ? pick(DIGITS_ALPHA) : ch)), // replace
    body.slice(0, at), // truncate
    ['-', ...body], // leading delimiter
    [...body, '-'], // trailing delimiter
    body.map((ch, i) => (i + 1 < body.length && i === at ? [body[i + 1], body[i]] : [ch])).flat().filter(Boolean), // swap
  ];
  for (const m of mutations) push('xn--' + m.join(''));
}

const NOISE_SHAPES = [
  'xn--',
  'xn---',
  'xn----',
  'xn--a',
  'xn--A'.toLowerCase(),
  'xn--0',
  'xn---a',
  'xn--a-',
  'xn--a--b',
  'xn--a-b-',
  'xn--ab--cd',
  'xn--1-8e3a',
  'xn--a-ecaa',
  'xn--mnchen3ya',
  'xn--mnchen-3ya-',
  'xn--mnchen-3yb',
  'xn--rdy',
  'xn--xah292c',
  'xn--b0g500b',
  'xn--xn-ab-', // decodes to the label "xn--ab": an ACE prefix inside an A-label
  'xn--tda',
  'xn--u-ccb',
  'xn--a-xbb',
  'xn--zug',
  'xn--266c',
  'xn--e28h',
  'xn--exa--mple',
  'xn--ab',
  'xn--ab-',
  'xn--' + '9'.repeat(30),
  'xn--' + '9'.repeat(59),
  'xn--' + 'z'.repeat(59),
];
for (const shape of NOISE_SHAPES) push(shape);
while (labels.length < COUNT) {
  const len = 1 + Math.floor(rand() * 12);
  let body = '';
  for (let j = 0; j < len; j++) body += pick(DIGITS_ALPHA);
  push('xn--' + body);
}

// --- 2. Node verdicts ---------------------------------------------------------

const nodeVerdict = new Map();
for (const label of labels) nodeVerdict.set(label, checkALabel(label, ranges) ?? 'ok');

// --- 3. JVM verdicts ----------------------------------------------------------

const ESCAPED = (value) =>
  [...value]
    .map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) > 0x7e ? '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0') : ch === '\\' ? '\\\\' : ch))
    .join('');

fs.mkdirSync(buildDir, { recursive: true });

// Copies what the JVM driver needs next to the case list: the two sources, the pinned code
// point table (OriginCorpus.java loads it from the input file's own directory), and the list.
function prepareJvmDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  for (const name of ['OriginCanonicalise.java', 'OriginCorpus.java']) {
    fs.copyFileSync(path.join(jvmDir, name), path.join(dir, name));
  }
  fs.copyFileSync(labelClassesPath, path.join(dir, 'unicode-label-classes.tsv'));
}

const EMIT_CASES = arg('--emit-jvm-cases');
const JVM_RESULTS = arg('--jvm-results');
const casesPath = EMIT_CASES ? path.resolve(EMIT_CASES) : casesTsv;
// The case list is written before anything reads it, so the directory it names has to exist first.
// CI asks for it under a scratch path that is not in the tree (`--emit-jvm-cases
// /work/.ci-scratch/fuzz/punycode-cases.tsv`), and a write into a missing directory is ENOENT -
// measured on a checkout with no `.ci-scratch`: "ENOENT ... open '/work/.ci-scratch/fuzz/
// punycode-cases.tsv'" at this line. `prepareJvmDir` is a recursive mkdir plus the copies the JVM
// step needs beside the list, so doing it first fixes the order for both.
if (EMIT_CASES) prepareJvmDir(path.dirname(casesPath));
fs.writeFileSync(casesPath, labels.map((label, i) => `${i}\t${ESCAPED(label)}`).join('\n') + '\n');

if (EMIT_CASES) {
  console.log(`seed: ${SEED} labels: ${labels.length}`);
  console.log(`EMITTED ${displayPath(casesPath)}, with the JVM driver and the pinned table beside it`);
  process.exit(0);
}

function runJvm() {
  prepareJvmDir(buildDir);
  if (arg('--jvm-cmd')) {
    return execFileSync('sh', ['-c', arg('--jvm-cmd')], { cwd: buildDir, encoding: 'utf8' });
  }
  const image = arg('--jvm-image') ?? 'eclipse-temurin:21.0.5_11-jdk';
  return execFileSync(
    'docker',
    ['run', '--rm', '-v', `${buildDir}:/work`, '-w', '/work', image, 'sh', '-c', 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --punycode punycode-cases.tsv 2>/dev/null'],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
}

const jvmOutput = JVM_RESULTS ? fs.readFileSync(JVM_RESULTS, 'utf8') : runJvm();
const jvmVerdict = new Map();
for (const line of jvmOutput.split('\n')) {
  if (!line.trim()) continue;
  const [index, verdict] = line.split('\t');
  jvmVerdict.set(labels[Number(index)], verdict);
}

// --- 4. compare ---------------------------------------------------------------

const tally = new Map();
let mismatch = 0;
for (const label of labels) {
  const want = nodeVerdict.get(label);
  const got = jvmVerdict.get(label);
  if (got === undefined) {
    mismatch++;
    console.log(`MISMATCH ${label} no JVM verdict`);
    continue;
  }
  if (want !== got) {
    mismatch++;
    if (mismatch <= 20) console.log(`MISMATCH xn-label=${label} node=${want} jvm=${got}`);
    continue;
  }
  tally.set(want, (tally.get(want) ?? 0) + 1);
}

const reasons = [...tally.entries()].sort((a, b) => b[1] - a[1]);
console.log(`seed: ${SEED} labels: ${labels.length}`);
for (const [reason, count] of reasons) console.log(`  ${reason.padEnd(26)} ${count}`);
console.log(`node/jvm grammar differential: ${labels.length - mismatch} agree, ${mismatch} disagree`);
console.log(mismatch === 0 ? `FUZZ PASS ${labels.length} labels, 0 disagreements` : `FUZZ FAILED ${mismatch} disagreements`);
process.exit(mismatch === 0 ? 0 : 1);
