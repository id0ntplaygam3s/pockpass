#!/usr/bin/env node
/**
 * Generates docs/vectors/origins.json, the origin-canonicalisation corpus that
 * both the Kotlin (Android) and TypeScript (browser extension) implementations
 * consume (PROTOCOL.md 7.4).
 *
 * Every candidate in docs/vectors/origins-candidates.json is run through BOTH
 * reference implementations:
 *
 *   docs/vectors/check-origins.mjs            WHATWG URL parser  (extension side)
 *   docs/vectors/jvm/OriginCanonicalise.java  java.net.URI + the shared label grammar (Android side)
 *
 * An input becomes a POSITIVE vector only when the two stacks return the same
 * origin byte-for-byte; anything else (one side rejects, or the two sides
 * disagree) becomes a "must be rejected" vector. That construction is what
 * makes the corpus cross-implementation by design instead of by assertion.
 *
 * Both stacks apply the shared label grammar of 7.4 rule 5 (docs/vectors/
 * punycode.mjs and the matching block in OriginCanonicalise.java) over the same
 * pinned code point table, docs/vectors/unicode-label-classes.tsv, so a punycode
 * reject is derived from a rule each side can run rather than from a list of
 * known-bad inputs. The corpus therefore has no divergences array.
 *
 * Usage:
 *   node docs/vectors/gen-origins.mjs --jvm-docker      # build and run the JVM side in Docker
 *   node docs/vectors/gen-origins.mjs --jvm-cmd 'java OriginCorpus --emit candidates.tsv'
 *
 * A container that is running Node cannot start a second container, so CI runs the same
 * generation in three steps against one shared --jvm-build-dir (see .github/workflows/ci.yml):
 *
 *   node docs/vectors/gen-origins.mjs --prepare-only    # write the candidate list and copy the
 *                                                       # JVM driver plus the pinned table into
 *                                                       # --jvm-build-dir, then stop
 *   <pinned JDK image> javac OriginCanonicalise.java OriginCorpus.java &&
 *       java OriginCorpus --emit candidates.tsv > java-results.tsv
 *   node docs/vectors/gen-origins.mjs --jvm-none        # merge those results, skipping the JVM
 *                                                       # run; the JVM-side corpus check then runs
 *                                                       # `java OriginCorpus --check` in its own
 *                                                       # pinned JDK step
 *
 * The corpus is rewritten on every run, and the CI job in
 * .github/workflows/ci.yml regenerates it and fails if it no longer matches the
 * committed file.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { evaluateCandidate, canonicaliseOrigin } from './check-origins.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const jvmDir = path.join(here, 'jvm');
const candidatesPath = path.join(here, 'origins-candidates.json');
const corpusPath = path.join(here, 'origins.json');
const candidatesTsv = path.join(jvmDir, 'candidates.tsv');
const resultsPath = path.join(jvmDir, 'java-results.tsv');
const labelClassesPath = path.join(here, 'unicode-label-classes.tsv');

const PROTOCOL_VERSION = '3.3.0-draft';
const ESCAPED = (value) =>
  [...value]
    .map((ch) => (ch.charCodeAt(0) < 0x20 || ch.charCodeAt(0) > 0x7e ? '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0') : ch === '\\' ? '\\\\' : ch))
    .join('');

function arg(name, fallback = null) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

// The scratch build directory the JVM reference is compiled and run in. Defined here, above the
// helper that fills it, because --prepare-only uses that helper before the merge phase runs.
const buildDir =
  arg('--jvm-build-dir') ?? process.env.POCKPASS_JVM_BUILD_DIR ?? path.join(process.env.HOME ?? '/tmp', '.cache', 'pockpass-jvm');

// Copies everything the JVM reference needs into the scratch build directory: the
// two source files, the candidate list, and the pinned code point table both
// stacks read (docs/vectors/unicode-label-classes.tsv).
function prepareBuildDir() {
  fs.mkdirSync(buildDir, { recursive: true });
  for (const name of ['OriginCanonicalise.java', 'OriginCorpus.java']) {
    fs.copyFileSync(path.join(jvmDir, name), path.join(buildDir, name));
  }
  fs.copyFileSync(labelClassesPath, path.join(buildDir, 'unicode-label-classes.tsv'));
  fs.copyFileSync(candidatesTsv, path.join(buildDir, 'candidates.tsv'));
}

// 1. candidate list -> escaped TSV for the JVM driver
const candidates = JSON.parse(fs.readFileSync(candidatesPath, 'utf8'));
fs.writeFileSync(candidatesTsv, candidates.cases.map((c, i) => `${i}\t${ESCAPED(c.input)}`).join('\n') + '\n');

// CI runs the JVM half in a container that cannot be started from inside the Node container, so
// the JVM input list is written first (--prepare-only), the pinned JDK step consumes it, and a
// second run merges the results (--jvm-none). Nothing about the corpus changes between the two.
if (process.argv.includes('--prepare-only')) {
  prepareBuildDir();
  console.log(`prepared ${path.relative(process.cwd(), candidatesTsv)} (${candidates.cases.length} candidates) for the JVM driver`);
  process.exit(0);
}

// 2. Node/WHATWG side
const nodeResults = candidates.cases.map((c) => evaluateCandidate(c.input));

// 3. JVM side. prepareBuildDir() copies the sources and the candidate file into the scratch
// build directory defined above; on this machine it sits under $HOME, because the Docker daemon
// only mounts paths under the user's home directory.
const useDocker = process.argv.includes('--jvm-docker');
if (useDocker) {
  prepareBuildDir();
  // eclipse-temurin:21.0.5_11-jdk was last published 2025-01-23, so it is a
  // pinned, well-established image rather than a brand-new one.
  const image = arg('--jvm-image') ?? 'eclipse-temurin:21.0.5_11-jdk';
  const out = execFileSync(
    'docker',
    ['run', '--rm', '-v', `${buildDir}:/work`, '-w', '/work', image, 'sh', '-c', 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --emit candidates.tsv'],
    { encoding: 'utf8' },
  );
  fs.writeFileSync(resultsPath, out);
} else if (arg('--jvm-cmd')) {
  prepareBuildDir();
  const out = execFileSync('sh', ['-c', arg('--jvm-cmd')], { cwd: buildDir, encoding: 'utf8' });
  fs.writeFileSync(resultsPath, out);
}
if (!fs.existsSync(resultsPath)) {
  console.error(
    `missing ${resultsPath}: run with --jvm-docker, or --jvm-cmd when a local JDK exists, or --jvm-none after a pinned JDK step has produced that file`,
  );
  process.exit(1);
}
if (process.argv.includes('--jvm-none')) {
  console.log(`jvm side: reused ${path.relative(process.cwd(), resultsPath)} (JVM-side corpus check runs in a separate JDK step)`);
}
const javaRows = new Map();
for (const line of fs.readFileSync(resultsPath, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  const [index, httpsStatus, httpsValue, httpStatus, httpValue] = line.split('\t');
  javaRows.set(Number(index), {
    https: httpsStatus === 'ok' ? { ok: true, value: unescape(httpsValue) } : { ok: false, reason: httpsStatus },
    http: httpStatus === 'ok' ? { ok: true, value: unescape(httpValue) } : { ok: false, reason: httpStatus },
  });
}

function unescape(value) {
  return value.replace(/\\\\/g, '\u0001').replace(/\\u([0-9a-f]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16))).replace(/\u0001/g, '\\');
}

// 4. merge
const cases = [];
let accepted = 0;
let rejected = 0;
let disagreements = 0;
candidates.cases.forEach((candidate, i) => {
  const node = nodeResults[i];
  const java = javaRows.get(i);
  if (!java) {
    console.error(`no JVM result for candidate ${i}: ${JSON.stringify(candidate.input)}`);
    process.exit(1);
  }
  const note = candidate.note ?? null;

  const nodeOk = node.https_policy.ok && node.http_opt_in.ok && java.https.ok && java.http.ok;
  if (nodeOk && node.https_policy.value === java.https.value && node.http_opt_in.value === java.http.value) {
    cases.push({ input: candidate.input, allow_http: false, expect: node.https_policy.value, note });
    cases.push({ input: candidate.input, allow_http: true, expect: node.http_opt_in.value, note });
    accepted += 2;
    return;
  }

  // An http: input never has an https-policy verdict to compare: the default policy
  // rejects it under 7.4 rule 7, so only the opt-in column is allowed to diverge.
  // Corpus validation (step 5) checks the https-policy rejection separately.
  const plaintext = node.https_policy.reason === 'insecure_scheme' && java.https.reason === 'insecure_scheme';
  const httpsAgrees =
    plaintext || (node.https_policy.ok === java.https.ok && node.https_policy.value === java.https.value);
  const httpAgrees = node.http_opt_in.ok === java.http.ok && node.http_opt_in.value === java.http.value;
  // "Rejected by both stacks" means both stacks reject the input under the policy the
  // protocol applies by default: the https policy for an https: input, and 7.4 rule 7
  // for an http: input, whose opt-in column may legitimately accept it.
  const bothReject = httpsAgrees && httpAgrees && (plaintext || !node.https_policy.ok);
  const describe = (stack, https, http) =>
    `${stack}: https=${https.ok ? JSON.stringify(https.value) : https.reason} http=${http.ok ? JSON.stringify(http.value) : http.reason}`;
  let reason;
  if (httpsAgrees && httpAgrees && bothReject) {
    reason = `rejected_by_both_stacks (${describe('WHATWG', node.https_policy, node.http_opt_in)}; ${describe('kotlin', java.https, java.http)})`;
  } else {
    // The shared label grammar of 7.4 rule 5 is what makes the two stacks agree on
    // punycode, so a remaining disagreement is a gap in the grammar, not something
    // this corpus may paper over. It is still recorded as a reject case (the safer
    // verdict), and the generator exits non-zero so CI cannot merge it quietly.
    disagreements += 1;
    reason = `stack_disagreement (${describe('WHATWG', node.https_policy, node.http_opt_in)}; ${describe('kotlin', java.https, java.http)})`;
  }
  cases.push({ input: candidate.input, allow_http: false, expect_reject: true, reason, note });
  rejected += 1;
});

const corpus = {
  generated_by: 'docs/vectors/gen-origins.mjs',
  protocol_version: PROTOCOL_VERSION,
  purpose:
    'Shared origin-canonicalisation corpus for PROTOCOL.md 7.4. Every accepted case is an input where the WHATWG URL parser used by the TypeScript extension and java.net.URI plus the shared label grammar used by the Kotlin app produce the same origin byte-for-byte; every expect_reject case is rejected by both stacks. Host labels are decided by the shared grammar in docs/vectors/punycode.mjs and docs/vectors/jvm/OriginCanonicalise.java over the pinned table docs/vectors/unicode-label-classes.tsv, so no input is rejected merely because it appears in a list. Regenerate with: node docs/vectors/gen-origins.mjs --jvm-docker',
  stacks: {
    typescript: 'WHATWG URL parser + the shared label grammar (reference: docs/vectors/check-origins.mjs, docs/vectors/punycode.mjs)',
    kotlin: 'java.net.URI + the shared label grammar (reference: docs/vectors/jvm/OriginCanonicalise.java)',
  },
  summary: { candidates: candidates.cases.length, accepted_cases: accepted, reject_cases: rejected, stack_disagreements: disagreements },
  cases,
};
fs.writeFileSync(corpusPath, JSON.stringify(corpus, null, 2) + '\n');

// 5. Validate the corpus with BOTH stacks, so a regenerated corpus can never
// drift from what the two reference implementations actually do.
const corpusCases = corpus.cases;
let nodeFail = 0;
for (const c of corpusCases) {
  let got;
  try {
    got = canonicaliseOrigin(c.input, { allowHttp: c.allow_http === true });
  } catch (e) {
    got = null;
  }
  const want = c.expect_reject === true ? null : c.expect;
  if (got !== want) {
    nodeFail += 1;
    console.log(`NODE FAIL ${JSON.stringify(c.input)} allow_http=${c.allow_http} want=${JSON.stringify(want)} got=${JSON.stringify(got)}`);
  }
}

const checkTsv = path.join(jvmDir, 'origins-corpus.tsv');
fs.writeFileSync(
  checkTsv,
  corpusCases
    .map((c, i) => `${i}\t${ESCAPED(c.input)}\t${c.allow_http === true}\t${c.expect_reject === true ? '' : ESCAPED(c.expect)}`)
    .join('\n') + '\n',
);
if (useDocker) {
  fs.copyFileSync(checkTsv, path.join(buildDir, 'origins-corpus.tsv'));
  const check = execFileSync(
    'docker',
    ['run', '--rm', '-v', `${buildDir}:/work`, '-w', '/work', arg('--jvm-image') ?? 'eclipse-temurin:21.0.5_11-jdk', 'sh', '-c', 'javac OriginCanonicalise.java OriginCorpus.java && java OriginCorpus --check origins-corpus.tsv'],
    { encoding: 'utf8' },
  );
  process.stdout.write(check);
}

console.log(`candidates: ${candidates.cases.length}`);
console.log(`accepted cases: ${accepted} (${accepted / 2} inputs x https and http opt-in)`);
console.log(`reject cases: ${rejected}`);
console.log(`cross-stack disagreements: ${disagreements}`);
console.log(`node-side validation of ${path.relative(process.cwd(), corpusPath)}: ${nodeFail === 0 ? 'PASS' : nodeFail + ' FAILURES'}`);
if (nodeFail > 0) process.exit(1);
if (disagreements > 0) {
  console.log(`FAILED: ${disagreements} candidate(s) the two stacks do not agree on. 7.4 rule 5 requires the shared label grammar to close every divergence; record the gap in docs/DECISIONS.md rather than accepting a corpus that rejects by list membership.`);
  process.exit(1);
}
console.log(`wrote ${path.relative(process.cwd(), corpusPath)}`);
