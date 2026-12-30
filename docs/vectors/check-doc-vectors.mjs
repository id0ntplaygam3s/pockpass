#!/usr/bin/env node
/**
 * Doc-to-vector consistency check for docs/PROTOCOL.md.
 *
 * Every worked example in the specification is checked against the generated
 * vectors, so the document cannot drift from what the reference implementations
 * actually produce:
 *
 *   1. The 7.4 origin tables against docs/vectors/origins.json.
 *   2. The 4.8 QR binary and base64url examples against docs/vectors/vectors.json.
 *   3. The 11.4.2 worked-example table against docs/vectors/vectors.json.
 *
 * Exits non-zero with one FAIL line per mismatch. CI runs this on every push
 * (see 11.5 and .github/workflows/ci.yml).
 *
 * Run: node docs/vectors/check-doc-vectors.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..', '..');
const read = (p) => fs.readFileSync(p, 'utf8');

const doc = read(path.join(repoRoot, 'docs', 'PROTOCOL.md'));
const vectors = JSON.parse(read(path.join(here, 'vectors.json')));
const originCorpus = JSON.parse(read(path.join(here, 'origins.json')));

const failures = [];
const checks = [];
const fail = (what, want, got) => {
  checks.push({ ok: false, what });
  failures.push(`FAIL ${what}\n  want: ${want}\n  got:  ${got}`);
};
const ok = (what) => checks.push({ ok: true, what });

const section = (heading) => {
  const start = doc.indexOf(heading);
  if (start === -1) throw new Error(`missing section: ${heading}`);
  const rest = doc.slice(start + heading.length);
  const next = rest.match(/\n#{2,4} [^\n]/);
  const end = next === null ? doc.length : start + heading.length + next.index;
  return doc.slice(start, end);
};

// --- 1. 7.4 origin tables ----------------------------------------------------

const canonicalSection = section('### 7.4 Origin Canonicalisation');
const positiveRows = [
  ...canonicalSection.slice(0, canonicalSection.indexOf('**Negative vectors')).matchAll(
    /^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|$/gm,
  ),
];
const negativeSection = canonicalSection.slice(canonicalSection.indexOf('**Negative vectors'));
const negativeRows = [...negativeSection.matchAll(/^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|$/gm)];

for (const [, input, wantOutput] of positiveRows) {
  const hit = originCorpus.cases.find((c) => c.input === input && c.allow_http === false && c.expect_reject !== true);
  if (!hit) {
    fail(`7.4 positive vector ${JSON.stringify(input)} is not an accepted case in origins.json`, 'accepted case', 'absent');
    continue;
  }
  if (hit.expect !== wantOutput) fail(`7.4 positive vector ${JSON.stringify(input)}`, wantOutput, hit.expect);
  else ok(`7.4 positive vector ${JSON.stringify(input)} -> ${hit.expect}`);
}

for (const [, input] of negativeRows) {
  const hit = originCorpus.cases.find((c) => c.input === input && c.expect_reject === true);
  if (!hit) {
    fail(`7.4 negative vector ${JSON.stringify(input)} is not a reject case in origins.json`, 'reject case', 'absent');
    continue;
  }
  ok(`7.4 negative vector ${JSON.stringify(input)} rejected (${hit.reason.split('(')[0].trim()})`);
}

if (positiveRows.length < 10) fail('7.4 positive table', 'at least 10 rows', `${positiveRows.length} rows`);
if (negativeRows.length < 12) fail('7.4 negative table', 'at least 12 rows', `${negativeRows.length} rows`);

// The counts the 7.4 Verification paragraph quotes must match the corpus.
const candidates = JSON.parse(read(path.join(here, 'origins-candidates.json')));
const accepted = originCorpus.cases.filter((c) => c.expect_reject !== true).length;
const rejected = originCorpus.cases.filter((c) => c.expect_reject === true).length;
const countSentence = new RegExp(
  `${candidates.cases.length} candidates produce ${originCorpus.cases.length} cases, ${accepted} accepted[\\s\\S]{0,200}?and ${rejected} rejected`,
);
if (!countSentence.test(canonicalSection)) {
  fail(
    '7.4 corpus counts quoted in the Verification paragraph',
    `${candidates.cases.length} candidates produce ${originCorpus.cases.length} cases, ${accepted} accepted ... and ${rejected} rejected`,
    'the paragraph quotes different numbers',
  );
} else {
  ok(`7.4 corpus counts match origins.json (${candidates.cases.length} candidates, ${accepted} accepted, ${rejected} rejected)`);
}

// 7.4 rule 5 closes cross-stack divergence with a shared label grammar, so the corpus
// must not carry the old list mechanism back.
if (originCorpus.divergences !== undefined) {
  fail('7.4 corpus divergence list', 'no "divergences" array', 'the corpus carries one again');
} else {
  ok('7.4 corpus has no divergences list');
}
const viaList = originCorpus.cases.filter((c) => c.reject_via !== undefined).length;
if (viaList !== 0) {
  fail('7.4 rejection by list membership', 'no case with reject_via', `${viaList} case(s) rejected via a list`);
} else {
  ok('7.4 no corpus case is rejected by list membership');
}
if (originCorpus.summary?.stack_disagreements !== 0) {
  fail('7.4 cross-stack disagreements', '0 in the corpus summary', JSON.stringify(originCorpus.summary?.stack_disagreements));
} else {
  ok('7.4 corpus summary reports 0 cross-stack disagreements');
}
for (const input of ['https://xn--xah292c.xn--fiqs8s/', 'https://xn--b0g500b.example/']) {
  const hit = originCorpus.cases.find((c) => c.input === input && c.expect_reject === true);
  if (!hit || !String(hit.reason ?? '').startsWith('rejected_by_both_stacks')) {
    fail(
      `7.4 formerly divergent input ${JSON.stringify(input)}`,
      'a reject case whose reason starts with rejected_by_both_stacks',
      hit ? hit.reason : 'absent from the corpus',
    );
  } else {
    ok(`7.4 ${JSON.stringify(input)} is now rejected by both stacks`);
  }
}

// --- 2. 4.8 QR payload example ----------------------------------------------

const qrSection = section('### 4.8 QR Payload Schema');
const hexBlock = /Binary \(hex, (\d+) bytes\):\n([\s\S]*?)```/.exec(qrSection) ?? [];
const b64Block = /Base64url \((\d+) characters\):\n([A-Za-z0-9_-]+)\n?```/.exec(qrSection) ?? [];

if (!hexBlock.length) {
  fail('4.8 QR hex example', 'a "Binary (hex, N bytes):" block', 'not found');
} else {
  const declared = Number(hexBlock[1]);
  const hex = hexBlock[2].replace(/\s+/g, '');
  if (declared !== vectors.qr.binary_size_bytes) {
    fail('4.8 declared QR binary size', `${vectors.qr.binary_size_bytes} bytes`, `${declared} bytes`);
  }
  if (hex !== vectors.qr.binary_hex) {
    fail('4.8 QR binary hex example', vectors.qr.binary_hex, hex);
  } else {
    ok(`4.8 QR binary example matches vectors.json (${declared} bytes)`);
  }
}

if (!b64Block.length) {
  fail('4.8 QR base64url example', 'a "Base64url (N characters):" block', 'not found');
} else {
  const declaredChars = Number(b64Block[1]);
  const b64 = b64Block[2].trim();
  if (b64 !== vectors.qr.base64url) fail('4.8 QR base64url example', vectors.qr.base64url, b64);
  else ok(`4.8 QR base64url example matches vectors.json (${b64.length} characters)`);
  if (declaredChars !== vectors.qr.base64url.length) {
    fail('4.8 declared base64url length', `${vectors.qr.base64url.length} characters`, `${declaredChars} characters`);
  }
}

// The 4.8 size table is arithmetic on 54 + origin_len plus the ISO/IEC 18004
// byte-mode capacities at error correction level M. The QR content is the
// base64url string, so the version must fit its character count.
const QR_EC_M_BYTES = [
  14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412, 450, 504, 560, 624, 666,
  711, 779, 857, 911, 997, 1059, 1125, 1190, 1264, 1370, 1452, 1538, 1628, 1722, 1809, 1911, 1989,
  2099, 2213, 2331,
];
const sizeRows = [
  ...qrSection.matchAll(
    /^\|\s*(\d+) bytes[^|]*\|\s*(\d+) bytes\s*\|\s*(\d+) characters\s*\|\s*Version (\d+)\s*\((\d+) bytes\)\s*\|/gm,
  ),
];
if (sizeRows.length < 4) fail('4.8 size table', 'at least 4 rows', `${sizeRows.length} rows`);
for (const [, originLen, binaryLen, b64Len, version, versionCap] of sizeRows) {
  const wantBinary = 54 + Number(originLen);
  const wantB64 = Math.ceil((wantBinary * 4) / 3);
  const wantVersion = QR_EC_M_BYTES.findIndex((cap) => cap >= wantB64) + 1;
  if (Number(binaryLen) !== wantBinary) {
    fail(`4.8 size table row for origin_len=${originLen}`, `${wantBinary} bytes`, `${binaryLen} bytes`);
  } else if (Number(b64Len) !== wantB64) {
    fail(`4.8 size table base64url length for origin_len=${originLen}`, `${wantB64} characters`, `${b64Len} characters`);
  } else if (Number(version) !== wantVersion) {
    fail(`4.8 size table QR version for origin_len=${originLen}`, `Version ${wantVersion}`, `Version ${version}`);
  } else if (QR_EC_M_BYTES[Number(version) - 1] !== Number(versionCap)) {
    fail(`4.8 EC-level M capacity quoted for Version ${version}`, `${QR_EC_M_BYTES[Number(version) - 1]} bytes`, `${versionCap} bytes`);
  } else {
    ok(`4.8 size table row origin_len=${originLen}: ${binaryLen} bytes / ${b64Len} characters / Version ${version} (${versionCap} bytes at EC level M)`);
  }
}

// --- 2b. 4.8 step-8 expiry-window boundary vectors ---------------------------

// Step 8 of the strict parser is the only time-window rule in the spec, and the
// boundary table under it claims to bracket that rule. The table is re-derived from
// the max_ttl and tolerance the paragraph itself names, so a row that disagrees with
// the rule fails CI instead of surviving as a second, contradictory rule.
const windowRule = /With `max_ttl = (\d+)` and `tolerance = (\d+)`/.exec(qrSection);
const boundaryRows = [
  ...qrSection.matchAll(/^\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(accept|\*\*reject\*\*)\s*\|\s*([^|]+?)\s*\|$/gm),
];
if (!windowRule) {
  fail('4.8 step-8 window rule', 'a sentence naming max_ttl and tolerance', 'not found');
} else if (boundaryRows.length < 4) {
  fail('4.8 boundary vector table', 'at least 4 rows', `${boundaryRows.length} rows`);
} else {
  const maxTtl = Number(windowRule[1]);
  const tolerance = Number(windowRule[2]);
  const corpusWindow = vectors.qr.expiry_window ?? null;
  if (!corpusWindow) {
    fail('4.8 step-8 window vectors in vectors.json', 'qr.expiry_window', 'absent');
  } else {
    if (corpusWindow.max_ttl_seconds !== maxTtl) {
      fail('4.8 max_ttl quoted in the document', `${maxTtl} s`, `vectors.json says ${corpusWindow.max_ttl_seconds} s`);
    } else if (corpusWindow.clock_tolerance_seconds !== tolerance) {
      fail('4.8 tolerance quoted in the document', `${tolerance} s`, `vectors.json says ${corpusWindow.clock_tolerance_seconds} s`);
    } else {
      ok(`4.8 window constants agree (max_ttl=${maxTtl} s, tolerance=${tolerance} s)`);
    }
    if (corpusWindow.vectors.length !== boundaryRows.length) {
      fail('4.8 boundary vector count', `${boundaryRows.length} document rows`, `${corpusWindow.vectors.length} vectors.json rows`);
    }
    for (const [, nowRaw, expiryRaw, verdict] of boundaryRows) {
      const hit = corpusWindow.vectors.find((v) => v.now === Number(nowRaw) && v.expiry === Number(expiryRaw));
      if (!hit) {
        fail(`4.8 boundary vector now=${nowRaw} expiry=${expiryRaw}`, 'the same pair in vectors.json', 'absent');
        continue;
      }
      const wantReject = verdict !== 'accept';
      if (hit.expect_reject !== wantReject) {
        fail(`4.8 boundary vector now=${nowRaw} expiry=${expiryRaw}`, `expect_reject=${wantReject}`, `expect_reject=${hit.expect_reject}`);
      }
      // Every corpus row must be a real payload a phone can be handed.
      const decoded = Buffer.from(hit.payload_base64url, 'base64url');
      const originLen = Number(vectors.inputs.origin_length_bytes ?? 0);
      if (decoded.length !== hit.payload_size_bytes || decoded.length !== 54 + originLen) {
        fail(`4.8 corpus payload now=${nowRaw} expiry=${expiryRaw}`, '54 + origin_len bytes', `${decoded.length} bytes`);
      } else if (decoded.subarray(-4).toString('hex') !== (hit.expiry >>> 0).toString(16).padStart(8, '0')) {
        fail(`4.8 corpus payload expiry now=${nowRaw} expiry=${expiryRaw}`, hit.expiry.toString(16), decoded.subarray(-4).toString('hex'));
      } else {
        ok(`4.8 corpus payload now=${nowRaw} expiry=${expiryRaw}: ${hit.payload_size_bytes} bytes, ${verdict}`);
      }
    }
    if (corpusWindow.vectors.some((v) => v.expect_reject === false) === false) {
      fail('4.8 step-8 window vectors', 'at least one accepted vector', 'all rejected');
    }
  }
  for (const [, nowRaw, expiryRaw, verdict] of boundaryRows) {
    const now = Number(nowRaw);
    const expiry = Number(expiryRaw);
    const accepted = expiry >= now - tolerance && expiry <= now + maxTtl + tolerance;
    const want = accepted ? 'accept' : '**reject**';
    if (verdict !== want) {
      fail(
        `4.8 boundary vector now=${now} expiry=${expiry}`,
        `${want} per step 8 (accept iff now-${tolerance} <= expiry <= now+${maxTtl}+${tolerance})`,
        verdict,
      );
    } else {
      ok(`4.8 boundary vector now=${now} expiry=${expiry}: ${verdict}`);
    }
  }
}

// --- 3. 11.4.2 worked example table -----------------------------------------

const exampleTable = section('#### 11.4.2 Structured Test Vectors');
const tableValue = (label) => {
  const row = exampleTable.split('\n').find((line) => line.includes(`**${label}**`));
  if (!row) return null;
  const cells = row.split('|').map((c) => c.trim()).filter((c) => c !== '');
  return cells[1] ?? null;
};

const expectations = [
  ['Session ID (hex)', () => vectors.inputs.session_id_hex],
  ['Exporter context (hex)', () => vectors.exporter.exporter_context_hex],
  ['Exporter secret (hex)', () => vectors.exporter.exporter_secret_hex],
  ['Exporter secret length', () => `${vectors.exporter.exporter_length} bytes`],
  ['Ack plaintext (hex)', () => vectors.ack.plaintext_hex],
  ['Ack plaintext length', () => `${vectors.ack.plaintext_length_bytes} bytes`],
  ['QR text payload (base64url)', () => vectors.qr.base64url],
  ['QR binary payload length', () => `${vectors.qr.binary_size_bytes} bytes`],
];

for (const [label, want] of expectations) {
  const got = tableValue(label);
  const expected = want();
  if (got === null) fail(`11.4.2 table row "${label}"`, expected, 'row missing');
  else if (!got.replace(/`/g, '').includes(expected.replace(/`/g, ''))) fail(`11.4.2 table row "${label}"`, expected, got);
  else ok(`11.4.2 "${label}" matches vectors.json`);
}

const ackFormatLine = exampleTable.split('\n').find((line) => line.includes('**Encrypted ack format**')) ?? null;
const ackTotal = 12 + vectors.ack.plaintext_length_bytes + vectors.encryption.tag_length_bytes;
const wantAckFormat = `nonce 12 + plaintext ${vectors.ack.plaintext_length_bytes} + tag ${vectors.encryption.tag_length_bytes} = ${ackTotal} bytes`;
if (ackFormatLine === null || !ackFormatLine.includes(`${ackTotal} bytes`)) {
  fail('11.4.2 "Encrypted ack format"', wantAckFormat, ackFormatLine ?? 'row missing');
} else {
  ok(`11.4.2 ack frame length matches vectors.json (${wantAckFormat})`);
}

// The 7.2 frame sizes must agree with the vectors too.
if (!doc.includes(`${vectors.ack.plaintext_length_bytes} bytes`)) fail('7.2 ack plaintext length', `${vectors.ack.plaintext_length_bytes} bytes`, 'not stated in the document');
else ok(`7.2 ack plaintext length stated as ${vectors.ack.plaintext_length_bytes} bytes`);

// --- 4. 11.2 / 11.3 RFC 9180 provenance figures come from the fixtures -------

// §11.2 and §11.3 publish digests, counts and script names. Each one is a property of a committed fixture,
// so a spec edit that changes a number without regenerating the fixture fails here, and a fixture regenerated
// from a different published source cannot keep the document's claim.

const rfcFixture = JSON.parse(read(path.join(here, 'rfc9180-vectors.json')));
const rfcTextFixture = JSON.parse(read(path.join(here, 'rfc9180-rfc-text.json')));
const errataFixture = JSON.parse(read(path.join(here, 'rfc9180-errata.json')));
const bcArtifact = JSON.parse(read(path.join(here, 'cross-impl-bc.json')));
const conformanceSection = section('### 11.2 Official RFC 9180 Conformance');
const gateSection = section('### 11.3 CI Cross-Implementation Gate');

const stated = (where, what, want) => {
  if (!where.includes(want)) fail(`11.2/11.3 ${what}`, want, 'not stated in the section');
  else ok(`11.2/11.3 ${what} matches the committed fixture`);
};

stated(conformanceSection, 'CFRG vector file digest', rfcFixture.source.sha256);
stated(conformanceSection, 'RFC 9180 text digest', rfcTextFixture.source.sha256);
stated(conformanceSection, 'errata record digest', errataFixture.source.sha256);
stated(conformanceSection, 'vectors in the published source', `(${rfcFixture.source.vectors_in_source} vectors)`);
stated(conformanceSection, 'erratum subsection count', `${errataFixture.appendix_a.subsections} subsections`);
stated(conformanceSection, 'erratum value count', `${errataFixture.appendix_a.values} values`);
stated(conformanceSection, 'erratum id', `Erratum ${errataFixture.appendix_a.erratum_id}`);
stated(conformanceSection, 'Appendix A comparison size', `${rfcFixture.anchor.compared_values} published values`);
stated(gateSection, 'JVM gate check count', `"checks": ${bcArtifact.summary.checks}`);
stated(gateSection, 'JVM gate failure count', `"failed": ${bcArtifact.summary.failed}`);

// The published values the anchor compares have to add up to the number the document states, and the parts
// have to be what the parsed RFC text actually contains. A subsection that stopped being parsed changes a
// count, and a count that no longer adds up fails here rather than shrinking silently.
const partsSum =
  rfcTextFixture.counts.setup_keys +
  rfcTextFixture.counts.encryptions * 4 +
  rfcTextFixture.counts.exports * 3;
if (rfcFixture.anchor.compared_values !== partsSum) {
  fail('11.2 anchor comparison total', `${rfcFixture.anchor.compared_values} = ${partsSum}`, 'fixture total does not match the parsed RFC text');
} else {
  ok(`11.2 anchor comparison total (${rfcTextFixture.counts.setup_keys} + ${rfcTextFixture.counts.encryptions}x4 + ${rfcTextFixture.counts.exports}x3 = ${partsSum})`);
}

// The erratum's coverage is derived from the RFC text, so the document may not claim a set the parser disagrees with.
const x25519Subsections = Object.values(rfcTextFixture.appendix_a.subsection_kem).filter((k) => k === 'X25519').length;
if (errataFixture.appendix_a.x25519_subsections_in_the_rfc !== x25519Subsections || errataFixture.appendix_a.subsections !== x25519Subsections) {
  fail('11.2 erratum coverage', `${x25519Subsections} X25519 subsections in Appendix A`, `${errataFixture.appendix_a.subsections} claimed`);
} else {
  ok(`11.2 erratum covers every X25519 subsection in Appendix A (${x25519Subsections})`);
}

// The published link must be the branch that serves the file, and the gate must name the scripts it runs.
if (!conformanceSection.includes('blob/master')) fail('11.2 CFRG link branch', 'blob/master', conformanceSection.includes('blob/main') ? 'blob/main (404)' : 'no link');
else ok('11.2 CFRG link uses the master branch');
if (conformanceSection.includes('blob/main/')) fail('11.2 CFRG link', 'no blob/main link (it returns 404)', 'blob/main/ present');
else ok('11.2 carries no dead blob/main link');
for (const script of ['gen-cross-impl.mjs', 'run-hpke-interop.sh', 'verify-cross-impl.mjs']) {
  stated(gateSection, `names ${script}`, script);
}
if (gateSection.includes('gen-vectors.js')) fail('11.3 case generator', 'gen-cross-impl.mjs', '11.3 still names gen-vectors.js');
else ok('11.3 does not credit gen-vectors.js with the cross-implementation cases');

// --- report ------------------------------------------------------------------

for (const line of failures) console.log(line);
const passed = checks.filter((c) => c.ok).length;
console.log(`doc/vector consistency: ${passed} checks passed, ${failures.length} failed`);
if (failures.length) process.exit(1);
console.log('PASS: every worked example in docs/PROTOCOL.md matches docs/vectors/vectors.json and docs/vectors/origins.json');
