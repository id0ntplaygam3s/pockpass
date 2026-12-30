#!/usr/bin/env node
// Splices the pinned public suffix list into the site model inside extension/content/fill.js.
//
// D66 (2026-12-25, closing B20) widened the frame gate's same-site test from a hand-pinned subset to
// the full public suffix list. The list has to reach the injected function body as data, because
// Chrome serializes fillLoginForm's body into the page and nothing closed over or imported survives
// the injection (the qrcode-generator / jsqr vendor precedent). The pinned bytes live at
// extension/vendor/publicsuffix-list/public_suffix_list.dat (pin recorded in extension/vendor/
// PINS.json, fetched and hash-verified by scripts/vendor-sync.mjs); this module embeds them as a
// template literal between the generated-block markers in fill.js.
//
// Two transformations happen at generation time, both validated here so a drift fails the build
// rather than shipping:
//   - Unicode rules (459 of them) are punycoded with the vendored repo punycode implementation and
//     cross-checked against Node's WHATWG URL parser, because location.origin carries the punycode
//     shape (公司.cn -> xn--55qx5d.cn).
//   - The matcher the block carries follows publicsuffix.org/wiki/format (fetched 2026-12-25):
//     right-aligned rule match, leftmost-only whole-label wildcard, most-labels rule wins, an
//     exception wins over any rule and its leftmost label is stripped to form the suffix, the
//     registrable domain is the suffix plus one label, and a host that is itself the suffix - or
//     that no rule matches - has none (null, fail closed; the list carries no bare `*` rule, so no
//     catch-all is synthesised).
//
// Run: node extension/scripts/gen-psl-rules.mjs [--check]
// The generated block is committed; this script exists so a regeneration is a reproducible command
// rather than a hand-copy. scripts/check-vendor.mjs runs it with --check.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { punycodeEncode, ACE_PREFIX } from '../vendor/repo/punycode.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.join(HERE, '..');
const SRC = path.join(EXT, 'vendor', 'publicsuffix-list', 'public_suffix_list.dat');
const TARGET = path.join(EXT, 'content', 'fill.js');
const BEGIN = '  // --- BEGIN GENERATED PSL SITE MODEL (extension/scripts/gen-psl-rules.mjs; do not hand-edit) ---';
const END = '  // --- END GENERATED PSL SITE MODEL (extension/scripts/gen-psl-rules.mjs) ---';

const fail = (message) => {
  console.error(`GEN_PSL_RULES FAIL  ${message}`);
  process.exit(1);
};

const dat = fs.readFileSync(SRC, 'utf8');
const sha256 = crypto.createHash('sha256').update(dat).digest('hex');

// --- parse + validate + punycode ---------------------------------------------------------------
// A rule line is the token up to the first whitespace (the rest is a `//` comment); a line with no
// whitespace at all is a bare rule. Blank lines and comment-only lines carry no rule.
const rules = []; // normalised rule strings, `!` and `*.` prefixes kept as in the .dat
const seen = new Set();
const exceptionTails = []; // the rule body of each `!` rule, for the overlap checks below
let unicodeCount = 0;
let literalCount = 0;
let wildcardCount = 0;
let exceptionCount = 0;

for (const rawLine of dat.split('\n')) {
  const ws = rawLine.search(/\s/);
  const token = (ws < 0 ? rawLine : rawLine.slice(0, ws)).trim();
  if (token === '' || token.startsWith('//')) continue;

  // The block is a template literal inside fill.js: a backslash, a backtick or a `${` sequence in a
  // rule would corrupt or escape it. Domains carry none of these; the guard keeps that claim true.
  if (/[\\`]/.test(token) || token.includes('${')) {
    fail(`rule "${token}" carries a character a template literal cannot hold`);
  }
  // Shape. The matcher represents exactly three rule kinds and nothing else.
  if (token === '*') {
    fail('the list carries a bare `*` rule; the site model fails closed on no-match and does not synthesise a catch-all');
  }
  if (token.includes('..') || token.startsWith('.') || token.endsWith('.')) {
    fail(`rule "${token}" carries an empty label`);
  }
  if (token !== token.toLowerCase()) fail(`rule "${token}" is not lower-case`);
  let kind;
  let rest;
  if (token.startsWith('!')) {
    kind = 'exception';
    rest = token.slice(1);
    exceptionCount += 1;
    exceptionTails.push(rest);
  } else if (token.startsWith('*')) {
    kind = 'wildcard';
    if (!token.startsWith('*.')) fail(`rule "${token}" starts with a wildcard that is not "*."`);
    rest = token.slice(2);
    wildcardCount += 1;
  } else {
    kind = 'literal';
    rest = token;
    literalCount += 1;
  }
  if (rest === '' || rest.includes('*') || rest.includes('!')) {
    fail(`rule "${token}" is a malformed ${kind} rule`);
  }

  // Punycode the non-ASCII labels: location.origin carries the punycode shape, so the embedded
  // rules must be in it. Cross-check against Node's WHATWG URL parser, which IDNA-encodes hosts.
  let normalised = token;
  if (/[^\x21-\x7e]/.test(token)) {
    unicodeCount += 1;
    const labels = token.split('.');
    for (let i = 0; i < labels.length; i += 1) {
      if (!/[^\x21-\x7e]/.test(labels[i])) continue;
      const codePoints = [...labels[i]].map((ch) => ch.codePointAt(0));
      const encoded = ACE_PREFIX + punycodeEncode(codePoints);
      if (!encoded.startsWith(ACE_PREFIX)) fail(`label "${labels[i]}" of rule "${token}" did not encode to an ACE label`);
      labels[i] = encoded;
    }
    normalised = labels.join('.');
    const urlHost = new URL(`http://${normalised}`).hostname;
    if (urlHost !== normalised) {
      fail(`rule "${token}" punycodes to "${normalised}" but the URL parser says "${urlHost}"`);
    }
  }
  // After normalisation every rule is lower-case ASCII from a known-safe set: this is also what
  // rejects control characters and any stray symbol a future list revision might carry.
  if (!/^[a-z0-9!.*_-]+$/.test(normalised)) fail(`rule "${token}" normalises to "${normalised}", which carries an unexpected character`);

  if (seen.has(normalised)) fail(`rule "${normalised}" appears twice in the list`);
  seen.add(normalised);
  rules.push(normalised);
}

// Overlap checks. Every configuration below is deterministic under the matcher (longest rule wins,
// exceptions take precedence), so none of them would corrupt a verdict - they exist so that if the
// upstream list ever ships one, the regeneration fails and a person re-reads the matcher against
// publicsuffix.org/wiki/format before it reaches a page.
for (const exception of exceptionTails) {
  for (const other of exceptionTails) {
    if (other === exception) continue;
    if (other.endsWith(`.${exception}`)) fail(`exception "!${other}" contains exception "!${exception}" as a suffix`);
  }
  if (seen.has(exception)) fail(`exception "!${exception}" collides with a normal rule`);
}
const wildcardTails = new Set(rules.filter((r) => r.startsWith('*.'))
  .map((r) => r.slice(2)));
for (const rule of rules) {
  if (rule.startsWith('!') || rule.startsWith('*.')) continue;
  const labels = rule.split('.');
  // A literal one label count longer than a wildcard tail right-aligns onto it: both rules then
  // match a domain at the same position. They agree on the suffix, but flag it as above.
  if (labels.length >= 2 && wildcardTails.has(labels.slice(1).join('.'))) {
    fail(`literal rule "${rule}" right-aligns onto the wildcard tail "${labels.slice(1).join('.')}"`);
  }
}

// --- block assembly -----------------------------------------------------------------------------
const blockHeader = [
  '  // Generated by extension/scripts/gen-psl-rules.mjs from',
  '  // extension/vendor/publicsuffix-list/public_suffix_list.dat. Do not hand-edit: regenerate.',
  `  // sha256 of the .dat: ${sha256}`,
  `  // ${rules.length} rules: ${literalCount} literal, ${wildcardCount} wildcard, ${exceptionCount} exception;`,
  `  // ${unicodeCount} of them punycoded from Unicode at generation time (location.origin carries punycode).`,
];
const blockBody = [
  '  const PSL_TEXT = `',
  ...rules.map((rule) => `  ${rule}`),
  '  `;',
  '  const PSL_RULES = new Set();',
  '  const PSL_WILDCARDS = new Set();',
  '  const PSL_EXCEPTIONS = new Set();',
  "  for (const line of PSL_TEXT.split('\\n')) {",
  '    const rule = line.trim();',
  "    if (rule === '') continue;",
  "    if (rule.startsWith('!')) PSL_EXCEPTIONS.add(rule.slice(1));",
  "    else if (rule.startsWith('*.')) PSL_WILDCARDS.add(rule.slice(2));",
  '    else PSL_RULES.add(rule);',
  '  }',
  '  // Site model per publicsuffix.org/wiki/format (fetched 2026-12-25): a rule matches a domain',
  '  // when the domain\'s rightmost labels equal the rule\'s labels, a wildcard matching exactly one',
  '  // leftmost label; the matching rule with the most labels wins; an exception wins over any other',
  '  // rule and, once it wins, its leftmost label is stripped to form the suffix; the registrable',
  '  // domain is the suffix plus the one label in front of it; a host that is itself the suffix, or',
  '  // that no rule matches, has no registrable domain and gets null - the frozen refusal.',
  '  const pslRegistrableDomain = (host) => {',
  "    const labels = host.split('.');",
  '    const n = labels.length;',
  '    let suffixLen = 0;', // the most-labels normal rule (literal or wildcard) seen so far
  '    let exceptionLen = 0;', // the most-labels exception seen so far; an exception wins over any rule
  '    for (let m = 1; m <= n; m += 1) {',
  "      const candidate = labels.slice(n - m).join('.');",
  '      if (PSL_EXCEPTIONS.has(candidate)) {',
  '        if (m > exceptionLen) exceptionLen = m;',
  '      } else if (PSL_RULES.has(candidate)) {',
  '        if (m > suffixLen) suffixLen = m;',
  "      } else if (m >= 2 && PSL_WILDCARDS.has(labels.slice(n - m + 1).join('.'))) {",
  '        if (m > suffixLen) suffixLen = m;',
  '      }',
  '    }',
  '    if (exceptionLen > 0) suffixLen = exceptionLen - 1;', // strip the exception\'s leftmost label
  '    if (suffixLen === 0 || suffixLen >= n) return null;', // no rule matched, or the host IS the suffix
  "    return labels.slice(n - suffixLen - 1).join('.');",
  '  };',
];
const generated = `${blockHeader.join('\n')}\n${blockBody.join('\n')}\n`;

// --- splice --------------------------------------------------------------------------------------
const target = fs.readFileSync(TARGET, 'utf8');
const beginCount = target.split(BEGIN).length - 1;
const endCount = target.split(END).length - 1;
if (beginCount !== 1 || endCount !== 1) {
  fail(`fill.js must carry exactly one BEGIN and one END marker (found ${beginCount} and ${endCount})`);
}
const afterBegin = target.indexOf('\n', target.indexOf(BEGIN)) + 1;
const endAt = target.indexOf(END);
const current = target.slice(afterBegin, endAt);

if (process.argv.includes('--check')) {
  if (current !== generated) {
    fail('content/fill.js does not carry the block this script derives from the vendored list; run node extension/scripts/gen-psl-rules.mjs');
  }
  console.log(
    `GEN_PSL_RULES PASS  content/fill.js site model is current (${rules.length} rules, ${Buffer.byteLength(generated)} bytes, dat sha256 ${sha256})`,
  );
  process.exit(0);
}

fs.writeFileSync(TARGET, target.slice(0, afterBegin) + generated + target.slice(endAt));
const reread = fs.readFileSync(TARGET, 'utf8');
const roundTrip = reread.slice(reread.indexOf('\n', reread.indexOf(BEGIN)) + 1, reread.indexOf(END));
if (roundTrip !== generated) fail('the written fill.js does not round-trip to the generated block');
console.log(
  `GEN_PSL_RULES PASS  wrote the site model into content/fill.js (${rules.length} rules, ${Buffer.byteLength(generated)} bytes, dat sha256 ${sha256} round-tripped)`,
);
