#!/usr/bin/env node
// Vendor-sync for the extension's pinned third-party sources (PROTOCOL.md 3.2, 3.5).
//
// What this does, in the order it does it:
//   1. reads extension/vendor/PINS.json (name, version, payload integrity, publish date);
//   2. downloads each pinned payload into a scratch directory: `npm pack` for a registry
//      package, or the raw file at the named commit for a "fetch": "github-commit" pin;
//   3. refuses the payload unless its sha512 equals the recorded `integrity` string;
//   4. copies only the files the `keep` globs name (ESM builds, package.json, LICENSE);
//   5. rewrites the bare `@hpke/*` specifiers that the upstream ESM builds use into
//      relative paths inside the vendor tree, because a Chromium service worker has no
//      node_modules and no import map (see the rewrite log it prints);
//   6. writes extension/vendor/VENDOR.tsv: one row per vendored file with its size,
//      its sha256 as vendored, its sha256 as upstream published, and how many specifier
//      lines were changed.
//
// Nothing here is executed by the extension: the vendor tree is source that ships
// verbatim, and extension/scripts/check-vendor.mjs re-verifies it against VENDOR.tsv.
//
// Run:  node extension/scripts/vendor-sync.mjs [--fresh]   (--fresh deletes the tree first)
//
// Network use: `npm pack` against registry.npmjs.org, and raw-file fetches against
// raw.githubusercontent.com for github-commit pins. No publish, no install into the
// repository (node_modules is gitignored and nothing imports it).

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.join(HERE, '..');
const VENDOR = path.join(EXT, 'vendor');
const PINS = JSON.parse(fs.readFileSync(path.join(VENDOR, 'PINS.json'), 'utf8'));
const RUN_DATE = (process.env.RUN_DATE || new Date().toISOString().slice(0, 10));
const FRESH = process.argv.includes('--fresh');
const SCRATCH = path.join(process.env.HOME || '/tmp', '.cache', 'pockpass-vendor-sync');

const MIN_AGE_DAYS = 14; // PROTOCOL.md 3.5
const dayFloor = 14 * 24 * 60 * 60 * 1000;

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sha512B64 = (buf) => `sha512-${crypto.createHash('sha512').update(buf).digest('base64')}`;

function fail(msg) {
  console.log(`VENDOR_SYNC FAIL  ${msg}`);
  process.exit(1);
}

// --- pin hygiene checks that do not depend on the network -------------------
for (const pin of PINS.packages) {
  const age = Date.parse(`${RUN_DATE}T00:00:00Z`) - Date.parse(`${pin.published}T00:00:00Z`);
  if (!Number.isFinite(age)) fail(`${pin.name}@${pin.version} has an unparseable publish date`);
  if (age < dayFloor) {
    fail(`${pin.name}@${pin.version} published ${pin.published} is ${Math.floor(age / 86400000)} d old; 3.5 requires >= ${MIN_AGE_DAYS} d`);
  }
  if (!/^sha512-[A-Za-z0-9+/=]+$/.test(pin.integrity)) fail(`${pin.name} has no sha512 integrity string`);
}
console.log(`VENDOR_SYNC_PINS  ${PINS.packages.length} pins, all dated and at least ${MIN_AGE_DAYS} d old at ${RUN_DATE}`);

// --- glob subset: only "**" is needed, and only for the esm/ subtrees ------
function matchesGlob(rel, glob) {
  if (rel === glob) return true;
  if (!glob.includes('**')) return false;
  const [head, tail] = glob.split('/**/');
  if (!tail) return rel.startsWith(glob.replace('/**', ''));
  return rel.startsWith(`${head}/`) && path.basename(rel).endsWith(tail.replace('*', ''));
}

function listFiles(root, dir = root, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) listFiles(root, p, out);
    else out.push(path.relative(root, p));
  }
  return out;
}

// --- specifier rewriting ----------------------------------------------------
// Only real import/export specifiers are touched: a line whose specifier string is
// exactly the pinned bare name. Comment examples in the upstream files (lines such as
// ` * } from "@hpke/core";`) are left alone, which is why the rewrite log is printed
// per line number rather than a count of string occurrences.
function rewriteSpecifiers(text, fileRel, rewrites) {
  const changes = [];
  if (!rewrites || Object.keys(rewrites).length === 0) return { text, changes };
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trimStart();
    if (!/^(import|export)\b/.test(trimmed) || trimmed.startsWith('import type')) continue;
    for (const [bare, target] of Object.entries(rewrites)) {
      const re = new RegExp(`(from\\s+|import\\s+)"${bare}"`, 'g');
      if (!re.test(line)) continue;
      // `target` is already vendor-root relative (vendor/<package>/<upstream path>), so the
      // specifier is simply the path from this file's directory to it.
      const local = path.posix.relative(path.posix.dirname(fileRel), target);
      const specifier = local.startsWith('.') ? local : `./${local}`;
      const replaced = line.replace(new RegExp(`(from\\s+|import\\s+)"${bare}"`, 'g'), `$1"${specifier}"`);
      changes.push({ file: fileRel, line: i + 1, from: bare, to: specifier });
      lines[i] = replaced;
    }
  }
  return { text: lines.join('\n'), changes };
}

// The vendor layout is fixed: vendor/<package>/<upstream path>. A rewrite target must
// name a package that is itself pinned, or the rewritten path would go nowhere.
const pinnedNames = new Set(PINS.packages.map((p) => p.name));
for (const pin of PINS.packages) {
  for (const [bare, target] of Object.entries(pin.rewrites || {})) {
    if (!pinnedNames.has(bare)) fail(`${pin.name} rewrites "${bare}", which is not a pinned package`);
    if (!target.startsWith(`${bare}/`)) fail(`rewrite target ${target} is not inside ${bare}`);
  }
}

if (FRESH && fs.existsSync(VENDOR)) {
  for (const name of pinnedNames) fs.rmSync(path.join(VENDOR, name), { recursive: true, force: true });
}
fs.mkdirSync(VENDOR, { recursive: true });

// --- download, verify, extract ---------------------------------------------
const inventory = [];
const allRewrites = [];
fs.rmSync(SCRATCH, { recursive: true, force: true });
fs.mkdirSync(SCRATCH, { recursive: true });

for (const pin of PINS.packages) {
  // `root` holds the upstream files laid out as their upstream paths; everything below the
  // branch is shared by both fetch kinds.
  let root;
  if (pin.fetch === 'github-commit') {
    // A github-commit pin is not a registry package: the version IS an upstream git commit
    // and the payload is one raw file at that commit. The same sha512 `integrity` field
    // guards it, so a re-vendor reproduces the bytes or fails.
    if (!pin.repo || !pin.upstream_path) fail(`${pin.name}: a github-commit pin needs repo and upstream_path`);
    const url = `https://raw.githubusercontent.com/${pin.repo}/${pin.version}/${pin.upstream_path}`;
    const res = await fetch(url);
    if (!res.ok) fail(`${pin.name}@${pin.version}: fetching ${url} returned HTTP ${res.status}`);
    const raw = Buffer.from(await res.arrayBuffer());
    const got = sha512B64(raw);
    if (got !== pin.integrity) fail(`${pin.name}@${pin.version} integrity mismatch: recorded ${pin.integrity}, downloaded ${got}`);
    console.log(`VENDOR_GITHUB_OK  ${pin.name}@${pin.version} ${raw.length} bytes sha512 verified`);
    root = path.join(SCRATCH, `gh-${pin.name.replace(/[@/]/g, '_')}`);
    fs.mkdirSync(path.join(root, path.posix.dirname(pin.upstream_path)), { recursive: true });
    fs.writeFileSync(path.join(root, pin.upstream_path), raw);
  } else {
    const tgzName = execFileSync('npm', ['pack', `${pin.name}@${pin.version}`, '--pack-destination', SCRATCH], { encoding: 'utf8' }).trim().split('\n').pop();
    const tgz = path.join(SCRATCH, tgzName);
    if (!fs.existsSync(tgz)) fail(`npm pack produced no tarball for ${pin.name}@${pin.version}`);
    const raw = fs.readFileSync(tgz);
    const got = sha512B64(raw);
    if (got !== pin.integrity) fail(`${pin.name}@${pin.version} integrity mismatch: recorded ${pin.integrity}, downloaded ${got}`);
    console.log(`VENDOR_TARBALL_OK  ${pin.name}@${pin.version} ${raw.length} bytes sha512 verified`);

    const pkgDir = path.join(SCRATCH, `pkg-${pin.name.replace(/[@/]/g, '_')}`);
    fs.mkdirSync(pkgDir, { recursive: true });
    execFileSync('tar', ['xzf', tgz, '-C', pkgDir]); // npm wraps everything under package/
    root = path.join(pkgDir, 'package');
    if (!fs.existsSync(root)) fail(`${pin.name}: tarball has no package/ root`);
  }

  const upstream = listFiles(root).filter((rel) => {
    if (!pin.keep.some((g) => matchesGlob(rel, g))) return false;
    if (pin.drop.some((g) => matchesGlob(rel, g))) return false;
    return true;
  });
  if (upstream.length === 0) fail(`${pin.name}: keep globs matched nothing`);
  // A LICENSE file is required when the payload ships one. qrcode-generator@2.0.4 does
  // not ship one (measured: its tarball has dist/, package.json, README.md and test/ only),
  // and a github-commit payload is a single raw file, so those pins carry a license_note
  // recording where the licence claim comes from.
  if (!upstream.includes('LICENSE')) {
    if (!pin.license_note) {
      fail(`${pin.name}: payload ships no LICENSE file and the pin carries no license_note`);
    }
    console.log(`VENDOR_LICENSE_MISSING  ${pin.name}@${pin.version} ships no LICENSE file; ` +
      `declared license ${pin.license}: ${pin.license_note}`);
  }

  for (const rel of upstream.sort()) {
    const src = fs.readFileSync(path.join(root, rel));
    const destRel = path.posix.join(pin.name, rel);
    const dest = path.join(VENDOR, destRel);
    let out = src;
    let changes = [];
    if (destRel.endsWith('.js')) {
      const r = rewriteSpecifiers(src.toString('utf8'), destRel, pin.rewrites);
      out = Buffer.from(r.text, 'utf8');
      changes = r.changes;
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, out);
    const upstreamSha = sha256(src);
    const vendoredSha = sha256(out);
    inventory.push({
      package: pin.name,
      version: pin.version,
      path: destRel,
      bytes: out.length,
      sha256: vendoredSha,
      upstream_sha256: upstreamSha,
      status: vendoredSha === upstreamSha ? 'identical' : `rewritten:${changes.length}`,
      license: pin.license,
    });
    for (const c of changes) allRewrites.push(c);
  }
  if (pin.fetch !== 'github-commit') {
    // The registry cross-checks: a github-commit pin has no package.json to compare against.
    const pkgJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    if (pkgJson.version !== pin.version) fail(`${pin.name}: tarball package.json says ${pkgJson.version}, PINS.json says ${pin.version}`);
    if (pkgJson.license !== pin.license) fail(`${pin.name}: tarball license ${pkgJson.license}, PINS.json says ${pin.license}`);
  }
}

// --- repo-internal vendoring ------------------------------------------------
// Two vendored files are shared code of this repository, not third-party code: the RFC 3492
// codec and the pinned code-point table of PROTOCOL.md 7.4 rule 5. The extension and the corpus
// generators and the JVM side must read the SAME bytes, or an `xn--` verdict would depend on
// which copy a runtime happened to load. They are copied here verbatim from docs/vectors/, and
// VENDOR.tsv records both the source path and both hashes, so a divergence is a failed gate
// rather than a silent difference.
const REPO_SOURCE = path.join(EXT, '..', 'docs', 'vectors');
const REPO_FILES = ['punycode.mjs', 'unicode-label-classes.tsv'];
if (FRESH) fs.rmSync(path.join(VENDOR, 'repo'), { recursive: true, force: true });
fs.mkdirSync(path.join(VENDOR, 'repo'), { recursive: true });
for (const rel of REPO_FILES) {
  const src = fs.readFileSync(path.join(REPO_SOURCE, rel));
  const destRel = path.posix.join('repo', rel);
  fs.writeFileSync(path.join(VENDOR, destRel), src);
  inventory.push({
    package: 'repo-internal',
    version: `docs/vectors/${rel}`,
    path: destRel,
    bytes: src.length,
    sha256: sha256(src),
    upstream_sha256: sha256(src),
    status: 'identical',
    license: 'none-declared-in-repo',
  });
  console.log(`VENDOR_REPO  ${destRel} <- docs/vectors/${rel} ${src.length} bytes sha256 ${sha256(src)}`);
}

// --- inventory ------------------------------------------------------------
// VENDOR.tsv is self-describing: a comment block, then a header row, then one row per vendored
// file. check-vendor.mjs reads columns by name, so a re-vendor diff is reviewable.
const header = ['package', 'version', 'path', 'bytes', 'sha256', 'upstream_sha256', 'status', 'license'];
const tsvText = [
  '# Vendored file inventory. Generated by extension/scripts/vendor-sync.mjs; re-verified by',
  '# extension/scripts/check-vendor.mjs. Rows are every file under extension/vendor/ except this',
  '# file and PINS.json. package="repo-internal" means the row is a byte-identical copy of a',
  '# path in this repository (recorded in the version column) rather than a registry package.',
  '# A pin whose PINS.json "fetch" is "github-commit" carries the upstream git commit in the',
  '# version column; its payload is the raw file at that commit.',
  '# status="identical" means the vendored bytes equal the published bytes; "rewritten:N" means',
  '# N bare specifier lines were rewritten to relative paths inside the vendor tree.',
  header.join('\t'),
  ...inventory.map((r) => header.map((k) => String(r[k])).join('\t')),
].join('\n') + '\n';
fs.writeFileSync(path.join(VENDOR, 'VENDOR.tsv'), tsvText);

for (const c of allRewrites) {
  console.log(`VENDOR_REWRITE  ${c.file}:${c.line}  "${c.from}" -> "${c.to}"`);
}
console.log(`VENDOR_FILES  ${inventory.length} vendored files, ${allRewrites.length} specifier lines rewritten`);
console.log(`VENDOR_IDENTICAL  ${inventory.filter((r) => r.status === 'identical').length} byte-identical to upstream`);
console.log('VENDOR_SYNC PASS');
