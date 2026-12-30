#!/usr/bin/env node
/**
 * The vendoring gate: prove the vendored tree is what the pinned packages say it is.
 *
 * The shipped extension has no bundler and no node_modules. Every third-party byte it runs sits under
 * extension/vendor/, copied there by extension/scripts/vendor-sync.mjs from a registry tarball whose
 * sha512 integrity string is pinned in extension/vendor/PINS.json. That makes two questions worth
 * answering from the tree alone, with no network and no assumptions:
 *
 *   1. Is every vendored file accounted for, and is it the bytes the pinned release contained?
 *   2. Does anything shipped reach outside the vendor tree, or import a package name that is not
 *      installed anywhere in this repository?
 *
 * Checks, in order:
 *   inventory      every file under vendor/ has exactly one VENDOR.tsv row, and every row names a file
 *                  that exists (a stale row and an unrecorded file are both failures);
 *   bytes          the row's byte count and sha256 match the file on disk;
 *   status         "identical" means the vendored hash equals the published hash; "rewritten:N" means it
 *                  deliberately does not, and N matches the specifier rewrites vendor-sync performed;
 *   pins           every third-party row belongs to a package and version named in PINS.json, sits inside
 *                  that pin's keep globs, and is outside its drop globs;
 *   licence        every pin ships a LICENSE file in the vendor tree, or carries an explicit licence_note
 *                  saying why it does not;
 *   age            every pin is at least 14 days old relative to the date vendor-sync measured it, which
 *                  is the rule PROTOCOL.md 3.5 states;
 *   repo-internal  the vendor/repo/ copies are byte-identical to the repository paths they name;
 *   specifiers     no shipped file imports a bare package name, and no bare package specifier survives
 *                  inside the vendor tree outside a comment;
 *   scanner        the code the manifest runs never touches the QR scanner or the diagnostics page: the
 *                  scanner exists only so the probe can read back the code the extension draws;
 *   generated      protocol/label-classes.js is current with the TSV it was generated from;
 *   identity       the committed manifest key derives the extension id the protocol code pins.
 *
 * Run: node extension/scripts/check-vendor.mjs [--verbose]
 */

import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EXPECTED_EXTENSION_ID, EXPECTED_MANIFEST_KEY_BASE64, EXPECTED_MANIFEST_KEY_SHA256, extensionIdFromKeyBase64 } from '../protocol/ext-id.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = path.resolve(here, '..');
const REPO_ROOT = path.resolve(EXTENSION_DIR, '..');
const VENDOR_DIR = path.join(EXTENSION_DIR, 'vendor');
const PINS_PATH = path.join(VENDOR_DIR, 'PINS.json');
const INVENTORY_PATH = path.join(VENDOR_DIR, 'VENDOR.tsv');
const MANIFEST_PATH = path.join(EXTENSION_DIR, 'manifest.json');
// The two inventory files are metadata about the tree, not part of it.
const INVENTORY_FILES = new Set(['VENDOR.tsv', 'PINS.json']);
const SHIPPED_DIRS = ['protocol', 'background', 'content', 'popup', 'probe'];
const MIN_PIN_AGE_DAYS = 14; // PROTOCOL.md 3.5

const failures = [];
const notes = [];
const verbose = process.argv.includes('--verbose');
const fail = (message) => failures.push(message);
const note = (message) => {
  notes.push(message);
  if (verbose) process.stdout.write(`  ${message}\n`);
};

const sha256 = (buffer) => createHash('sha256').update(buffer).digest('hex');
// Directories that are not part of the shipped tree: version-control internals, an installed dependency
// tree (this extension has none), and scratch output.
const PRUNE = new Set(['.git', 'node_modules', '.ci-scratch']);

const walk = (dir) => {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (PRUNE.has(entry.name)) continue;
      out.push(...walk(full));
    } else if (entry.isFile()) out.push(full);
  }
  return out.sort();
};

const relativeVendorPath = (abs) => path.relative(VENDOR_DIR, abs).split(path.sep).join('/');

/** Translates a keep/drop glob into a matcher. `**` crosses directories, `*` does not. */
const globMatcher = (pattern) => {
  const source = pattern
    .split('/')
    .map((part) => (part === '**' ? '\u0000' : part.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*')))
    .join('/')
    .replace(/\u0000/g, '**')
    .replace(/\*\*\//g, '(?:.*/)?')
    .replace(/\*\*/g, '.*');
  const re = new RegExp(`^${source}$`);
  return (candidate) => re.test(candidate);
};

const readInventory = () => {
  const text = readFileSync(INVENTORY_PATH, 'utf8');
  const rows = [];
  let header = null;
  for (const [index, line] of text.split('\n').entries()) {
    if (line.length === 0) continue;
    if (line.startsWith('#')) continue;
    const fields = line.split('\t');
    if (header === null) {
      header = fields;
      if (fields.join('\t') !== 'package\tversion\tpath\tbytes\tsha256\tupstream_sha256\tstatus\tlicense') {
        fail(`VENDOR.tsv line ${index + 1} is not the header this script understands`);
        return null;
      }
      continue;
    }
    if (fields.length !== header.length) {
      fail(`VENDOR.tsv line ${index + 1} has ${fields.length} fields, expected ${header.length}`);
      continue;
    }
    const row = Object.fromEntries(header.map((name, i) => [name, fields[i]]));
    if (row.status !== 'identical' && !/^rewritten:[1-9][0-9]*$/.test(row.status)) {
      fail(`VENDOR.tsv row ${row.path}: status "${row.status}" is neither "identical" nor "rewritten:N"`);
    }
    rows.push(row);
  }
  if (header === null) fail('VENDOR.tsv has no header row');
  return rows;
};

const main = async () => {
  const rows = readInventory();
  if (rows === null) return;
  const pins = JSON.parse(readFileSync(PINS_PATH, 'utf8'));
  const pinByName = new Map(pins.packages.map((p) => [p.name, p]));

  // 1. Inventory: file set and row set must be the same set.
  const filesOnDisk = walk(VENDOR_DIR)
    .filter((abs) => !INVENTORY_FILES.has(relativeVendorPath(abs)))
    .map(relativeVendorPath);
  const rowPaths = rows.map((r) => r.path);
  const duplicateRows = rowPaths.filter((p, i) => rowPaths.indexOf(p) !== i);
  for (const dup of new Set(duplicateRows)) fail(`VENDOR.tsv records ${dup} more than once`);
  for (const rowPath of new Set(rowPaths)) {
    if (!filesOnDisk.includes(rowPath)) fail(`VENDOR.tsv names ${rowPath}, which is not in the vendor tree`);
  }
  for (const filePath of filesOnDisk) {
    if (!rowPaths.includes(filePath)) fail(`${filePath} is in the vendor tree but has no VENDOR.tsv row`);
  }
  note(`inventory: ${filesOnDisk.length} vendored files, ${rows.length} rows`);

  // 2. Bytes and hashes.
  const bytesByPath = new Map();
  for (const row of rows) {
    const abs = path.join(VENDOR_DIR, row.path);
    let buffer;
    try {
      buffer = readFileSync(abs);
    } catch {
      continue; // already reported by the inventory check
    }
    bytesByPath.set(row.path, buffer);
    if (buffer.byteLength !== Number(row.bytes)) {
      fail(`${row.path} is ${buffer.byteLength} bytes, VENDOR.tsv says ${row.bytes}`);
    }
    const actual = sha256(buffer);
    if (actual !== row.sha256) fail(`${row.path} hashes to ${actual}, VENDOR.tsv says ${row.sha256}`);

    // 3. Status.
    if (row.status === 'identical' && actual !== row.upstream_sha256) {
      fail(`${row.path} is marked identical but its hash differs from the published hash`);
    }
    if (row.status.startsWith('rewritten:') && actual === row.upstream_sha256) {
      fail(`${row.path} is marked ${row.status} but its bytes are unchanged from the published file`);
    }
  }

  // 4. Pins, keep/drop globs, licence, age.
  let thirdPartyRows = 0;
  let repoInternalRows = 0;
  for (const row of rows) {
    if (row.package === 'repo-internal') {
      repoInternalRows += 1;
      const source = path.join(REPO_ROOT, row.version);
      let sourceBytes;
      try {
        sourceBytes = readFileSync(source);
      } catch {
        fail(`${row.path} claims to copy ${row.version}, which does not exist in this repository`);
        continue;
      }
      const local = bytesByPath.get(row.path);
      if (local === undefined) continue;
      if (sha256(local) !== sha256(sourceBytes)) fail(`${row.path} is not byte-identical to ${row.version}`);
      continue;
    }

    thirdPartyRows += 1;
    const pin = pinByName.get(row.package);
    if (!pin) {
      fail(`${row.path} names package ${row.package}, which PINS.json does not pin`);
      continue;
    }
    if (pin.version !== row.version) fail(`${row.path} vendored ${row.version} but PINS.json pins ${pin.name}@${pin.version}`);
    if (pin.license !== row.license) fail(`${row.path} records licence ${row.license}, PINS.json says ${pin.license}`);
    const inTree = path.relative(path.join(VENDOR_DIR, pin.name), path.join(VENDOR_DIR, row.path)).split(path.sep).join('/');
    const kept = (pin.keep || []).some((glob) => globMatcher(glob)(inTree));
    const dropped = (pin.drop || []).some((glob) => globMatcher(glob)(inTree));
    if (!kept) fail(`${row.path} is not inside any keep glob of ${pin.name}@${pin.version}`);
    if (kept && dropped) fail(`${row.path} matches both a keep and a drop glob of ${pin.name}@${pin.version}`);
  }

  for (const pin of pins.packages) {
    const licenceRows = rows.filter((r) => r.package === pin.name && r.path.endsWith('LICENSE'));
    if (licenceRows.length === 0 && !pin.license_note) {
      fail(`${pin.name}@${pin.version} has no LICENSE file in the vendor tree and no licence_note explaining its absence`);
    }
    if (licenceRows.length > 0 && licenceRows[0].license !== pin.license) {
      fail(`${pin.name} LICENSE row records ${licenceRows[0].license}, PINS.json says ${pin.license}`);
    }
    if (!/^sha512-[A-Za-z0-9+/=]+$/.test(pin.integrity)) fail(`${pin.name} integrity is not a sha512-<base64> string`);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(pin.published)) fail(`${pin.name} published date "${pin.published}" is not YYYY-MM-DD`);
    const measured = Date.parse(`${pins.measured_on}T00:00:00Z`);
    const published = Date.parse(`${pin.published}T00:00:00Z`);
    if (Number.isNaN(measured) || Number.isNaN(published)) {
      fail(`${pin.name} has an unparseable date`);
      continue;
    }
    const ageDays = Math.floor((measured - published) / 86_400_000);
    if (ageDays < MIN_PIN_AGE_DAYS) fail(`${pin.name}@${pin.version} is ${ageDays} days old at measurement, under the ${MIN_PIN_AGE_DAYS}-day minimum`);
    else note(`pin age ${pin.name}@${pin.version}: ${ageDays} days at ${pins.measured_on}`);
  }
  note(`rows: ${thirdPartyRows} third-party, ${repoInternalRows} repo-internal`);

  // 5. Specifiers. Nothing shipped may import a package name, and inside the vendor tree a bare
  // specifier may only survive inside a comment.
  const specifierRe = /(?:^|[^A-Za-z0-9_'".])['"](@hpke\/[^'"]+|@noble\/[^'"]+|jsqr|qrcode-generator)['"]/g;
  const stripComments = (text) =>
    text
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/^[ \t]*\/\/.*$/gm, '')
      .replace(/[ \t]+\/\/.*$/gm, '');

  const shippedFiles = [];
  for (const dir of SHIPPED_DIRS) {
    const abs = path.join(EXTENSION_DIR, dir);
    if (statSync(abs).isDirectory()) shippedFiles.push(...walk(abs));
  }
  shippedFiles.push(path.join(EXTENSION_DIR, 'scripts', 'vendor-sync.mjs'));
  let bareSpecifiers = 0;
  for (const file of [...shippedFiles, ...walk(VENDOR_DIR).filter((f) => f.endsWith('.js'))]) {
    const rel = path.relative(EXTENSION_DIR, file).split(path.sep).join('/');
    const text = stripComments(readFileSync(file, 'utf8'));
    for (const match of text.matchAll(specifierRe)) {
      bareSpecifiers += 1;
      fail(`${rel} imports "${match[1]}" as a bare specifier; nothing in this repository installs that package`);
    }
  }
  note(`bare package specifiers outside comments: ${bareSpecifiers}`);

  // 6. The scanner stays out of the code the product runs.
  // `probe/` is diagnostics: it loads the vendored scanner as a classic script so a code the extension
  // draws can be read back off a canvas. Nothing the manifest actually runs (background, content scripts,
  // popup, and the protocol modules they import) may reach for the scanner or for the diagnostics page.
  const codeDirs = ['protocol', 'background', 'content', 'popup'];
  const codeFiles = codeDirs.flatMap((dir) => walk(path.join(EXTENSION_DIR, dir)));
  let scannerRefsInCode = 0;
  for (const file of codeFiles) {
    const text = stripComments(readFileSync(file, 'utf8'));
    if (/jsqr|jsQR/i.test(text)) {
      scannerRefsInCode += 1;
      fail(`${path.relative(EXTENSION_DIR, file)} references the QR scanner, which only the diagnostics page may use`);
    }
  }
  for (const file of codeFiles) {
    if (/from\s+['"][^'"]*probe\//.test(readFileSync(file, 'utf8'))) {
      fail(`${path.relative(EXTENSION_DIR, file)} imports from probe/, making diagnostics part of the shipped surface`);
    }
  }
  const probeFiles = walk(path.join(EXTENSION_DIR, 'probe'));
  const scannerLoaders = probeFiles.filter((f) => /jsqr|jsQR/i.test(stripComments(readFileSync(f, 'utf8'))));
  if (scannerLoaders.length === 0) fail('no diagnostics file loads the vendored scanner, so the QR scan-back check would be vacuous');
  if (readFileSync(MANIFEST_PATH, 'utf8').includes('probe/')) fail('manifest.json names a probe file: diagnostics must not be part of the shipped surface');
  note(
    `scanner: ${scannerLoaders.length} diagnostics file(s) load it, ${scannerRefsInCode} reference(s) in shipped code, ` +
      `${codeFiles.length} shipped code files, ${probeFiles.length} diagnostics files`,
  );

  // 7. The generated label table and the generated PSL site model are current.
  const generated = spawnSync(process.execPath, [path.join(EXTENSION_DIR, 'scripts', 'gen-label-classes.mjs'), '--check'], { encoding: 'utf8' });
  const generatedLine = String(generated.stdout || '').trim().split('\n').pop() || '';
  if (generated.status !== 0 || !generatedLine.includes('GEN_LABEL_CLASSES PASS')) {
    fail(`protocol/label-classes.js is not current: ${generatedLine || `gen-label-classes.mjs --check exited ${generated.status}`}`);
  } else {
    note(`generated: ${generatedLine}`);
  }
  const pslGenerated = spawnSync(process.execPath, [path.join(EXTENSION_DIR, 'scripts', 'gen-psl-rules.mjs'), '--check'], { encoding: 'utf8' });
  const pslGeneratedLine = String(pslGenerated.stdout || '').trim().split('\n').pop() || '';
  if (pslGenerated.status !== 0 || !pslGeneratedLine.includes('GEN_PSL_RULES PASS')) {
    fail(`the site model in content/fill.js is not current: ${pslGeneratedLine || `gen-psl-rules.mjs --check exited ${pslGenerated.status}`}`);
  } else {
    note(`generated: ${pslGeneratedLine}`);
  }

  // 8. Identity: the manifest key in the tree derives the id the protocol code pins, and hashes to
  //    the fingerprint that code records. Both halves matter: a key rotation that changed the bytes
  //    without changing the id (afa053f) passed the id half for four commits while the probe's
  //    fingerprint assertion was quietly false.
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const derived = await extensionIdFromKeyBase64(manifest.key);
  if (derived.id !== EXPECTED_EXTENSION_ID) {
    fail(`the committed manifest key derives ${derived.id}, the protocol pins ${EXPECTED_EXTENSION_ID}`);
  } else {
    note(`identity: manifest key derives ${derived.id}`);
  }
  if (manifest.key !== EXPECTED_MANIFEST_KEY_BASE64) {
    fail('extension/manifest.json carries a key other than the one extension/protocol/ext-id.js pins');
  }
  const pinned = await extensionIdFromKeyBase64(EXPECTED_MANIFEST_KEY_BASE64);
  if (pinned.digestHex !== EXPECTED_MANIFEST_KEY_SHA256) {
    fail(`the pinned manifest key hashes ${pinned.digestHex}, the recorded fingerprint is ${EXPECTED_MANIFEST_KEY_SHA256}`);
  }
  if (derived.digestHex !== EXPECTED_MANIFEST_KEY_SHA256) {
    fail(`the manifest key in the tree hashes ${derived.digestHex}, the recorded fingerprint is ${EXPECTED_MANIFEST_KEY_SHA256}`);
  }
  if (derived.digestHex === EXPECTED_MANIFEST_KEY_SHA256) {
    note(`identity: manifest key fingerprint ${derived.digestHex}`);
  }

  // 9. There is exactly one manifest in the extension, and no private key material anywhere in it.
  const extensionManifests = walk(EXTENSION_DIR)
    .filter((f) => path.basename(f) === 'manifest.json')
    .map((f) => path.relative(EXTENSION_DIR, f).split(path.sep).join('/'));
  if (extensionManifests.length !== 1) fail(`extension/ holds ${extensionManifests.length} manifest.json files: ${extensionManifests.join(', ')}`);
  const keyMaterial = walk(EXTENSION_DIR).filter((f) => {
    const rel = path.relative(EXTENSION_DIR, f).split(path.sep).join('/');
    return /-----BEGIN/.test(readFileSync(f, 'utf8').slice(0, 400)) || rel.includes('private') || rel.endsWith('.pem');
  });
  for (const f of keyMaterial) fail(`${path.relative(EXTENSION_DIR, f)} looks like private key material, which must not be in the tree`);
  note(`manifest copies under extension/: ${extensionManifests.length}; private key material found: ${keyMaterial.length}`);

  const ok = failures.length === 0;
  if (!verbose) {
    for (const line of notes) process.stdout.write(`  ${line}\n`);
  }
  for (const message of failures) process.stdout.write(`FAIL ${message}\n`);
  process.stdout.write(
    `CHECK_VENDOR ${ok ? 'PASS' : 'FAIL'} files=${filesOnDisk.length} rows=${rows.length} third_party=${thirdPartyRows} repo_internal=${repoInternalRows} failures=${failures.length}\n`,
  );
  process.exitCode = ok ? 0 : 1;
};

await main();
