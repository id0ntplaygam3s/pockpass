#!/usr/bin/env node
/**
 * Stage a TEST-only copy of the extension whose manifest pre-grants the loopback host permissions the
 * production manifest deliberately does not.
 *
 * Why this exists: Amendment F item 1 says the production manifest must not pre-grant a localhost or
 * fixed relay host, and `extension/manifest.json` now grants none. A browser harness that has to talk to
 * a loopback relay therefore needs a permission the shipped build asks the user for at runtime - and the
 * consent dialog needs a user gesture in a real browser, which an automated harness does not have. The
 * answer is not to weaken the shipped manifest; it is to build a separate tree that says out loud that it
 * is a test build, and to keep the production manifest as the thing every gate measures.
 *
 * Two rules this script enforces on itself:
 *   1. It refuses to write inside the repository. Build output under the repo root would be scanned by
 *      `docs/receipts/check-no-machine-paths.py`, which walks the working tree rather than the git index,
 *      and by the secrets gate's history half; a staged copy is scratch, not evidence.
 *   2. It refuses to stage from a production manifest that pre-grants a host, because then "the test build
 *      pre-grants it" would hide the fact that the shipped build does too.
 *
 * The manifest `key` is copied unchanged, so the staged tree has the same extension ID as the shipped one
 * and `docs/vectors/`-style proofs about `chrome.runtime.id` still apply to it.
 *
 * Run: node extension/scripts/build-test-extension.mjs [--out <dir>] [--check]
 * Exit 0 = staged (or verified with --check), exit 1 = refused.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { EXPECTED_EXTENSION_ID } from '../protocol/ext-id.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = path.resolve(here, '..');
const REPO_ROOT = path.resolve(EXTENSION_DIR, '..');

// Loopback hosts only, and only in the http form: Chrome match patterns accept http, https, `*` and file
// as a scheme, so a ws:// pattern here would be a manifest error. A WebSocket is gated by connect-src,
// which the copied CSP already carries for the loopback hosts.
const TEST_HOST_PERMISSIONS = ['http://127.0.0.1/*', 'http://localhost/*'];

const SKIP_DIRS = new Set(['node_modules', 'test', 'scripts']);

function defaultOutDir() {
  const home = process.env.HOME ?? process.env.XDG_CACHE_HOME ?? '';
  if (!home) {
    throw new Error('no HOME to stage under: pass --out <dir> explicitly');
  }
  return path.join(home, '.cache', 'pockpass-test-extension');
}

function portable(p) {
  const home = process.env.HOME ?? '';
  return home && p.startsWith(home) ? p.replace(home, '${HOME}') : p;
}

function parseArgs(argv) {
  const out = { out: defaultOutDir(), check: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out') {
      out.out = path.resolve(argv[i + 1] ?? '');
      i += 1;
    } else if (argv[i] === '--check') {
      out.check = true;
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  if (!out.out || out.out === REPO_ROOT || out.out.startsWith(REPO_ROOT + path.sep)) {
    throw new Error(`refusing to stage inside the repository: ${out.out}`);
  }
  return out;
}

function readManifest(dir) {
  return JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
}

function copyTree(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
    const from = path.join(src, entry.name);
    const to = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyTree(from, to);
    } else if (entry.name !== 'manifest.json') {
      fs.copyFileSync(from, to);
    }
  }
}

function countFiles(dir) {
  let n = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    n += entry.isDirectory() ? countFiles(path.join(dir, entry.name)) : 1;
  }
  return n;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const production = readManifest(EXTENSION_DIR);


// A test build is only honest while it pre-grants nothing the shipped build has not already decided to
// grant. The shipped build grants the TLS wildcard and nothing else (owner decision 2026-12-05,
// `2bcbf79`: without it Chrome will not let the worker dial a relay at an address a person typed); the
// test build adds the two loopback hosts. Both halves of that statement are checked here, so a drift
// in the shipped grant - a named relay host, a plaintext wildcard, a port - stops the staging step
// rather than quietly travelling inside a "test" manifest.
const SHIPPED_GRANT = ['https://*/*'];
const shippedGrant = production.host_permissions ?? [];
if (!Array.isArray(shippedGrant) || shippedGrant.some((pattern) => !SHIPPED_GRANT.includes(pattern))) {
  process.stderr.write(`FAIL: the production manifest pre-grants ${JSON.stringify(shippedGrant)}; `
    + `the shipped build may pre-grant only ${JSON.stringify(SHIPPED_GRANT)}, so a test build cannot be told `
    + 'what it adds until that shape is restored.\n');
  process.exit(1);
}

const stagedManifest = {
  ...production,
  name: `${production.name} (test build)`,
  description: `${production.description} TEST BUILD: pre-grants the loopback host permissions the shipped `
    + 'manifest asks the user for at runtime. Not shippable.',
  host_permissions: TEST_HOST_PERMISSIONS,
};

if (args.check) {
  let staged;
  try {
    staged = readManifest(args.out);
  } catch (err) {
    process.stderr.write(`FAIL: no staged manifest at ${portable(args.out)}: ${err.message}\n`);
    process.exit(1);
  }
  const ok = staged.key === production.key
    && staged.background?.service_worker === production.background?.service_worker
    && staged.options_page === production.options_page
    && staged.action?.default_popup === production.action?.default_popup
    && JSON.stringify(staged.permissions) === JSON.stringify(production.permissions)
    && staged.content_security_policy?.extension_pages === production.content_security_policy?.extension_pages
    && JSON.stringify(staged.host_permissions) === JSON.stringify(TEST_HOST_PERMISSIONS);
  if (!ok) {
    process.stderr.write(`FAIL: the staged manifest at ${portable(args.out)} is not the production manifest plus `
      + 'the test pre-grant: re-run without --check to rebuild it.\n');
    process.exit(1);
  }
  process.stdout.write(`TEST_EXTENSION_STAGE_OK dir=${portable(args.out)} files=${countFiles(args.out)} `
    + `id=${EXPECTED_EXTENSION_ID} key_copied=true\n`);
  process.stdout.write(`TEST_ONLY_PREGRANT=${JSON.stringify(staged.host_permissions)} production_host_permissions=${JSON.stringify(production.host_permissions ?? [])}\n`);
  process.exit(0);
}

fs.rmSync(args.out, { recursive: true, force: true });
copyTree(EXTENSION_DIR, args.out);
fs.writeFileSync(path.join(args.out, 'manifest.json'), `${JSON.stringify(stagedManifest, null, 2)}\n`);

const verify = readManifest(args.out);
if (verify.key !== production.key) {
  process.stderr.write('FAIL: the staged manifest lost the manifest key, so chrome.runtime.id would differ\n');
  process.exit(1);
}
const copied = countFiles(args.out);
const source = countFiles(EXTENSION_DIR)
  - [...SKIP_DIRS].reduce((n, d) => n + (fs.existsSync(path.join(EXTENSION_DIR, d)) ? countFiles(path.join(EXTENSION_DIR, d)) : 0), 0);
if (copied !== source) {
  process.stderr.write(`FAIL: staged ${copied} files, production tree has ${source} outside the skipped dirs\n`);
  process.exit(1);
}

process.stdout.write(`TEST_EXTENSION_STAGE_OK dir=${portable(args.out)} files=${copied} id=${EXPECTED_EXTENSION_ID} key_copied=true\n`);
process.stdout.write(`TEST_ONLY_PREGRANT=${JSON.stringify(stagedManifest.host_permissions)} production_host_permissions=${JSON.stringify(production.host_permissions ?? [])}\n`);
process.stdout.write('skipped_from_stage=' + JSON.stringify([...SKIP_DIRS]) + ' (test harnesses are not loaded by Chrome)\n');
}

try {
  main();
} catch (err) {
  process.stderr.write(`FAIL: ${err.message}\n`);
  process.exit(1);
}
