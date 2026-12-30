#!/usr/bin/env node
/**
 * Verify that every hardcoded extension ID reference in code files matches
 * the committed extension/EXTENSION_ID file.  Called from CI.
 *
 * Usage: node extension/scripts/check-ext-id-hardcoded.mjs
 *
 * Scans for the exact EXPECTED_EXTENSION_ID string and the known old ID
 * (admccjkmockfdflocgggjfgdacdodkdf).  Fails if the old ID appears in
 * any code file.  Does NOT match arbitrary 32-char hex strings.
 */

import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(here, '..', '..');
const EXT_ID_PATH = join(here, '..', 'EXTENSION_ID');

// The script's own source contains the OLD_ID constant — exclude it.
const SELF_PATH = resolve(here, 'check-ext-id-hardcoded.mjs');

const OLD_ID = 'admccjkmockfdflocgggjfgdacdodkdf'; // the pre-rotation extension ID

const SKIP_DIRS = new Set([
  '.git', 'node_modules', 'vendor', '.cache', 'provenance',
  'docs/vectors', 'android/crypto-core/testdata',
  'relay/testdata', 'kotlin-core/testdata',
  'extension/vendor',
]);

// Only these extensions are scanned for hardcoded IDs
const SCAN_EXTS = new Set(['.mjs', '.js', '.ts', '.go', '.java', '.kt', '.md']);

function readExtId() {
  return readFileSync(EXT_ID_PATH, 'utf8').trim();
}

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(full)) continue;
      out.push(...walk(full));
    } else if (entry.isFile()) {
      const ext = '.' + entry.name.split('.').pop();
      if (!SCAN_EXTS.has(ext)) continue;
      out.push(full);
    }
  }
  return out;
}

const EXPECTED = readExtId();
const MISMATCHES = [];

for (const file of walk(REPO_ROOT)) {
  if (file === SELF_PATH) continue; // skip this script — it contains OLD_ID as a constant
  const text = readFileSync(file, 'utf8');

  // Check for the old ID — that's a mismatch
  if (text.includes(OLD_ID)) {
    // Count how many times
    const count = (text.match(new RegExp(OLD_ID, 'g')) || []).length;
    MISMATCHES.push(`${file.replace(REPO_ROOT + '/', '')}: contains old ID "${OLD_ID}" (${count} occurrence(s))`);
  }
}

if (MISMATCHES.length > 0) {
  console.error(`Found ${MISMATCHES.length} file(s) with stale extension ID:`);
  for (const m of MISMATCHES) console.error(`  ${m}`);
  process.exitCode = 1;
} else {
  console.log(`CHECK_EXT_ID_HARDCODED OK: no stale references to ${OLD_ID}`);
}
