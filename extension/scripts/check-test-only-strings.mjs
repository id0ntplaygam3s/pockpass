#!/usr/bin/env node
/**
 * Build-time check: ensure `ws://` does not appear in any production extension JS
 * outside of comments.
 *
 * `ws://` is a test-only protocol — production must use `wss://`.  If this script
 * finds `ws://` in a production file the build must fail.
 *
 * `localhost` is allowed (it is a host permission in the manifest and a valid
 * loopback relay address), so it is NOT scanned here.
 *
 * Run: node extension/scripts/check-test-only-strings.mjs
 * Exit 0 = clean, exit 1 = violation found.
 */

import { readdirSync, readFileSync } from 'node:fs';
import { join, extname } from 'node:path';

const EXT_DIR = join(import.meta.dirname, '..');

/** Recursively collect .js files under a directory, skipping node_modules and test dirs. */
function collectFiles(dir, files = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === 'test') continue;
      collectFiles(full, files);
    } else if (extname(entry.name) === '.js') {
      files.push(full);
    }
  }
  return files;
}

const prodFiles = collectFiles(EXT_DIR);
const violations = [];

for (const file of prodFiles) {
  const lines = readFileSync(file, 'utf-8').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Skip single-line comments (// ...)
    const codeOnly = line.replace(/\/\/.*$/, '');
    // Skip block-comment lines (/* ... */ and lines inside /* */)
    if (/^\s*\/\*/.test(line) || /^\s*\*/.test(line) || /^\s*\*/.test(line)) {
      continue;
    }
    // Match ws:// but not wss://
    const matches = codeOnly.match(/(?<!w)ws:\/\/[^\s"'`]/g);
    if (matches) {
      violations.push(`${file}:${i + 1}: ws:// found — production must use wss://`);
    }
  }
}

if (violations.length > 0) {
  console.error('FAIL: ws:// found in production files:');
  for (const v of violations) console.error(`  ${v}`);
  process.exit(1);
}

console.log(`PASS: no ws:// in ${prodFiles.length} production files`);
process.exit(0);
