#!/usr/bin/env node
/**
 * Generate the extension ID from the manifest key and write it to
 * extension/EXTENSION_ID.  Called from CI to keep the committed file
 * in sync; called locally during development.
 *
 * Usage: node extension/scripts/gen-ext-id.mjs [--check]
 *
 * --check  exit 1 (with a diff on stderr) if the generated ID differs
 *          from the committed EXTENSION_ID file.
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = resolve(here, '..');
const MANIFEST_PATH = join(EXTENSION_DIR, 'manifest.json');
const EXT_ID_PATH = join(EXTENSION_DIR, 'EXTENSION_ID');

const CRX_ID_ALPHABET = 'abcdefghijklmnop';
const CRX_ID_SOURCE_BYTES = 16;

function extensionIdFromKeyBase64(keyBase64) {
  if (typeof keyBase64 !== 'string' || keyBase64.length === 0) {
    throw new Error('manifest key is empty');
  }
  const clean = keyBase64.replace(/\s+/g, '');
  const binary = Buffer.from(clean, 'base64');
  if (binary.length < 100) {
    throw new Error(`manifest key DER is ${binary.length} bytes, too short for an RSA-2048 SPKI`);
  }
  const digest = new Uint8Array(Buffer.from(createHash('sha256').update(binary).digest()));
  let id = '';
  for (let i = 0; i < CRX_ID_SOURCE_BYTES; i++) {
    id += CRX_ID_ALPHABET[digest[i] >> 4];
    id += CRX_ID_ALPHABET[digest[i] & 0x0f];
  }
  return id;
}

const main = async () => {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const id = extensionIdFromKeyBase64(manifest.key);
  const check = process.argv.includes('--check');

  if (check) {
    let existing;
    try {
      existing = readFileSync(EXT_ID_PATH, 'utf8').trim();
    } catch {
      process.stderr.write(`EXTENSION_ID file missing at ${EXT_ID_PATH}\n`);
      process.exitCode = 1;
      return;
    }
    if (existing !== id) {
      process.stderr.write(`EXTENSION_ID mismatch: committed="${existing}", derived="${id}"\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write(`EXTENSION_ID OK: ${id}\n`);
  } else {
    writeFileSync(EXT_ID_PATH, id + '\n', 'utf8');
    process.stdout.write(`Wrote EXTENSION_ID: ${id}\n`);
  }
};

await main();
