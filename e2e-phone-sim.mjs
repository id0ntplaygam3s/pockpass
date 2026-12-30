#!/usr/bin/env node
/**
 * E2E phone simulator — acts as the Android app side.
 *
 * Reads a QR text (from file or command line), parses it to extract the
 * session ID and extension public key, connects to the relay as role=phone,
 * sends a credential encrypted with the extension's public key, and waits
 * for the ack.
 *
 * Run:
 *   node e2e-phone-sim.mjs --qr <text> --relay <url> --token <token>
 *   node e2e-phone-sim.mjs --qr-file /tmp/pockpass-qr.txt --relay <url> --token <token>
 */

import { normalizeConfig } from './extension/background/config.js';
import { decodePairingQrText } from './extension/protocol/qr.js';
import { buildInfo, expiryHexFromUnix } from './extension/protocol/info.js';
import { buildCredential } from './extension/protocol/credential.js';
import { buildCredentialFrame } from './extension/protocol/frames.js';
import {
  createSuite,
  createSenderContext,
  sealCredential,
} from './extension/protocol/hpke.js';
import { randomBytes, toHex } from './extension/protocol/bytes.js';
import { WebSocket } from 'ws';
import fs from 'fs';
import { parseArgs } from 'node:util';

const args = parseArgs({
  options: {
    qr:     { type: 'string' },
    'qr-file': { type: 'string' },
    relay:  { type: 'string', default: 'http://127.0.0.1:8080' },
    token:  { type: 'string' },
  },
  strict: false,
});

if (!args.values.qr && !args.values['qr-file']) {
  console.error('Usage: e2e-phone-sim.mjs --qr <text> --relay <url> --token <token>');
  process.exit(1);
}

const qrText = args.values['qr-file']
  ? fs.readFileSync(args.values['qr-file'], 'utf8').trim()
  : args.values.qr;

const relayUrl = args.values.relay;
const extToken = args.values.token;

console.log('=== Pockpass E2E Phone Simulator ===');
console.log('Relay:', relayUrl);

// 1. Parse QR text
console.log('\n1. Parsing QR text...');
let qr;
try {
  qr = decodePairingQrText(qrText);
  console.log('  session_id:', qr.sessionIdHex);
  console.log('  public_key:', qr.publicKeyHex);
  console.log('  origin:', qr.origin);
  console.log('  expiry_unix:', qr.expiryUnix);
} catch (e) {
  console.error('QR parse failed:', e.message);
  process.exit(1);
}

// 2. Build HPKE info
console.log('\n2. Building HPKE info...');
const infoBytes = await buildInfo({
  sessionIdHex: qr.sessionIdHex,
  origin: qr.origin,
  expiryHex: expiryHexFromUnix(qr.expiryUnix),
});
console.log('  info (hex):', toHex(infoBytes));

// 3. Build credential
console.log('\n3. Building credential...');
const credential = buildCredential({
  username: 'e2e-test-user',
  password: toHex(randomBytes(12)),
});
console.log('  credential bytes:', credential.byteLength);

// 4. Encrypt credential with HPKE
console.log('\n4. Encrypting credential (HPKE)...');
const suite = createSuite();
const ephemeralKeyPair = await generateEphemeralKeyPair(suite);
const senderContext = await createSenderContext({
  suite,
  recipientPublicKey: qr.publicKeyHex,
  infoBytes,
  ephemeralKeyPair,
});
const sealed = await sealCredential(senderContext.sender, credential);
console.log('  enc (hex):', senderContext.encapsulationHex);
console.log('  sealed (hex):', toHex(sealed).substring(0, 40) + '...');

// 5. Build 560-byte credential frame
console.log('\n5. Building credential frame...');
const frame = buildCredentialFrame({
  encBytes: senderContext.encapsulationHex,
  ciphertextWithTag: toHex(sealed),
});
console.log('  frame bytes:', frame.byteLength);

// 6. Connect to relay as phone
console.log('\n6. Connecting to relay as phone...');
const wsUrl = relayUrl.replace(/\/+$/, '') +
  '/connect?role=phone&session_id=' + qr.sessionIdHex;
console.log('  WS URL:', wsUrl);

const ws = new WebSocket(wsUrl);

ws.on('open', () => {
  console.log('  WebSocket connected');
});

ws.on('message', async (data) => {
  const bytes = new Uint8Array(data);
  console.log(`\n  Received ${bytes.length} bytes from relay`);

  // Check for ack frame (59 bytes: 12 nonce + 31 ciphertext+tag)
  if (bytes.length === 59) {
    console.log('  ACK frame received!');
    console.log('  ACK (hex):', toHex(bytes));
    console.log('\n*** E2E TEST PASSED: Credential sent and ack received ***');
    ws.close();
    process.exit(0);
  }

  // Check for error frame (text)
  if (data instanceof Buffer) {
    const text = data.toString('utf8');
    try {
      const json = JSON.parse(text);
      if (json.type === 'error') {
        console.error('  Relay error:', json.code, json.message);
        ws.close();
        process.exit(1);
      }
    } catch {}
  }
  console.log('  Non-credential frame, ignoring');
});

ws.on('error', (err) => {
  console.error('WebSocket error:', err.message);
  process.exit(1);
});

ws.on('close', (code, reason) => {
  console.log('WebSocket closed:', code, reason.toString());
  // If we sent the credential and got here without ack, it failed
  process.exit(1);
});

// 7. Send credential after a short delay (allow extension to connect)
setTimeout(() => {
  console.log('\n7. Sending credential frame...');
  console.log('  Session ID:', qr.sessionIdHex);
  ws.send(frame);
  console.log('  Sent ' + frame.byteLength + ' bytes');
}, 2000);

// 8. Timeout after 30s
setTimeout(() => {
  console.log('\n⏱  Timed out waiting for ack');
  ws.close();
  process.exit(1);
}, 30000);

// Keep process alive
await new Promise(() => {});

async function generateEphemeralKeyPair(suite) {
  const seed = randomBytes(32);
  try {
    const keyPair = await suite.kem.deriveKeyPair(seed);
    const publicKey = new Uint8Array(await suite.kem.serializePublicKey(keyPair.publicKey));
    return { suite, keyPair, publicKey, publicKeyHex: toHex(publicKey) };
  } finally {
    seed.fill(0);
  }
}
