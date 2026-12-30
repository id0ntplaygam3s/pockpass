/**
 * E2E test: extension-side simulator that connects to the relay,
 * creates a session, generates a QR code, receives a credential,
 * decrypts it, and sends an ack.
 *
 * Run: node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON e2e-extension-sim.mjs
 */

import { normalizeConfig } from './extension/background/config.js';
import { encodePairingQrText } from './extension/protocol/qr.js';
import { generateRecipientKeyPair } from './extension/protocol/hpke.js';
import { newSessionId } from './extension/protocol/bytes.js';
import { buildInfoRaw, buildInfo, expiryHexFromUnix } from './extension/protocol/info.js';
import { parseCredentialFrame } from './extension/protocol/frames.js';
import { createRecipientContext, openCredential, exportAckKey } from './extension/protocol/hpke.js';
import { sealAck, ACK_STATUS_SUCCESS } from './extension/protocol/ack.js';
import { WebSocket } from 'ws';
import fs from 'fs';

const EXT_ORIGIN = 'chrome-extension://fdimhliihoogdmfajjnakhookoecgldh';
const EXT_TOKEN = 'test-token-0123456789abcdef0123456789abcdef';

const config = normalizeConfig({
  relayUrl: 'http://127.0.0.1:8080',
  sessionTtlSeconds: 60,
  allowInsecureLoopback: true,
  extToken: EXT_TOKEN,
});

console.log('=== Pockpass E2E Test: Extension ↔ Android via Relay ===');
console.log('Relay:', config.relayUrl.replace(/\/+$/, ''));

// Create session
const sessionId = newSessionId(); // already hex (32 chars)
const origin = 'https://example.com';
const ttl = config.sessionTtlSeconds;

console.log('\n1. Creating relay session...');
const session = await fetch(config.relayUrl.replace(/\/+$/, '') + '/session', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/json',
    'Origin': EXT_ORIGIN,
    'X-Ext-Token': EXT_TOKEN,
  },
  body: JSON.stringify({
    session_id: sessionId,
    ttl: ttl,
  }),
});

if (!session.ok) {
  const err = await session.text();
  console.error('Session creation failed:', err);
  process.exit(1);
}

const sessionData = await session.json();
console.log('Session created:', JSON.stringify(sessionData, null, 2));

// Generate key pair
console.log('\n2. Generating HPKE key pair...');
const keyPair = await generateRecipientKeyPair();
console.log('Public key:', keyPair.publicKeyHex);

// Build QR payload (extension renders this as QR for phone to scan)
console.log('\n3. Building QR payload...');
const expiryUnix = Math.floor(Date.now() / 1000) + ttl;
const expiryHex = expiryHexFromUnix(expiryUnix);
const infoRaw = await buildInfoRaw({
  sessionIdHex: sessionData.session_id,
  origin: origin,
  expiryHex: expiryHex,
});
const qrText = encodePairingQrText({
  sessionIdHex: sessionData.session_id,
  publicKeyHex: keyPair.publicKeyHex,
  origin: origin,
  expiryUnix: expiryUnix,
});
console.log('QR text (base64url):', qrText);

// Save QR text to file for Android app to read
fs.writeFileSync('/tmp/pockpass-qr.txt', qrText);
console.log('QR text saved to /tmp/pockpass-qr.txt');

// Build info for HPKE (32 bytes)
const infoBytes = await buildInfo({
  sessionIdHex: sessionData.session_id,
  origin: origin,
  expiryHex: expiryHex,
});
console.log('HPKE info (32 bytes):', Buffer.from(infoBytes).toString('hex'));

// Connect to relay WebSocket as extension
console.log('\n4. Connecting to relay WebSocket...');
const wsUrl = config.wsBaseUrl.replace(/\/+$/, '') + '/connect?role=extension&session_id=' + sessionData.session_id;
console.log('WS URL:', wsUrl);

const ws = new WebSocket(wsUrl, {
  headers: { 'Origin': EXT_ORIGIN },
});

ws.on('open', () => {
  console.log('WebSocket connected');
  // Send auth frame
  ws.send(JSON.stringify({ type: 'auth', token: EXT_TOKEN }));
  console.log('Auth sent');
});

ws.on('message', async (data) => {
  const bytes = new Uint8Array(data);
  console.log(`\nReceived ${bytes.length} bytes from relay`);

  // Check if it's a credential frame (560 bytes)
  if (bytes.length === 560) {
    try {
      const frame = parseCredentialFrame(bytes);
      console.log('Credential frame parsed');
      console.log('enc (hex):', Buffer.from(frame.enc).toString('hex'));

      // Create recipient context and decrypt
      const recipientContext = await createRecipientContext({
        suite: keyPair.suite,
        keyPair: keyPair.keyPair,
        encBytes: frame.enc,
        infoBytes: infoBytes,
      });
      const plaintext = await openCredential(recipientContext, frame.ciphertextWithTag);
      console.log('\n=== DECRYPTED CREDENTIAL ===');
      console.log('Raw bytes:', plaintext.length);
      // Parse the credential structure
      const usernameLen = plaintext[1];
      const username = new TextDecoder().decode(plaintext.slice(2, 2 + usernameLen));
      const passwordLenOffset = 132;
      const passwordLen = plaintext[passwordLenOffset];
      const password = new TextDecoder().decode(plaintext.slice(133, 133 + passwordLen));
      console.log('Username:', username);
      console.log('Password:', password);
      console.log('============================');
      console.log('\n*** E2E TEST PASSED: Extension decrypted Android-produced ciphertext ***');

      // Send ack
      console.log('\n5. Sending ack...');
      const ackKeyBytes = await exportAckKey(recipientContext);
      console.log('Ack key (32 bytes):', Buffer.from(ackKeyBytes).toString('hex'));
      const ackResult = await sealAck({
        sessionIdHex: sessionData.session_id,
        status: ACK_STATUS_SUCCESS,
        ackKeyBytes: ackKeyBytes,
      });
      console.log('Ack frame:', ackResult.frame.length, 'bytes');
      ws.send(ackResult.frame);
      console.log('Ack sent');

    } catch (e) {
      console.error('Failed to parse credential frame:', e.message);
      console.log('Hex dump:', Buffer.from(bytes).toString('hex').slice(0, 120) + '...');
      ws.close();
      process.exit(1);
    }
  } else {
    console.log('Non-credential frame:', bytes.length, 'bytes');
    console.log('Hex:', Buffer.from(bytes).toString('hex').slice(0, 100));
  }
});

ws.on('error', (err) => {
  console.error('WebSocket error:', err.message);
});

ws.on('close', (code, reason) => {
  console.log('WebSocket closed:', code, reason.toString());
  process.exit(code === 1000 ? 0 : 1);
});

// Save session info for the Android app
const sessionInfo = {
  sessionId: sessionData.session_id,
  origin: origin,
  publicKey: keyPair.publicKeyHex,
  ttl: ttl,
  qrText: qrText,
};
fs.writeFileSync('/tmp/pockpass-session.json', JSON.stringify(sessionInfo, null, 2));

console.log('\nSession info saved to /tmp/pockpass-session.json');
console.log('Ready for Android app to scan and send credential...');

// Keep the process alive
await new Promise(() => {});
