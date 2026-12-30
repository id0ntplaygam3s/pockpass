#!/usr/bin/env node
/**
 * A pairing whose secret values the probe itself knows, for the Phase 2 plaintext sweep.
 *
 * The M1 demo (`demo/run-demo.mjs`) is the right end-to-end demonstration, but it generates its
 * own throwaway password and prints digests only - by design, and that design means the demo's
 * own run cannot be searched for a secret literal the sweep was never given. This probe closes
 * that gap: it runs the same frozen protocol (the same `extension/protocol` modules the gated
 * vectors run against, `DHKEM_X25519_HKDF_SHA256` / `HKDF_SHA256` / `AES_256_GCM`) against the
 * live relay, with the credential value chosen here, so the value is knowable and the sweep can
 * look for it in every encoding across the wire capture and the logs.
 *
 * Both ends are Node here: this is a protocol integration probe, not a device test, and it is
 * labelled that way wherever its output is quoted. The credential never crosses the relay in the
 * clear - the relay forwards the 560-byte sealed frame (32-byte encapsulation, 512-byte
 * ciphertext, 16-byte tag) and the opening happens at the receiving end.
 *
 * Required environment:
 *   PAIR_RELAY_URL     relay (or the tap in front of it), e.g. http://127.0.0.1:8092
 *   PAIR_EXT_ID        the extension id the relay was provisioned with (5.3, 6.2b)
 *   PAIR_EXT_TOKEN     the provisioned token (6.5); never printed
 *   PAIR_SECRETS_FILE  scratch path the known values are written to, mode 600
 * Optional: PAIR_ORIGIN (canonical page origin to bind, default http://127.0.0.1:8099),
 *           PAIR_TTL (seconds, default 60), PAIR_LABEL (default "pairing-probe").
 *
 * stdout carries lengths, match flags and 12-hex sha256 prefixes only.
 */

import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const RELAY_URL = (process.env.PAIR_RELAY_URL || '').replace(/\/$/, '');
const EXT_ID = process.env.PAIR_EXT_ID || '';
const EXT_TOKEN = process.env.PAIR_EXT_TOKEN || '';
const SECRETS_FILE = process.env.PAIR_SECRETS_FILE || '';
const ORIGIN = process.env.PAIR_ORIGIN || 'http://127.0.0.1:8099';
const TTL = Number(process.env.PAIR_TTL || 60);
const LABEL = process.env.PAIR_LABEL || 'pairing-probe';

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');
const pmod = (name) => import(path.join(repoRoot, 'extension', 'protocol', name));

const refuse = (message) => {
  console.error(`${LABEL} REFUSED: ${message}`);
  process.exit(1);
};

if (!RELAY_URL) refuse('PAIR_RELAY_URL is required');
if (!EXT_ID) refuse('PAIR_EXT_ID is required (the relay answers to a provisioned extension id)');
if (EXT_TOKEN.length < 32) refuse('PAIR_EXT_TOKEN must be the provisioned value, 32 characters or more');
if (!SECRETS_FILE || !SECRETS_FILE.startsWith('/')) refuse('PAIR_SECRETS_FILE must be an absolute scratch path');
if (SECRETS_FILE.includes('/docs/receipts/')) refuse('PAIR_SECRETS_FILE must not point inside the repository');
if (!Number.isInteger(TTL) || TTL < 1 || TTL > 120) refuse('PAIR_TTL must be within the 1..120 seconds 5.2 allows');

const fp = (value) => createHash('sha256').update(value).digest('hex').slice(0, 12);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The values the sweep will search for. Random per run, like the demo's, so a captured run can
// never be matched against a literal that is committed anywhere.
const USERNAME = ['pair-user-', randomBytes(6).toString('hex')].join('');
const PASSWORD = ['pair-pass-', randomBytes(18).toString('hex')].join('');

const log = (...parts) => console.log(`${LABEL}: ${parts.join(' ')}`);

class Socket {
  constructor(url, headers = null) {
    this.url = url;
    this.text = [];
    this.binary = [];
    this.closed = null;
    this.socket = headers ? new globalThis.WebSocket(url, { headers }) : new globalThis.WebSocket(url);
    this.opened = new Promise((resolve, reject) => {
      this.socket.addEventListener('open', resolve);
      this.socket.addEventListener('error', () => reject(new Error(`socket error for role ${this.roleOf()}`)));
    });
    this.socket.addEventListener('message', async (event) => {
      const raw = event.data;
      if (typeof raw === 'string') {
        this.text.push(raw);
        return;
      }
      this.binary.push(Buffer.from(raw instanceof Blob ? await raw.arrayBuffer() : raw));
    });
    this.socket.addEventListener('close', (event) => {
      this.closed = { code: event.code, reason: event.reason };
    });
  }

  roleOf() {
    return this.url.includes('role=') ? new URL(this.url).searchParams.get('role') : 'unknown';
  }

  sendText(text) {
    this.socket.send(text);
  }

  sendBinary(bytes) {
    this.socket.send(bytes);
  }

  async waitForText(predicate, timeoutMs, what) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const hit = this.text.find(predicate);
      if (hit) return hit;
      await sleep(50);
    }
    throw new Error(`no ${what} within ${timeoutMs}ms (${this.text.length} text frames seen)`);
  }

  async waitForBinary(count, timeoutMs, what) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this.binary.length >= count) return this.binary;
      await sleep(50);
    }
    throw new Error(`no ${what} within ${timeoutMs}ms (${this.binary.length} binary frames seen)`);
  }

  close(code = 1000) {
    try {
      this.socket.close(code);
    } catch {
      /* already closing */
    }
  }
}

const main = async () => {
  const extOrigin = `chrome-extension://${EXT_ID}`;
  const {
    createSuite,
    generateRecipientKeyPair,
    createRecipientContext,
    createSenderContext,
    deriveEphemeralKeyPair,
    sealCredential,
    openCredential,
    exportAckKey,
    exportValue,
    CIPHERSUITE_ID_HEX,
  } = await pmod('hpke.js');
  const { buildCredential, parseCredential } = await pmod('credential.js');
  const { buildInfo, EXPORTER_CONTEXT } = await pmod('info.js');
  const { buildAuthFrame, parseInboundTextFrame } = await pmod('wire.js');
  const { encodePairingQrText, decodePairingQrText } = await pmod('qr.js');
  const { sealAck, openAck } = await pmod('ack.js');

  const sessionId = randomBytes(16).toString('hex');
  const health = await (await fetch(`${RELAY_URL}/health`)).json();
  log('health', `status=${health.status}, active_sessions=${health.active_sessions}`);

  // POST /session, exactly the shape 5.2 names: origin header of the extension, token as a
  // header (6.5), body of session_id plus ttl and nothing else (relay/frames.go rejects extra
  // fields).
  const sessionResponse = await fetch(`${RELAY_URL}/session`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json',
      'x-ext-token': EXT_TOKEN,
      origin: extOrigin,
    },
    body: JSON.stringify({ session_id: sessionId, ttl: TTL }),
  });
  if (sessionResponse.status !== 201) {
    refuse(`POST /session answered ${sessionResponse.status}: ${(await sessionResponse.text()).slice(0, 120)}`);
  }
  const created = await sessionResponse.json();
  if (created.session_id !== sessionId) refuse('the relay echoed a different session id');
  log('session created', `ttl_seconds=${TTL}, expires_at=${created.expires_at}`);

  // The browser side generates the recipient key pair (4.4) and publishes the pairing payload.
  const keyPair = await generateRecipientKeyPair();
  const qrText = encodePairingQrText({
    sessionIdHex: sessionId,
    publicKeyHex: keyPair.publicKeyHex,
    origin: ORIGIN,
    expiryUnix: Math.floor(Date.parse(created.expires_at) / 1000),
  });
  log('qr payload', `chars=${qrText.length}, sha256=${fp(qrText)}`);

  // What the phone gets out of a scan is the decoded payload, not the string.
  const payload = decodePairingQrText(qrText);
  if (payload.sessionIdHex !== sessionId || payload.publicKeyHex !== keyPair.publicKeyHex) {
    refuse('the decoded pairing payload does not match what was encoded');
  }
  log('qr decoded', `session_id_chars=${payload.sessionIdHex.length}, origin=${payload.origin}, expiry=${payload.expiryUnix}`);

  const extSocket = new Socket(`${RELAY_URL}/connect?session_id=${sessionId}&role=extension`, {
    origin: extOrigin,
  });
  await extSocket.opened;
  extSocket.sendText(buildAuthFrame(EXT_TOKEN));
  const authResult = await extSocket.waitForText(
    (text) => text.includes('"auth_result"'),
    5000,
    'auth_result frame',
  );
  const auth = parseInboundTextFrame(authResult);
  if (auth.status !== 'ok') refuse(`auth_result status=${auth.status}`);
  log('extension authenticated', `frame_type=${auth.type}, status=${auth.status}`);

  const phoneSocket = new Socket(`${RELAY_URL}/connect?session_id=${sessionId}&role=phone`);
  await phoneSocket.opened;
  log('phone joined', 'no Origin header (5.3)');
  await extSocket.waitForText((text) => text.includes('"peer_joined"'), 5000, 'peer_joined frame for the phone');

  // Seal the credential the probe chose, with the frozen suite and the session's info.
  const credentialTable = buildCredential({ username: USERNAME, password: PASSWORD });
  const infoBytes = await buildInfo({
    sessionIdHex: payload.sessionIdHex,
    origin: payload.origin,
    expiryHex: payload.expiryUnix.toString(16).padStart(8, '0'),
  });
  const suite = createSuite();
  const ephemeral = await deriveEphemeralKeyPair(suite, randomBytes(32).toString('hex'));
  const senderCtx = await createSenderContext({
    suite,
    recipientPublicKey: Buffer.from(payload.publicKeyHex, 'hex'),
    infoBytes,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const sealed = await sealCredential(senderCtx.sender, credentialTable);
  const wireFrame = Buffer.concat([senderCtx.encapsulation, sealed]);
  log('credential sealed', `frame_bytes=${wireFrame.length}, plaintext_sha256=${fp(PASSWORD)}`);
  phoneSocket.sendBinary(wireFrame);

  const inbound = await extSocket.waitForBinary(1, 10000, 'credential frame at the receiving end');
  const recipientCtx = await createRecipientContext({
    suite: keyPair.suite,
    keyPair: keyPair.keyPair,
    encBytes: new Uint8Array(inbound[0].subarray(0, 32)),
    infoBytes,
  });
  const openedTable = await openCredential(recipientCtx, new Uint8Array(inbound[0].subarray(32)));
  const opened = parseCredential(openedTable);
  const matchUser = opened.username === USERNAME;
  const matchPass = opened.password === PASSWORD;
  log('credential opened at the receiving end', `usernameMatch=${matchUser}, passwordMatch=${matchPass}`);
  if (!matchUser || !matchPass) refuse('the opened credential does not match what was sealed');

  // The ack key is the 4.7 exporter of the same context, derived independently at both ends.
  const ackKeyAtReceiver = await exportAckKey(recipientCtx);
  const ackKeyAtPhone = await exportValue(senderCtx.sender, EXPORTER_CONTEXT, 32);
  const keysMatch = Buffer.from(ackKeyAtReceiver).equals(Buffer.from(ackKeyAtPhone));
  log('ack exporter key agrees at both ends', `match=${keysMatch}, sha256=${fp(Buffer.from(ackKeyAtPhone))}`);
  if (!keysMatch) refuse('the ack exporter key differs between the two ends');

  const sealedAck = await sealAck({ sessionIdHex: sessionId, ackKeyBytes: ackKeyAtReceiver });
  const ackFrame = sealedAck.frame;
  log('ack sealed', `frame_bytes=${ackFrame.length}, nonce_bytes=${sealedAck.nonce.length}`);
  extSocket.sendBinary(ackFrame);
  const phoneAckFrames = await phoneSocket.waitForBinary(1, 10000, 'ack frame at the phone');
  const openedAck = await openAck({
    frameBytes: new Uint8Array(phoneAckFrames[0]),
    ackKeyBytes: ackKeyAtPhone,
    sessionIdHex: sessionId,
  });
  log('ack opened', `status=${openedAck.status}, errorCode=${openedAck.errorCode}, sessionPrefix=${openedAck.sessionPrefixHex}`);
  if (openedAck.status !== 0) refuse(`ack reports status ${openedAck.status}`);

  // The values the sweep searches for. Written to a scratch file with mode 600, never to the
  // repository: the sweep prints digests of them and nothing else.
  const secrets = {
    generated_at: new Date().toISOString(),
    label: LABEL,
    suite: `ciphersuite_id 0x${CIPHERSUITE_ID_HEX} (DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 / AES_256_GCM)`,
    values: [
      { name: 'probe-password', kind: 'credential-secret', value: PASSWORD },
      { name: 'probe-username', kind: 'credential-table-canary', value: USERNAME },
      { name: 'probe-ack-exporter-key-hex', kind: 'derived-key-must-stay-derivable', value: Buffer.from(ackKeyAtPhone).toString('hex') },
      { name: 'provisioned-ext-token', kind: 'wire-expected-logs-forbidden', value: EXT_TOKEN },
      { name: 'session-id-hex', kind: 'bearer-identifier', value: sessionId },
      // 6.2 binds the session to this origin and 4.8 carries it inside the pairing payload, so the
      // sweep reads it out of the payload and checks the relay never prints it (5.7).
      { name: 'pairing-login-origin', kind: 'origin-binding-value', value: ORIGIN },
    ],
    corpus_additions: [{ name: 'pairing-qr-text', value: qrText }],
    digests: {
      probe_password_sha256: fp(PASSWORD),
      probe_username_sha256: fp(USERNAME),
      qr_text_sha256: fp(qrText),
      session_id_sha256: fp(sessionId),
    },
  };
  fs.mkdirSync(path.dirname(SECRETS_FILE), { recursive: true });
  fs.writeFileSync(SECRETS_FILE, `${JSON.stringify(secrets, null, 2)}\n`, { mode: 0o600 });
  log('secrets file written', `path_chars=${SECRETS_FILE.length}, mode=600, values=${secrets.values.length}`);

  extSocket.close(1000);
  phoneSocket.close(1000);
  await sleep(400);
  log('summary', `closed_ext=${JSON.stringify(extSocket.closed)} closed_phone=${JSON.stringify(phoneSocket.closed)}`);
  log('PAIRING_PROBE_PASS', `session_sha256=${fp(sessionId)}, credential_roundtrip=true, ack_opened=true`);
};

main().catch((err) => {
  refuse(err && err.message ? err.message : String(err));
});
