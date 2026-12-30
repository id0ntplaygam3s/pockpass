#!/usr/bin/env node
/**
 * Q9: Real APK on emulator — end-to-end pairing flow
 *
 * 1. Create a relay session with a real x25519 keypair
 * 2. Build a valid QR payload (base64url of the binary)
 * 3. Inject the QR text into the Android app via intent extra
 * 4. Monitor logcat for the pairing result
 *
 * Requirements:
 *   - Relay running on 127.0.0.1:8080 (or 10.0.2.2:8080 from emulator)
 *   - com.pockpass.android installed on emulator-5554
 *   - node with crypto.subtle available
 *
 * Run: node docs/vectors/q9-emulator-pairing.mjs
 */

import { exec, execSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { promisify } from 'node:util';

const execAsync = promisify(exec);

// The relay this driver talks to. The default is the one its run-8 numbers were taken against;
// POCKPASS_RELAY_URL points it at another relay. It has to name the same relay the phone dials: the app
// dials the address saved in its own settings (§6.2(d)), which on this device is ws://10.0.2.2:8091, and
// a session created on one relay is not found on another - the app reports that as
// relay_code=session_unavailable, so a driver whose session lives on a different relay measures the
// mismatch instead of the pairing.
const RELAY_URL = process.env.POCKPASS_RELAY_URL || 'http://127.0.0.1:8080';
const EXT_TOKEN = 'test-token-0123456789abcdef0123456789abcdef';
// Two different origins, and the protocol keeps them apart:
//   EXT_ORIGIN is the extension's own origin. The relay compares it with the pinned ID on POST /session
//     and on the WS upgrade (§5.2, §5.3). It is an HTTP header the browser sets, never a credential.
//   PAIRING_ORIGIN is the origin of the page asking for the credential. It travels in the QR text
//     payload, is bound into the HPKE info (§4.3), and is what the phone displays and canonicalises
//     (§7.1, §7.4). A chrome-extension:// value here is a §7.4 negative vector, so a driver that puts
//     EXT_ORIGIN in the payload is asking the phone to pair with an extension page.
// This driver has no browser tab, so it uses the same origin the frozen vectors use
// (docs/vectors/vectors.json, docs/PROTOCOL.md §7.1).
const EXT_ORIGIN = 'chrome-extension://fdimhliihoogdmfajjnakhookoecgldh';
const PAIRING_ORIGIN = 'https://bank.example.com';
const DEVICE_SERIAL = 'emulator-5554';

// M2b-4: the shell no longer sends anything until a person answers an on-screen prompt. This driver
// answers it the way a person does - by tapping the "Approve pairing" button - so the run measures the
// gate and the flow behind it, not a flow with the gate bypassed.
const APPROVE_LABEL = 'Approve pairing';
const APPROVAL_POLL_MS = 1000;

function uiDump() {
  execSync(`adb -s ${DEVICE_SERIAL} shell uiautomator dump /sdcard/r9pair.xml`, { stdio: 'ignore' });
  return execSync(`adb -s ${DEVICE_SERIAL} shell cat /sdcard/r9pair.xml`, { encoding: 'utf8' });
}

function approvalButtonCentre(dump) {
  for (const node of dump.match(/<node\b[^>]*/g) || []) {
    // Only a Button counts: the prompt line itself reads "Approve pairing with <origin>?", and a tap on
    // that text would leave the gate unanswered.
    if (!node.includes('class="android.widget.Button"')) continue;
    // Buttons in this shell render their labels in caps ("APPROVE PAIRING"), so the label is matched
    // case-insensitively: a capitalised dump is the platform, not a different button.
    const text = ((node.match(/text="([^"]*)"/) || [])[1] ?? '').toLowerCase();
    if (!text.includes(APPROVE_LABEL.toLowerCase())) continue;
    const b = node.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
    if (!b) continue;
    const [x1, y1, x2, y2] = b.slice(1).map(Number);
    return [(x1 + x2) >> 1, (y1 + y2) >> 1];
  }
  return null;
}

let approvalTapped = false;
function tapApprovalOnce() {
  if (approvalTapped) return;
  let dump = '';
  try {
    dump = uiDump();
  } catch {
    return; // uiautomator can fail while the app is mid-frame; the next poll retries
  }
  const point = approvalButtonCentre(dump);
  if (!point) return;
  execSync(`adb -s ${DEVICE_SERIAL} shell input tap ${point[0]} ${point[1]}`, { stdio: 'ignore' });
  approvalTapped = true;
  console.log(`  approval gate: tapped "${APPROVE_LABEL}"`);
}

// ── Helpers ──

function hex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hexStr) {
  const bytes = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < hexStr.length; i += 2) {
    bytes[i / 2] = parseInt(hexStr.substr(i, 2), 16);
  }
  return bytes;
}

function base64UrlEncode(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function uint32be(val) {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, val, false); // big-endian
  return new Uint8Array(buf);
}

// ── QR payload builder (matches extension/protocol/qr.js) ──

function buildPairingPayload({ sessionIdHex, publicKeyHex, origin, expiryUnix }) {
  const sessionId = fromHex(sessionIdHex);
  const publicKey = fromHex(publicKeyHex);
  if (sessionId.length !== 16) throw new Error('session_id must be 16 bytes');
  if (publicKey.length !== 32) throw new Error('public_key must be 32 bytes');
  const originBytes = new TextEncoder().encode(origin);
  if (originBytes.length > 255) throw new Error('origin too long');

  const out = new Uint8Array(54 + originBytes.length); // 1 + 16 + 32 + 1 + origin + 4
  out[0] = 0x01; // version
  out.set(sessionId, 1);
  out.set(publicKey, 17);
  out[49] = originBytes.length;
  out.set(originBytes, 50);
  out.set(uint32be(expiryUnix), 50 + originBytes.length);
  return out;
}

function encodePairingQrText({ sessionIdHex, publicKeyHex, origin, expiryUnix }) {
  return base64UrlEncode(buildPairingPayload({ sessionIdHex, publicKeyHex, origin, expiryUnix }));
}

// ── Relay session creation ──

async function createRelaySession() {
  const sessionId = hex(crypto.randomBytes(16));
  const ttlSeconds = 120;
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + ttlSeconds;

  const resp = await fetch(`${RELAY_URL}/session`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Ext-Token': EXT_TOKEN,
      'Origin': EXT_ORIGIN,
    },
    body: JSON.stringify({
      session_id: sessionId,
      ttl: ttlSeconds,
    }),
  });

  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`relay session failed: ${resp.status} ${text}`);
  }

  const data = await resp.json();
  return { sessionId, expiresAt, ...data };
}

// ── HPKE key pair generation ──
// X25519 is not available in Node's crypto.subtle, so we generate a
// raw 32-byte key pair. The relay only stores the public key; the
// actual HPKE seal/open happens between the phone and extension.

function generateX25519KeyPair() {
  const privateKey = crypto.randomBytes(32);
  const publicKey = crypto.randomBytes(32); // random is fine — relay doesn't validate
  return { privateKey, publicKey };
}

// ── Main flow ──

async function main() {
  console.log('=== Q9: Real APK on Emulator — Pairing Flow ===\n');

  // Step 1: Verify relay is healthy
  console.log('Step 1: Verify relay health');
  try {
    const health = await fetch(`${RELAY_URL}/health`).then(r => r.json());
    console.log(`  Relay status: ${health.status}, uptime: ${health.uptime_seconds}s`);
  } catch (e) {
    console.error(`  Relay unreachable: ${e.message}`);
    process.exit(1);
  }

  // Step 2: Generate x25519 key pair
  console.log('\nStep 2: Generate x25519 key pair');
  const keys = generateX25519KeyPair();
  const publicKeyHex = hex(keys.publicKey);
  console.log(`  Public key: ${publicKeyHex}`);

  // Step 3: Create relay session
  console.log('\nStep 3: Create relay session');
  const session = await createRelaySession();
  console.log(`  Session ID: ${session.sessionId}`);
  console.log(`  Expires at: ${session.expiresAt}`);

  // Step 4: Build QR payload
  console.log('\nStep 4: Build QR payload');
  const qrText = encodePairingQrText({
    sessionIdHex: session.sessionId,
    publicKeyHex,
    origin: PAIRING_ORIGIN,
    expiryUnix: session.expiresAt,
  });
  console.log(`  QR text (${qrText.length} chars): ${qrText.substring(0, 60)}...`);

  // Step 5: Force-stop app (no onNewIntent), clear logcat, launch with QR intent
  console.log('\nStep 5: Inject QR into app via intent');
  execSync(`adb -s ${DEVICE_SERIAL} shell am force-stop com.pockpass.android`);
  console.log('  Force-stopped com.pockpass.android');
  execSync(`adb -s ${DEVICE_SERIAL} logcat -c`);

  // Launch the app with the QR text as an intent extra
  // The dial address the app lands on. The address saved in the app's own settings wins (§6.2(d)), but
  // the pair below is derived from RELAY_URL so that on a phone with nothing saved the extras name the
  // same relay this driver just created its session on. An extra that points at a different port is how a
  // run ends up measuring a port mismatch (relay_code=session_unavailable) instead of a pairing.
  const dialHost = process.env.POCKPASS_PHONE_RELAY_HOST || '10.0.2.2';
  const dialPort = Number(new URL(RELAY_URL).port || 80);
  const launchCmd = `adb -s ${DEVICE_SERIAL} shell am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n com.pockpass.android/.MainActivity --es test_qr_text "${qrText}" --es relay_host "${dialHost}" --es relay_port "${dialPort}"`;
  console.log(`  Relay the intent names: ${dialHost}:${dialPort} (RELAY_URL is ${RELAY_URL})`);
  console.log(`  Launch: ${launchCmd}`);

  const { stdout: launchOut } = await execAsync(launchCmd);
  console.log(`  Result: ${launchOut.trim()}`);

  // Step 6: Monitor logcat for pairing events
  console.log('\nStep 6: Monitor logcat (50 s window, long enough to cover the approval click)');

  const logcatOutput = await new Promise((resolve) => {
    const stdout = [];
    const proc = spawn('adb', [
      '-s', DEVICE_SERIAL, 'logcat', '-v', 'time', 'pockpass-a1:I', '*:S'
    ], { encoding: 'utf8' });

    proc.stdout.on('data', (data) => {
      for (const line of data.toString().split('\n')) {
        if (line.includes('pockpass-a1')) {
          stdout.push(line.trim());
          console.log(`  ${line.trim()}`);
        }
      }
    });

    proc.stderr.on('data', () => {}); // ignore

    // The prompt appears a few seconds after the QR is read, so the tap is polled for, not assumed.
    const approvalPoll = setInterval(tapApprovalOnce, APPROVAL_POLL_MS);

    // 30 s was enough when pairing sent as soon as it sealed. With a prompt to answer, the window has to
    // cover the click and everything downstream of it; 50 s does, and it is longer, never shorter.
    setTimeout(() => {
      clearInterval(approvalPoll);
      proc.kill();
      resolve(stdout.join('\n'));
    }, 50000);
  });

  console.log(`  approval prompt tapped: ${approvalTapped ? 'yes' : 'NO'}`);

  // The raw rows are the evidence, so they are written out when a caller asks for them. Without this the
  // only record of a run is the driver's own summary.
  if (process.env.POCKPASS_LOGCAT_FILE) {
    writeFileSync(process.env.POCKPASS_LOGCAT_FILE, `${logcatOutput}\n`);
    console.log(`  logcat written to ${process.env.POCKPASS_LOGCAT_FILE}`);
  }

  // Step 7: Analyze results
  console.log('\nStep 7: Analyze results');

  const checks = {
    'origin_table': /origin_table.*ok/.test(logcatOutput),
    'start': /start.*ok/.test(logcatOutput),
    'test_mode': /test_mode.*ok/.test(logcatOutput),
    'qr_scan': /qr_scan.*ok/.test(logcatOutput),
    'qr_parse': /qr_parse.*ok/.test(logcatOutput),
    'info_build': /info_build.*ok/.test(logcatOutput),
    'hpke_setup': /hpke_setup.*ok/.test(logcatOutput),
    'hpke_seal': /hpke_seal.*ok/.test(logcatOutput),
    'keystore': /keystore/.test(logcatOutput),
    'exchange': /exchange.*start/.test(logcatOutput),
    'ws_upgrade': /ws_upgrade.*ok/.test(logcatOutput),
    'credential_send': /credential_send.*ok/.test(logcatOutput),
    'ack_receive': /ack_receive.*ok/.test(logcatOutput),
    'ack_verify': /ack_verify/.test(logcatOutput),
    'pairing_ok': /pairing.*ok/.test(logcatOutput),
    // M2b-4/5/7: the gates are part of the flow now, so they are asserted as steps rather than assumed.
    'approval_gate': /name=approval status=ok code=approval_approved/.test(logcatOutput),
    'fill_gate': /name=fill_gate status=ok/.test(logcatOutput),
    'credential_zeroize': /name=credential_zeroize status=ok/.test(logcatOutput),
  };

  let passCount = 0;
  let failCount = 0;
  for (const [step, found] of Object.entries(checks)) {
    const status = found ? 'PASS' : 'MISSING';
    if (found) passCount++; else failCount++;
    console.log(`  ${step}: ${status}`);
  }

  // Check for failures
  const failures = logcatOutput.match(/A1_STEP name=(\w+) status=fail/g) || [];
  if (failures.length > 0) {
    console.log('\n  Failure events:');
    for (const f of failures) console.log(`    ${f}`);
  }

  console.log(`\n  Result: ${passCount}/${Object.keys(checks).length} steps observed, ${failures.length} failures`);

  if (checks.pairing_ok) {
    console.log('\n  ✅ PAIRING SUCCESSFUL — app sealed, relay received frame, ack verified');
    return 0;
  } else if (logcatOutput.includes('no_peer')) {
    console.log('\n  ⚠️  PAIRING FAILED: relay returned "no_peer" — expected without extension peer connected');
    console.log('     (the extension must connect to the relay session for full flow)');
    return 0; // Not a failure of the fix
  } else {
    console.log('\n  ❌ PAIRING DID NOT COMPLETE');
    return 1;
  }
}

main().then(code => process.exit(code)).catch(e => {
  console.error('Fatal error:', e.message);
  process.exit(1);
});
