#!/usr/bin/env node
/**
 * M2b-2: the phone dials the relay address it has SAVED, and a session that lives on a different
 * relay produces the §9 sentence "session not found on this relay".
 *
 * §6.2(d) says the phone connects only to "the relay address configured in the phone app's settings".
 * §9 says the phone reports "session not found on this relay" when the relay refuses a session, and
 * §9 keeps that sentence deliberately ambiguous between "there is no such session here" and "that
 * session expired". This driver measures both halves on a real emulator:
 *
 *   setup     two relay containers; the session is created on relay A only; one valid QR for it.
 *   run 1     the phone has saved relay A -> the WS upgrade succeeds (the settings path dials).
 *   run 2     the phone has saved relay B -> HTTP 403 session_unavailable, the sentence in logcat
 *             and on the screen, and no fall-through to any developer default address.
 *   run 3     a session id no relay has ever seen -> the same sentence.
 *   run 4     an address the dial path would refuse (cleartext on a real host) cannot be saved: the
 *             settings file still holds the previous address.
 *
 * The saved address is typed into the app's own settings field through the UI (adb input), so the
 * evidence is the user path rather than an intent back door. `test_qr_text` is the pre-existing
 * injected-QR path M2a already used; NEITHER launch passes a relay host, port or url, which is the
 * point of the measurement.
 *
 * Requirements: relay containers on 127.0.0.1:8080 and 127.0.0.1:8091, com.pockpass.android installed,
 * emulator-5554 running, and POCKPASS_EXT_TOKEN exported with the token those containers were
 * started with (§5.7: the value never enters this file or a log).
 * Run: node docs/vectors/q9-emulator-relay-settings.mjs
 * Save-only mode (run 9, for M2b-10): POCKPASS_SAVE_URL=<address> types that one address into
 * the settings field and exits, so a wss address can become the phone's stored relay.
 */

import { execSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { EXPECTED_EXTENSION_ID } from '../../extension/protocol/ext-id.js';

const ADB = `${process.env.HOME}/Android/Sdk/platform-tools/adb`;
const DEVICE = 'emulator-5554';
const RELAY_A = { url: 'http://127.0.0.1:8080', phone: 'ws://10.0.2.2:8080' };
const RELAY_B = { url: 'http://127.0.0.1:8091', phone: 'ws://10.0.2.2:8091' };
const EXT_ORIGIN = `chrome-extension://${EXPECTED_EXTENSION_ID}`;
// The token is read from the environment, never written into this file: §5.7 keeps the value out of
// logs, and a tracked driver is a log that outlives the run.
const EXT_TOKEN = process.env.POCKPASS_EXT_TOKEN || '';
// The origin inside the QR payload is the page asking for the credential (§7.1), not EXT_ORIGIN.
const PAIRING_ORIGIN = 'https://bank.example.com';
const LOG_PREFIX = path.join(os.tmpdir(), 'pockpass-r9-rs');

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const b64url = (bytes) =>
  Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function sh(cmd, opts = {}) {
  const out = execSync(cmd, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts });
  return out === null ? '' : out.toString();
}

function adb(args, opts = {}) {
  return sh(`${ADB} -s ${DEVICE} ${args}`, opts);
}

/** §4.1 pairing payload, byte-for-byte as extension/protocol/qr.js writes it. */
function qrTextFor({ sessionIdHex, publicKeyHex, origin, expiryUnix }) {
  const session = fromHex(sessionIdHex);
  const key = fromHex(publicKeyHex);
  const originBytes = new TextEncoder().encode(origin);
  const out = new Uint8Array(1 + 16 + 32 + 1 + originBytes.length + 4);
  out[0] = 0x01;
  out.set(session, 1);
  out.set(key, 17);
  out[49] = originBytes.length;
  out.set(originBytes, 50);
  new DataView(out.buffer).setUint32(50 + originBytes.length, expiryUnix, false);
  return b64url(out);
}

async function createSession(relay, sessionIdHex, ttlSeconds) {
  const resp = await fetch(`${relay.url}/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'X-Ext-Token': EXT_TOKEN, Origin: EXT_ORIGIN },
    body: JSON.stringify({ session_id: sessionIdHex, ttl: ttlSeconds }),
  });
  const body = await resp.text();
  if (!resp.ok) throw new Error(`POST ${relay.url}/session -> ${resp.status} ${body}`);
  return JSON.parse(body);
}

const sleep = (ms) => execSync(`sleep ${ms / 1000}`, { stdio: 'ignore' });

/**
 * Type a relay address into the app's settings field and tap Save, like a user would.
 * The field is pre-filled with what is already stored, so it is emptied first: the cursor goes to
 * the end (KEYCODE_MOVE_END) and 40 DELs clear anything shorter than 40 characters. The saved value
 * is then read back off the screen and compared, so a mistyped gesture cannot masquerade as a test.
 */
function saveRelayOnPhone(url) {
  adb('shell am force-stop com.pockpass.android');
  adb('shell am start -W -n com.pockpass.android/.MainActivity', { stdio: 'ignore' });
  sleep(4000);
  let dump = uiDump();
  const field = centreOf(dump, 'android.widget.EditText');
  const button = centreOf(dump, 'android.widget.Button');
  adb(`shell input tap ${field[0]} ${field[1]}`);
  sleep(800);
  adb('shell input keyevent 123'); // KEYCODE_MOVE_END
  for (let i = 0; i < 40; i += 1) adb('shell input keyevent 67'); // KEYCODE_DEL
  sleep(500);
  if (url) adb(`shell input text ${url}`);
  sleep(800);
  adb('shell input keyevent 4'); // dismiss the IME so the Save button is reachable
  sleep(800);
  adb(`shell input tap ${button[0]} ${button[1]}`);
  sleep(2000);
  dump = uiDump();
  const typed = (dump.match(/text="([^"]*)"[^>]*class="android\.widget\.EditText"/) || [])[1] ?? '';
  if (typed !== url) {
    throw new Error(`settings field reads back ${JSON.stringify(typed)}, expected ${JSON.stringify(url)}`);
  }
  return dump;
}

function uiDump() {
  adb('shell uiautomator dump /sdcard/r9rs.xml', { stdio: 'ignore' });
  return adb('shell cat /sdcard/r9rs.xml');
}

function centreOf(dump, cls) {
  for (const node of dump.match(/<node\b[^>]*/g) || []) {
    if (!node.includes(`class="${cls}"`)) continue;
    const b = node.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
    if (!b) continue;
    const [x1, y1, x2, y2] = b.slice(1).map(Number);
    return [(x1 + x2) >> 1, (y1 + y2) >> 1];
  }
  throw new Error(`no ${cls} in the uiautomator dump`);
}

function screenTexts(dump) {
  const out = [];
  for (const node of dump.match(/<node\b[^>]*/g) || []) {
    const text = node.match(/text="([^"]*)"/);
    if (text && text[1]) out.push(text[1].replace(/&#10;/g, ' ').trim());
  }
  return out;
}

/** Run `fn` while logcat is captured to a file, and return the A1_STEP lines it produced. */
function captureLogcat(tag, fn) {
  const logFile = `${LOG_PREFIX}-${tag}-logcat.log`;
  // Clear the device buffer BEFORE the reader starts. With the clear after the spawn, a reader can
  // deliver the previous run's lines into this run's file, and a driver that measures logcat cannot
  // tell its own steps from its predecessor's.
  adb('logcat -c');
  sleep(500);
  // spawn with the log file as the child's stdout: no inherited pipe to keep the parent waiting,
  // which is what an `adb logcat &` under execSync does to a driver.
  const handle = fs.openSync(logFile, 'w');
  const logcat = spawn(ADB, ['-s', DEVICE, 'logcat', '-v', 'time'], {
    stdio: ['ignore', handle, 'ignore'],
  });
  try {
    fn();
  } finally {
    sleep(1000);
    logcat.kill('SIGTERM');
    fs.closeSync(handle);
  }
  return fs.readFileSync(logFile, 'utf8').match(/A1_STEP [^\n]*/g) ?? [];
}

/** Launch with an injected QR and nothing else, and return the A1_STEP lines. */
function launchWithQr(qr, tag) {
  return captureLogcat(tag, () => {
    adb('shell am force-stop com.pockpass.android');
    sleep(1000);
    adb(`shell am start -W -n com.pockpass.android/.MainActivity --es test_qr_text ${JSON.stringify(qr)}`, {
      stdio: 'ignore',
    });
    sleep(9000);
  });
}

/** What the app has actually persisted in its own storage file. */
function storedRelay() {
  const prefs = adb('shell run-as com.pockpass.android cat /data/data/com.pockpass.android/shared_prefs/pockpass_relay.xml');
  return (prefs.match(/<string name="relay_url">([^<]*)<\/string>/) || [])[1] ?? '';
}

const includes = (lines, needle) => lines.filter((l) => l.includes(needle));

async function main() {
  if (!EXT_TOKEN) {
    // The same rule the peer-loop driver uses: the token arrives from the environment or not at all.
    console.error('M2B2_RELAY_SETTINGS_BLOCKED: POCKPASS_EXT_TOKEN is not set');
    process.exit(2);
  }
  if (process.env.POCKPASS_SAVE_URL) {
    // Save-only mode, added in run 9 for M2b-10: type one address into the app's own settings field
    // and read it back, so a wss address can be made the phone's stored relay without an intent
    // back door. It changes nothing else, and the read-back is SharedPreferences, not the field.
    const want = process.env.POCKPASS_SAVE_URL;
    saveRelayOnPhone(want);
    const stored = storedRelay();
    console.log(`M2B2_RELAY_SETTING_SAVED typed=${want} stored=${stored}`);
    console.log(stored === want ? 'M2B2_RELAY_SETTINGS_PASS' : 'M2B2_RELAY_SETTINGS_FAIL (1 check failure)');
    process.exit(stored === want ? 0 : 1);
  }

  console.log('=== M2b-2: Android relay settings + "session not found on this relay" ===\n');

  for (const relay of [RELAY_A, RELAY_B]) {
    const health = await fetch(`${relay.url}/health`).then((r) => r.json());
    console.log(`  relay ${relay.url}: status=${health.status} phone_spelling=${relay.phone}`);
  }

  const sessionId = hex(crypto.randomBytes(16));
  // §5.2 and relay/config.go:68 cap the ttl at 120 seconds; both runs finish inside one lifetime.
  const ttl = 120;
  const expiresAt = Math.floor(Date.now() / 1000) + ttl;
  const created = await createSession(RELAY_A, sessionId, ttl);
  console.log(`\n  session created on relay A only: id=${sessionId} expires_at=${created.expires_at}`);
  const qr = qrTextFor({
    sessionIdHex: sessionId,
    publicKeyHex: hex(crypto.randomBytes(32)),
    origin: PAIRING_ORIGIN,
    expiryUnix: expiresAt,
  });
  console.log(`  QR text: ${qr.length} chars (payload version 1, origin ${PAIRING_ORIGIN})`);

  let failures = 0;
  const expect = (label, ok, detail) => {
    console.log(`  ${ok ? 'PASS' : 'FAIL'} ${label}${detail ? `: ${detail}` : ''}`);
    if (!ok) failures += 1;
  };

  // run 1: saved address is relay A.
  const savedA = saveRelayOnPhone(RELAY_A.phone);
  console.log(`\n-- run 1: settings field saved ${RELAY_A.phone} --`);
  console.log(`  screen after save: ${screenTexts(savedA).join(' | ')}`);
  const run1 = launchWithQr(qr, 'run1-a');
  for (const line of includes(run1, 'relay_')) console.log(`  ${line}`);
  expect('launch with no relay extra resolves from saved settings',
    includes(run1, 'name=relay_setting status=ok source=phone_settings').length === 1,
    includes(run1, 'name=relay_setting')[0]);
  expect('the saved relay A accepts the session',
    includes(run1, 'name=ws_upgrade status=ok').length === 1,
    includes(run1, 'name=ws_upgrade')[0]);
  expect('no fall-through to a developer default in run 1',
    includes(run1, 'source=debug_emulator_default').length === 0);

  // run 2: same session, same QR, saved address is relay B, which has never seen this session.
  const savedB = saveRelayOnPhone(RELAY_B.phone);
  console.log(`\n-- run 2: settings field saved ${RELAY_B.phone} (session lives on relay A) --`);
  console.log(`  screen after save: ${screenTexts(savedB).join(' | ')}`);
  const run2 = launchWithQr(qr, 'run2-b');
  for (const line of run2) console.log(`  ${line}`);
  const refusal = includes(run2, 'name=relay_join status=fail')[0] ||
    includes(run2, 'name=ws_upgrade status=fail')[0] || '';
  const upgrade = includes(run2, 'name=ws_upgrade')[0] || '';
  const rawUpgrade = includes(run2, 'ws_upgrade:fail')[0] || '';
  expect('the phone dials the saved relay B',
    includes(run2, `url=${RELAY_B.phone}`).length >= 1, includes(run2, 'name=relay_setting')[0]);
  expect('the relay refused the upgrade with 403', rawUpgrade.includes('status=403'), rawUpgrade);
  expect('the refusal code is session_unavailable',
    (upgrade + refusal + rawUpgrade).includes('relay_code=session_unavailable'));
  expect('the pairing step names a relay refusal, not a generic no-ack',
    // A fail line is logged twice by design (MainActivity.say logs at I and E), so count is 2.
    includes(run2, 'name=pairing status=fail result=relay_refused').length >= 1,
    includes(run2, 'name=pairing status=fail')[0]);
  expect('the §9 sentence is logged',
    includes(run2, 'message=session not found on this relay').length >= 1, refusal);
  const onScreen = screenTexts(uiDump()).find((t) => t.includes('session not found on this relay'));
  expect('the §9 sentence is on the screen', Boolean(onScreen), onScreen);
  expect('a refused relay does not fall back to another address',
    includes(run2, 'source=debug_emulator_default').length === 0 &&
      includes(run2, `url=${RELAY_A.phone}`).length === 0);

  // A second, independent refusal: a session that exists on neither relay.
  const stranger = hex(crypto.randomBytes(16));
  const strangerQr = qrTextFor({
    sessionIdHex: stranger,
    publicKeyHex: hex(crypto.randomBytes(32)),
    origin: PAIRING_ORIGIN,
    expiryUnix: Math.floor(Date.now() / 1000) + ttl,
  });
  console.log(`\n-- run 3: session id ${stranger} was created on no relay at all --`);
  const run3 = launchWithQr(strangerQr, 'run3-unknown');
  expect('an unknown session gives the same sentence',
    includes(run3, 'message=session not found on this relay').length >= 1,
    includes(run3, 'name=relay_join status=fail')[0]);

  // run 4: an address the dial path would refuse must not become a saved setting either.
  console.log('\n-- run 4: typing ws://relay.example.com (cleartext, real host) into the settings field --');
  const before = storedRelay();
  const run4 = captureLogcat('run4-badsave', () => saveRelayOnPhone('ws://relay.example.com'));
  const refusal4 = includes(run4, 'name=relay_save status=fail')[0] ?? '';
  expect('the phone refuses to save a cleartext relay on a real host',
    refusal4.includes('code=cleartext_host_refused'), refusal4);
  expect('the refused address was not stored', storedRelay() === before, `stored=${storedRelay()}`);
  const screen4 = screenTexts(uiDump()).find((t) => t.includes('plaintext relay'));
  expect('the refusal is explained on the screen', Boolean(screen4), screen4);

  // The saved value is what the app persisted, read back from its own storage file.
  const prefs = adb('shell run-as com.pockpass.android cat /data/data/com.pockpass.android/shared_prefs/pockpass_relay.xml');
  console.log(`\n  stored in the app's SharedPreferences:\n    ${prefs.trim().split('\n').join('\n    ')}`);

  console.log(`\n  Result: ${failures === 0 ? 'M2B2_RELAY_SETTINGS_PASS' : 'M2B2_RELAY_SETTINGS_FAIL'} (${failures} check failures)`);
  console.log(`  logcat: ${LOG_PREFIX}-run1-a-logcat.log ${LOG_PREFIX}-run2-b-logcat.log ${LOG_PREFIX}-run3-unknown-logcat.log ${LOG_PREFIX}-run4-badsave-logcat.log`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(`M2B2_RELAY_SETTINGS_ERROR: ${err.message}`);
  process.exit(1);
});
