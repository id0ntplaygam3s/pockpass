#!/usr/bin/env node
/**
 * Q9 companion: the pairing loop closed on an emulator, with the extension side attached.
 *
 * docs/vectors/q9-emulator-pairing.mjs proves the phone half of the flow and stops where the
 * relay answers "no_peer", because nothing is attached to the session as the extension. This
 * driver attaches a peer in the extension role, authenticated the way section 5.3 requires, and
 * then completes the loop with a real APK on a real emulator:
 *
 *   create session -> attach extension peer -> auth frame -> launch the APK with the QR intent
 *   -> the phone seals a credential to this peer's public key -> the relay forwards the sealed
 *   frame -> this peer opens it with HPKE -> this peer sends the section 4.7 ack -> the phone
 *   verifies the ack and logs pairing ok.
 *
 * The credential is never printed: only its length and a SHA-256 prefix, the same convention the
 * app uses in its own log lines. The extension token is the test constant already committed in
 * docs/vectors/q9-emulator-pairing.mjs; it is never printed either.
 *
 * Requirements: a relay the peer side can reach (default 127.0.0.1:8080, override with
 * POCKPASS_RELAY_URL) with POCKPASS_EXT_ID equal to the id in EXT_ORIGIN below and
 * POCKPASS_EXT_TOKEN equal to the committed test constant at q9-emulator-pairing.mjs:25, exported
 * in the shell that runs this driver; com.pockpass.android installed on emulator-5554; the emulator reaches
 * the relay through 10.0.2.2. The address the *phone* dials defaults to 10.0.2.2 with the relay's own
 * port, and POCKPASS_PHONE_RELAY_URL overrides it with a full spelling (for example
 * `wss://10.0.2.2:8443`, which is how M2b-3 dials the same relay through the TLS-terminating proxy in
 * docs/vectors/q9-tls-proxy.py). Setting one override without the other keeps them consistent: the
 * phone side follows the relay's host and port. POCKPASS_LOGCAT_FILE, when set, gets the app's own
 * logcat lines written to it, so a harness that wraps this driver can read the app's log lines rather
 * than only this driver's summary. A saved relay address wins over `--es relay_url` on the phone
 * (§6.2(d): the dialled address is the saved one), and this driver asserts the app dialled exactly
 * PHONE_RELAY, so a stale saved address makes the run FAIL with `relay_dial: MISSING` rather than
 * silently dialling somewhere else; clear it from the app's settings field first. *
 * Run: node docs/vectors/q9-emulator-peer-loop.mjs
 */

import { exec, execSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { promisify } from 'node:util';

import {
  ACK_AAD,
  CREDENTIAL_SIZE,
  EXPORTER_CONTEXT,
  buildAckPlaintext,
  buildInfo,
  hex,
  suite,
} from './cross-impl-lib.mjs';

const execAsync = promisify(exec);

const RELAY_URL = (process.env.POCKPASS_RELAY_URL ?? 'http://127.0.0.1:8080').replace(/\/+$/, '');
// The address the *phone* dials, spelled separately from the peer-side URL because they are two
// different network paths to the same relay: the peer runs on this machine, the phone runs inside the
// emulator's own network. Default: 10.0.2.2 (the emulator's view of the host) with RELAY_URL's port.
// POCKPASS_PHONE_RELAY_URL overrides the whole spelling, which is how the M2b-3 TLS-proxy run dials
// wss://10.0.2.2:8443 instead of ws://10.0.2.2:8080.
const PHONE_RELAY = (() => {
  const override = process.env.POCKPASS_PHONE_RELAY_URL;
  if (override) {
    const u = new URL(override);
    return { url: override, secure: u.protocol === 'wss:', host: u.hostname, port: u.port || (u.protocol === 'wss:' ? '443' : '80') };
  }
  const u = new URL(RELAY_URL);
  return { url: `ws://10.0.2.2:${u.port}`, secure: false, host: '10.0.2.2', port: u.port };
})();
// The extension token is not inlined in this file. The committed test constant lives at
// docs/vectors/q9-emulator-pairing.mjs:25 and is exempted there; this driver reads the same value
// from the environment the relay container was started with, so a new credential literal is not
// added to the tree.
const EXT_TOKEN = process.env.POCKPASS_EXT_TOKEN ?? '';
// Two origins, kept apart the way the protocol keeps them apart: EXT_ORIGIN is the extension's own
// origin, which the relay checks against the pinned ID (§5.2, §5.3). PAIRING_ORIGIN is the origin of
// the page asking for the credential: it goes in the QR payload, is bound into the HPKE info (§4.3), and
// is the value both peers canonicalise (§7.4). The driver seals with the same string it puts in the QR,
// so a value that §7.4 refuses would fail the info binding on one side and not the other.
const EXT_ORIGIN = 'chrome-extension://fdimhliihoogdmfajjnakhookoecgldh';
const PAIRING_ORIGIN = 'https://bank.example.com';
const DEVICE_SERIAL = process.env.ADB_SERIAL || 'emulator-5554';
const ENC_BYTES = 32;
const NONCE_BYTES = 12;
const ACK_FRAME_BYTES = 59; // 12 + 31 + 16, section 4.7

// M2b-4: the shell asks a person before a credential leaves the phone, so this driver has to answer.
// POCKPASS_APPROVAL chooses the answer: `approve` (the pairing completes), `deny` (a person says no),
// `expire` (nobody answers). The three runs are the control set for one gate: only an approval may send,
// a denial must not, and an expiry must not.
const APPROVAL_MODE = (process.env.POCKPASS_APPROVAL ?? 'approve').toLowerCase();
const APPROVE_LABEL = 'Approve pairing';
const DENY_LABEL = 'Deny pairing';
// Run 10 item 3 (c): the id of a fingerprint enrolled on the emulator. Set it and the driver answers the
// BiometricPrompt the way a person does, by presenting that print; unset means this device has no enrolled
// print, which FillGate treats as an absence, and the driver does not invent a presentation. Enrol one with
//   adb -s emulator-5554 emu finger add 1 && adb -s emulator-5554 emu finger touch 1
const FINGER_ID = process.env.POCKPASS_EMULATOR_FINGER ?? '';
// The first two lines of the approval prompt, and the marker used to find the prompt's text node.
const APPROVAL_PROMPT_MARKER = 'Approve pairing with';
// ApprovalGate.WINDOW_SECONDS is 60, and the shell waits one second past it so a late click is measured
// as an expiry by the same rule that measures an unanswered prompt. 65 leaves the prompt unanswered past
// both, without turning the run into a two-minute wait.
const APPROVAL_ABANDON_SECONDS = 65;

// QR payload layout, copied from docs/vectors/q9-emulator-pairing.mjs so the two drivers cannot
// drift apart from extension/protocol/qr.js.

function base64UrlEncode(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromHex(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function uint32be(val) {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setUint32(0, val, false);
  return new Uint8Array(buf);
}

function buildPairingPayload({ sessionIdHex, publicKeyHex, origin, expiryUnix }) {
  const sessionId = fromHex(sessionIdHex);
  const publicKey = fromHex(publicKeyHex);
  if (sessionId.length !== 16) throw new Error('session_id must be 16 bytes');
  if (publicKey.length !== 32) throw new Error('public_key must be 32 bytes');
  const originBytes = new TextEncoder().encode(origin);
  if (originBytes.length > 255) throw new Error('origin too long');
  const out = new Uint8Array(54 + originBytes.length);
  out[0] = 0x01;
  out.set(sessionId, 1);
  out.set(publicKey, 17);
  out[49] = originBytes.length;
  out.set(originBytes, 50);
  out.set(uint32be(expiryUnix), 50 + originBytes.length);
  return out;
}

function sha256Prefix(bytes) {
  return hex(new Uint8Array(crypto.createHash('sha256').update(bytes).digest())).slice(0, 12);
}

/** Section 5.3: attach in the extension role and send the auth frame as the first message. */
function attachExtensionPeer(sessionIdHex) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${RELAY_URL.replace('http', 'ws')}/connect?role=extension&session_id=${sessionIdHex}`, {
      headers: { Origin: EXT_ORIGIN, 'X-Ext-Token': EXT_TOKEN },
    });
    const peer = { ws, binary: [], text: [], authOk: false };
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token: EXT_TOKEN }));
    ws.onmessage = (m) => {
      if (typeof m.data === 'string') {
        peer.text.push(m.data);
        if (m.data.includes('"status":"ok"')) peer.authOk = true;
        if (peer.authOk) resolve(peer);
      } else {
        peer.binary.push(new Uint8Array(m.data));
      }
    };
    ws.onerror = (e) => reject(new Error(`extension peer ws error: ${e.message}`));
    ws.onclose = (e) => reject(new Error(`extension peer closed before auth: code=${e.code} ${e.reason}`));
    setTimeout(() => reject(new Error('extension peer did not authenticate within 8 s')), 8000);
  });
}

/**
 * Answer the pairing approval prompt (M2b-4).
 *
 * The shell will not send a credential until a person taps "Approve pairing" on the phone, so this
 * driver has to behave like the person. POCKPASS_APPROVAL picks the behaviour: tap approve, tap deny,
 * or walk away and let the 60 s window expire. A dump-and-tap is used rather than an injected intent
 * extra: an intent extra would prove the gate can be answered, but not that a tap on the button the
 * user actually sees is what answers it.
 */
function uiDump() {
  execSync(`adb -s ${DEVICE_SERIAL} shell uiautomator dump /sdcard/r9ap.xml`, { stdio: 'ignore' });
  return execSync(`adb -s ${DEVICE_SERIAL} shell cat /sdcard/r9ap.xml`, { encoding: 'utf8' });
}

/** uiautomator escapes the newlines inside a text attribute; decode them so lines can be read. */
function decodeEntities(raw) {
  return raw
    .replace(/&#10;/g, '\n')
    .replace(/&#xA;/gi, '\n')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

/**
 * The whole sentence the person is shown, as `line | line | line`, taken from the dump that also carried
 * the button. Run 10 item 2 (b) is the claim this exists to check: the prompt names the relay host the
 * phone is dialling, and reading it off the rendered screen is the only way to assert that a JVM unit
 * test cannot reach.
 */
function promptTextFromDump(dump, marker) {
  for (const node of dump.match(/<node\b[^>]*/g) || []) {
    const text = decodeEntities((node.match(/text="([^"]*)"/) || [])[1] ?? '');
    if (!text.includes(marker)) continue;
    return text.split('\n').map((l) => l.trim()).filter(Boolean).join(' | ');
  }
  return '';
}

function centreOfLabel(dump, label) {
  for (const node of dump.match(/<node\b[^>]*/g) || []) {
    // A Button, not the prompt text: the prompt line reads "Approve pairing with <origin>?", and tapping
    // that would prove nothing. Only a real button answers the gate.
    if (!node.includes('class="android.widget.Button"')) continue;
    const text = ((node.match(/text="([^"]*)"/) || [])[1] ?? '').toLowerCase();
    if (!text.includes(label.toLowerCase())) continue;
    const b = node.match(/bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
    if (!b) continue;
    const [x1, y1, x2, y2] = b.slice(1).map(Number);
    return [(x1 + x2) >> 1, (y1 + y2) >> 1];
  }
  return null;
}

/** Tap the first Button whose label matches, or report that no such button is on screen. */
function tapLabel(label) {
  let dump = '';
  try {
    dump = uiDump();
  } catch {
    return false; // uiautomator can fail mid-frame; the caller polls
  }
  const point = centreOfLabel(dump, label);
  if (!point) return false;
  execSync(`adb -s ${DEVICE_SERIAL} shell input tap ${point[0]} ${point[1]}`, { stdio: 'ignore' });
  return true;
}

async function answerApprovalPrompt() {
  const sleepAsync = (ms) => new Promise((r) => setTimeout(r, ms));
  if (APPROVAL_MODE === 'expire') {
    await sleepAsync(APPROVAL_ABANDON_SECONDS * 1000);
    return { tapped: '(nobody answered)', sawPrompt: true };
  }
  const label = APPROVAL_MODE === 'deny' ? DENY_LABEL : APPROVE_LABEL;
  // Poll for up to 60 s: the prompt can only appear after the QR is read, and the gate itself is open for
  // 60 s, so a shorter poll would give up while a real person was still able to answer.
  for (let attempt = 0; attempt < 120; attempt += 1) {
    let dump = '';
    try {
      dump = uiDump();
    } catch {
      dump = ''; // uiautomator can fail mid-frame; the caller polls
    }
    const point = dump ? centreOfLabel(dump, label) : null;
    if (point) {
      // Read the sentence from the same frame the tap came from: a later dump would show the screen after
      // the answer, which is not the sentence the person had in front of them.
      const promptText = promptTextFromDump(dump, APPROVAL_PROMPT_MARKER);
      execSync(`adb -s ${DEVICE_SERIAL} shell input tap ${point[0]} ${point[1]}`, { stdio: 'ignore' });
      return { tapped: label, sawPrompt: true, promptText };
    }
    await sleepAsync(500);
  }
  return { tapped: '(prompt never appeared)', sawPrompt: false, promptText: '' };
}

/**
 * Present the enrolled fingerprint to the BiometricPrompt (run 10 item 3, c).
 *
 * `adb emu finger touch <id>` is the emulator's own way of putting a finger on its sensor: no injection
 * into the app, no test hook, the platform's biometric stack sees a print. Two touches are presented
 * because the emulator's synthetic sensor has been seen to report a first touch as a partial print, and
 * the prompt times out at BiometricGate.PROMPT_TIMEOUT_MS (20 s), so the poll stops well inside it.
 */
async function presentFingerprint() {
  const sleepAsync = (ms) => new Promise((r) => setTimeout(r, ms));
  const touch = () => {
    try {
      execSync(`adb -s ${DEVICE_SERIAL} emu finger touch ${FINGER_ID}`, { stdio: 'ignore' });
      return true;
    } catch {
      return false;
    }
  };
  let presented = 0;
  let promptSeen = false;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    let dump = '';
    try {
      dump = uiDump();
    } catch {
      dump = '';
    }
    const text = decodeEntities(dump);
    const promptUp =
      /Approve this pairing/i.test(text) ||
      /fingerprint sensor|scan your fingerprint|use your fingerprint|place your finger/i.test(text);
    if (!promptUp) {
      await sleepAsync(400);
      continue;
    }
    promptSeen = true;
    if (touch()) presented += 1;
    await sleepAsync(800);
    if (touch()) presented += 1;
    return { presented, promptSeen };
  }
  return { presented, promptSeen };
}

async function main() {
  if (EXT_TOKEN === '') {
    console.error('  POCKPASS_EXT_TOKEN is not set. Export the same test constant the relay');
    console.error('  container was started with (docs/vectors/q9-emulator-pairing.mjs:25).');
    return 2;
  }

  // Step 0: relay reachable.
  try {
    const r = await fetch(`${RELAY_URL}/health`);
    if (!r.ok) throw new Error(`status ${r.status}`);
    console.log('Step 0: relay healthy');
  } catch (e) {
    console.error(`  Relay unreachable: ${e.message}`);
    return 1;
  }

  // Step 1: the recipient key pair the QR will advertise.
  const s = suite();
  const kp = await s.kem.deriveKeyPair(new Uint8Array(crypto.randomBytes(32)));
  const publicKeyHex = hex(new Uint8Array(await s.kem.serializePublicKey(kp.publicKey)));
  console.log(`Step 1: recipient public key ${publicKeyHex}`);

  // Step 2: create the session as the extension.
  const sessionIdHex = hex(new Uint8Array(crypto.randomBytes(16)));
  const ttlSeconds = 120;
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + ttlSeconds;
  const resp = await fetch(`${RELAY_URL}/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Ext-Token': EXT_TOKEN, Origin: EXT_ORIGIN },
    body: JSON.stringify({ session_id: sessionIdHex, ttl: ttlSeconds }),
  });
  if (!resp.ok) {
    console.error(`  session create failed: ${resp.status} ${(await resp.text()).slice(0, 120)}`);
    return 1;
  }
  console.log(`Step 2: session ${sessionIdHex} expires_at=${(await resp.json()).expires_at}`);

  // Step 3: attach and authenticate the extension peer BEFORE the phone connects (5.3).
  //
  // Expire mode attaches later, on purpose. The relay gives an extension peer 10 s to find its phone
  // peer (relay/config.go:32, attachTimeoutPhone), and an approval nobody answered takes 60 s. Attaching
  // first would make the relay close the peer, and a peer the relay closed proves nothing about the
  // gate. So expire mode lets the window close, then attaches, and shows that nothing arrives.
  let peer = APPROVAL_MODE === 'expire' ? null : await attachExtensionPeer(sessionIdHex);
  console.log(
    peer
      ? 'Step 3: extension peer attached, auth_result ok'
      : 'Step 3: peer not attached yet (expire mode attaches after the approval window has closed)',
  );

  // Step 4: launch the APK with the QR intent.
  const qrText = base64UrlEncode(
    buildPairingPayload({ sessionIdHex, publicKeyHex, origin: PAIRING_ORIGIN, expiryUnix: expiresAt }),
  );
  execSync(`adb -s ${DEVICE_SERIAL} shell am force-stop com.pockpass.android`);
  execSync(`adb -s ${DEVICE_SERIAL} logcat -c`);
  const logcat = [];
  const proc = spawn('adb', ['-s', DEVICE_SERIAL, 'logcat', '-v', 'time', 'pockpass-a1:I', '*:S'], {
    encoding: 'utf8',
  });
  proc.stdout.on('data', (d) => {
    for (const line of d.toString().split('\n')) if (line.includes('pockpass-a1')) logcat.push(line.trim());
  });
  proc.stderr.on('data', () => {});
  const { stdout: launchOut } = await execAsync(
    `adb -s ${DEVICE_SERIAL} shell am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER ` +
      `-n com.pockpass.android/.MainActivity --es test_qr_text "${qrText}" ` +
      `--es relay_url "${PHONE_RELAY.url}"`,
  );
  console.log(`Step 4: launched (${qrText.length} chars of QR text), phone dials ${PHONE_RELAY.url}: ${launchOut.trim().split('\n')[0]}`);

  // Step 4b: the approval gate (M2b-4). The app shows a 60 s prompt and sends nothing until a person
  // answers it, so the driver answers it the way a person does: by tapping the button.
  const approval = await answerApprovalPrompt();
  console.log(`Step 4b: approval prompt answered by tapping: ${approval.tapped}`);
  console.log(`Step 4b: the sentence the person saw: ${approval.promptText || '(not captured)'}`);

  // Step 4c: the biometric half. With a print enrolled the gate asks a real question, so the driver answers
  // it with a real print instead of relying on FillGate's debug fallback.
  let finger = { presented: 0, promptSeen: false };
  if (FINGER_ID !== '' && APPROVAL_MODE === 'approve') {
    finger = await presentFingerprint();
  }
  console.log(
    `Step 4c: enrolled print id=${FINGER_ID || '(none requested)'} prompt seen=${finger.promptSeen} ` +
      `touches=${finger.presented}`,
  );

  // The app's own log rows are the evidence this driver exists to collect, so they are harvested by one
  // function that every exit path calls - success, refusal, or a frame that never arrived.
  const harvestLog = async () => {
    await new Promise((r) => setTimeout(r, 6000));
    proc.kill();
    const log = logcat.join('\n');
    if (process.env.POCKPASS_LOGCAT_FILE) {
      // Appended, not written. When an external `adb logcat` capture is streaming into the same
      // path, a truncating write pulls the file back under that writer's offset and the result is a
      // file with a hole of NUL bytes in it - which is what this line used to produce. (Found in
      // run 9 while capturing the M2b-10 wss run.)
      fs.appendFileSync(process.env.POCKPASS_LOGCAT_FILE, `\n--- driver harvest ---\n${log}\n`);
    }
    return log;
  };

  if (APPROVAL_MODE !== 'approve') {
    // A denial or an expiry must be the end of the flow. Nothing may be sealed, nothing may be sent, and
    // this peer must never see a credential frame. The refusal is only a pass if the app said it refused
    // *and* the wire stayed empty.
    if (!peer) {
      // Expire mode: watch the log stream the driver is already capturing until the app decides for
      // itself, then attach the peer the way a real extension would and wait for a frame.
      const deadline = Date.now() + 95_000;
      let expired = null;
      while (Date.now() < deadline && !expired) {
        expired = logcat.join('\n').match(/A1_STEP name=approval status=denied code=approval_expired[^\n]*/);
        if (!expired) await new Promise((r) => setTimeout(r, 1000));
      }
      console.log(`  expiry row: ${expired ? expired[0].replace(/^.*A1_STEP/, 'A1_STEP') : '(not observed)'}`);
      peer = await attachExtensionPeer(sessionIdHex);
      console.log('  extension peer attached after the window closed, waiting for any frame');
    }
    const log = await harvestLog();
    // The codes are mode-specific: a denial is a person pressing Deny, an expiry is a window nobody
    // answered, and an answered window is the only case that produces an approval_click row. Asserting
    // the exact code - rather than "some refusal" - is what keeps the two controls distinct.
    const expectedCode = APPROVAL_MODE === 'expire' ? 'approval_expired' : 'approval_denied';
    const denial = {
      approval_code: new RegExp(`name=approval status=denied code=${expectedCode}\\b`).test(log),
      approval_click:
        APPROVAL_MODE === 'expire'
          ? !/name=approval_click/.test(log)
          : /name=approval_click status=ok[^\n]*action=deny\b/.test(log),
      credential_generated: /name=credential_generate status=ok/.test(log),
      credential_cleared: /name=credential_clear status=ok[^\n]*reason=approval_approval_/.test(log),
      window_secure_off: /name=window_secure status=ok flag=secure state=off reason=approval_approval_/.test(log),
      no_fill_gate: !/name=fill_gate/.test(log),
      no_hpke_seal: !/name=hpke_seal/.test(log),
      no_credential_send: !/name=credential_send/.test(log),
      no_pairing_ok: !/name=pairing status=ok/.test(log),
      peer_got_nothing: peer.binary.length === 0,
    };
    let held = 0;
    for (const [name, ok] of Object.entries(denial)) {
      console.log(`  ${name}: ${ok ? 'PASS' : 'MISSING'}`);
      if (ok) held += 1;
    }
    const failures = log.match(/A1_STEP name=\w+ status=fail[^\n]*/g) || [];
    for (const f of failures) console.log(`  failure: ${f.replace(/^.*A1_STEP/, 'A1_STEP')}`);
    console.log(`\n  Result: ${held}/${Object.keys(denial).length} refusal assertions held`);
    peer.ws.close();
    return held === Object.keys(denial).length ? 0 : 1;
  }

  // Step 5: the sealed credential frame the relay forwards from the phone. A frame that never arrives is
  // a result to report, not an exception to throw: the app's log rows say why, and dropping them would
  // leave a failed run with no evidence at all.
  let sealed = null;
  try {
    sealed = await new Promise((resolve, reject) => {
      const poll = setInterval(() => {
        if (peer.binary.length > 0) {
          clearInterval(poll);
          resolve(peer.binary[0]);
        }
      }, 50);
      setTimeout(() => {
        clearInterval(poll);
        reject(new Error(`no binary frame reached the extension peer within 30 s (text: ${peer.text.join(' | ')})`));
      }, 30000);
    });
  } catch (e) {
    console.error(`  ${e.message}`);
    const log = await harvestLog();
    for (const name of ['approval', 'fill_gate', 'credential_clear', 'window_secure']) {
      const row = (log.match(new RegExp(`A1_STEP name=${name}[^\\n]*`)) || ['(none)'])[0];
      console.log(`  ${name}: ${row.replace(/^.*A1_STEP/, 'A1_STEP')}`);
    }
    console.log(`  credential frame: NONE (exit 1)`);
    peer.ws.close();
    return 1;
  }
  if (sealed.length !== ENC_BYTES + CREDENTIAL_SIZE + 16) {
    console.error(`  unexpected credential frame length ${sealed.length}`);
    return 1;
  }
  console.log(
    `Step 5: credential frame ${sealed.length} bytes (enc ${ENC_BYTES}, ciphertext+tag ` +
      `${sealed.length - ENC_BYTES}), sha256_prefix=${sha256Prefix(sealed)}`,
  );

  // Step 6: open it with HPKE base mode, exactly as section 4.6 describes.
  const expiryHex = (expiresAt >>> 0).toString(16).padStart(8, '0');
  const { info } = await buildInfo({ sessionIdHex, origin: PAIRING_ORIGIN, expiryHex });
  const ctx = await s.createRecipientContext({
    recipientKey: kp.privateKey,
    enc: sealed.slice(0, ENC_BYTES),
    info,
  });
  const credential = new Uint8Array(await ctx.open(sealed.slice(ENC_BYTES)));
  if (credential.length !== CREDENTIAL_SIZE) {
    console.error(`  credential opened as ${credential.length} bytes`);
    return 1;
  }
  const userLen = credential[1];
  const passLen = credential[132];
  const username = new TextDecoder().decode(credential.slice(2, 2 + userLen));
  console.log(
    `Step 6: opened ${credential.length}-byte credential type=${credential[0]} username_prefix=${username.slice(0, 3)} ` +
      `password_bytes=${passLen} credential_sha256_prefix=${sha256Prefix(credential)}`,
  );

  // Step 7: the section 4.7 ack - exporter key of the context that opened the credential.
  const ackKey = new Uint8Array(await ctx.export(new TextEncoder().encode(EXPORTER_CONTEXT), 32));
  const nonce = new Uint8Array(crypto.randomBytes(NONCE_BYTES));
  const c = crypto.createCipheriv('aes-256-gcm', ackKey, nonce);
  c.setAAD(new TextEncoder().encode(ACK_AAD));
  const ct = Buffer.concat([c.update(buildAckPlaintext(sessionIdHex, 0x00, 0x00)), c.final()]);
  const tag = c.getAuthTag();
  const ackFrame = Buffer.concat([nonce, ct, tag]);
  if (ackFrame.length !== ACK_FRAME_BYTES) {
    console.error(`  ack frame is ${ackFrame.length} bytes, expected ${ACK_FRAME_BYTES}`);
    return 1;
  }
  peer.ws.send(ackFrame);
  console.log(`Step 7: ack sent, ${ackFrame.length} bytes, session_prefix=${sessionIdHex.slice(0, 8)}`);

  // Step 7b: the pairing worked and the shell is holding a credential it showed on screen. Tapping
  // "Clear credential" is the M2b-6/M2b-7 half of the loop: the plaintext has to stop being held, the
  // fields emptied, and the window's FLAG_SECURE lifted, by the same click that ends the manual fill.
  await new Promise((r) => setTimeout(r, 3000));
  const tappedClear = tapLabel('Clear credential');
  console.log(`Step 7b: ${tappedClear ? 'tapped "Clear credential"' : 'the "Clear credential" button never appeared'}`);

  // Step 8: read the app's own verdict out of logcat.
  const log = await harvestLog();
  const relayLine = (log.match(/A1_STEP name=relay_setting[^\n]*/) || ['(none)'])[0];
  console.log(`  app relay decision: ${relayLine.replace(/^.*A1_STEP/, 'A1_STEP')}`);
  const tlsLine = (log.match(/A1_STEP name=wss status=info tls_handshake[^\n]*/) || ['(none)'])[0];
  const checks = {
    relay_dial: log.includes(`name=relay_setting status=ok`) && log.includes(`url=${PHONE_RELAY.url}`),
    origin_table: /origin_table.*ok/.test(log),
    qr_parse: /qr_parse.*ok/.test(log),
    info_build: /info_build.*ok/.test(log),
    hpke_setup: /hpke_setup.*ok/.test(log),
    hpke_seal: /hpke_seal.*ok/.test(log),
    keystore: /keystore.*ok/.test(log),
    ws_upgrade: /ws_upgrade.*ok/.test(log),
    credential_send: /credential_send.*ok/.test(log),
    ack_receive: /ack_receive.*ok/.test(log),
    ack_verify: /ack_verify.*ok/.test(log),
    pairing_ok: /name=pairing status=ok/.test(log),
    // M2b-4/5/7: the gates and the zeroisation are part of the loop now, so the approve run asserts them
    // too instead of only asserting the crypto.
    approval_gate: /name=approval status=ok code=approval_approved/.test(log),
    approval_click: /name=approval_click status=ok action=approve/.test(log),
    fill_gate: /name=fill_gate status=ok/.test(log),
    // M2b-5: the fill gate must record both halves - what the person answered and what the biometric
    // subsystem answered. An approval alone is never proof, and the log row is where that separation is
    // visible. The code itself is device-dependent (biometric_ok on a enrolled device,
    // biometric_not_enrolled or biometric_debug_fallback here), so what is asserted is that the gate
    // asked, probed, and named both answers.
    biometric_probe: /name=biometric_device status=ok[^\n]*sdk=\d+/.test(log),
    biometric_gate_row: /name=biometric_gate status=(ok|denied)([^\n]*strength=BIOMETRIC_STRONG| [^\n]*code=(biometric_no_hardware|biometric_prompt_unavailable))/.test(log),
    fill_gate_names_both_gates:
      /name=fill_gate[^\n]*approval=approval_approved biometric=biometric_/.test(log),
    // Run 10 item 2 (b): the approval screen has to name the relay it is dialling, and the assertion is on
    // the text the screen actually rendered, read from the uiautomator frame the tap came from.
    approval_prompt_origin: approval.promptText.includes(`Approve pairing with ${PAIRING_ORIGIN}?`),
    approval_prompt_relay: approval.promptText.includes(
      `Relay ${PHONE_RELAY.host}:${PHONE_RELAY.port} over ${PHONE_RELAY.secure ? 'wss' : 'ws'}.`,
    ),
    window_secure_on: /name=window_secure status=ok flag=secure state=on reason=credential_generated/.test(log),
    credential_zeroize: /name=credential_zeroize status=ok/.test(log),
    manual_fill: /name=manual_fill status=ok/.test(log),
    credential_clear: /name=credential_clear status=ok[^\n]*reason=button/.test(log),
    window_secure_off: /name=window_secure status=ok flag=secure state=off reason=button/.test(log),
  };
  // A wss dial has two extra gates the plain ws dial does not. `tls_trust` requires the app to state
  // its trust mode and hostname-verification decision. `tls_build_mode` requires that decision to be
  // the one TlsPolicy derives from the build the phone is actually running: a debuggable APK answers
  // debug_trust_all + hostname_check=false, anything else answers system + hostname_check=true. A
  // debuggable APK reporting `system` would be as wrong as a release APK reporting
  // `debug_trust_all`, so the pair is checked together rather than one at a time. M2b-3.
  if (PHONE_RELAY.secure) {
    const debugBuild = (log.match(/name=relay_setting[^\n]*debug_build=(true|false)/) || [])[1] ?? '';
    const expected = debugBuild === 'true'
      ? /trust=debug_trust_all hostname_check=false/
      : /trust=system hostname_check=true/;
    checks.tls_trust = expected.test(log);
    checks.tls_build_mode = debugBuild !== '';
    console.log(`  app relay decision reports debug_build=${debugBuild || '(absent)'}`);
    console.log(`  app tls decision: ${tlsLine.replace(/^.*A1_STEP/, 'A1_STEP')}`);
  }
  // Run 10 item 3 (c): when a print was actually presented, the gate's own row has to say a Class-3
  // biometric succeeded. BIOMETRIC_STRONG is 15; a device-credential success would report 16, and this is
  // where the difference shows up. Only asserted when a touch was presented, so a device with no enrolled
  // print still reports the truth about itself rather than a false MISSING.
  if (finger.presented > 0) {
    checks.biometric_enrolled_success = /name=biometric_gate status=ok[^\n]*code=biometric_ok\b/.test(log);
    checks.biometric_strong_type = /name=biometric_gate[^\n]*authentication_type=15\b/.test(log);
    checks.fill_gate_over_biometric_ok = /name=fill_gate status=ok[^\n]*biometric=biometric_ok\b/.test(log);
  }
  let pass = 0;
  for (const [step, ok] of Object.entries(checks)) {
    console.log(`  ${step}: ${ok ? 'PASS' : 'MISSING'}`);
    if (ok) pass++;
  }
  const failures = log.match(/A1_STEP name=\w+ status=fail[^\n]*/g) || [];
  for (const f of failures) console.log(`  failure: ${f.replace(/^.*A1_STEP/, 'A1_STEP')}`);
  const line = (log.match(/A1_STEP name=pairing status=ok[^\n]*/) || ['(none)'])[0];
  console.log(`\n  Result: ${pass}/${Object.keys(checks).length} steps observed, ${failures.length} failures`);
  console.log(`  app verdict: ${line.replace(/^.*A1_STEP/, 'A1_STEP')}`);
  peer.ws.close();
  return checks.pairing_ok && checks.ack_verify ? 0 : 1;
}

main().then((code) => process.exit(code)).catch((e) => {
  console.error('Fatal error:', e.message);
  process.exit(1);
});
