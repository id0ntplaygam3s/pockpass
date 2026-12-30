#!/usr/bin/env node
/**
 * M1 end-to-end demonstration harness.
 *
 * This is a test client, not an Android app. It uses the real protocol and the live relay,
 * but runs on Node.js to exercise the phone-side flow without a device.
 *
 * Prerequisites:
 *   - Relay running on http://127.0.0.1:8080 (env: M1_RELAY_URL)
 *   - Chromium available via POCKPASS_CHROME (no default: the harness must not name a browser path)
 *   - Extension token in env: M1_EXT_TOKEN, and it has to be the token the relay was started with,
 *     because §6.5 compares them and a fresh random value would only prove the relay says "no"
 *   - Relay container name in env: M1_RELAY_CONTAINER, for the step that reads the relay's own log
 *   - Scratch space in env: M1_SCRATCH_DIR, M1_PROFILE, M1_LOG (defaults live under os.tmpdir())
 *
 * Run:
 *   POCKPASS_CHROME="<path to the Chromium binary>" \
 *     M1_EXT_TOKEN="<the token the relay was started with>" \
 *     M1_RELAY_CONTAINER="<relay container name>" \
 *     node demo/run-demo.mjs
 *
 * The output is a timestamped evidence log. It never prints the test password, the relay token or a
 * QR payload: those appear as lengths, match flags and sha256 fingerprints only.
 */

import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');

// ------------------------------------------------------------------ configuration
const RELAY_URL = process.env.M1_RELAY_URL || 'http://127.0.0.1:8080';
// The demo's extension id is DERIVED from the manifest `key` of the tree it is running, with the
// extension's own protocol/ext-id.js, and then matched against the id Chrome actually reports
// (assertion in step 3c). Chrome reproduces an id deterministically from that key, so the temp
// copy cannot drift to a different one; a scan for "the first chrome-extension:// target" would
// instead land on one of Chrome for Testing's own bundled extension workers.
// Deliberately no default: the session token is provisioned for the deployment (PROTOCOL.md 6.5), so
// a value baked into a test harness could never be the one a real relay was started with.
const EXT_TOKEN = process.env.M1_EXT_TOKEN ?? '';
const RELAY_CONTAINER = process.env.M1_RELAY_CONTAINER || 'pockpass-relay-m1';
const LOGIN_PORT = Number(process.env.M1_LOGIN_PORT || 8099);
const LOGIN_ORIGIN = `http://127.0.0.1:${LOGIN_PORT}`;
const LOGIN_URL = `${LOGIN_ORIGIN}/login.html`;
const CHROME_BIN = process.env.POCKPASS_CHROME || '';
// Scratch space lives under the OS temp directory so the harness carries no machine-specific path:
// a committed file that names a personal home directory fails docs/receipts/check-no-machine-paths.py.
const SCRATCH = process.env.M1_SCRATCH_DIR || path.join(os.tmpdir(), 'pockpass-m1-demo');
const PROFILE = path.join(SCRATCH, 'profile');
const LOG_FILE = process.env.M1_LOG || path.join(SCRATCH, 'demo.log');
// The extension is loaded from a unique temp directory each run to force Chrome to load fresh
// service worker bytecode (Chrome caches compiled SW code in the extension directory itself).
const EXT_TEMP_DIR = path.join(os.tmpdir(), 'pockpass-ext-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8));
// The credential the demo transfers. Random per run for two reasons: the claim being tested is that a
// value the relay has never seen cannot be found in the relay's own log, and a fixed literal in a
// committed harness is the shape docs/receipts/check-committed-secrets.py exists to flag (B15).
const PASSWORD = ['m1-demo-', randomBytes(12).toString('hex')].join('');
const USERNAME = 'm1-demo-user';

// ------------------------------------------------------------------ helpers
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A fresh 16-byte session id in the 32-lowercase-hex form the relay expects (§5.1). */
const newSessionIdHex = () => randomBytes(16).toString('hex');

/**
 * Attempt a WebSocket handshake by hand so the HTTP answer is observable. The WHATWG WebSocket in
 * Node reports a failed upgrade as a generic error and hides the status code and body, and the
 * expiry gate needs both: §9 says an expired session is refused with 403 session_unavailable,
 * the same answer as an unknown one.
 */
const rawUpgrade = (relayHttpUrl, { originHeader = null } = {}) => new Promise((resolve, reject) => {
  const headers = {
    connection: 'Upgrade',
    upgrade: 'websocket',
    'sec-websocket-version': '13',
    // gorilla/websocket requires base64 of exactly 16 random bytes here. A longer key is refused with
    // 400 Bad Request before the session is ever looked up, which is how the first version of this probe
    // mistook the relay's handshake rule for a session rule.
    'sec-websocket-key': randomBytes(16).toString('base64'),
  };
  // A phone join carries no Origin header (§5.3); the harness adds one only when it plays a browser.
  if (originHeader) headers.origin = originHeader;
  // The handshake is plain HTTP: node:http refuses a ws: URL, and the relay answers the upgrade on
  // the same /connect endpoint it answers the WebSocket on (§5.3).
  const req = http.request(relayHttpUrl, { headers }, (res) => {
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (chunk) => { body += chunk; });
    res.on('end', () => resolve({ status: res.statusCode, body: body.trim() }));
  });
  req.on('upgrade', (res, socket) => {
    socket.destroy();
    resolve({ status: res.statusCode, body: '' });
  });
  req.on('error', reject);
  req.end();
});

/** The worker-side call the popup makes, rendered as one Runtime.evaluate expression. */
const startPairingExpression = (tabId, tabUrl) => [
  '(async () => {',
  '  const result = await self.pockpassWorker.startPairing(',
  tabId, ', {',
  `    relayUrl: '${RELAY_URL}',`,
  `    origin: '${LOGIN_ORIGIN}',`,
  `    extToken: '${EXT_TOKEN.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}',`,
  '    allowInsecureLoopback: true,',
  '    sessionTtlSeconds: 60',
  '  }, ',
  tabUrl ? `'${tabUrl.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'` : 'null',
  ');',
  '  return JSON.stringify(result);',
  '})()',
].join('');

/**
 * Seed the optional host permission grant for http://127.0.0.1/* into Chrome's
 * own permission-grant record (Default/Preferences -> extensions.settings ->
 * granted_permissions) the way a user's "Allow this site" click persists it.
 * Headless Chromium renders no permission prompt, so chrome.permissions.request
 * never invokes its callback; seeding Chrome's storage keeps the grant real at
 * the browser network layer (it gates the ws:// socket and the relay fetch),
 * while the manifest keeps host_permissions empty per design section 6.4.
 * The profile directory must already contain the extension install record
 * (see the warm-up launch in step 3).
 */
function seedLoopbackGrant(profileDir, extId) {
  const prefsPath = path.join(profileDir, 'Default', 'Preferences');
  const prefs = JSON.parse(fs.readFileSync(prefsPath, 'utf8'));
  const entry = prefs.extensions?.settings?.[extId];
  if (!entry) throw new Error('warm-up failed: extension settings record not found in profile Preferences');
  for (const key of ['granted_permissions', 'active_permissions']) {
    const perms = (entry[key] ??= { api: [], explicit_host: [], manifest_permissions: [], scriptable_host: [] });
    perms.explicit_host ??= [];
    if (!perms.explicit_host.includes('http://127.0.0.1/*')) perms.explicit_host.push('http://127.0.0.1/*');
  }
  fs.writeFileSync(prefsPath, JSON.stringify(prefs));
  return entry.granted_permissions.explicit_host;
}

/**
 * Values longer than this are elided in the log. The QR SVG is dropped from debug dumps entirely: it
 * is the pairing payload in another form, and the log is committed as evidence.
 */
const LOG_VALUE_MAX_CHARS = 600;
const BULKY_KEYS = new Set(['qrSvg']);

const renderArg = (value) => {
  let text;
  if (typeof value === 'string') text = value;
  else if (value === undefined) text = 'undefined';
  else {
    try {
      text = JSON.stringify(value, (key, val) =>
        (BULKY_KEYS.has(key) && typeof val === 'string' ? `[${key}: ${val.length} chars elided]` : val));
    } catch {
      text = String(value);
    }
  }
  // The QR SVG is the pairing payload in picture form (6.3: the QR is a bearer secret), so it is
  // dropped from the log even when it arrives inside a JSON string.
  text = text.replace(/"qrSvg":"(?:[^"\\]|\\.)*"/g, '"qrSvg":"[elided: bearer payload]"');
  if (text.length > LOG_VALUE_MAX_CHARS) text = `${text.slice(0, LOG_VALUE_MAX_CHARS)} …[${text.length - LOG_VALUE_MAX_CHARS} chars elided]`;
  return text;
};

const log = (tag, ...args) => {
  const ts = new Date().toISOString().slice(0, 19) + 'Z';
  const line = `${ts} [${tag}] ${args.map(renderArg).join(' ')}`;
  console.log(line);
  fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
  fs.appendFileSync(LOG_FILE, line + '\n');
};

// ------------------------------------------------------------------ login page
// The login-page server is a child of this script, and an interrupted run must not leave it
// holding the port: the first re-run from a documented command found exactly that orphan,
// and the second run then failed at step 2 because the port was already taken.
let loginProc = null;
function stopLoginServer() {
  if (loginProc && loginProc.exitCode === null && !loginProc.killed) {
    loginProc.kill('SIGTERM');
  }
  loginProc = null;
}
process.once('exit', stopLoginServer);
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.once(sig, () => {
    stopLoginServer();
    process.exit(128 + (sig === 'SIGINT' ? 2 : 15));
  });
}

async function startLoginPage() {
  const loginDir = path.join(here, 'login-page');
  if (!fs.existsSync(loginDir)) {
    fs.mkdirSync(loginDir, { recursive: true });
    fs.writeFileSync(path.join(loginDir, 'login.html'), `
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
<form id="login">
  <label>Username: <input type="text" name="username" autocomplete="username"></label><br>
  <label>Password: <input type="password" name="password" autocomplete="current-password"></label><br>
  <button type="submit">Sign in</button>
</form>
<script>document.getElementById('login').addEventListener('submit', e => { e.preventDefault(); document.body.dataset.submitted = 'yes'; })</script>
</body></html>`);
  }
  return new Promise((resolve, reject) => {
    const proc = spawn('python3', ['-m', 'http.server', String(LOGIN_PORT), '--directory', loginDir],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    loginProc = proc;
    let refusal = '';
    proc.stderr.on('data', (d) => {
      const text = String(d);
      // The bind error is named by port only: an absolute path here would reach a committed
      // receipt, and "Address already in use" is the case a stale login server produces.
      if (text.includes('Address already in use')) {
        refusal = `port ${LOGIN_PORT} is already in use`;
      }
    });
    proc.on('exit', (code) => {
      loginProc = null;
      reject(new Error(refusal || `login page server exited with code ${code}`));
    });
    // Readiness is measured by fetching the page, not by waiting for the server's startup
    // banner. python3 buffers that banner when its stderr is a pipe, so a banner-based wait
    // times out on a server that is serving fine - which is what an earlier version of this
    // function did. The fetch is the thing step 2 actually asserts.
    const deadline = Date.now() + 8000;
    const poll = async () => {
      while (Date.now() < deadline) {
        try {
          if ((await fetch(LOGIN_URL)).ok) {
            resolve();
            return;
          }
        } catch {
          // not listening yet
        }
        await sleep(200);
      }
      reject(new Error(refusal || `login page server did not serve ${LOGIN_ORIGIN} within 8 s`));
    };
    poll();
  });
}

// ------------------------------------------------------------------ CDP helper
class CdpClient {
  constructor(port) {
    this.port = port;
    this.nextId = 1;
    this.pending = new Map();
    this.socket = null;
  }
  async connect(timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    let lastError = null;
    while (Date.now() < deadline) {
      try {
        const version = await (await fetch(`http://127.0.0.1:${this.port}/json/version`)).json();
        this.browser = version.Browser ?? 'unknown';
        const wsUrl = version.webSocketDebuggerUrl;
        if (!wsUrl) throw new Error('no webSocketDebuggerUrl');
        this.socket = new WebSocket(wsUrl);
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => reject(new Error('CDP handshake timeout')), 10000);
          this.socket.addEventListener('open', () => { clearTimeout(timer); resolve(); });
          this.socket.addEventListener('error', () => reject(new Error('CDP WebSocket error')));
        });
        this.socket.addEventListener('message', (message) => {
          const payload = JSON.parse(String(message.data));
          if (payload.id !== undefined && this.pending.has(payload.id)) {
            const { resolve, reject } = this.pending.get(payload.id);
            this.pending.delete(payload.id);
            if (payload.error) reject(new Error(`CDP ${payload.method}: ${payload.error.message}`));
            else resolve(payload.result);
          }
        });
        return; // success
      } catch (err) {
        lastError = err.message;
        await sleep(500);
      }
    }
    throw new Error(`DevTools endpoint never came up on port ${this.port}: ${lastError}`);
  }
  send(method, params, sessionId, timeoutMs = 10000) {
    const id = this.nextId++;
    const body = { id, method, params };
    if (sessionId) body.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject });
      this.socket.send(JSON.stringify(body));
    });
  }
  async evaluate(expression, sessionId, timeoutMs = 10000) {
    const res = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId, timeoutMs);
    if (res.exceptionDetails) {
      const detail = res.exceptionDetails.exception
        ? res.exceptionDetails.exception.message || res.exceptionDetails.exception.description
        : res.exceptionDetails.text;
      throw new Error(`evaluated expression threw: ${detail}`);
    }
    return res.result ? res.result.value : undefined;
  }
  close() {
    try { this.socket && this.socket.close(); } catch { /* */ }
  }
}

// ------------------------------------------------------------------ main demo flow
async function main() {
  console.error('=== M1 End-to-End Demo ===');
  console.error(`Relay: ${RELAY_URL}`);
  console.error(`Login: ${LOGIN_ORIGIN}`);
  console.error(`Phone stand-in: Node.js test client (NOT Android device)`);
  console.error('');

  const runStartMs = Date.now();
  const results = { ok: 0, fail: 0, steps: [] };
  const assert = (name, condition, detail) => {
    results.steps.push({ name, ok: !!condition, detail });
    if (condition) { results.ok += 1; log('PASS', name); }
    else { results.fail += 1; log('FAIL', name, detail || ''); }
  };

  let chromeProc = null;

  try {
    // ===== Step 1: Verify relay health =====
    log('step', '1/18: Verify relay health');
    const health = await (await fetch(`${RELAY_URL}/health`)).json();
    assert('relay health ok', health.status === 'ok', JSON.stringify(health));

    // ===== Step 2: Start login page =====
    log('step', '2/18: Start login page');
    await startLoginPage();
    await sleep(1000);
    const loginHtml = await (await fetch(LOGIN_URL)).text();
    assert('login page served', loginHtml.includes('name="username"') && loginHtml.includes('name="password"'),
      `page bytes=${loginHtml.length}, usernameField=${loginHtml.includes('name="username"')}, ` +
      `passwordField=${loginHtml.includes('name="password"')}`);

    // ===== Step 3: Launch Chromium with extension =====
    log('step', '3/18: Launch Chromium with unpacked extension');
    if (!CHROME_BIN) throw new Error('POCKPASS_CHROME not set');
    const port = 9444;
    const profile = process.env.M1_PROFILE ?? PROFILE;

    // Copy the extension to a unique temp directory to force Chrome to load fresh service worker
    // bytecode (Chrome caches compiled SW code in the extension directory itself).
    if (!fs.existsSync(EXT_TEMP_DIR)) fs.mkdirSync(EXT_TEMP_DIR, { recursive: true });
    fs.cpSync(path.join(repoRoot, 'extension'), EXT_TEMP_DIR, { recursive: true, force: true });

    // The manifest points to 'background/service-worker.js'. Chrome caches compiled SW bytecode
    // by extension ID, not by directory. To force a fresh compile, we rename the service worker
    // file and update the manifest to point to the new name. Chrome has no cached bytecode for
    // the new filename, so it compiles from the current file content.
    const swSrc = path.join(EXT_TEMP_DIR, 'background', 'service-worker.js');
    const swDest = path.join(EXT_TEMP_DIR, 'background', 'service-worker-v3.js');
    fs.renameSync(swSrc, swDest);
    const manifestPath = path.join(EXT_TEMP_DIR, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    manifest.background.service_worker = 'background/service-worker-v3.js';
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

    // The copy pins its own manifest key, and the extension's own derivation maps that key to the id
    // Chrome must assign. Chrome for Testing ships its own extension service workers, and they show up
    // in /json/list even under --disable-extensions-except, so the id is derived here and then checked
    // against what Chrome reports: a bare "first chrome-extension target" scan can land on a bundled
    // worker that carries none of our code.
    const { extensionIdFromKeyBase64 } = await import(path.join(repoRoot, 'extension', 'protocol', 'ext-id.js'));
    const expectedExtId = (await extensionIdFromKeyBase64(manifest.key)).id;
    log('debug', `derived extension ID from the copied manifest key: ${expectedExtId}`);

    const extDir = EXT_TEMP_DIR;
    const chromeArgs = [
      '--headless=new',
      `--user-data-dir=${profile}`,
      '--load-extension=' + extDir,
      '--disable-extensions-except=' + extDir,
      '--enable-extensions',
      '--allow-extensions-in-headless',
      '--no-sandbox', '--no-zygote', '--disable-gpu',
      '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check',
      '--disable-component-update', '--disable-background-networking',
      '--remote-allow-origins=*',
      'about:blank',
    ];

    // 3a. Create the profile directory, write the install record for the derived id, and seed the
    // loopback grant into it - all before Chrome starts. Chrome reads this record when it registers
    // the extension, and a grant written after registration is not the grant the network layer applies.
    const prefsPath = path.join(profile, 'Default', 'Preferences');
    const prefsDir = path.dirname(prefsPath);
    if (!fs.existsSync(prefsDir)) fs.mkdirSync(prefsDir, { recursive: true });
    if (!fs.existsSync(prefsPath)) {
      fs.writeFileSync(prefsPath, JSON.stringify({
        extensions: {
          settings: {
            [expectedExtId]: {
              granted_permissions: { api: [], explicit_host: [], manifest_permissions: [], scriptable_host: [] },
              active_permissions: { api: [], explicit_host: [], manifest_permissions: [], scriptable_host: [] },
            },
          },
        },
      }));
    }
    let seeded = null;
    try {
      seeded = seedLoopbackGrant(profile, expectedExtId);
    } catch (err) {
      log('debug', 'seed failed:', String(err));
    }
    assert('loopback host permission seeded in test profile',
      Array.isArray(seeded) && seeded.includes('http://127.0.0.1/*'),
      seeded === null ? 'grant seed failed: no extension record to seed'
        : `explicit_host entries=${seeded.length}, pattern seeded=http://127.0.0.1/*`);

    // 3c. The real demo browser, on the seeded profile.
    chromeProc = spawn(CHROME_BIN, [...chromeArgs, `--remote-debugging-port=${port}`], { stdio: ['ignore', 'pipe', 'pipe'] });
    let chromeStderr = '';
    chromeProc.stderr.on('data', (d) => { chromeStderr += String(d); });
    await sleep(5000);

    const cdp = new CdpClient(port);
    await cdp.connect();
    assert('CDP connected', cdp.socket !== null && cdp.socket.readyState === 1,
      `browser=${cdp.browser ?? 'unknown'}, DevTools endpoint reachable on the loopback debug port`);

    // Confirm Chrome assigned the id the copied manifest key derives to, and use only that target.
    // Chrome for Testing lists its own bundled extension service workers here too, so the match is on
    // the derived id, not on "the first chrome-extension:// target".
    await sleep(3000);
    let targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    let extId = null;
    for (const t of targets) {
      const m = (t.url || '').match(/^chrome-extension:\/\/([a-z]{32})\//);
      if (m && m[1] === expectedExtId) { extId = m[1]; break; }
    }
    if (!extId) {
      log('debug', 'targets:', JSON.stringify(targets.map(t => ({ type: t.type, url: t.url }))));
      throw new Error(`no Chrome target for the extension id the copied manifest key derives to (${expectedExtId})`);
    }
    assert('extension id Chrome assigned matches the copied manifest key', extId === expectedExtId,
      `discovered=${extId}, derived from the copied manifest key=${expectedExtId}`);

    // Open the extension popup page once and keep it attached. It serves two purposes: it wakes the
    // MV3 worker when Chrome has idle-terminated it, and it is the page the Cancel button is pressed
    // from in step 15, so the cancellation goes through the popup's own chrome.runtime.onMessage path
    // rather than a shortcut into the worker.
    const popupTarget = await cdp.send('Target.createTarget', { url: `chrome-extension://${extId}/popup/popup.html` });
    const popupSession = (await cdp.send('Target.attachToTarget', { targetId: popupTarget.targetId, flatten: true })).sessionId;
    assert('extension popup page loaded', !!popupTarget.targetId,
      `popup targetId=${popupTarget.targetId}, url=chrome-extension://${extId}/popup/popup.html`);

    // Wait for the extension service worker to appear.
    await sleep(3000);
    targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    let workerTarget = targets.find((t) => t.type === 'service_worker' && t.url.includes(extId));
    if (!workerTarget) {
      log('debug', 'no worker yet, waking via popup page');
      await cdp.evaluate(
        `new Promise((resolve) => { chrome.runtime.sendMessage({ type: 'pockpass:status' }, () => resolve('sent')); })`,
        popupSession, 8000,
      ).catch(() => { /* wake attempt only */ });
      for (let i = 0; i < 15 && !workerTarget; i++) {
        await sleep(1000);
        targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
        workerTarget = targets.find((t) => t.type === 'service_worker' && t.url.includes(extId));
      }
    }
    if (!workerTarget) {
      log('debug', 'targets:', JSON.stringify(targets.map(t => ({ type: t.type, url: t.url }))));
      log('debug', 'chrome stderr:', chromeStderr.substring(0, 500));
    }
    assert('extension service worker loaded', !!workerTarget,
      workerTarget ? `target type=${workerTarget.type}, url=${workerTarget.url}` : 'no service worker target in the target list');

    // Attach to the worker to get a session for evaluation
    const workerAttach = await cdp.send('Target.attachToTarget', {
      targetId: workerTarget.id ?? workerTarget.targetId,
      flatten: true,
    });
    const workerSession = workerAttach.sessionId;

    // Diagnostic: check which version of the service worker Chrome loaded.
    // If the old version is loaded, force a restart to pick up the new code.
    let workerVersion = null;
    try {
      workerVersion = await cdp.evaluate(`self.pockpassWorker ? self.pockpassWorker.getWorkerVersion() : null`, workerSession, 5000);
    } catch (err) {
      log('debug', 'getWorkerVersion call failed:', String(err));
    }
    log('debug', `loaded worker version=${workerVersion ?? 'undefined'}`);
    if (workerVersion !== 'v4-badge-targeted-fill') {
      log('debug', 'old worker code detected, attempting CDP restart');
      try {
        await cdp.send('ServiceWorker.restartWorker', { targetId: workerTarget.id ?? workerTarget.targetId });
        await sleep(3000);
        targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
        workerTarget = targets.find((t) => t.type === 'service_worker' && t.url.includes(extId));
        if (workerTarget) {
          log('debug', 'service worker restarted, re-attaching');
          const workerAttach2 = await cdp.send('Target.attachToTarget', {
            targetId: workerTarget.id ?? workerTarget.targetId,
            flatten: true,
          });
          const newSession = workerAttach2.sessionId;
          const newVersion = await cdp.evaluate(`self.pockpassWorker ? self.pockpassWorker.getWorkerVersion() : null`, newSession, 5000).catch(() => null);
          log('debug', `restarted worker version=${newVersion ?? 'undefined'}`);
          if (newVersion === 'v3-no-warmup-manual-seed') {
            workerSession = newSession;
            log('debug', 'restart succeeded — new code is loaded');
          } else {
            log('debug', 'restart did not load new code, continuing with current session');
          }
        } else {
          log('debug', 'service worker did not restart, continuing with current session');
        }
      } catch (err) {
        log('debug', 'CDP restart failed (non-fatal):', String(err));
      }
    } else {
      log('debug', 'new worker code confirmed loaded');
    }

    // One poll loop for every "wait until the worker says X" gate. A fixed sleep is how the first run of
    // this demo read the state after the credential wipe instead of during the fill, and how it sent the
    // credential before the extension's own socket was open: both raced, and both now wait for the fact.
    const pollWorker = async (label, maxMs, done) => {
      let snap = null;
      let waited = 0;
      while (waited < maxMs) {
        const status = JSON.parse(await cdp.evaluate(
          `self.pockpassWorker ? JSON.stringify(self.pockpassWorker.status()) : null`, workerSession, 3000));
        snap = status?.snapshot ?? null;
        if (done(snap)) return { snap, waited, timedOut: false };
        await sleep(500);
        waited += 500;
        log('debug', `poll ${label}: phase=${snap?.phase} ack=${snap?.ackSent} (waited=${waited}ms)`);
      }
      return { snap, waited, timedOut: true };
    };

    // The same shape for the relay's own view, used by the cleanup gates.
    const pollRelay = async (label, maxMs, done) => {
      let health = null;
      let waited = 0;
      while (waited < maxMs) {
        health = await (await fetch(`${RELAY_URL}/health`)).json();
        if (done(health)) return { health, waited, timedOut: false };
        await sleep(500);
        waited += 500;
        log('debug', `poll ${label}: active_sessions=${health.active_sessions} (waited=${waited}ms)`);
      }
      return { health, waited, timedOut: true };
    };


    // ===== Step 4: Open login page in a tab =====
    log('step', '4/18: Open login page in tab');
    // Create tab from within extension context to get a real Chrome tab ID
    // chrome.tabs.create is callback-based, so we wrap it
    const createTabResult = await cdp.evaluate(
      `new Promise(resolve => chrome.tabs.create({ url: '${LOGIN_URL}' }, tab => resolve(tab ? { id: tab.id, url: tab.url } : null)))`,
      workerSession,
      10000,
    );
    const tabId = createTabResult?.id;
    // chrome.tabs.create callback may not populate url immediately; use LOGIN_URL as fallback
    const tabUrl = createTabResult?.url || LOGIN_URL;
    await sleep(1000);
    assert('login tab opened', !!tabId, `tabId=${tabId}`);

    // ===== Step 5: Verify host permission for the loopback origin =====
    log('step', '5/18: Verify host permission in the extension');
    const grantedNow = await cdp.evaluate(
      `(async () => chrome.permissions.contains({ origins: ['http://127.0.0.1/*'] }))()`,
      workerSession, 10000,
    );
    assert('host permission granted for 127.0.0.1', grantedNow === true,
      `chrome.permissions.contains returned ${JSON.stringify(grantedNow)}`);
    // Diagnostic the next failure needs: the worker builds its pattern from `new URL(origin).host`, which
    // keeps a non-default port, while Chrome match patterns are documented not to carry ports. Ask Chrome
    // what it answers for both shapes and record the answer, so a `host_permission_required` refusal is
    // readable instead of a guess.
    const patternProbe = await cdp.evaluate(
      `(async () => { const pats = ['http://127.0.0.1/*', 'http://127.0.0.1:${LOGIN_PORT}/*']; const out = []; ` +
      `for (const p of pats) { const g = await chrome.permissions.contains({ origins: [p] }); ` +
      `out.push({ pattern: p, granted: g, lastError: chrome.runtime.lastError ? chrome.runtime.lastError.message : null }); } ` +
      `return JSON.stringify(out); })()`,
      workerSession, 10000);
    log('debug', 'permission pattern probe:', patternProbe);

    // ===== Step 6: Start pairing session =====
    log('step', '6/18: Start pairing session through extension');
    if (!EXT_TOKEN || EXT_TOKEN.length < 32) {
      throw new Error(`M1_EXT_TOKEN must be a 32+ char provisioned value, got ${EXT_TOKEN?.length || 0} chars`);
    }
    // The call the popup makes when its Start button is pressed, sent as one expression to the
    // worker. The token value is interpolated into the expression but never logged: the log line
    // below records only the length (§11.4 keeps the token out of evidence).
    const pairingExpr = startPairingExpression(tabId, tabUrl);
    log('debug', 'startPairing expression chars:', pairingExpr.length, 'token chars:', EXT_TOKEN.length);

    const pairingResult = await cdp.evaluate(pairingExpr, workerSession, 15000);
    const pairing = JSON.parse(pairingResult);
    // A failed pairing is reported by the worker as { ok: false, error, reason }. Those two codes are the
    // most informative fact the worker returns, and until now the harness did not print them: a failure
    // showed up as a row of `undefined` values, which told the reader nothing about which precondition
    // was unmet. Printing the codes is evidence about a refusal, not a credential (§11.4).
    log('debug', 'startPairing returned:', JSON.stringify({
      ok: pairing.ok, error: pairing.error ?? null, reason: pairing.reason ?? null,
      originCanonical: pairing.originCanonical ?? null, keys: Object.keys(pairing).sort(),
    }));
    // The QR payload is a bearer string (session id + recipient public key + origin + expiry), so the
    // evidence records its shape and a fingerprint instead of the payload itself.
    assert('pairing started', pairing.ok === true,
      `error=${pairing.error ?? 'none'}, reason=${pairing.reason ?? 'none'}, ` +
      `sessionId=${pairing.sessionId}, originCanonical=${pairing.originCanonical}, expiresAt=${pairing.expiresAt}, ` +
      `qrPayloadChars=${pairing.qrPayloadText ? pairing.qrPayloadText.length : 0}, ` +
      `qrPayloadSha256=${pairing.qrPayloadText ? createHash('sha256').update(pairing.qrPayloadText).digest('hex').slice(0, 12) : 'none'}, ` +
      `qrVersion=${pairing.qrVersion}, autoFill=${pairing.autoFill}`);

    // Debug: check extension state right after startPairing
    const initStatus = await cdp.evaluate(
      `JSON.stringify(self.pockpassWorker ? self.pockpassWorker.status() : null)`,
      workerSession, 3000,
    );
    log('debug', 'extension state after startPairing:', initStatus);
    log('debug', 'chrome stderr after pairing:', chromeStderr.substring(0, 1000));

    // ===== Step 7: Read QR payload =====
    log('step', '7/18: Read QR payload');
    assert('QR payload generated', pairing.qrPayloadChars > 0, `qrPayloadChars=${pairing.qrPayloadChars}`);
    const qrText = pairing.qrPayloadText || '';
    assert('QR text available', qrText.length > 0, `qrPayloadChars=${qrText.length}`);

    const { decodePairingQrText } = await import(path.join(repoRoot, 'extension', 'protocol', 'qr.js'));
    const payload = decodePairingQrText(qrText);
    assert('QR decoded', payload.sessionIdHex.length === 32 && payload.publicKeyHex.length === 64,
      `sessionId=${payload.sessionIdHex?.length}, publicKey=${payload.publicKeyHex?.length}`);

    log('debug', `session_id: ${payload.sessionIdHex}`);
    log('debug', `public_key: ${payload.publicKeyHex.substring(0, 16)}...`);
    log('debug', `origin: ${payload.origin}`);
    log('debug', `expiry: ${payload.expiryUnix}`);

    // ===== Step 8: Node phone stand-in connects to relay =====
    log('step', '8/18: Node phone stand-in connects to relay');
    const wsUrl = `${RELAY_URL}/connect?session_id=${payload.sessionIdHex}&role=phone`;
    const phoneWs = new globalThis.WebSocket(wsUrl); // phone sends no Origin header (section 5.3)

    const phoneFrames = [];
    const phoneBinary = [];
    await new Promise((resolve, reject) => {
      phoneWs.addEventListener('open', resolve);
      phoneWs.addEventListener('error', reject);
      phoneWs.addEventListener('message', async (event) => {
        const raw = event.data;
        if (typeof raw === 'string') {
          phoneFrames.push(raw);
          try {
            const parsed = JSON.parse(raw);
            log('phone', 'text frame:', parsed.type, parsed.status || parsed.role || '');
          } catch { log('phone', 'text frame:', raw.length, 'chars (not JSON)'); }
          return;
        }
        // Node 22's built-in WebSocket delivers binary frames as Blob. They are kept as bytes:
        // the credential and the ack are binary frames, and the ack is opened below.
        const bytes = Buffer.from(raw instanceof Blob ? await raw.arrayBuffer() : raw);
        phoneBinary.push(bytes);
        log('phone', 'binary frame:', bytes.length, 'bytes');
      });
    });

    // The phone does not send an auth frame (section 5.3: only the extension authenticates).
    // It sends the credential binary frame directly.
    await sleep(1000); // Wait for peer_joined
    assert('phone connected to relay', true, 'phone WS open');

    // ===== Step 9: Encrypt credential with HPKE =====
    log('step', '9/18: Encrypt credential with HPKE');
    const { createSuite, createSenderContext, sealCredential, deriveEphemeralKeyPair } = await import(
      path.join(repoRoot, 'extension', 'protocol', 'hpke.js')
    );
    const { buildCredential } = await import(
      path.join(repoRoot, 'extension', 'protocol', 'credential.js')
    );
    const { buildInfo } = await import(
      path.join(repoRoot, 'extension', 'protocol', 'info.js')
    );

    const credentialTable = buildCredential({ username: USERNAME, password: PASSWORD });
    const infoBytes = await buildInfo({
      sessionIdHex: payload.sessionIdHex,
      origin: payload.origin,
      expiryHex: payload.expiryUnix.toString(16).padStart(8, '0'),
    });
    const suite = createSuite();
    // Derive an ephemeral key pair for the sender (phone side).
    // Using a fixed seed for reproducibility in the demo.
    const ephemeral = await deriveEphemeralKeyPair(suite, '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
    const recipientPublicKey = Buffer.from(payload.publicKeyHex, 'hex');
    const senderCtx = await createSenderContext({
      suite,
      recipientPublicKey,
      infoBytes,
      ephemeralKeyPair: ephemeral.keyPair,
    });
    const sealed = await sealCredential(senderCtx.sender, credentialTable);

    // Build binary frame: encapsulation || ciphertext
    const binaryFrame = Buffer.concat([senderCtx.encapsulation, sealed]);
    assert('credential sealed', binaryFrame.length > 0, `binaryFrame length=${binaryFrame.length}`);

    // ===== Step 10: Transfer encrypted credential through relay =====
    log('step', '10/18: Transfer encrypted credential through relay');
    // Wait until the extension's own socket is attached. startPairing opens it asynchronously, and
    // sending before that is what produced the relay's frame_rejected reason=no_peer line in the first
    // run of this demo: the phone was ready, the browser side was not.
    const attached = await pollWorker('extension socket open', 15000,
      (snap) => snap?.authResultStatus === 'ok' || (snap?.phase && snap.phase !== 'init' && snap.phase !== 'connecting'));
    if (attached.timedOut) throw new Error('the extension never attached to the relay within 15s');
    log('debug', `extension attached after ${attached.waited}ms: phase=${attached.snap?.phase}`);
    phoneWs.send(binaryFrame); // a Buffer is sent as a binary frame (§5.4)
    assert('credential sent', true, `binary frame of ${binaryFrame.length} bytes sent to the relay`);

    // ===== Step 11: Extension receives and decrypts =====
    log('step', '11/18: Extension receives and decrypts credential');
    // Poll the worker until the pairing reports an ack (or the window runs out): with autoFill on the
    // worker fills and closes within a few hundred ms of the frame, so a fixed sleep can read the state
    // after the wipe instead of during the fill.
    // phase closed is the end of the pairing: the worker reaches it only after the credential has been
    // opened, filled and acked. closeInfo is null before that, so the predicate tests the phase.
    const delivered = await pollWorker('credential delivered', 20000,
      (snap) => snap?.phase === 'closed' || snap?.ackSent === true);
    const snap = delivered.snap;
    log('debug', `extension state after transfer (${delivered.waited}ms, timedOut=${delivered.timedOut}):`, snap);

    // `fillSucceeded` is the decryption evidence: the worker only reaches the fill step after opening
    // the sealed credential with the recipient private key it generated in step 6, and the plaintext
    // credential is handed straight to chrome.scripting inside the worker (service-worker.js
    // fillCredential); it never passes through the relay.
    assert('credential opened at the endpoint', snap?.fillSucceeded === true,
      `fillSucceeded=${snap?.fillSucceeded}, phase=${snap?.phase}`);
    assert('pairing closed as credential_delivered', snap?.closeInfo?.reason === 'credential_delivered',
      JSON.stringify(snap?.closeInfo));
    assert('no credential material is exposed after the fill', snap?.hasPassword === false && snap?.credentialReady === false,
      `hasPassword=${snap?.hasPassword}, credentialReady=${snap?.credentialReady}`);

    // ===== Step 12: Verify extension sent ack =====
    log('step', '12/18: Verify extension sent ack');
    assert('extension sent ack', snap?.ackSent === true, `ackSent=${snap?.ackSent}, ackStatus=${snap?.ackStatus}`);
    const ackFrames = phoneBinary.filter((bytes) => bytes.length === 59); // ACK_FRAME_BYTES
    assert('phone received exactly one ack frame', ackFrames.length === 1,
      `binary frame lengths to the phone: ${phoneBinary.map((b) => b.length).join(', ') || 'none'}`);
    const { exportValue } = await import(path.join(repoRoot, 'extension', 'protocol', 'hpke.js'));
    const { openAck } = await import(path.join(repoRoot, 'extension', 'protocol', 'ack.js'));
    const { EXPORTER_CONTEXT } = await import(path.join(repoRoot, 'extension', 'protocol', 'info.js'));
    // The ack key is the 4.7 exporter of the same HPKE context, re-derived here on the sender (phone)
    // side: only a peer holding the session's HPKE material can open the frame the extension sealed.
    const ackKey = await exportValue(senderCtx.sender, EXPORTER_CONTEXT, 32);
    const openedAck = await openAck({
      frameBytes: new Uint8Array(ackFrames[0]),
      ackKeyBytes: ackKey,
      sessionIdHex: payload.sessionIdHex,
    });
    assert('ack opens under the phone exporter key', openedAck.status === 0 && openedAck.errorCode === 0,
      `status=${openedAck.status}, errorCode=${openedAck.errorCode}, sessionPrefix=${openedAck.sessionPrefixHex}`);
    assert('ack answers this session', openedAck.sessionPrefixHex === payload.sessionIdHex.slice(0, 8),
      `ack prefix=${openedAck.sessionPrefixHex}, session=${payload.sessionIdHex.slice(0, 8)}`);

    // ===== Step 13: Verify form filled but not submitted =====
    log('step', '13/18: Verify form filled but not submitted');
    // Get the tab's target for evaluation
    const tabTargets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const tabTarget = tabTargets.find((t) => t.url.includes(LOGIN_PORT));
    assert('login tab target found', !!tabTarget,
      tabTarget ? `target type=${tabTarget.type}, url=${tabTarget.url}` : 'no page target for the login origin');

    let tabSession = null;
    if (tabTarget) {
      const attachResult = await cdp.send('Target.attachToTarget', {
        targetId: tabTarget.id ?? tabTarget.targetId,
        flatten: true,
      });
      tabSession = attachResult.sessionId;
    }

    const fillCheck = await cdp.evaluate(
      `JSON.stringify({ username: document.querySelector('[autocomplete="username"]')?.value || '', password: document.querySelector('input[type="password"]')?.value || '' })`,
      tabSession,
      5000,
    );
    const fillState = JSON.parse(fillCheck);
    // Only the comparison is printed. The password literal stays out of the committed evidence log,
    // which is the same rule step 14 enforces against the relay's own log.
    const fingerprint = (value) => createHash('sha256').update(value).digest('hex').slice(0, 12);
    assert('username filled', fillState.username === USERNAME, `username="${fillState.username}"`);
    assert('password filled', fillState.password === PASSWORD,
      `passwordMatch=${fillState.password === PASSWORD}, length=${fillState.password.length}, pageSha256=${fingerprint(fillState.password)}, expectedSha256=${fingerprint(PASSWORD)}`);

    // Verify no submit happened
    const submitCheck = await cdp.evaluate(
      `document.body.dataset.submitted || 'no'`,
      tabSession,
      5000,
    );
    assert('form not submitted', submitCheck !== 'yes', `submitted=${submitCheck}`);

    // ===== Step 14: Relay logs carry no credential =====
    log('step', '14/18: Verify the credential is not in the relay logs');
    // The relay logs to its own stdout, so the harness reads the container log. This is the assertion
    // the design cares about most: the relay forwards ciphertext only (§5.4), and a log line is the
    // one place a credential could leak without changing any forwarded byte.
    const readRelayLog = () => {
      const result = spawnSync('docker', ['logs', RELAY_CONTAINER], { encoding: 'utf8', timeout: 15000 });
      return `${result.stdout ?? ''}${result.stderr ?? ''}`;
    };
    let relayLogs = '';
    try {
      relayLogs = readRelayLog();
    } catch {
      log('WARN', 'could not read the relay log from the container');
    }
    const passwordPresent = relayLogs.includes(PASSWORD);
    const usernamePresent = relayLogs.includes(USERNAME);
    assert('credential absent from relay logs', !passwordPresent && !usernamePresent,
      `passwordPresent=${passwordPresent}, usernamePresent=${usernamePresent}, ` +
      `relayLogBytes=${relayLogs.length}, relayLogLines=${relayLogs.split('\n').filter((line) => line.length > 0).length}`);

    // ===== Step 15: Cancellation cleanup =====
    // The relay caps WebSocket connect attempts at five per minute per IP (§5.6), and the demo has
    // already used two of them (extension socket, phone socket). The gates below add four more: the
    // second pairing's extension socket, the rejoin probe after cancellation, and the two joins in the
    // expiry gate. Waiting out the window is the honest way to stay inside the limit; the limit is not
    // raised and the relay is not restarted, because a restarted relay would make the cleanup evidence
    // worthless.
    log('step', '15/18: A cancelled pairing leaves nothing behind');
    log('debug', 'waiting out the §5.6 connect window (65 s) before the cleanup gates');
    await sleep(65000);
    // §4 evidence, taken inside the worker's own context: what a browser client is allowed to close with.
    // WHATWG WebSocket.close() accepts 1000 or 3000-4999 from the client side; 1001 is the code the relay
    // uses for the peer a closing client leaves behind (§5.4.5). Recorded, not asserted: the demo has to
    // report what Chrome answers, because the extension used to ask for 1001 and the answer was a throw.
    const closeCodeProbe = JSON.parse(await cdp.evaluate(`(() => {
      const probeSocket = new WebSocket('ws://127.0.0.1:8099/close-code-probe');
      const attempt = (code) => {
        try { probeSocket.close(code); return 'accepted'; } catch (error) { return error.name + ': ' + error.message; }
      };
      const close1001 = attempt(1001);
      probeSocket.close(1000);
      return JSON.stringify({ close1001 });
    })()`, workerSession, 8000));
    log('probe', 'what Chrome accepts as a client close code:', JSON.stringify(closeCodeProbe));
    const cancelPairing = JSON.parse(await cdp.evaluate(startPairingExpression(tabId, tabUrl), workerSession, 15000));
    assert('second pairing started', cancelPairing.ok === true,
      `sessionId=${cancelPairing.sessionId}, originCanonical=${cancelPairing.originCanonical}, ` +
      `qrPayloadChars=${cancelPairing.qrPayloadText ? cancelPairing.qrPayloadText.length : 0}, ` +
      `qrPayloadSha256=${cancelPairing.qrPayloadText ? createHash('sha256').update(cancelPairing.qrPayloadText).digest('hex').slice(0, 12) : 'none'}`);
    const cancelPayload = decodePairingQrText(cancelPairing.qrPayloadText ?? '');
    // Cancel a pairing that is really attached. Cancelling before the extension's socket had opened
    // would only prove that an unused session expires: the relay removes a session when a peer that was
    // there goes away, and that is the case a user's Cancel button produces.
    const reattached = await pollWorker('second pairing attached', 15000, (snap) => snap?.authResultStatus === 'ok');
    assert('second pairing attached to the relay', !reattached.timedOut,
      `phase=${reattached.snap?.phase}, authResultStatus=${reattached.snap?.authResultStatus}`);
    const beforeCancelHealth = await (await fetch(`${RELAY_URL}/health`)).json();
    assert('attached pairing counts as an active relay session', beforeCancelHealth.active_sessions >= 1,
      `active_sessions=${beforeCancelHealth.active_sessions}`);
    // The Cancel button's own message: sent from the popup page through chrome.runtime.onMessage, which
    // is the path a real click takes (§6.2b).
    const cancelResponse = await cdp.evaluate(
      `new Promise((res) => chrome.runtime.sendMessage({ type: 'pair:cancel' }, (r) => res(JSON.stringify(r ?? { ok: false }))))`,
      popupSession, 8000,
    );
    assert('cancel accepted by the worker', JSON.parse(cancelResponse)?.ok === true, cancelResponse);
    const cancelled = await pollWorker('cancel', 10000, (snap) => snap === null);
    assert('worker has no active pairing after cancel', cancelled.snap === null,
      JSON.stringify(cancelled.snap?.phase ?? cancelled.snap));
    const cleared = await pollRelay('cancelled session gone', 10000, (h) => h.active_sessions === 0);
    assert('cancelled session removed from the relay', !cleared.timedOut,
      `active_sessions=${cleared.health?.active_sessions} after ${cleared.waited}ms`);
    const cancelJoin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${cancelPayload.sessionIdHex}&role=phone`);
    assert('cancelled session cannot be rejoined',
      cancelJoin.status === 403 && cancelJoin.body.includes('session_unavailable'),
      `status=${cancelJoin.status}, body=${cancelJoin.body}`);

    // ===== Step 16: Expired sessions cannot transfer =====
    log('step', '16/18: An expired session cannot be joined');
    // A relay-side gate the harness drives directly, because the rule lives in the relay: §5.2 caps ttl
    // at 120 s and §9 refuses an expired session with the same answer as an unknown one. The harness
    // plays the extension here (Origin plus X-Ext-Token on POST /session, which is what
    // relay/relay_test.go does for the same rule) and joins as a phone, with no Origin header (§5.3).
    const shortSessionId = newSessionIdHex();
    const shortSession = await fetch(`${RELAY_URL}/session`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-ext-token': EXT_TOKEN,
        origin: `chrome-extension://${extId}`,
      },
      body: JSON.stringify({ session_id: shortSessionId, ttl: 1 }),
    });
    assert('short-lived session created', shortSession.status === 201, `status=${shortSession.status}`);
    const liveJoin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${shortSessionId}&role=phone`);
    assert('session is joinable before it expires', liveJoin.status === 101,
      `status=${liveJoin.status}, body=${liveJoin.body}`);
    await sleep(2500);
    const expiredJoin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${shortSessionId}&role=phone`);
    assert('expired session refused a join',
      expiredJoin.status === 403 && expiredJoin.body.includes('session_unavailable'),
      `status=${expiredJoin.status}, body=${expiredJoin.body}`);
    const expiredGone = await pollRelay('expired session gone', 10000, (h) => h.active_sessions === 0);
    assert('expired session is not counted as active', !expiredGone.timedOut,
      `active_sessions=${expiredGone.health?.active_sessions} after ${expiredGone.waited}ms`);

    // ===== Step 17: The phone socket is closed by the phone =====
    log('step', '17/18: Close the phone stand-in socket');
    // WHATWG WebSocket.close() accepts 1000 or 3000-4999 from a client; 1001 is the peer's own "going
    // away" code and Node rejects it as a client code. The point of the step is that the phone hangs
    // up cleanly, so the relay's own closure reason can be read in step 18.
    log('debug', `phone stand-in socket state before close: readyState=${phoneWs.readyState} ` +
      `(0 connecting, 1 open, 2 closing, 3 closed)`);
    phoneWs.close(1000);
    await sleep(2000);

    // ===== Step 18: Nothing is left on the relay =====
    log('step', '18/18: Final relay state after completion, cancellation and expiry');
    const finalHealth = await (await fetch(`${RELAY_URL}/health`)).json();
    assert('relay sessions cleaned up', finalHealth.active_sessions === 0,
      `active_sessions=${finalHealth.active_sessions}`);
    // The closure labels are the §4 evidence: which peer went away first, what the read error said, and
    // what the relay did with the session afterwards. Recorded, not asserted: they describe what the
    // relay reported, and the demo must not invent an expectation the protocol does not state.
    const finalLogs = readRelayLog();
    // docker logs keeps the whole history across restarts, so the counts below are limited to lines
    // stamped at or after this run started. The credential scan is deliberately *not* limited that way:
    // it covers every line the relay has ever written.
    const runScoped = finalLogs.split('\n').filter((line) => {
      const stamp = line.match(/"time":"([^"]+)"/);
      return stamp && Date.parse(stamp[1]) >= runStartMs;
    });
    const eventCounts = {};
    for (const line of runScoped) {
      const match = line.match(/"msg":"([a-z_]+)"/);
      if (match) eventCounts[match[1]] = (eventCounts[match[1]] ?? 0) + 1;
    }
    log('relay', `event counts since ${new Date(runStartMs).toISOString()}:`, eventCounts);
    for (const line of runScoped) {
      if (/peer_closed|frame_rejected|session_expired|phase_deadline|relay_error/.test(line)) log('relay', line.trim());
    }
    assert('final relay log still carries no credential',
      !finalLogs.includes(PASSWORD) && !finalLogs.includes(USERNAME),
      `relayLogBytes=${finalLogs.length}`);

    // Close Chromium
    chromeProc.kill('SIGTERM');
    await sleep(2000);
    cdp.close();

    // ===== Final summary =====
    const summary = [
      '',
      '=== M1 Demo Results ===',
      `Steps: ${results.ok} passed, ${results.fail} failed, ${results.ok + results.fail} total`,
      ...results.steps.map((step) =>
        `  [${step.ok ? 'PASS' : 'FAIL'}] ${step.name}${step.detail ? ': ' + step.detail : ''}`),
      'Phone stand-in: Node.js test client (NOT Android device)',
      'GitHub Actions: NOT VERIFIED (no CI push)',
    ];
    for (const line of summary) log('summary', line);

    process.exit(results.fail > 0 ? 1 : 0);

  } catch (error) {
    log('ERROR', error && error.message ? error.message : String(error));
    console.error('Demo failed:', error);
    process.exit(1);
  } finally {
    stopLoginServer();
    if (chromeProc) {
      try { chromeProc.kill('SIGKILL'); } catch { /* */ }
    }
    // Clean up the temp extension directory used to force fresh SW load.
    try { fs.rmSync(EXT_TEMP_DIR, { recursive: true, force: true }); } catch { /* */ }
  }
}

main();
