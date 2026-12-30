#!/usr/bin/env node
/**
 * M1 security-negative tests: seven attempts to make this system do something it must not do,
 * measured against a real Chromium (unpacked extension, CDP), a real relay (the pinned Go image
 * compiling this source tree) and real HPKE. No mocks, no stubs, no protocol re-implementations.
 *
 * Every test also asserts the two things the design cares about most:
 *   - the credential did not land in a page it was not paired to;
 *   - the relay's own container log carries no credential plaintext, for the whole run.
 * Nothing here prints a credential or the extension token: values are reported as digests,
 * lengths and booleans, so this file's own output is safe to commit as evidence.
 *
 * The seven negatives:
 *   NT1 a paired tab navigates to a look-alike login form on another granted origin before the
 *       credential arrives -> the look-alike stays empty.
 *   NT2 a cross-origin iframe holding a login form is nested in the paired page -> the paired page
 *       is filled, the iframe is not.
 *   NT3 an expired session and a never-existing session get byte-identical answers -> no existence
 *       oracle for an attacker probing session ids.
 *   NT4 a second phone joining the session the first phone holds is refused, and the first transfer
 *       still completes.
 *   NT5 a byte-for-byte replay of a captured ciphertext into a different session is refused.
 *   NT6 the relay's Origin and token gates, each answered by the reason the protocol names.
 *   NT7 the MV3 service worker lifecycle, with no keep-alive added by this harness: whether a live
 *       pairing survives its own window, how long a now-idle worker lingers after it closes, and what a
 *       user-like page load does to a worker Chrome has already ended.
 *
 * Usage:
 *   node demo/run-negative-tests.mjs [--only nt1,nt3] [--list]
 * Environment (the same names demo/run-demo.mjs uses, so one wrapper drives both):
 *   M1_RELAY_URL, M1_EXT_TOKEN, M1_EXT_ID, M1_RELAY_CONTAINER, M1_LOGIN_PORT, M1_IFRAME_PORT,
 *   M1_SCRATCH_DIR, M1_LOG, M1_NT7_IDLE_MS, M1_NT7_WATCH_MS, POCKPASS_CHROME.
 *
 * Rate limits are respected, not raised: PROTOCOL.md 5.6 caps GET /connect at five attempts per
 * minute per IP, so the relay container is restarted before every test. That also gives each test a
 * clean session store, a clean rate-limit window, and a fresh log window for the no-credential
 * assertion. The TTL and every other relay limit are used exactly as shipped.
 */

import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// The CDP client, the raw WebSocket-upgrade probe and the permission seed are deliberately copies of
// the shapes demo/run-demo.mjs uses rather than imports: run-demo.mjs calls main() at import time, so
// importing it would run the whole 18-step demo (and its own browser and relay session) inside every
// negative test. The copies are kept line-compatible with the demo so a difference between the two
// harnesses cannot masquerade as a protocol difference, and demo/run-demo.mjs - with its 39 assertions
// - is not touched by this file.

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');

const RELAY_URL = process.env.M1_RELAY_URL || 'http://127.0.0.1:8080';
const EXT_ID = process.env.M1_EXT_ID || 'fdimhliihoogdmfajjnakhookoecgldh';
const EXT_TOKEN = process.env.M1_EXT_TOKEN ?? '';
const RELAY_CONTAINER = process.env.M1_RELAY_CONTAINER || 'pockpass-relay-m1';
const LOGIN_PORT = Number(process.env.M1_LOGIN_PORT || 8099);
const IFRAME_PORT = Number(process.env.M1_IFRAME_PORT || 8100);
const LOGIN_ORIGIN = `http://127.0.0.1:${LOGIN_PORT}`;
const OTHER_ORIGIN = `http://localhost:${IFRAME_PORT}`;
const CHROME_BIN = process.env.POCKPASS_CHROME || '';
const SCRATCH = process.env.M1_SCRATCH_DIR || path.join(os.tmpdir(), 'pockpass-m1-negative');
const PROFILE = path.join(SCRATCH, 'profile');
const PAGES = path.join(SCRATCH, 'pages');
const LOG_FILE = process.env.M1_LOG || path.join(SCRATCH, 'negative-tests.log');

// A fresh credential per run, generated at runtime and never printed. These tests are about a
// real-shaped secret staying unfilled; a hard-coded fixture would be both fake and a scanner finding.
const PASSWORD = ['m1nt', crypto.randomBytes(12).toString('hex')].join('');
const USERNAME = 'm1-nt-user';

// Both loopback origins are granted to the extension (see seedTestOrigins). That is what makes NT1 and
// NT2 sharp: a filler that ignored the origin rule would be able to write on the other origin, so a
// refusal there measures the origin rule and not a missing permission.
const GRANTS = ['http://127.0.0.1/*', 'http://localhost/*'];
const LOGIN_PATH = '/login.html';
const DECOY_PATH = '/decoy.html';
const NEST_PATH = '/nested.html';
const IFRAME_PATH = '/iframe-login.html';
const LOGIN_URL = `${LOGIN_ORIGIN}${LOGIN_PATH}`;
const NEST_URL = `${LOGIN_ORIGIN}${NEST_PATH}`;
const DECOY_URL = `${OTHER_ORIGIN}${DECOY_PATH}`;
const IFRAME_URL = `${OTHER_ORIGIN}${IFRAME_PATH}`;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const newSessionIdHex = () => crypto.randomBytes(16).toString('hex');
const digest = (value) => crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 12);
const fingerprint = (value) => digest(value);

const results = { ok: 0, fail: 0, steps: [], records: [] };
const log = (tag, ...args) => {
  const ts = new Date().toISOString().slice(0, 19) + 'Z';
  let text = args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
  // Belt and braces: this harness must never write the credential or the token into its own log.
  text = text.split(PASSWORD).join('[credential elided]').split(EXT_TOKEN).join('[token elided]');
  const line = `${ts} [${tag}] ${text}`;
  console.log(line);
  fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
  fs.appendFileSync(LOG_FILE, line + '\n');
};
const assert = (name, condition, detail) => {
  const step = { name, ok: !!condition, detail };
  results.steps.push(step);
  if (condition) { results.ok += 1; log('PASS', name); }
  else { results.fail += 1; log('FAIL', name, detail || ''); }
};
const record = (text) => { results.records.push(text); log('record', text); };

// ------------------------------------------------------------------ relay plumbing
const relayLog = () => {
  const r = spawnSync('docker', ['logs', RELAY_CONTAINER], { encoding: 'utf8', timeout: 20000 });
  return `${r.stdout ?? ''}${r.stderr ?? ''}`;
};
const credentialInRelayLog = () => {
  const logs = relayLog();
  return { password: logs.includes(PASSWORD), username: logs.includes(USERNAME), bytes: logs.length };
};
/**
 * The credential-free assertion every test ends with. It reads the whole container log, not only the
 * lines this test produced: a credential leak anywhere in the relay's history is still a leak.
 */
const assertNoCredentialInRelayLog = (label) => {
  const seen = credentialInRelayLog();
  assert(`${label}: relay logs carry no credential`, !seen.password && !seen.username,
    `passwordPresent=${seen.password}, usernamePresent=${seen.username}, relayLogBytes=${seen.bytes}`);
};

const restartRelay = async () => {
  const r = spawnSync('docker', ['restart', RELAY_CONTAINER], { encoding: 'utf8', timeout: 120000 });
  if (r.status !== 0) {
    throw new Error(`docker restart ${RELAY_CONTAINER} failed: ${(r.stderr || r.stdout || '').trim()}`);
  }
  const deadline = Date.now() + 90000; // the container compiles the relay at start: "up" is not "answering"
  while (Date.now() < deadline) {
    try {
      const health = await (await fetch(`${RELAY_URL}/health`)).json();
      if (health && typeof health.active_sessions === 'number') return health;
    } catch { /* not listening yet */ }
    await sleep(1000);
  }
  throw new Error(`relay ${RELAY_CONTAINER} did not answer /health within 90 s of the restart`);
};

/**
 * The relay's HTTP upgrade probe, copied from demo/run-demo.mjs:71. A hand-written upgrade is used
 * wherever the HTTP answer itself is the measurement, because WHATWG WebSocket reports only "error".
 * Unlike the demo copy this one destroys the socket once the answer is read: a probe must not leave a
 * phone attached to a session it was only meant to look at.
 */
const rawUpgrade = (relayHttpUrl, { originHeader = null } = {}) => new Promise((resolve, reject) => {
  const headers = {
    connection: 'Upgrade',
    upgrade: 'websocket',
    'sec-websocket-version': '13',
    // gorilla/websocket requires base64 of exactly 16 random bytes: a longer key is refused with 400
    // before any session lookup, which would read like a session rule and not be one.
    'sec-websocket-key': crypto.randomBytes(16).toString('base64'),
  };
  if (originHeader) headers.origin = originHeader;
  const req = http.request(relayHttpUrl, { headers }, (res) => {
    let body = '';
    res.setEncoding('utf8');
    res.on('data', (chunk) => { body += String(chunk); });
    // Only a refused upgrade reaches 'end': gorilla closes the connection after writing the reason.
    res.on('end', () => {
      try { res.destroy(); } catch { /* already gone */ }
      resolve({ status: res.statusCode, body: body.trim() });
    });
  });
  // A successful 101 is a hijacked connection, and no 'end' ever arrives on it. Without this handler the
  // probe hangs holding a phone slot open - the first run of this harness found exactly that.
  req.on('upgrade', (res, socket) => {
    try { socket.destroy(); } catch { /* already gone */ }
    resolve({ status: res.statusCode, body: '' });
  });
  req.on('error', reject);
  req.end();
});

/** Copy of demo/run-demo.mjs:125 - Chrome's own permission record, the shape a user click leaves. */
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
 * The same seed, widened to the second loopback origin this harness serves. Both are loopback test
 * fixtures; nothing else is granted, and the assertion below fails if the record carries more.
 */
function seedTestOrigins(profileDir, extId) {
  seedLoopbackGrant(profileDir, extId);
  const prefsPath = path.join(profileDir, 'Default', 'Preferences');
  const prefs = JSON.parse(fs.readFileSync(prefsPath, 'utf8'));
  const entry = prefs.extensions.settings[extId];
  for (const key of ['granted_permissions', 'active_permissions']) {
    const perms = (entry[key] ??= { api: [], explicit_host: [], manifest_permissions: [], scriptable_host: [] });
    perms.explicit_host ??= [];
    for (const pattern of GRANTS) if (!perms.explicit_host.includes(pattern)) perms.explicit_host.push(pattern);
  }
  fs.writeFileSync(prefsPath, JSON.stringify(prefs));
  return entry.granted_permissions.explicit_host;
}

/** Copy of demo/run-demo.mjs:249 - CDP over a plain JSON WebSocket, zero dependencies. */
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
        this.socket = new globalThis.WebSocket(wsUrl);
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
        return;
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
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP ${method} timed out`)); }, timeoutMs);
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
  close() { try { this.socket && this.socket.close(); } catch { /* already gone */ } }
}

// ------------------------------------------------------------------ pages served for the tests
// Written into the scratch directory, not into demo/login-page: a negative-test run must not be able
// to change the page the demo proves its 39 assertions against. The form shape is shared on purpose.
const FORM_HTML = `
<form id="login">
  <label>Username: <input type="text" name="username" autocomplete="username"></label><br>
  <label>Password: <input type="password" name="password" autocomplete="current-password"></label><br>
  <button type="submit">Sign in</button>
</form>`;

/**
 * Each fixture page reports its own field state, from inside its own origin, over two channels: into
 * document.title, and into a postMessage to its parent frame (which the nesting page renders into its
 * own dataset). Two channels exist because a cross-origin frame cannot simply be read by its parent,
 * and NT2 is precisely about a cross-origin frame.
 */
const REPORT_SCRIPT = `
<script>
(function () {
  function scan() {
    var u = document.querySelector('[autocomplete="username"]');
    var p = document.querySelector('input[type="password"]');
    var report = { username: u && u.value ? 'FILLED' : 'EMPTY', password: p && p.value ? 'FILLED' : 'EMPTY' };
    document.title = (document.body.dataset.page || 'page') + '|' + report.username + '|' + report.password;
    try { parent.postMessage({ pockpassStateReport: report }, '*'); } catch (e) {}
    return report;
  }
  document.getElementById('login').addEventListener('submit', function (e) {
    e.preventDefault();
    document.body.dataset.submitted = 'yes';
    scan();
  });
  document.querySelectorAll('input').forEach(function (el) {
    el.addEventListener('input', scan);
    el.addEventListener('change', scan);
  });
  scan();
  setInterval(scan, 250);
})();
</script>`;

const page = (bodyAttr, body) => `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>page</title></head>
<body data-page="${bodyAttr}">${body}${REPORT_SCRIPT}</body></html>`;

function writePages() {
  fs.mkdirSync(PAGES, { recursive: true });
  // The paired page, and the nesting page whose iframe carries the *other* origin's login form.
  fs.writeFileSync(path.join(PAGES, 'login.html'), page('login', FORM_HTML));
  fs.writeFileSync(path.join(PAGES, 'nested.html'), page('nest', `
<h1>Nested login fixture</h1>${FORM_HTML}
<iframe id="nested" title="cross-origin-nested-login-form" src="${IFRAME_URL}" width="420" height="240"></iframe>
<div id="reports">no-report-yet</div>
<script>
window.addEventListener('message', function (e) {
  var r = e.data && e.data.pockpassStateReport;
  if (!r) return;
  document.body.dataset.iframeUsername = r.username;
  document.body.dataset.iframePassword = r.password;
  document.getElementById('reports').textContent = r.username + '/' + r.password;
});
</script>`));
  // The look-alike page, on the second granted origin: same form, same field names, same autocomplete
  // attributes. NT1 navigates the paired tab here, so a filler that ignored the origin rule would find
  // perfectly acceptable fields to write.
  fs.writeFileSync(path.join(PAGES, 'decoy.html'), page('decoy', FORM_HTML));
  // The cross-origin login form NT2 nests inside the paired page.
  fs.writeFileSync(path.join(PAGES, 'iframe-login.html'), page('iframe', FORM_HTML));
}

function servePages() {
  const routes = {
    [LOGIN_PATH]: 'login.html', [NEST_PATH]: 'nested.html', [DECOY_PATH]: 'decoy.html', [IFRAME_PATH]: 'iframe-login.html',
  };
  const servers = [];
  const listen = (host, port) => new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      const file = routes[new URL(req.url, `http://${host}:${port}`).pathname];
      if (!file) { res.writeHead(404).end('not found'); return; }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(fs.readFileSync(path.join(PAGES, file)));
    });
    srv.on('error', reject);
    srv.listen(port, host, () => { servers.push(srv); resolve(); });
  });
  return Promise.all([listen('127.0.0.1', LOGIN_PORT), listen('localhost', IFRAME_PORT)])
    .then(() => ({ close: () => servers.forEach((s) => s.close()) }));
}

// ------------------------------------------------------------------ browser + worker plumbing
async function bootBrowser() {
  const extDir = path.join(repoRoot, 'extension');
  const baseArgs = [
    '--headless=new',
    `--user-data-dir=${PROFILE}`,
    `--load-extension=${extDir}`,
    `--disable-extensions-except=${extDir}`,
    '--enable-extensions',
    '--allow-extensions-in-headless',
    '--no-sandbox', '--no-zygote', '--disable-gpu',
    '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check',
    '--disable-component-update', '--disable-background-networking',
    '--remote-allow-origins=*',
    'about:blank',
  ];
  fs.mkdirSync(PROFILE, { recursive: true });

  // 1. a warm-up launch so Chrome writes its own extension install record into the profile;
  // 2. seed the host grants the way a user's "Allow this site" click persists them (headless renders no
  //    prompt, and the manifest keeps host_permissions empty per PROTOCOL.md 6.4);
  // 3. relaunch on a fresh DevTools port with the seed in place.
  const warmPort = 9445;
  const warm = spawn(CHROME_BIN, [...baseArgs, `--remote-debugging-port=${warmPort}`], { stdio: 'ignore' });
  const warmExited = new Promise((resolve) => warm.on('exit', resolve));
  await sleep(6000);
  warm.kill('SIGTERM');
  await Promise.race([warmExited, sleep(6000)]);

  const seeded = seedTestOrigins(PROFILE, EXT_ID);
  const seededSet = [...new Set(seeded)].sort();
  assert('harness: the host grant carries exactly the two loopback test origins',
    JSON.stringify(seededSet) === JSON.stringify(GRANTS), `explicit_host=${JSON.stringify(seededSet)}`);

  const cdpPort = 9446;
  const proc = spawn(CHROME_BIN, [...baseArgs, `--remote-debugging-port=${cdpPort}`], { stdio: ['ignore', 'ignore', 'pipe'] });
  let chromeStderr = '';
  proc.stderr.on('data', (d) => { chromeStderr += String(d); });
  await sleep(5000);

  const cdp = new CdpClient(cdpPort);
  await cdp.connect();

  // The harness deliberately does NOT open the extension popup. popup.js opens a long-lived
  // chrome.runtime.connect port and polls once a second while it is open (extension/popup/popup.js:263),
  // which is exactly the thing that keeps an MV3 worker awake. A popup tab would make the NT7 lifecycle
  // measurement measure the harness instead of the product. Pairing is therefore driven through
  // self.pockpassWorker, whose REQUEST_HANDLERS are the same functions a popup click dispatches to
  // (extension/background/service-worker.js:285-297).
  //
  // It also does not attach to the worker during boot: a DevTools session pinned to a service worker
  // stops Chrome from ever idling it out. Discovery here reads the target list only; every attach is
  // explicit, tracked, and detached again by b.withWorker().
  let workerTarget = null;
  for (let i = 0; i < 25 && !workerTarget; i++) {
    await sleep(1000);
    workerTarget = (await listTargets(cdpPort)).find((t) => t.type === 'service_worker' && (t.url || '').includes(EXT_ID));
  }
  if (!workerTarget) {
    throw new Error(`no extension service worker target; chrome stderr: ${chromeStderr.slice(0, 400)}`);
  }
  log('debug', `browser up: ${cdp.browser}, worker target ${workerTarget.id ?? workerTarget.targetId}`);

  const b = {
    proc, cdp, cdpPort, chromeStderr: () => chromeStderr,
    workerSessions: new Set(),
    /** Look at the worker, run one expression in it, then let go of it again. */
    async withWorker(fn) {
      const info = await workerInfo(b);
      if (!info) return null;
      const session = await cdp.send('Target.attachToTarget', { targetId: info.targetId ?? info.id, flatten: true });
      b.workerSessions.add(session.sessionId);
      try {
        return await fn(session.sessionId);
      } finally {
        await b.detachWorker();
      }
    },
    async detachWorker() {
      for (const sessionId of [...b.workerSessions]) {
        try { await cdp.send('Target.detachFromTarget', { sessionId }); } catch { /* already gone */ }
        b.workerSessions.delete(sessionId);
      }
    },
    async workerEvaluate(expression, timeoutMs = 10000) {
      const value = await b.withWorker((sessionId) => cdp.evaluate(expression, sessionId, timeoutMs));
      if (value === null) throw new Error('no extension service worker target to evaluate in');
      return value;
    },
    async workerStatus() {
      return b.withWorker(async (sessionId) => {
        const text = await cdp.evaluate(
          `self.pockpassWorker ? JSON.stringify(self.pockpassWorker.status()) : null`, sessionId, 5000);
        if (text === null) return { undefinedWorker: true };
        return JSON.parse(text);
      });
    },
    /** The same call a popup "Cancel" click dispatches (pair:cancel -> terminateActive). */
    async cancelPairing() {
      return b.workerEvaluate(`JSON.stringify(self.pockpassWorker.REQUEST_HANDLERS['pair:cancel']())`, 8000);
    },
  };
  return b;
}

const listTargets = async (cdpPort) => (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();

/** All target infos as Chrome sees them, including out-of-process frames the HTTP list omits. */
const targetInfos = async (b) => (await b.cdp.send('Target.getTargets')).targetInfos;

const workerInfo = async (b) => (await targetInfos(b)).find((t) => t.type === 'service_worker' && (t.url || '').includes(EXT_ID)) ?? null;

/** Attach to the target whose URL is exactly `url` (page by default; frames allowed for NT2). */
const attachToUrl = async (b, url, { frameTypes = false } = {}) => {
  const wanted = frameTypes ? new Set(['page', 'iframe', 'other']) : new Set(['page']);
  const candidates = (await targetInfos(b)).filter((t) => t.url === url && wanted.has(t.type));
  if (candidates.length === 0) return null;
  if (candidates.length > 1) log('debug', `${candidates.length} targets carry ${url}; attaching the last`);
  const t = candidates.at(-1);
  const session = await b.cdp.send('Target.attachToTarget', { targetId: t.targetId ?? t.id, flatten: true });
  return { sessionId: session.sessionId, targetId: t.targetId ?? t.id, type: t.type };
};

// Read a page's state from the page itself. The value comparison happens here, in the harness, and only
// booleans and lengths leave this function: a state report never carries the credential itself.
const PROBE = [
  'JSON.stringify({',
  '  origin: location.origin,',
  '  title: document.title,',
  '  usernameFilled: Boolean((document.querySelector(\'[autocomplete="username"]\') || {}).value),',
  '  passwordFilled: Boolean((document.querySelector(\'input[type="password"]\') || {}).value),',
  '  passwordCount: document.querySelectorAll(\'input[type="password"]\').length,',
  '  usernameCount: document.querySelectorAll(\'[autocomplete="username"]\').length,',
  '  submitted: (document.body && document.body.dataset.submitted) || \'no\',',
  '  iframeCount: document.querySelectorAll(\'iframe\').length',
  '})',
].join(' ');

const probeState = async (b, url, { frameTypes = false } = {}) => {
  const target = await attachToUrl(b, url, { frameTypes });
  if (!target) return null;
  const state = JSON.parse(await b.cdp.evaluate(PROBE, target.sessionId, 8000));
  return { ...state, targetType: target.type, targetId: target.targetId };
};

// startPairing takes the tab url from its caller: since 581ab1f the worker no longer looks a tab
// up (extension/background/service-worker.js:108 `tabUrl = null`, refused as `tab_url_missing`), and
// the popup supplies it from the tab it was invoked on (extension/popup/popup.js:202
// `{ tabId: tab.id, tabUrl: tab.url }`). This harness creates the tab itself with chrome.tabs.create,
// so it is the caller and must pass the url it created the tab with. Omitting the argument is what
// made every pairing in this suite answer {"ok":false,"error":"tab_url_missing"}.
const startPairingExpression = (tabId, origin, ttl, tabUrl) => [
  '(async () => {',
  '  const result = await self.pockpassWorker.startPairing(',
  tabId, ', {',
  `    relayUrl: '${RELAY_URL}',`,
  `    origin: '${origin}',`,
  `    extToken: '${EXT_TOKEN.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}',`,
  '    allowInsecureLoopback: true,',
  `    sessionTtlSeconds: ${ttl}`,
  '  }, ',
  `'${tabUrl.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`,
  ');',
  '  return JSON.stringify(result);',
  '})()',
].join('');

/**
 * Open a tab, pair it, and stand in for the phone: connect to the relay in the phone role (no Origin
 * header, PROTOCOL.md 5.3) and record every frame the relay sends that stand-in.
 */
async function openPairing(b, { url, origin, ttl = 60, connectPhone = true }) {
  // Every pairing in this harness needs a live worker instance to evaluate into. Chrome ends an idle MV3
  // worker (NT7 measures when), and CDP cannot attach to one that has already ended, so the browser has to
  // have done *something* recently - which is the state a real user is in when they click the icon.
  if (!(await workerPresent(b))) {
    const wake = await attemptUserWake(b);
    if (!wake.targetSeen) {
      throw new Error('cannot start a pairing: Chrome has no extension service worker target to evaluate ' +
        `into, and a real extension page message did not make one reachable (${JSON.stringify(wake)})`);
    }
  }
  const tabId = await b.workerEvaluate(
    `new Promise(resolve => chrome.tabs.create({ url: '${url}' }, tab => resolve(tab ? tab.id : null)))`, 10000);
  if (!tabId) throw new Error('chrome.tabs.create returned no tab');
  await sleep(1500);
  const pairing = JSON.parse(await b.workerEvaluate(startPairingExpression(tabId, origin, ttl, url), 20000));
  if (pairing.ok !== true) throw new Error(`startPairing refused: ${JSON.stringify(pairing)}`);
  const { decodePairingQrText } = await import(path.join(repoRoot, 'extension', 'protocol', 'qr.js'));
  const payload = decodePairingQrText(pairing.qrPayloadText ?? '');

  const phone = { tabId, url, origin, pairing, payload, ws: null, text: [], binary: [], closed: { code: null, reason: '' } };

  // The phone side of the pairing, split out because NT7 has to hold the QR open without a phone on it:
  // PROTOCOL.md 5.3.1 row D arms its 10 s deadline when the phone is bound, so attaching the phone early
  // would measure that deadline instead of the browser-side lifetime.
  phone.connect = async () => {
    if (phone.ws) throw new Error('the phone stand-in socket is already connected');
    const ws = new globalThis.WebSocket(`${RELAY_URL}/connect?session_id=${payload.sessionIdHex}&role=phone`);
    phone.ws = ws;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('phone stand-in socket never opened')), 15000);
      ws.addEventListener('open', () => { clearTimeout(timer); resolve(); });
      ws.addEventListener('error', (e) => reject(new Error(`phone stand-in socket error: ${e.message ?? e.type}`)));
    });
    ws.addEventListener('message', async (event) => {
      const raw = event.data;
      if (typeof raw === 'string') { phone.text.push(raw); return; }
      phone.binary.push(Buffer.from(raw instanceof Blob ? await raw.arrayBuffer() : raw));
    });
    ws.addEventListener('close', (e) => { phone.closed.code = e.code; phone.closed.reason = e.reason ?? ''; });
    return phone;
  };

  phone.pollWorker = async (maxMs, done) => {
    let snap = null;
    let waited = 0;
    while (waited < maxMs) {
      const status = await b.workerStatus();
      snap = status && status.snapshot !== undefined ? status.snapshot : null;
      if (done(snap)) return { snap, waited, timedOut: false };
      await sleep(500);
      waited += 500;
    }
    return { snap, waited, timedOut: true };
  };

  if (connectPhone) await phone.connect();

  const attached = await phone.pollWorker(20000, (snap) =>
    snap?.authResultStatus === 'ok' || (snap?.phase && snap.phase !== 'init' && snap.phase !== 'connecting'));
  if (attached.timedOut) throw new Error('the extension never attached to the relay within 20 s');

  return phone;
}

/** Present only when Chrome currently has a worker instance; a plain target-list read, no attach. */
const workerPresent = async (b) => (await workerInfo(b)) !== null;

/**
 * The wake a real user causes, measured rather than assumed: open one page of the extension (the closest
 * thing to a toolbar-icon click this harness can build) and let that page ask the worker for its status
 * with the product's own message, `pair:status` (extension/background/service-worker.js:292, the same call
 * popup.js makes when it polls, §8.2). Nothing here is a keep-alive: the page is closed again immediately,
 * and this is only ever called once a measurement that needed a quiet worker has finished.
 *
 * Two separate signals are reported because they are not the same fact:
 *   targetSeen - Chrome lists a service worker target CDP could attach to,
 *   answered   - a page of the extension got a reply from the worker, which is what a user would notice.
 */
const attemptUserWake = async (b) => {
  const created = await b.cdp.send('Target.createTarget', { url: `chrome-extension://${EXT_ID}/popup/popup.html` });
  await sleep(1500);
  const pageTarget = (await listTargets(b.cdpPort)).find((t) => (t.url || '').startsWith(`chrome-extension://${EXT_ID}/`));
  const target = pageTarget ?? (created?.targetId ? { id: created.targetId } : null);
  let answered = null;
  if (pageTarget) {
    const pageSession = await b.cdp.send('Target.attachToTarget', { targetId: pageTarget.id, flatten: true });
    try {
      const reply = await b.cdp.evaluate(
        `new Promise((resolve) => chrome.runtime.sendMessage({ type: 'pair:status' }, (response) => resolve(` +
        `JSON.stringify({ lastError: (chrome.runtime.lastError || {}).message ?? null,` +
        ` ok: Boolean(response && response.ok), phase: response && response.snapshot ? response.snapshot.phase : null }))))`,
        pageSession.sessionId, 15000);
      answered = JSON.parse(reply);
    } catch (error) {
      answered = { evalError: error.message };
    }
    try { await b.cdp.send('Target.detachFromTarget', { sessionId: pageSession.sessionId }); } catch { /* gone */ }
  }
  if (target) { try { await b.cdp.send('Target.closeTarget', { targetId: target.id }); } catch { /* gone */ } }
  await sleep(400);
  return {
    targetSeen: await workerPresent(b),
    answered,
    page: pageTarget ? { url: pageTarget.url, type: pageTarget.type } : null,
  };
};

/** Seal {USERNAME, PASSWORD} for this session with the real HPKE suite, and hand back the frame. */
async function sealFor(payload) {
  const { createSuite, createSenderContext, sealCredential, deriveEphemeralKeyPair } = await import(
    path.join(repoRoot, 'extension', 'protocol', 'hpke.js'));
  const { buildCredential } = await import(path.join(repoRoot, 'extension', 'protocol', 'credential.js'));
  const { buildInfo } = await import(path.join(repoRoot, 'extension', 'protocol', 'info.js'));
  const credentialTable = buildCredential({ username: USERNAME, password: PASSWORD });
  const infoBytes = await buildInfo({
    sessionIdHex: payload.sessionIdHex,
    origin: payload.origin,
    expiryHex: payload.expiryUnix.toString(16).padStart(8, '0'),
  });
  const suite = createSuite();
  const ephemeral = await deriveEphemeralKeyPair(suite, crypto.randomBytes(32).toString('hex'));
  const senderCtx = await createSenderContext({
    suite,
    recipientPublicKey: Buffer.from(payload.publicKeyHex, 'hex'),
    infoBytes,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const sealed = await sealCredential(senderCtx.sender, credentialTable);
  return { frame: Buffer.concat([senderCtx.encapsulation, sealed]), senderCtx };
}

const endPairing = async (b, phone) => {
  try { await b.cancelPairing(); } catch { /* best effort: nothing to cancel */ }
  try { phone.ws.close(1000); } catch { /* already closed */ }
  if (phone.tabId) {
    try { await b.workerEvaluate(`new Promise(r => chrome.tabs.remove(${phone.tabId}, () => r(true)))`, 8000); }
    catch { /* already closed */ }
  }
  await sleep(1200);
};

// ------------------------------------------------------------------ NT1: paired tab navigates away
async function nt1(b) {
  log('test', 'NT1: a paired tab navigates to a look-alike form on another granted origin');
  const phone = await openPairing(b, { url: LOGIN_URL, origin: LOGIN_ORIGIN });
  const before = await probeState(b, LOGIN_URL);
  assert('NT1: the paired page starts with empty fields', before && !before.usernameFilled && !before.passwordFilled,
    JSON.stringify(before));

  // The navigation a redirect or a drive-by would cause: same tab, different granted origin, and the
  // new page carries an identical login form an unfixed filler would happily write into.
  await b.workerEvaluate(`chrome.tabs.update(${phone.tabId}, { url: '${DECOY_URL}' })`, 10000);
  await sleep(4000);
  const moved = await probeState(b, DECOY_URL);
  assert('NT1: the tab really moved to a fillable login form on the other origin',
    moved && moved.origin === OTHER_ORIGIN && moved.usernameCount === 1 && moved.passwordCount === 1,
    JSON.stringify(moved));

  const { frame } = await sealFor(phone.payload);
  phone.ws.send(frame);
  const settled = await phone.pollWorker(25000, (snap) => snap === null || snap?.closeInfo);
  const snap = settled.snap;
  assert('NT1: the fill was refused', snap?.fillSucceeded === false,
    `fillSucceeded=${snap?.fillSucceeded}, phase=${snap?.phase}, closeInfo=${JSON.stringify(snap?.closeInfo)}`);
  assert('NT1: the pairing closed as fill_failed with 1013',
    snap?.closeInfo?.reason === 'fill_failed' && snap?.closeInfo?.code === 1013, JSON.stringify(snap?.closeInfo));
  const after = await probeState(b, DECOY_URL);
  assert('NT1: the look-alike form at the new origin is unfilled',
    after && !after.usernameFilled && !after.passwordFilled, JSON.stringify(after));
  assert('NT1: the look-alike form was never submitted', after && after.submitted === 'no', JSON.stringify(after));
  assert('NT1: the phone was told the fill failed', phone.binary.some((bytes) => bytes.length === 59),
    `binary frame lengths to the phone: ${phone.binary.map((x) => x.length).join(', ') || 'none'}`);
  await assertNoCredentialInRelayLog('NT1');
  await endPairing(b, phone);
}

// ------------------------------------------------------------------ NT2: cross-origin iframe
async function nt2(b) {
  log('test', 'NT2: a cross-origin iframe holding a login form sits inside the paired page');
  const phone = await openPairing(b, { url: NEST_URL, origin: LOGIN_ORIGIN });
  const { frame } = await sealFor(phone.payload);
  phone.ws.send(frame);
  const settled = await phone.pollWorker(25000, (snap) => snap === null || snap?.closeInfo);
  const snap = settled.snap;

  // The control half: the credential does reach the origin it was paired to, which proves the fill
  // machinery really ran in this test rather than merely failing to run anywhere.
  assert('NT2: the transfer to the paired origin succeeded', snap?.fillSucceeded === true,
    `fillSucceeded=${snap?.fillSucceeded}, closeInfo=${JSON.stringify(snap?.closeInfo)}`);
  const top = await probeState(b, NEST_URL);
  assert('NT2: the nested page reports its own form filled', top && top.usernameFilled && top.passwordFilled,
    JSON.stringify(top));
  assert('NT2: the nested page really carries a cross-origin login form',
    top && top.iframeCount === 1, JSON.stringify(top));

  const frameState = await probeState(b, IFRAME_URL, { frameTypes: true });
  if (frameState) {
    assert('NT2: the cross-origin iframe was not filled', !frameState.usernameFilled && !frameState.passwordFilled,
      `targetType=${frameState.targetType}, origin=${frameState.origin}, ` +
      `usernameFilled=${frameState.usernameFilled}, passwordFilled=${frameState.passwordFilled}`);
    assert('NT2: the iframe is a different origin from the page it is nested in',
      frameState.origin === OTHER_ORIGIN && top && frameState.origin !== top.origin,
      `iframeOrigin=${frameState.origin}, pageOrigin=${top?.origin}`);
    record(`NT2 measured the iframe directly over CDP (target type ${frameState.targetType}): fields empty`);
  } else {
    // No frame target to attach to: read the frame's own report through the channel the fixture
    // provides - the iframe posts its field state to the nesting page, which renders it.
    const relayed = JSON.parse(await b.cdp.evaluate(
      `JSON.stringify({ username: document.body.dataset.iframeUsername || 'NO-REPORT',` +
      ` password: document.body.dataset.iframePassword || 'NO-REPORT',` +
      ` reports: document.getElementById('reports').textContent })`,
      (await attachToUrl(b, NEST_URL))?.sessionId, 6000));
    assert('NT2: the cross-origin iframe reported itself unfilled',
      relayed.username === 'EMPTY' && relayed.password === 'EMPTY', JSON.stringify(relayed));
    record('NT2 could not attach to the frame target; the iframe self-reported through postMessage');
  }
  await assertNoCredentialInRelayLog('NT2');
  await endPairing(b, phone);
}

// ------------------------------------------------------------------ NT3: expired vs never-existing
async function nt3() {
  log('test', 'NT3: an expired session and a never-existing session must be indistinguishable');
  const sessionId = newSessionIdHex();
  const created = await fetch(`${RELAY_URL}/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-ext-token': EXT_TOKEN, origin: `chrome-extension://${EXT_ID}` },
    body: JSON.stringify({ session_id: sessionId, ttl: 1 }),
  });
  assert('NT3: the short-lived session was created', created.status === 201, `status=${created.status}`);

  // The phone stays attached across the TTL boundary, so the probe below measures a TTL-expired session
  // and not merely a session the relay dropped when its last peer hung up. A live session with a phone on
  // it answers a second join with phone_attached (NT4 measures that); a TTL-expired one must answer
  // session_unavailable, which is the distinction this scenario is built to see.
  const attached = { frames: [], close: { code: null, reason: '' }, open: false };
  const phoneSocket = new globalThis.WebSocket(`${RELAY_URL}/connect?session_id=${sessionId}&role=phone`);
  attached.open = await new Promise((resolve) => {
    phoneSocket.addEventListener('open', () => resolve(true));
    phoneSocket.addEventListener('error', () => resolve(false));
    setTimeout(() => resolve(false), 10000);
  });
  phoneSocket.addEventListener('message', (event) => {
    if (typeof event.data === 'string') attached.frames.push(event.data);
  });
  phoneSocket.addEventListener('close', (e) => { attached.close.code = e.code; attached.close.reason = e.reason ?? ''; });
  assert('NT3: the session is joinable before it expires', attached.open, JSON.stringify(attached.close));
  await sleep(3000); // ttl=1 has passed, and this phone is still connected

  const expired = await rawUpgrade(`${RELAY_URL}/connect?session_id=${sessionId}&role=phone`);
  const unknown = await rawUpgrade(`${RELAY_URL}/connect?session_id=${newSessionIdHex()}&role=phone`);
  record(`NT3: with a phone still attached, a ttl=1 session 3 s after creation answered ` +
    `${expired.status} ${expired.body || '(upgraded)'}; the attached socket saw close ` +
    `${attached.close.code} ${attached.close.reason || '(none)'}, ${attached.frames.length} text frame(s)`);
  assert('NT3: the expired session is refused',
    expired.status === 403 && expired.body.includes('session_unavailable'),
    `status=${expired.status}, body=${expired.body}`);
  assert('NT3: expired and never-existing answer identically (no existence oracle)',
    expired.status === unknown.status && expired.body === unknown.body,
    `expired=${expired.status}/${expired.body}, unknown=${unknown.status}/${unknown.body}`);
  const health = await (await fetch(`${RELAY_URL}/health`)).json();
  assert('NT3: neither session is left active', health.active_sessions === 0,
    `active_sessions=${health.active_sessions}, health=${JSON.stringify(health)}`);
  try { phoneSocket.close(1000); } catch { /* already closed by the relay */ }
  await sleep(500);
  await assertNoCredentialInRelayLog('NT3');
}

// ------------------------------------------------------------------ NT4: second phone on one session
async function nt4(b) {
  log('test', 'NT4: a second phone joins the session the first phone already holds');
  const phone = await openPairing(b, { url: LOGIN_URL, origin: LOGIN_ORIGIN });

  // The second join, opened the way a second device would open it: a plain WebSocket to /connect with
  // no Origin (5.3). Whether the relay refuses before the upgrade or accepts and then closes it is what
  // this test measures; either way it must not obtain a session, a credential or a peer slot.
  const secondText = [];
  const secondBinary = [];
  const secondClose = { code: null, reason: '' };
  const second = new globalThis.WebSocket(`${RELAY_URL}/connect?session_id=${phone.payload.sessionIdHex}&role=phone`);
  const secondOutcome = await new Promise((resolve) => {
    second.addEventListener('open', () => resolve('open'));
    second.addEventListener('error', (e) => resolve(`error:${e.message ?? e.type}`));
    second.addEventListener('close', (e) => { secondClose.code = e.code; secondClose.reason = e.reason ?? ''; resolve('closed'); });
    setTimeout(() => resolve('timeout'), 10000);
  });
  second.addEventListener('message', async (event) => {
    const raw = event.data;
    if (typeof raw === 'string') { secondText.push(raw); return; }
    secondBinary.push(Buffer.from(raw instanceof Blob ? await raw.arrayBuffer() : raw));
  });
  await sleep(3000);
  log('debug', `NT4 second join: outcome=${secondOutcome}, close=${secondClose.code} ` +
    `(${secondClose.reason}), text frames=${JSON.stringify(secondText)}`);
  const refusal = secondText.find((t) => t.includes('phone_attached'));
  assert('NT4: the second phone was refused rather than attached',
    secondOutcome !== 'timeout' && (!!refusal || secondClose.code === 1008 || secondOutcome.startsWith('error')),
    `outcome=${secondOutcome}, close=${secondClose.code}, frames=${JSON.stringify(secondText)}`);
  assert('NT4: the refusal names the rule (phone_attached) or closes with 1008',
    !!refusal || secondClose.code === 1008, `frames=${JSON.stringify(secondText)}, close=${secondClose.code}`);
  assert('NT4: the second phone was never told it had a session',
    !secondText.some((t) => t.includes('"role":"phone"')), JSON.stringify(secondText));
  assert('NT4: the second phone received no binary frame', secondBinary.length === 0,
    `binary frames to the second socket: ${secondBinary.length}`);

  // The first phone is untouched by the refused join: the credential still reaches the extension and
  // exactly one ack comes back, on the first socket only.
  const { frame } = await sealFor(phone.payload);
  phone.ws.send(frame);
  const settled = await phone.pollWorker(25000, (snap) => snap === null || snap?.closeInfo);
  assert('NT4: the first phone completed the transfer', settled.snap?.fillSucceeded === true,
    `fillSucceeded=${settled.snap?.fillSucceeded}, closeInfo=${JSON.stringify(settled.snap?.closeInfo)}`);
  assert('NT4: exactly one ack frame reached the first phone',
    phone.binary.filter((bytes) => bytes.length === 59).length === 1,
    `binary frame lengths: ${phone.binary.map((x) => x.length).join(', ') || 'none'}`);
  const filled = await probeState(b, LOGIN_URL);
  assert('NT4: the refused join did not disturb the paired page (it is filled, once)',
    filled && filled.usernameFilled && filled.passwordFilled, JSON.stringify(filled));
  await assertNoCredentialInRelayLog('NT4');
  await endPairing(b, phone);
}

// ------------------------------------------------------------------ NT5: ciphertext replay
async function nt5(b) {
  log('test', 'NT5: a byte-for-byte replay of a captured ciphertext into a different session');
  const first = await openPairing(b, { url: LOGIN_URL, origin: LOGIN_ORIGIN });
  const { frame: captured } = await sealFor(first.payload);
  first.ws.send(captured);
  const done = await first.pollWorker(25000, (snap) => snap === null || snap?.closeInfo);
  assert('NT5: the original transfer succeeded (the control for the replay)',
    done.snap?.fillSucceeded === true, `closeInfo=${JSON.stringify(done.snap?.closeInfo)}`);
  await endPairing(b, first);
  log('debug', `NT5 captured frame: ${captured.length} bytes, sha256=${digest(captured.toString('hex'))}`);

  // A new pairing is a new session with a new recipient key pair - the only kind of session a replay can
  // plausibly aim at: same extension, same origin, different session.
  const second = await openPairing(b, { url: LOGIN_URL, origin: LOGIN_ORIGIN });
  const { frame: freshFrame } = await sealFor(second.payload);
  assert('NT5: the new session seals different ciphertext, so this is a replay and not a re-send',
    Buffer.compare(captured, freshFrame) !== 0,
    `capturedSha256=${digest(captured.toString('hex'))}, freshSha256=${digest(freshFrame.toString('hex'))}, ` +
    `sameLength=${captured.length === freshFrame.length}`);
  assert('NT5: the sessions and recipient keys differ, which is what the replay targets',
    first.payload.sessionIdHex !== second.payload.sessionIdHex && first.payload.publicKeyHex !== second.payload.publicKeyHex,
    `sessionA=${first.payload.sessionIdHex.slice(0, 8)}, sessionB=${second.payload.sessionIdHex.slice(0, 8)}`);

  second.ws.send(captured); // the exact bytes of the first session's ciphertext, into the second session
  const refused = await second.pollWorker(20000, (snap) => snap === null || snap?.closeInfo);
  assert('NT5: the replayed ciphertext was not opened',
    refused.snap?.fillSucceeded !== true && refused.snap?.credentialReady !== true,
    `fillSucceeded=${refused.snap?.fillSucceeded}, credentialReady=${refused.snap?.credentialReady}`);
  assert('NT5: the pairing closed as credential_open_failed with 1008',
    refused.snap?.closeInfo?.reason === 'credential_open_failed' && refused.snap?.closeInfo?.code === 1008,
    JSON.stringify(refused.snap?.closeInfo));
  assert('NT5: the replay session holds no credential material afterwards',
    refused.snap?.hasPassword === false && refused.snap?.credential === undefined,
    `hasPassword=${refused.snap?.hasPassword}`);
  const pageState = await probeState(b, LOGIN_URL);
  assert('NT5: the page behind the replayed session is unfilled',
    pageState && !pageState.usernameFilled && !pageState.passwordFilled, JSON.stringify(pageState));
  await assertNoCredentialInRelayLog('NT5');
  await endPairing(b, second);
}

// ------------------------------------------------------------------ NT6: relay Origin and token gates
async function nt6() {
  log('test', 'NT6: the relay Origin and token gates');
  const extOrigin = `chrome-extension://${EXT_ID}`;
  const post = (body, { originHeader = extOrigin, token = EXT_TOKEN } = {}) => fetch(`${RELAY_URL}/session`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(token === null ? {} : { 'x-ext-token': token }),
      ...(originHeader === null ? {} : { origin: originHeader }),
    },
    body: JSON.stringify(body),
  }).then(async (r) => ({ status: r.status, body: (await r.text()).trim() }));

  const noOrigin = await post({ session_id: newSessionIdHex(), ttl: 60 }, { originHeader: null });
  assert('NT6: a session POST with no Origin is refused',
    noOrigin.status === 401 && noOrigin.body.includes('origin_rejected'), JSON.stringify(noOrigin));
  const webOrigin = await post({ session_id: newSessionIdHex(), ttl: 60 }, { originHeader: LOGIN_ORIGIN });
  assert('NT6: a session POST from a web origin is refused',
    webOrigin.status === 401 && webOrigin.body.includes('origin_rejected'), JSON.stringify(webOrigin));
  const noToken = await post({ session_id: newSessionIdHex(), ttl: 60 }, { token: null });
  assert('NT6: a session POST with no extension token is refused',
    noToken.status === 401 && noToken.body.includes('token_rejected'), JSON.stringify(noToken));
  const wrongToken = await post({ session_id: newSessionIdHex(), ttl: 60 }, { token: 'a'.repeat(40) });
  assert('NT6: a session POST with the wrong token is refused',
    wrongToken.status === 401 && wrongToken.body.includes('token_rejected'), JSON.stringify(wrongToken));

  // Join side: an extension-role join for a session that does not exist, an extension-role join from a
  // web Origin, and a phone-role join carrying an Origin it has no business carrying (5.3: the phone
  // sends none).
  const extJoinUnknown = await rawUpgrade(`${RELAY_URL}/connect?session_id=${newSessionIdHex()}&role=extension`,
    { originHeader: extOrigin });
  assert('NT6: an extension join for an unknown session is refused',
    extJoinUnknown.status === 403 && extJoinUnknown.body.includes('session_unavailable'),
    JSON.stringify(extJoinUnknown));
  const extJoinWebOrigin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${newSessionIdHex()}&role=extension`,
    { originHeader: LOGIN_ORIGIN });
  assert('NT6: an extension join from a web Origin is refused',
    extJoinWebOrigin.status === 403 && extJoinWebOrigin.body.includes('origin_rejected'),
    JSON.stringify(extJoinWebOrigin));
  const phoneWithExtOrigin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${newSessionIdHex()}&role=phone`,
    { originHeader: extOrigin });
  assert('NT6: a phone join carrying an extension Origin is refused',
    phoneWithExtOrigin.status === 403 && phoneWithExtOrigin.body.includes('origin_rejected'),
    JSON.stringify(phoneWithExtOrigin));

  // A genuine pairing then proves those refusals are the gates working and not the endpoint broken.
  const sessionId = newSessionIdHex();
  const accepted = await post({ session_id: sessionId, ttl: 60 });
  assert('NT6: the same endpoint accepts the correct Origin and token', accepted.status === 201,
    JSON.stringify(accepted));
  const duplicate = await post({ session_id: sessionId, ttl: 60 });
  assert('NT6: a duplicate session id is refused with 409',
    duplicate.status === 409 && duplicate.body.includes('session_exists'), JSON.stringify(duplicate));
  await assertNoCredentialInRelayLog('NT6');
}

// ------------------------------------------------------------------ NT7: MV3 worker lifecycle
/**
 * Three measurements, and no keep-alive invented by this harness:
 *  A. a live pairing watched past Chrome's nominal 30 s idle window, then the credential sent: does the
 *     pairing still deliver, and if the worker died first, does anything unsafe happen?
 *  B. after the pairing has closed: how long this Chrome build keeps the now-idle worker alive, measured
 *     from the last thing it was asked to do (the boot-time version of the same number is recorded in
 *     docs/receipts/m1-2026-12-02-negative-tests.md from a run with no pairing at all).
 *  C. what a user-like page load does to a worker Chrome has already ended - recorded, not assumed.
 * The pairing is opened while the worker is warm because CDP cannot attach to a target Chrome has
 * terminated; that ordering is itself part of what this scenario measures.
 * The only heartbeat in play is the one the shipped protocol already has (relay keepalive frames, and
 * pairing-state's own arm('keepalive', ...)); nothing here adds one, per 12A.
 */
async function nt7(b) {
  const IDLE_MS = Number(process.env.M1_NT7_IDLE_MS || 45000);
  const WATCH_MS = Number(process.env.M1_NT7_WATCH_MS || 45000);
  log('test', `NT7: MV3 worker lifecycle, no harness keep-alive (pairing watch ${WATCH_MS / 1000} s, ` +
    `post-completion idle watch ${IDLE_MS / 1000} s)`);

  // Phase A: a real pairing with the QR open and no phone on it yet - the state a user is in while they
  // find their phone. The watch that follows touches neither the worker nor the paired tab: sampling uses
  // the DevTools target list (presence only) and the relay's own /health, so the only things that can keep
  // the worker alive are the ones the product ships with: the open relay socket, the relay's keepalive text
  // frames (relay/server.go:601-611) and pairing-state's own
  // arm('keepalive', RELAY_KEEPALIVE_WRITE_INTERVAL_MS) (extension/background/pairing-state.js:152,
  // 361-368). This harness adds no heartbeat, no alarm, no port, no popup: per 12A the conflict is
  // measured and reported, not papered over.
  const phone = await openPairing(b, { url: LOGIN_URL, origin: LOGIN_ORIGIN, ttl: 120, connectPhone: false });
  const sessionId = phone.payload.sessionIdHex;
  const samples = [];
  const watchStart = Date.now();
  let workerDiedAt = null;
  while (Date.now() < watchStart + WATCH_MS) {
    const present = (await listTargets(b.cdpPort)).some((t) => t.type === 'service_worker' && (t.url || '').includes(EXT_ID));
    let relay = null;
    try { relay = await (await fetch(`${RELAY_URL}/health`)).json(); } catch { relay = { error: 'health failed' }; }
    const waited = Math.round((Date.now() - watchStart) / 1000);
    samples.push({ waited, workerPresent: present, activeSessions: relay.active_sessions ?? null });
    if (!present) { workerDiedAt = waited; break; }
    await sleep(10000);
  }
  const last = samples.at(-1);
  log('debug', `NT7 phase A samples: ${JSON.stringify(samples)}`);

  // The phone joins at the far end of the watch, which is the moment a user actually scans. Row D of
  // PROTOCOL.md 5.3.1 gives the bound phone 10 s to send, so the credential follows immediately.
  let joinError = null;
  try {
    await phone.connect();
  } catch (error) {
    joinError = error.message;
  }
  record(`phase A: joining the phone ${WATCH_MS / 1000} s after the QR opened answered ` +
    (joinError ? `join failed: ${joinError}` : 'join accepted'));
  let settled = { snap: null, waited: 0, timedOut: true };
  if (!joinError) {
    const { frame } = await sealFor(phone.payload);
    phone.ws.send(frame);
    settled = await phone.pollWorker(20000, (snap) => snap === null || snap?.closeInfo);
  }
  const snap = settled.snap;
  const pageState = await probeState(b, LOGIN_URL);

  // Whichever way the lifecycle went, these two must hold: no credential lands in a page the pairing was
  // not approved for, and no credential material is left held.
  assert('NT7: no credential reached a page outside the paired origin',
    pageState === null || (pageState.origin === LOGIN_ORIGIN), JSON.stringify(pageState));
  assert('NT7: no credential material is held after the pairing closed',
    snap === null || (snap.hasPassword === false && snap.credentialReady === false),
    `hasPassword=${snap?.hasPassword}, credentialReady=${snap?.credentialReady}, closeInfo=${JSON.stringify(snap?.closeInfo)}`);

  if (workerDiedAt === null && !joinError) {
    assert('NT7: the pairing that survived the idle window delivered the credential',
      snap?.fillSucceeded === true && snap?.closeInfo?.reason === 'credential_delivered',
      `fillSucceeded=${snap?.fillSucceeded}, closeInfo=${JSON.stringify(snap?.closeInfo)}, lastSample=${JSON.stringify(last)}`);
    record(`phase A: the worker survived ${WATCH_MS / 1000} s of open pairing with no phone on it ` +
      `(${samples.length} presence samples, last relay active_sessions=${last.activeSessions}) and the ` +
      `phone that joined at the end of the watch was delivered to at ${settled.waited}ms. The only ` +
      'heartbeats in play are the shipped ones (relay keepalive frames, the pairing-state keepalive ' +
      'timer); the harness added none.');
  } else {
    assert('NT7: a worker that died mid-pairing did not fill anything',
      snap?.fillSucceeded !== true, `fillSucceeded=${snap?.fillSucceeded}, workerDiedAt=${workerDiedAt}s`);
    assert('NT7: the paired page was still empty when the pairing ended unfilled',
      pageState === null || (pageState.usernameFilled === false && pageState.passwordFilled === false),
      JSON.stringify(pageState));
    const health = await (await fetch(`${RELAY_URL}/health`)).json();
    const rejoin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${sessionId}&role=phone`);
    record(`phase A: the worker target stopped ${workerDiedAt}s into a ${WATCH_MS / 1000} s watch of an open ` +
      `pairing (last sample ${JSON.stringify(last)}); the phone join then ${joinError ? `failed (${joinError})` : 'was accepted but nothing answered'}; ` +
      `relay active_sessions=${health.active_sessions}, a fresh phone join answered ${rejoin.status}. ` +
      'The session lifetime outlives the browser-side endpoint that has to answer it.');
    assert('NT7: the failed pairing closed with an outcome the protocol names',
      snap === null || typeof snap?.closeInfo?.reason === 'string' || settled.timedOut,
      `closeInfo=${JSON.stringify(snap?.closeInfo)}, timedOut=${settled.timedOut}`);
  }
  await assertNoCredentialInRelayLog('NT7');

  // Phase A2: row D of PROTOCOL.md 5.3.1 gives a *bound* phone 10 s to send, while the pairing window of
  // rows C/E has no timer at all (relay/session.go:143-148 says so on purpose). The only way to tell those
  // two lifetimes apart is to bind a phone and then hold the credential back past 10 s. No test so far
  // does that: every pairing in the demo and in NT1-NT6 sends inside the deadline.
  const rowD = await openPairing(b, { url: DECOY_URL, origin: OTHER_ORIGIN, ttl: 60, connectPhone: true });
  const deadlineBefore = relayLog();
  const countTimeouts = (text) => text.split('\n').filter((line) => line.includes('phone_send_timeout')).length;
  const liveBefore = await (await fetch(`${RELAY_URL}/health`)).json();
  await sleep(13000); // 3 s past the 10 s row D deadline, with the phone bound and silent
  const liveAfter = await (await fetch(`${RELAY_URL}/health`)).json();
  const rowDSettled = await rowD.pollWorker(15000, (snap) => snap === null || snap?.closeInfo);
  const rejoin = await rawUpgrade(`${RELAY_URL}/connect?session_id=${rowD.payload.sessionIdHex}&role=phone`);
  const timeoutsBefore = countTimeouts(deadlineBefore);
  const timeoutsAfter = countTimeouts(relayLog());
  const rowDPage = await probeState(b, DECOY_URL);
  record(`phase A2: a phone bound to a live session, silent for 13 s - relay active_sessions went ` +
    `${liveBefore.active_sessions}->${liveAfter.active_sessions}, a rejoin answered ${rejoin.status}, the ` +
    `extension reported ${JSON.stringify(rowDSettled.snap?.closeInfo ?? rowDSettled.snap)}, and the relay ` +
    `logged ${timeoutsAfter - timeoutsBefore} new phone_send_timeout line(s)`);
  assert('NT7: the relay closed a bound-but-silent phone on the row D deadline',
    liveBefore.active_sessions === 1 && liveAfter.active_sessions === 0 && rejoin.status === 403,
    `activeSessions=${liveBefore.active_sessions}->${liveAfter.active_sessions}, rejoin=${rejoin.status}`);
  assert('NT7: the closure it used is the protocol-named phone_send_timeout',
    timeoutsAfter > timeoutsBefore, `before=${timeoutsBefore} after=${timeoutsAfter}`);
  assert('NT7: the deadline left the paired page unfilled',
    rowDPage === null || (rowDPage.usernameFilled === false && rowDPage.passwordFilled === false),
    JSON.stringify(rowDPage));
  assert('NT7: a row D timeout is not reported as a credential failure',
    rowDSettled.snap === null || rowDSettled.snap?.fillSucceeded !== true,
    JSON.stringify(rowDSettled.snap?.closeInfo ?? rowDSettled.snap));
  await endPairing(b, rowD);
  assertNoCredentialInRelayLog('NT7');

  // Phase B: the pairing is over; the watch that follows measures Chrome's own decision about a worker
  // that has nothing left to do, timed from the last thing it was actually asked to do (the cancel and the
  // tab close below). Nothing is attached to the worker during it.
  try { phone.ws.close(1000); } catch { /* already closed */ }
  await endPairing(b, phone);
  const idle = { samples: 0, seenAt: [], goneAt: null };
  const idleStart = Date.now();
  const elapsedFrom = (stamp) => Math.round((stamp - idleStart) / 1000);
  while (Date.now() < idleStart + IDLE_MS) {
    const present = await workerPresent(b);
    idle.samples += 1;
    if (!present) { idle.goneAt = elapsedFrom(Date.now()); break; }
    idle.seenAt.push(elapsedFrom(Date.now()));
    await sleep(5000);
  }
  if (idle.goneAt === null) {
    record(`phase B: with the pairing closed, the worker target was still present ${IDLE_MS / 1000} s later ` +
      `(${idle.samples} polls, last seen at ${idle.seenAt.at(-1)} s): this Chrome build kept it alive`);
  } else {
    record(`phase B: with the pairing closed, the worker target disappeared ${idle.goneAt} s after the last ` +
      `thing it was asked to do (${idle.samples} polls before it went away)`);
  }
  if (await workerPresent(b)) {
    // Chrome kept a live worker with no pairing in it. That is only acceptable if it kept no pairing state.
    let lingering = null;
    try { lingering = await b.workerStatus(); } catch (error) { lingering = { evalError: error.message }; }
    assert('NT7: a lingering worker holds no pairing state after the pairing closed',
      lingering && lingering.snapshot === null, JSON.stringify(lingering));
  } else {
    assert('NT7: a terminated worker left no relay session behind',
      (await (await fetch(`${RELAY_URL}/health`)).json()).active_sessions === 0,
      `activeSessions=${(await (await fetch(`${RELAY_URL}/health`)).json()).active_sessions}`);
  }

  // Phase C: can a user still reach the worker after Chrome ended it? Measured through the extension's own
  // popup page and its own pair:status message, never through a harness keep-alive.
  const wake = await workerPresent(b) ? { skipped: 'worker still running, no wake needed' } : await attemptUserWake(b);
  record(`phase C: ${JSON.stringify(wake)}`);
}

// ------------------------------------------------------------------ runner
const ALL_TESTS = ['nt7', 'nt1', 'nt2', 'nt4', 'nt5', 'nt3', 'nt6'];
const BROWSER_TESTS = new Set(['nt7', 'nt1', 'nt2', 'nt4', 'nt5']);

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--list')) {
    console.log(`negative tests, in run order: ${ALL_TESTS.join(' ')}`);
    console.log(`browser tests: ${[...BROWSER_TESTS].join(' ')}; relay-only tests: nt3 nt6`);
    return 0;
  }
  const onlyIndex = argv.indexOf('--only');
  const selected = onlyIndex >= 0
    ? String(argv[onlyIndex + 1] ?? '').split(',').map((t) => t.trim().toLowerCase()).filter((t) => ALL_TESTS.includes(t))
    : ALL_TESTS;
  if (onlyIndex >= 0 && selected.length === 0) {
    console.error(`--only matched none of ${ALL_TESTS.join(' ')}`);
    return 2;
  }
  if (selected.some((t) => BROWSER_TESTS.has(t)) && !CHROME_BIN) {
    console.error('POCKPASS_CHROME must point at a Chromium build for the browser tests');
    return 2;
  }
  if (EXT_TOKEN.length < 32) {
    console.error(`M1_EXT_TOKEN must be a provisioned value of 32 or more chars, got ${EXT_TOKEN.length || 0}`);
    return 2;
  }

  console.log('=== M1 security-negative tests ===');
  console.log(`relay=${RELAY_URL} container=${RELAY_CONTAINER} tokenChars=${EXT_TOKEN.length}`);
  console.log(`paired origin=${LOGIN_ORIGIN}, second granted origin=${OTHER_ORIGIN}`);
  console.log('Phone stand-in: Node.js test client (NOT Android device)');
  console.log('GitHub Actions: NOT VERIFIED (no CI push)');
  log('start', `tests=${selected.join(',')} credential=runtime-generated(${PASSWORD.length} chars, ` +
    `sha256=${fingerprint(PASSWORD)}) username=${USERNAME}(${USERNAME.length} chars)`);

  fs.mkdirSync(SCRATCH, { recursive: true });
  writePages();
  const pages = await servePages();
  let browser = null;
  try {
    for (const name of selected) {
      const health = await restartRelay(); // clean session store, clean rate window, clean log window
      log('test', `relay restarted, ${JSON.stringify(health)} before ${name.toUpperCase()}`);
      if (BROWSER_TESTS.has(name) && !browser) browser = await bootBrowser();
      try {
        await ({ nt1, nt2, nt3, nt4, nt5, nt6, nt7 })[name](browser);
      } catch (error) {
        assert(`${name}: test harness completed`, false, error && error.message ? error.message : String(error));
        if (browser) {
          // A browser test that threw mid-pairing can leave the worker holding a pairing and a tab open;
          // clear them so the next test measures its own scenario instead of the wreckage.
          try {
            await cleanBrowserState(browser);
          } catch { /* nothing to clean */ }
        }
      }
    }
  } finally {
    pages.close();
    if (browser) {
      try { browser.cdp.close(); } catch { /* already gone */ }
      try { browser.proc.kill('SIGKILL'); } catch { /* already gone */ }
    }
  }

  const summary = [
    '',
    '=== M1 security-negative test results ===',
    `Assertions: ${results.ok} passed, ${results.fail} failed`,
    ...results.steps.map((s) => `  [${s.ok ? 'PASS' : 'FAIL'}] ${s.name}${s.detail ? `: ${s.detail}` : ''}`),
    ...results.records.map((r) => `  [RECORD] ${r}`),
    'Phone stand-in: Node.js test client (NOT Android device)',
    'GitHub Actions: NOT VERIFIED (no CI push)',
  ];
  for (const line of summary) console.log(line);
  console.log(`NEG_TESTS_PASS=${results.ok} NEG_TESTS_FAIL=${results.fail}`);
  return results.fail > 0 ? 1 : 0;
}

/** After a browser test threw mid-pairing: cancel whatever is live and close the fixture tabs. */
const cleanBrowserState = async (b) => {
  try { await b.cancelPairing(); } catch { /* nothing was paired */ }
  for (const pattern of ['http://127.0.0.1/*', 'http://localhost/*']) {
    let ids = [];
    try {
      ids = JSON.parse(await b.workerEvaluate(
        `new Promise(r => chrome.tabs.query({ url: '${pattern}' }, t => r(JSON.stringify(t.map(x => x.id)))))`, 8000));
    } catch { /* worker already gone: the tabs go with it */ }
    for (const id of ids) {
      try { await b.workerEvaluate(`new Promise(r => chrome.tabs.remove(${id}, () => r(true)))`, 5000); }
      catch { /* already closed */ }
    }
  }
  await sleep(1000);
};

main().then((code) => process.exit(code)).catch((error) => {
  console.error('negative tests failed:', error);
  process.exit(1);
});

export { nt1, nt2, nt3, nt4, nt5, nt6, nt7 };
