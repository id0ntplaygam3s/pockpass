#!/usr/bin/env node
/**
 * The browser harness: launch a real Chromium with this extension loaded, and read the answer from
 * inside the browser.
 *
 * Zero dependencies: Node 22 has global fetch and global WebSocket, and `--remote-debugging-port`
 * speaks CDP over a plain JSON WebSocket. No puppeteer, no selenium, nothing to install.
 *
 * The browser itself is not pinned here. The binary comes from POCKPASS_CHROME (or CHROME_PATH /
 * CHROME_BIN); CI supplies it and this repository does not pretend to own a browser build.
 *
 * Two routes, because the two extension contexts are different places to be:
 *
 *   worker  the module service worker is found over CDP, attached, and the probe runs inside it. This
 *           is where the shipped protocol code actually lives, and it is also the only context whose
 *           `chrome.runtime.id` can be read from the inside.
 *   page    the diagnostics page is loaded with `--dump-dom` and its printed result is read back. A
 *           top-level navigation to a chrome-extension:// page from outside the extension is blocked
 *           by Chromium once a DevTools port is open (measured: the page comes back as "… is blocked /
 *           This page has been blocked by Chromium"), so the page route runs without a DevTools port,
 *           which is the way a person opens it from the popup.
 *
 * Run: POCKPASS_CHROME=/path/to/chrome node extension/scripts/browser-harness.mjs [--worker-only|--page-only]
 * It prints what it found and exits non-zero when the extension did not load or a probe failed.
 */

import { spawn } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EXPECTED_EXTENSION_ID } from '../protocol/ext-id.js';

const here = path.dirname(fileURLToPath(import.meta.url));
// Which tree the browser loads. The default is the production extension directory, which is what every
// gate measures; `POCKPASS_EXTENSION_DIR` points it at the TEST-only staged copy built by
// `extension/scripts/build-test-extension.mjs`, the only build that pre-grants the loopback host
// permissions the shipped manifest asks the user for at runtime (`chrome.permissions.request` needs a user
// gesture, so an automated harness cannot answer that dialog).
export const EXTENSION_DIR = process.env.POCKPASS_EXTENSION_DIR
  ? path.resolve(process.env.POCKPASS_EXTENSION_DIR)
  : path.resolve(here, '..');
export const PROBE_URL = `chrome-extension://${EXPECTED_EXTENSION_ID}/probe/probe.html`;
const DEFAULT_CDP_PORT = 9333;
export { DEFAULT_CDP_PORT };

/**
 * A loopback port nothing is listening on.
 *
 * A fixed port is a way to attach to the wrong browser. When an earlier run's Chromium is still alive
 * - a SIGKILL that has not been reaped yet, or a probe left running by a crashed harness - the DevTools
 * endpoint on 9333 answers, `waitForCdp` is satisfied, and the harness reads the targets of a browser it
 * did not launch. Its MV3 service worker has been idle-terminated (Chrome stops an MV3 worker after 30 s
 * of no events), so evaluating anything in that stopped context answers `ReferenceError: chrome is not
 * defined`, which is what made extension/test/browser.test.mjs fail intermittently (measured
 * 2026-12-01: page route ok, worker route threw that error; the same harness invocation passed minutes
 * later on the same tree). Taking a fresh port each launch makes "the browser we attached to is the
 * browser we started" a property of the harness instead of a hope.
 */
export async function freeCdpPort(preferred = DEFAULT_CDP_PORT) {
  const taken = await new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(true));
    probe.once('listening', () => probe.close(() => resolve(false)));
    probe.listen(preferred, '127.0.0.1');
  });
  if (!taken) return preferred;
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.once('listening', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.listen(0, '127.0.0.1');
  });
}

export function chromeBinary() {
  for (const name of ['POCKPASS_CHROME', 'CHROME_PATH', 'CHROME_BIN']) {
    const value = process.env[name];
    if (typeof value === 'string' && value.length > 0) return value;
  }
  throw new Error('no browser binary: set POCKPASS_CHROME (or CHROME_PATH, CHROME_BIN) to the Chrome or Chromium executable');
}

/**
 * Launch Chromium with the unpacked extension loaded.
 *
 * `cdpPort: null` means "no DevTools port", which is what the page route needs; a DevTools port makes
 * Chromium refuse a command-line navigation into an extension page.
 */
export function launchChrome({ userDataDir, url = 'about:blank', cdpPort = DEFAULT_CDP_PORT, extraArgs = [] }) {
  const bin = chromeBinary();
  const args = [
    '--headless=new',
    `--user-data-dir=${userDataDir}`,
    `--load-extension=${EXTENSION_DIR}`,
    // `--disable-extensions-except` keeps the extension under test the only third-party code in the
    // browser, so a result cannot come from something else that happened to be installed.
    `--disable-extensions-except=${EXTENSION_DIR}`,
    '--enable-extensions',
    '--allow-extensions-in-headless',
    // The sandbox needs user namespaces this container does not grant, and a zygote is a second process
    // to reap. Neither has any bearing on what the harness measures.
    '--no-sandbox',
    '--no-zygote',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-component-update',
    '--disable-background-networking',
    ...(cdpPort ? [`--remote-debugging-port=${cdpPort}`, '--remote-allow-origins=*'] : []),
    ...extraArgs,
    url,
  ];
  const proc = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const stderr = [];
  const stdout = [];
  proc.stderr.on('data', (chunk) => stderr.push(String(chunk)));
  proc.stdout.on('data', (chunk) => stdout.push(String(chunk)));
  return { proc, stderr, stdout, port: cdpPort };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function waitForCdp(port, timeoutMs = 45_000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/version`);
      if (res.ok) return await res.json();
      last = `HTTP ${res.status}`;
    } catch (error) {
      last = String(error && error.message ? error.message : error);
    }
    await sleep(500);
  }
  throw new Error(`DevTools endpoint never came up on port ${port}: ${last}`);
}

export async function listTargets(port) {
  const res = await fetch(`http://127.0.0.1:${port}/json/list`);
  if (!res.ok) throw new Error(`DevTools /json/list returned HTTP ${res.status}`);
  const targets = await res.json();
  return Array.isArray(targets) ? targets : [];
}

export async function waitForTarget(port, predicate, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = (await listTargets(port)).filter(predicate);
    if (found.length > 0) return found[0];
    await sleep(500);
  }
  throw new Error(`no ${label} target appeared within ${timeoutMs} ms`);
}

class Cdp {
  constructor(port) {
    this.port = port;
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.socket = null;
  }

  async connect(timeoutMs = 20_000) {
    const version = await (await fetch(`http://127.0.0.1:${this.port}/json/version`)).json();
    const wsUrl = version.webSocketDebuggerUrl;
    if (!wsUrl) throw new Error('DevTools /json/version did not name a webSocketDebuggerUrl');
    this.socket = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('CDP handshake timed out')), timeoutMs);
      this.socket.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      });
      this.socket.addEventListener('error', () => reject(new Error('CDP WebSocket error')));
    });
    this.socket.addEventListener('message', (message) => {
      const payload = JSON.parse(String(message.data));
      if (payload.id !== undefined && this.pending.has(payload.id)) {
        const { resolve, reject, method } = this.pending.get(payload.id);
        this.pending.delete(payload.id);
        if (payload.error) reject(new Error(`CDP ${method}: ${payload.error.code} ${payload.error.message}`));
        else resolve(payload.result);
        return;
      }
      this.events.push(payload);
    });
    return version;
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 30_000) {
    const id = this.nextId++;
    const body = { id, method, params };
    if (sessionId) body.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, {
        method,
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
        reject: (error) => {
          clearTimeout(timer);
          reject(error);
        },
      });
      this.socket.send(JSON.stringify(body));
    });
  }

  /** Evaluate in a target and take the value back, refusing a silent failure. */
  async evaluate(expression, sessionId, timeoutMs = 30_000) {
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
    try {
      this.socket && this.socket.close();
    } catch {
      /* already gone */
    }
  }
}

export { Cdp };

const textOf = (chunks) => chunks.join('');

/**
 * Route one: the service worker. The probe module is imported by the worker itself, which is the only
 * way to run shipped extension code in the context the shipped extension actually runs in.
 */
export async function runWorkerProbe({ userDataDir, port = DEFAULT_CDP_PORT }) {
  const cdpPort = await freeCdpPort(port);
  const launched = launchChrome({ userDataDir, url: 'about:blank', cdpPort });
  const report = { route: 'worker', cdpPort, browser: null, extensionId: null, workerTarget: null, popupUrl: null, idleStatus: null, probe: null, workerContextAttempts: 0, stderr: '' };
  const cdp = new Cdp(cdpPort);
  try {
    const version = await waitForCdp(cdpPort);
    report.browser = version.Browser || version.product || null;
    await cdp.connect();

    const worker = await waitForTarget(
      cdpPort,
      (t) => t.type === 'service_worker' && String(t.url || '').startsWith(`chrome-extension://${EXPECTED_EXTENSION_ID}/`),
      45_000,
      'extension service worker',
    );
    report.workerTarget = { url: worker.url, type: worker.type };

    // `/json/list` names the field `id`; the CDP domain calls it `targetId`.
    const attached = await cdp.send('Target.attachToTarget', { targetId: worker.id ?? worker.targetId, flatten: true });
    const session = attached.sessionId;

    // A target appearing in /json/list is not yet a running worker: an MV3 module worker is still
    // fetching its import graph, and a worker the browser stopped for idleness leaves a context where
    // even `chrome` is absent. Polling for the API the harness is about to use turns "the worker exists"
    // into "the worker answers", which is what the assertions below actually need.
    let idReady = false;
    const readyDeadline = Date.now() + 45_000;
    while (!idReady) {
      report.workerContextAttempts += 1;
      try {
        idReady = (await cdp.evaluate(
          'typeof chrome === "object" && Boolean(chrome.runtime) && typeof chrome.runtime.id === "string"',
          session,
          5_000,
        )) === true;
      } catch {
        idReady = false;
      }
      if (idReady) break;
      if (Date.now() > readyDeadline) throw new Error(`the service worker target never answered: ${report.workerContextAttempts} attempts against ${report.workerTarget.url}`);
      await sleep(1_000);
    }

    report.extensionId = await cdp.evaluate('chrome.runtime.id', session);
    report.popupUrl = await cdp.evaluate('chrome.runtime.getURL(chrome.runtime.getManifest().action.default_popup)', session);
    // The worker exposes its own state machine. `status()` with no pairing active is read-only: it
    // starts nothing, requests no permission, and touches no storage.
    report.idleStatus = JSON.parse(await cdp.evaluate('JSON.stringify(self.pockpassWorker ? self.pockpassWorker.status() : { ok: false, snapshot: "self.pockpassWorker missing" })', session));
    report.workerHandlers = JSON.parse(await cdp.evaluate('JSON.stringify(Object.keys(self.pockpassWorker ? self.pockpassWorker.REQUEST_HANDLERS : {}))', session));

    // A module service worker cannot call `import()` at all: the HTML specification forbids dynamic
    // import on ServiceWorkerGlobalScope (measured here as "import() is disallowed on
    // ServiceWorkerGlobalScope"). So the self test is run the way the product itself runs a page: the
    // worker opens its own diagnostics page with `chrome.tabs.create`, which needs no `tabs` permission
    // because that permission only gates the fields of a tab object, not the call.
    await cdp.evaluate(`chrome.tabs.create({ url: chrome.runtime.getURL('probe/probe.html') })`, session);
    const probePage = await waitForTarget(
      cdpPort,
      (t) => t.type === 'page' && String(t.url || '').startsWith(PROBE_URL),
      30_000,
      'extension-opened probe page',
    );
    report.probePageTarget = { url: probePage.url, type: probePage.type };
    const pageAttached = await cdp.send('Target.attachToTarget', { targetId: probePage.id ?? probePage.targetId, flatten: true });
    const pageSession = pageAttached.sessionId;

    const deadline = Date.now() + 120_000;
    let probe = null;
    while (Date.now() < deadline && !probe) {
      const state = await cdp.evaluate(
        'JSON.stringify(window.__probeState ? { done: window.__probeState.done, checks: window.__probeState.checks, failed: window.__probeState.failed, body: document.body.dataset.probe || null, blocked: document.body.textContent.includes("has been blocked by Chromium") } : { done: false, checks: 0, failed: 0 })',
        pageSession,
        10_000,
      );
      const parsed = JSON.parse(state);
      if (parsed.blocked) throw new Error('the extension-opened probe page was blocked by Chromium');
      if (parsed.done) {
        const lines = await cdp.evaluate('JSON.stringify(window.__probeState.lines || [])', pageSession, 20_000);
        probe = { ...parsed, lines: JSON.parse(lines) };
      } else {
        await sleep(1000);
      }
    }
    report.probe = probe;
    report.stderr = textOf(launched.stderr);
    return report;
  } finally {
    cdp.close();
    try {
      launched.proc.kill('SIGKILL');
    } catch {
      /* already gone */
    }
    // Reap the browser before returning. A SIGKILL that is never waited for leaves a process holding
    // the profile lock and the DevTools port for as long as the kernel takes to tear its children
    // down, and the next route in the same run then reads a browser it did not start.
    await new Promise((resolve) => {
      if (launched.proc.exitCode !== null || launched.proc.killed) return resolve();
      const timer = setTimeout(resolve, 5_000);
      launched.proc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

/** Route two: the diagnostics page, read back through `--dump-dom`. No DevTools port, no CDP. */
export async function runPageProbe({ userDataDir, timeoutMs = 90_000 }) {
  const launched = launchChrome({
    userDataDir,
    url: PROBE_URL,
    cdpPort: null,
    // The virtual time budget lets the page finish its async probe before the dump is taken, and lets
    // Chromium exit on its own instead of being killed mid-probe.
    extraArgs: ['--dump-dom', '--virtual-time-budget=30000'],
  });
  const finished = new Promise((resolve) => {
    launched.proc.on('exit', (code, signal) => resolve({ code, signal }));
  });
  const timer = setTimeout(() => {
    try {
      launched.proc.kill('SIGKILL');
    } catch {
      /* already gone */
    }
  }, timeoutMs);
  const exit = await finished;
  clearTimeout(timer);

  const dom = textOf(launched.stdout);
  const match = dom.match(/<pre id="out">([\s\S]*?)<\/pre>/);
  const printed = match ? match[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"') : '';
  const lines = printed.split('\n').filter((line) => line.length > 0);
  const totals = lines.find((line) => line.startsWith('PROBE checks=')) || null;
  const body = lines.filter((line) => line !== totals);
  const counts = totals ? totals.match(/checks=(\d+) failed=(\d+)/) : null;
  return {
    route: 'page',
    extensionId: EXPECTED_EXTENSION_ID,
    probeUrl: PROBE_URL,
    probe: counts ? { lines: body, checks: Number(counts[1]), failed: Number(counts[2]) } : null,
    exit,
    domBytes: dom.length,
    blocked: dom.includes('has been blocked by Chromium'),
    stderr: textOf(launched.stderr),
  };
}

const okProbe = (probe) => Boolean(probe) && probe.failed === 0 && probe.checks > 0;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const baseProfile = process.env.POCKPASS_PROFILE || path.resolve(here, '../../.ci-scratch/browser-profile');
  const workerOnly = process.argv.includes('--worker-only');
  const pageOnly = process.argv.includes('--page-only');
  const asJson = process.argv.includes('--json');
  const results = [];
  const failures = [];
  try {
    // Neither path is printed: a harness log is committed evidence, and a line that expands a home
    // directory or names this checkout fails docs/receipts/check-no-machine-paths.py (D38). The browser
    // is identified by the version string the worker route reads back over CDP, and the extension
    // directory is relative to the repository the harness is standing in.
    chromeBinary(); // fail fast and legibly if no browser is configured
    process.stdout.write('chromium: supplied through POCKPASS_CHROME (path not recorded)\n');
    process.stdout.write(`extension dir: ${path.relative(path.resolve(here, '..'), EXTENSION_DIR)}\n`);

    if (!workerOnly) {
      const page = await runPageProbe({ userDataDir: `${baseProfile}-page` });
      results.push(page);
      process.stdout.write(`page route: ${page.probeUrl}\n`);
      if (page.blocked) failures.push('the probe page was blocked by Chromium');
      // Run 15: a probe that ran and printed a totals line with failures is a failing probe, not a
      // silent one. The worker route below already reports it that way; this route used to fold both
      // cases into "printed no result", which hid the checks= failed= counts that say what happened.
      if (page.probe) {
        process.stdout.write(`  page probe: checks=${page.probe.checks} failed=${page.probe.failed}\n`);
        if (!okProbe(page.probe)) failures.push(`the probe page reported ${page.probe.failed} failures`);
      } else {
        failures.push('the probe page printed no result');
        process.stdout.write(`  page probe: no result (dom ${page.domBytes} bytes, exit ${JSON.stringify(page.exit)})\n`);
      }
    }

    if (!pageOnly) {
      const worker = await runWorkerProbe({ userDataDir: `${baseProfile}-worker` });
      results.push(worker);
      process.stdout.write(`browser: ${worker.browser}\n`);
      process.stdout.write(`service worker: ${worker.workerTarget ? worker.workerTarget.url : 'none'}\n`);
      process.stdout.write(`chrome.runtime.id: ${worker.extensionId}\n`);
      process.stdout.write(`popup url: ${worker.popupUrl}\n`);
      if (worker.extensionId !== EXPECTED_EXTENSION_ID) failures.push('chrome.runtime.id did not match the pinned id');
      if (!worker.idleStatus || !worker.idleStatus.ok) failures.push('the worker status call failed');
      if (worker.probe) {
        for (const line of worker.probe.lines) process.stdout.write(`  ${line}\n`);
        process.stdout.write(`  worker probe: checks=${worker.probe.checks} failed=${worker.probe.failed}\n`);
        if (!okProbe(worker.probe)) failures.push(`the worker probe reported ${worker.probe.failed} failures`);
      } else {
        failures.push('the worker probe never returned');
      }
    }
  } catch (error) {
    failures.push(error && error.message ? error.message : String(error));
    if (error && error.report) process.stdout.write(`${JSON.stringify(error.report, null, 2)}\n`);
  }

  if (asJson) process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  for (const failure of failures) process.stdout.write(`FAIL ${failure}\n`);
  const ok = failures.length === 0;
  process.stdout.write(`BROWSER_HARNESS=${ok ? 'PASS' : 'FAIL'}\n`);
  process.exitCode = ok ? 0 : 1;
}
