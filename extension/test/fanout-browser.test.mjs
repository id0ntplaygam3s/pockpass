#!/usr/bin/env node
/**
 * The fan-out gate: `chrome.scripting.executeScript` with the frame fan-out flag on the injection
 * TARGET reaches every frame of a tab - including a frame on a different origin - and the shape the
 * worker shipped through run 25 (the flag one level up, on the injection object) is rejected by
 * Chrome's scripting schema.
 *
 * Why this gate exists. Round 22 added the allFrames fan-out so a login form living in a frame the
 * top document never sees could be filled, but the flag was passed on the injection object instead of
 * on `target`. The scripting schema validates the top-level object and rejects an unknown property
 * there, so every fan-out threw "Unexpected property" - on every page, every build - and the
 * wholesale-throw retry silently degraded the write to the main frame alone. That is why gog.com's
 * sign-in modal (a cross-origin auth frame inside the paired page) never filled: reproduced against
 * the live site on 2026-12-12 with the shipped 0.2.1 build, fixed in 0.2.2. The string pin in
 * fill-outcome suite (k) was satisfied by the broken shape the whole time, and the autofill-browser
 * gate never loaded the extension, so nothing measured the real API. This gate measures it.
 *
 * What it does: stages the TEST-only extension build (the only one pre-granting loopback host
 * permissions - the shipped manifest asks for those at runtime and an automated harness has no user
 * gesture to grant them), launches Chromium with it, serves a two-document fixture over loopback -
 * a main page and a child frame on a DIFFERENT origin (127.0.0.1 vs localhost), the closest local
 * shape to gog's cross-origin auth frame - attaches to the extension's service worker over CDP, and
 * runs the worker's own injection call against the fixture. No credential exists anywhere in this
 * gate: the injected probe returns `location.href` and nothing else.
 *
 * What it does not prove: that `content/fill.js` fills the frame (fill.test.mjs case a2 and
 * autofill-browser.test.mjs own that), and that the pairing state machine reaches the sink
 * (pairing-state.js owns that). It proves the injection contract the sink depends on, in the API
 * shape the shipped worker uses, in a real browser.
 *
 * A browser is not a repository dependency: the binary comes from POCKPASS_CHROME (or CHROME_PATH /
 * CHROME_BIN). Without one this gate reports BLOCKED and exits 2, which is different from passing.
 *
 * Run: POCKPASS_CHROME=/path/to/chrome node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/fanout-browser.test.mjs
 */

import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { once } from 'node:events';

import { EXPECTED_EXTENSION_ID } from '../protocol/ext-id.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const scratchRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pockpass-fanout-'));
const stagedExtension = path.join(scratchRoot, 'extension');
const profileDir = path.join(scratchRoot, 'profile');

// The harness reads POCKPASS_EXTENSION_DIR at import time, so the staged build has to be in place
// before the harness module is loaded - hence the dynamic import below.
process.env.POCKPASS_EXTENSION_DIR = stagedExtension;

let measured = 0;
const failures = [];
const assert = (cond, message) => {
  measured += 1;
  if (!cond) {
    failures.push(message);
    process.stdout.write(`FAIL ${message}\n`);
  }
  return Boolean(cond);
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const cleanup = () => {
  try { fs.rmSync(scratchRoot, { recursive: true, force: true }); } catch { /* best effort */ }
};

const blocked = (reason) => {
  process.stdout.write(`BLOCKED ${reason}\nFANOUT_BROWSER_GATE=BLOCKED\n`);
  cleanup();
  process.exit(2);
};

// ---------------------------------------------------------------------------------------------
// Stage the test extension, then load the harness against it
// ---------------------------------------------------------------------------------------------

const buildScript = path.resolve(here, '..', 'scripts', 'build-test-extension.mjs');
try {
  const staged = execFileSync(process.execPath, [buildScript, '--out', stagedExtension], { encoding: 'utf8' });
  if (!staged.includes('TEST_EXTENSION_STAGE_OK')) blocked(`test extension staging did not confirm: ${staged.split('\n')[0]}`);
} catch (error) {
  blocked(`test extension staging failed: ${error.message}`);
}

const harness = await import('../scripts/browser-harness.mjs');
const { chromeBinary, freeCdpPort, launchChrome, Cdp, waitForCdp, waitForTarget } = harness;

let binary;
try {
  binary = chromeBinary();
} catch {
  blocked('no browser binary: set POCKPASS_CHROME (or CHROME_PATH / CHROME_BIN) to the Chrome or Chromium executable');
}

// ---------------------------------------------------------------------------------------------
// The fixture: a main page and a child frame on a different origin, both loopback
// ---------------------------------------------------------------------------------------------

const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/main') {
    // The child is fetched through `localhost`, which the test build pre-grants and which is a
    // DIFFERENT origin from `127.0.0.1` - the cross-origin shape gog's auth frame has. The launch
    // flag below pins localhost to 127.0.0.1 so no DNS lookup is in the path.
    const childUrl = `http://localhost:${server.address().port}/child`;
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><meta charset="utf-8"><title>fanout main</title>`
      + `<iframe id="child" src="${childUrl}"></iframe>`);
  } else if (url.pathname === '/child') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><meta charset="utf-8"><title>fanout child</title><form><input name="u"><input name="p" type="password"></form>');
  } else {
    res.writeHead(404);
    res.end();
  }
});
server.on('error', (error) => blocked(`fixture server failed: ${error.message}`));
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const { port } = server.address();
const mainUrl = `http://127.0.0.1:${port}/main`;
const childUrl = `http://localhost:${port}/child`;

// ---------------------------------------------------------------------------------------------
// Launch, attach to the worker, open the fixture, measure the fan-out
// ---------------------------------------------------------------------------------------------

let launched = null;
try {
  const cdpPort = await freeCdpPort();
  launched = launchChrome({
    userDataDir: profileDir,
    url: 'about:blank',
    cdpPort,
    // `localhost` -> `127.0.0.1` so the cross-origin child frame needs no DNS and no IPv6 listener.
    extraArgs: ['--host-resolver-rules=MAP localhost 127.0.0.1'],
  });

  await waitForCdp(cdpPort);
  const cdp = new Cdp(cdpPort);
  await cdp.connect();

  const worker = await waitForTarget(
    cdpPort,
    (t) => t.type === 'service_worker' && String(t.url || '').startsWith(`chrome-extension://${EXPECTED_EXTENSION_ID}/`),
    45_000,
    'extension service worker',
  ).catch(() => null);
  if (worker === null) throw new Error('the extension service worker target never appeared');
  const attached = await cdp.send('Target.attachToTarget', { targetId: worker.id ?? worker.targetId, flatten: true });
  const session = attached.sessionId;

  // An MV3 worker target can exist before it answers; poll for the API the gate is about to use.
  const readyDeadline = Date.now() + 45_000;
  let ready = false;
  while (!ready) {
    try {
      ready = (await cdp.evaluate('typeof chrome === "object" && Boolean(chrome.scripting)', session, 5_000)) === true;
    } catch {
      ready = false;
    }
    if (!ready) {
      if (Date.now() > readyDeadline) throw new Error('the service worker never answered with chrome.scripting');
      await sleep(1_000);
    }
  }

  // The tab is opened from inside the worker, the way the harness's own probe route does it: that
  // needs no `tabs` permission, which only gates the fields of a tab object, not the call.
  const tabId = await cdp.evaluate(
    `(async () => { const tab = await chrome.tabs.create({ url: ${JSON.stringify(mainUrl)}, active: false }); return tab.id; })()`,
    session,
  );
  if (typeof tabId !== 'number') throw new Error(`chrome.tabs.create did not return a tab id: ${JSON.stringify(tabId)}`);

  // The production call shape, verbatim from the worker's fan-out: the flag on the target. The probe
  // is read-only and valueless - it returns the frame's own URL, which is also the measurement of
  // which frames the injection reached.
  const probeFanOut = `(async () => {
    const results = await chrome.scripting.executeScript({
      target: { tabId: ${tabId}, allFrames: true },
      func: () => location.href,
    });
    return JSON.stringify(results.map((entry) => entry.result ?? ('ERR:' + ((entry.error && entry.error.message) || 'unknown'))));
  })()`;

  // The child frame navigates after the main document loads, so the first probes can legitimately
  // see only the main frame (plus an about:blank placeholder). Poll until the child answers, with a
  // deadline: a fan-out that never reaches the child is exactly the regression this gate exists for.
  let urls = null;
  const settleDeadline = Date.now() + 30_000;
  while (urls === null) {
    const parsed = JSON.parse(await cdp.evaluate(probeFanOut, session, 15_000));
    if (parsed.includes(childUrl)) urls = parsed;
    else if (Date.now() > settleDeadline) { urls = parsed; break; }
    else await sleep(500);
  }

  // The shape run 25 shipped: the flag on the injection object. Chrome's schema validates the
  // top-level object and rejects unknown properties there, so this must be refused - measured on
  // Chromium 161 as "Error at parameter 'injection': Unexpected property: 'allFrames'.". If a
  // future Chrome ever accepts it, this check fails on purpose: the contract changed and the
  // worker's pin plus this gate must be re-read against it, not left to drift.
  const oldShape = await cdp.evaluate(`(async () => {
    try {
      await chrome.scripting.executeScript({ target: { tabId: ${tabId} }, allFrames: true, func: () => 1 });
      return 'accepted';
    } catch (error) {
      return 'rejected';
    }
  })()`, session);

  assert(Array.isArray(urls) && urls.length >= 2, `the fan-out reaches every frame: got ${JSON.stringify(urls)}`);
  assert(urls !== null && urls.includes(mainUrl), `the main frame is in the fan-out results: got ${JSON.stringify(urls)}`);
  assert(urls !== null && urls.includes(childUrl), 'the child frame on a different origin is in the fan-out results - this is the gog.com shape, and the one run 25 never reached');
  assert(urls !== null && urls[0] === mainUrl, 'the main frame is the first result, the ordering the worker aggregation reads outcomes[0] against');
  assert(oldShape === 'rejected', `the run-25 shape (flag on the injection object) is refused by the scripting schema: got ${oldShape}`);

  cdp.close();
} catch (error) {
  failures.push(error && error.message ? error.message : String(error));
  process.stdout.write(`FAIL ${failures[failures.length - 1]}\n`);
} finally {
  server.close();
  if (launched !== null) {
    try { launched.proc.kill('SIGKILL'); } catch { /* already gone */ }
    await new Promise((resolve) => {
      if (launched.proc.exitCode !== null || launched.proc.killed) return resolve();
      const timer = setTimeout(resolve, 5_000);
      launched.proc.once('exit', () => { clearTimeout(timer); resolve(); });
    });
  }
  cleanup();
}

process.stdout.write(`checks: ${measured}\n`);
if (failures.length > 0) {
  process.stdout.write('FANOUT_BROWSER_GATE=FAIL\n');
  process.exitCode = 1;
} else {
  process.stdout.write(`FANOUT_BROWSER_GATE=PASS (${measured} checks)\n`);
}