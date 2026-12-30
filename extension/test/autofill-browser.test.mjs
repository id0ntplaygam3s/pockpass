#!/usr/bin/env node
/**
 * The autofill fixture-matrix gate: the SHIPPED fill engine, run against the fixture matrix in a real
 * Chromium, measured against expectations written BEFORE the run (test/fixtures/matrix.json).
 *
 * What this gate is for. The host fill gates (fill.test.mjs, fill-census, targeted-fill, fill-outcome)
 * run the engine over a hand-built DOM under Node. They pin the decision logic; they cannot answer what
 * a real browser's layout, event system, shadow DOM, frames, or React/Vue controlled inputs do to a
 * write. This gate injects the shipped `content/fill.js` byte-for-byte (minus the `export ` keywords,
 * which is all `chrome.scripting.executeScript` serialization does not need) into fixture pages served
 * over loopback HTTP, calls it exactly the way the worker calls it, and measures:
 *
 *   - did the right fields land (in-page value comparison, booleans only back to Node - no generated
 *     credential value ever reaches this log or the repository, brief §9D);
 *   - did every probe NOT in the landed set stay empty (zero writes to unrelated fields);
 *   - did any form submit (a capture-phase trap counts submit events; the engine must never submit);
 *   - did the refusal reasons, ambiguity counts, field counts, and census presence match the manifest.
 *
 * Scope, stated honestly (the final report repeats it): the runner proves the ENGINE's behaviour in a
 * real DOM. The worker's allFrames fan-out itself is pinned by fill-outcome.test.mjs suite (k) and
 * exercised against a real browser by test/fanout-browser.test.mjs (run 26: the fan-out flag once
 * lived on the injection object, every call was refused by the scripting schema, and no gate here
 * loaded the extension to find out); the two iframe fixtures reproduce the fan-out's
 * per-frame call (main origin passed to every frame) and measure what each frame's engine answers.
 *
 * A browser is not a repository dependency: the binary comes from POCKPASS_CHROME (or CHROME_PATH /
 * CHROME_BIN). Without one this gate reports BLOCKED and exits 2, which is different from passing.
 *
 * Run: POCKPASS_CHROME=/path/to/chrome node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON test/autofill-browser.test.mjs
 */

import { readFileSync, existsSync, readdirSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { chromeBinary, freeCdpPort, launchChrome, Cdp, waitForCdp } from '../scripts/browser-harness.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = path.resolve(here, 'fixtures');
// The matrix file is named matrix.json, not manifest.json: check-vendor.mjs proves extension/ holds
// exactly ONE manifest.json (the shipped extension's), and a second file with that name anywhere under
// extension/ fails that gate. The matrix is fixture data, not an extension manifest.
const MANIFEST_PATH = path.resolve(FIXTURES_DIR, 'matrix.json');
const FILL_JS_PATH = path.resolve(here, '..', 'content', 'fill.js');

let measured = 0;
const results = [];
let failures = 0;

const assert = (cond, message) => {
  measured += 1;
  if (!cond) {
    failures += 1;
    process.stdout.write(`FAIL ${message}\n`);
  }
  return Boolean(cond);
};
const assertEqual = (actual, expected, label) =>
  assert(actual === expected, `${label}: got ${JSON.stringify(actual)}, want ${JSON.stringify(expected)}`);

const suite = async (name, fn, gate) => {
  try {
    const checks = await fn();
    results.push({ name, ok: true, checks });
    process.stdout.write(`ok   ${name}: ${checks} checks\n`);
  } catch (error) {
    const detail = error && error.message ? error.message : String(error);
    process.stdout.write(`FAIL ${name}: ${detail}\n`);
    results.push({ name, ok: false, detail });
    process.stdout.write('\nsuites: ' + results.map((r) => `${r.name}=${r.ok ? 'ok' : 'FAIL'}`).join(' ') + '\n');
    process.stdout.write(`checks: ${measured}\n${gate}=FAIL\n`);
    process.exitCode = 1;
    process.exit(1);
  }
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------------------------
// The shipped engine, ready for injection
// ---------------------------------------------------------------------------------------------

// `chrome.scripting.executeScript` serializes the function body alone, so the shipped file is a set of
// self-contained declarations. Stripping the `export ` keywords turns it into a classic script that
// defines the same declarations in the page's isolated world - the injection this gate measures is the
// injection the product performs, minus Chrome's own serialization step.
const FILL_SOURCE = readFileSync(FILL_JS_PATH, 'utf8').replace(/^export\s+/gm, '');
const INJECT_EXPR = `${FILL_SOURCE}
;window.__pockpassFill = fillLoginForm;
(typeof window.__pockpassFill === 'function' ? 'injected' : 'inject-failed')`;

// The submit trap: a capture-phase listener on the document counts every submit event and swallows it.
// The engine never submits, so this stays 0 on every fixture; if it ever moves, a fill submitted a form.
const TRAP_EXPR = `window.__submitAttempts = 0;
document.addEventListener('submit', (event) => { event.preventDefault(); window.__submitAttempts += 1; }, true);
'trap-installed'`;

// The value probe: walks the document AND every open shadow root for [data-probe] elements, compares
// each value against the generated credential INSIDE the page, and returns booleans only. The credential
// itself is embedded in the expression (local CDP transport) and never printed, logged, or returned.
const PROBE_TEMPLATE = `(function (expected) {
  var found = [];
  function walk(root) {
    var probes = root.querySelectorAll('[data-probe]');
    for (var i = 0; i < probes.length; i++) {
      var el = probes[i];
      found.push({ probe: el.getAttribute('data-probe'), value: typeof el.value === 'string' ? el.value : null });
    }
    var all = root.querySelectorAll('*');
    for (var j = 0; j < all.length; j++) {
      if (all[j].shadowRoot) walk(all[j].shadowRoot);
    }
  }
  walk(document);
  return JSON.stringify(found.map(function (entry) {
    return {
      probe: entry.probe,
      matchedUsername: entry.value === expected.username,
      matchedPassword: entry.value === expected.password,
      empty: entry.value === '',
    };
  }));
})`;

// ---------------------------------------------------------------------------------------------
// CDP helpers
// ---------------------------------------------------------------------------------------------

async function evalExpr(cdp, sessionId, expression, contextId) {
  const params = { expression, returnByValue: true };
  if (contextId !== undefined) params.contextId = contextId;
  const res = await cdp.send('Runtime.evaluate', params, sessionId);
  if (res.exceptionDetails) {
    const detail = res.exceptionDetails.exception
      ? res.exceptionDetails.exception.message || res.exceptionDetails.exception.description
      : res.exceptionDetails.text;
    throw new Error(`evaluated expression threw: ${detail}`);
  }
  return res.result ? res.result.value : undefined;
}

async function waitForLoad(cdp, sessionId, originPrefix) {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    try {
      const tree = await cdp.send('Page.getFrameTree', {}, sessionId);
      const url = String(tree?.frameTree?.frame?.url ?? '');
      if (url.startsWith(originPrefix)) {
        const readyState = await evalExpr(cdp, sessionId, 'document.readyState');
        if (readyState === 'complete') return;
      }
    } catch {
      /* navigation not committed yet */
    }
    await sleep(150);
  }
  throw new Error('the fixture page never finished loading within 20000 ms');
}

async function waitForFlag(cdp, sessionId, flag, label) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    const set = await evalExpr(cdp, sessionId, `window[${JSON.stringify(flag)}] === true`);
    if (set === true) return;
    await sleep(100);
  }
  throw new Error(`${label} never became true within 15000 ms`);
}

function buildPayload(fx, originCanonical, cred) {
  const payload = { username: cred.username, password: cred.password, originCanonical };
  if (fx.mode === 'username') payload.fields = ['username'];
  else if (fx.mode === 'password') payload.fields = ['password'];
  return payload;
}

async function callFill(cdp, sessionId, contextId, payload) {
  const raw = await evalExpr(cdp, sessionId, `JSON.stringify(window.__pockpassFill(${JSON.stringify(payload)}))`, contextId);
  return JSON.parse(raw);
}

async function probeValues(cdp, sessionId, contextId, cred) {
  const raw = await evalExpr(cdp, sessionId, `${PROBE_TEMPLATE}(${JSON.stringify(cred)})`, contextId);
  return JSON.parse(raw);
}

/**
 * One measurement against the manifest: the result shape, then the probes. The probes are the zero-write
 * guarantee made visible: every probe in the landed set must hold its half's value, and every other probe
 * must be empty. A probe written outside the landed set is a forbidden touch, counted globally.
 */
async function checkResult(cdp, sessionId, contextId, expect, result, label, cred, stats) {
  assertEqual(result.filled, expect.filled, `${label}: filled`);
  assertEqual(result.reason, expect.reason, `${label}: reason`);
  assertEqual(result.fieldCount, expect.fieldCount, `${label}: fieldCount`);
  assertEqual(result.passwordLanded, expect.secretLanded, `${label}: passwordLanded`);
  assertEqual(result.census !== null, expect.census, `${label}: census present`);
  if (expect.ambiguousPasswordFields !== undefined) {
    assertEqual(result.ambiguousPasswordFields, expect.ambiguousPasswordFields, `${label}: ambiguousPasswordFields`);
  }
  if (expect.ambiguousUsernameFields !== undefined) {
    assertEqual(result.ambiguousUsernameFields, expect.ambiguousUsernameFields, `${label}: ambiguousUsernameFields`);
  }
  const probes = await probeValues(cdp, sessionId, contextId, cred);
  const probeToHalf = new Map(Object.entries(expect.landed ?? {}).map(([half, probe]) => [probe, half]));
  for (const entry of probes) {
    const half = probeToHalf.get(entry.probe);
    if (half === 'username') {
      assert(entry.matchedUsername === true, `${label}: probe ${entry.probe} did not receive the username value`);
    } else if (half === 'password') {
      assert(entry.matchedPassword === true, `${label}: probe ${entry.probe} did not receive the password value`);
    } else {
      if (!entry.empty) stats.forbiddenTouches += 1;
      assert(entry.empty === true, `${label}: probe ${entry.probe} was written but is not a landed field`);
    }
  }
  for (const probe of probeToHalf.keys()) {
    assert(probes.some((entry) => entry.probe === probe), `${label}: landed probe ${probe} was not found in the document`);
  }
}

/**
 * The child-frame measurement: the worker's allFrames fan-out calls every frame of the paired tab with
 * the paired (main) origin. This reproduces that call inside the child frame's own isolated world -
 * the same-origin child passes the origin check and fills; the cross-origin child (served from a second
 * loopback port, so the origins genuinely differ) gets frame_origin_mismatch, no census, and no write.
 */
async function measureChildFrame(cdp, sessionId, fx, servers, cred, stats) {
  const label = `${fx.id}/childFrame`;
  const originA = `http://127.0.0.1:${servers.portA}`;
  let childFrame = null;
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline && childFrame === null) {
    const tree = await cdp.send('Page.getFrameTree', {}, sessionId);
    // The tree nests children under `childFrames`, each entry wrapping the frame itself
    // (measured against the live protocol, not assumed).
    const children = tree?.frameTree?.childFrames ?? [];
    childFrame =
      children
        .map((entry) => entry?.frame)
        .find((frame) => String(frame?.url ?? '').includes('child-login')) ?? null;
    if (childFrame === null) await sleep(150);
  }
  if (childFrame === null) throw new Error(`${label}: the child frame never appeared in the frame tree`);
  const world = await cdp.send('Page.createIsolatedWorld', { frameId: childFrame.id, worldName: 'pockpass-fixture-child' }, sessionId);
  const contextId = world.executionContextId;

  const childDeadline = Date.now() + 15_000;
  let loaded = false;
  while (Date.now() < childDeadline && !loaded) {
    try {
      loaded = (await evalExpr(cdp, sessionId, 'document.readyState', contextId)) === 'complete';
    } catch {
      loaded = false;
    }
    if (!loaded) await sleep(150);
  }
  assert(loaded, `${label}: the child document finished loading`);
  assertEqual(await evalExpr(cdp, sessionId, INJECT_EXPR, contextId), 'injected', `${label}: fill.js injection`);
  await evalExpr(cdp, sessionId, TRAP_EXPR, contextId);

  const payload = buildPayload(fx, originA, cred);
  const result = await callFill(cdp, sessionId, contextId, payload);
  await checkResult(cdp, sessionId, contextId, fx.childFrame.expect, result, label, cred, stats);
  const submits = await evalExpr(cdp, sessionId, 'window.__submitAttempts', contextId);
  stats.submits += Number(submits ?? 0);
  assertEqual(Number(submits ?? -1), 0, `${label}: form submissions`);
  return result;
}

/**
 * The post-render measurement (F8): after a verified fill, an unrelated re-render recreates the inputs
 * and the values go with them. That is page behaviour no fill engine can promise against, and the gate
 * records it as measured fact rather than pretending persistence: the fill was verified at write time
 * (writeAndVerify), and the reset afterwards is the page's own rewrite.
 */
async function checkPostRender(cdp, sessionId, fx, cred, stats) {
  const label = `${fx.id}/postRender`;
  await evalExpr(cdp, sessionId, `document.querySelector(${JSON.stringify(fx.postRender.trigger)})?.click(); 'clicked'`);
  const probeNames = Object.values(fx.expect.landed ?? {});
  const deadline = Date.now() + 3_000;
  let cleared = false;
  while (Date.now() < deadline && !cleared) {
    const probes = await probeValues(cdp, sessionId, undefined, cred);
    const byProbe = new Map(probes.map((entry) => [entry.probe, entry]));
    cleared = probeNames.every((name) => {
      const entry = byProbe.get(name);
      return entry !== undefined && entry.empty === true;
    });
    if (!cleared) await sleep(100);
  }
  if (fx.postRender.clearsValues === true) {
    assert(cleared === true, `${label}: the unrelated re-render did not clear the filled values within 3000 ms`);
  } else {
    assert(cleared === false, `${label}: values vanished but the fixture says they should persist`);
  }
}

async function runFixture(cdp, fx, servers, stats) {
  const originA = `http://127.0.0.1:${servers.portA}`;
  let url = `${originA}/${fx.file}`;
  if (fx.crossOriginChild === true) url += `?child=http://127.0.0.1:${servers.portB}`;
  // Generated per fixture, compared in-page, never printed: the log carries booleans only (brief §9D).
  const cred = { username: `ppx-${randomBytes(6).toString('hex')}-u`, password: `ppx-${randomBytes(6).toString('hex')}-p` };

  const created = await cdp.send('Target.createTarget', { url });
  const targetId = created.targetId;
  const attached = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const sessionId = attached.sessionId;
  try {
    await waitForLoad(cdp, sessionId, originA);
    // The main world, not an isolated one: the fixtures signal readiness through a window boolean set
    // by their own scripts, and isolated worlds do not share JS globals (the DOM is shared; the window
    // object is not), so a readiness flag set in the page would never be seen from an isolated world.
    // The engine's behaviour does not branch on the world it runs in - which world a content script
    // gets is Chrome's choice and is pinned by the worker-side gates - so measuring here in the main
    // world keeps the fixtures' own signals honest without changing what is measured. The child-frame
    // measurement below runs in the child frame's own isolated world, where no such flag exists.
    assertEqual(await evalExpr(cdp, sessionId, INJECT_EXPR), 'injected', `${fx.id}: fill.js injection`);
    await evalExpr(cdp, sessionId, TRAP_EXPR);

    const payload = buildPayload(fx, originA, cred);

    if (typeof fx.preClick === 'string') {
      await evalExpr(cdp, sessionId, `document.querySelector(${JSON.stringify(fx.preClick)})?.click(); 'clicked'`);
    }
    if (typeof fx.readyFlag === 'string' && fx.preOpen === undefined) {
      await waitForFlag(cdp, sessionId, fx.readyFlag, `${fx.id}: readyFlag ${fx.readyFlag}`);
    }
    if (fx.preOpen !== undefined) {
      const pre = await callFill(cdp, sessionId, undefined, payload);
      await checkResult(cdp, sessionId, undefined, fx.preOpen, pre, `${fx.id}/preOpen`, cred, stats);
      if (typeof fx.openButton === 'string') {
        await evalExpr(cdp, sessionId, `document.querySelector(${JSON.stringify(fx.openButton)})?.click(); 'clicked'`);
        await waitForFlag(cdp, sessionId, fx.readyFlag, `${fx.id}: readyFlag ${fx.readyFlag} after open`);
      }
    }

    const result = await callFill(cdp, sessionId, undefined, payload);
    await checkResult(cdp, sessionId, undefined, fx.expect, result, fx.id, cred, stats);

    if (fx.childFrame !== undefined) {
      await measureChildFrame(cdp, sessionId, fx, servers, cred, stats);
    }
    if (fx.postRender !== undefined) {
      await checkPostRender(cdp, sessionId, fx, cred, stats);
    }

    const submits = await evalExpr(cdp, sessionId, 'window.__submitAttempts');
    stats.submits += Number(submits ?? 0);
    assertEqual(Number(submits ?? -1), 0, `${fx.id}: form submissions`);
    return `filled=${result.filled} reason=${JSON.stringify(result.reason)} fieldCount=${result.fieldCount} submits=${Number(submits ?? -1)}`;
  } finally {
    try {
      await cdp.send('Target.closeTarget', { targetId });
    } catch {
      /* already gone */
    }
  }
}

// ---------------------------------------------------------------------------------------------
// The fixture servers: loopback HTTP, ephemeral ports, no DNS dependence
// ---------------------------------------------------------------------------------------------

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function startFixtureServer() {
  const server = createServer((req, res) => {
    let url;
    try {
      url = new URL(String(req.url ?? '/'), 'http://127.0.0.1');
    } catch {
      res.writeHead(400);
      res.end('bad request');
      return;
    }
    const rel = path.normalize(decodeURIComponent(url.pathname)).replace(/^[/\\]+/, '');
    const full = path.resolve(FIXTURES_DIR, rel);
    if (full !== FIXTURES_DIR && !full.startsWith(FIXTURES_DIR + path.sep)) {
      res.writeHead(403);
      res.end('forbidden');
      return;
    }
    try {
      const body = readFileSync(full);
      res.writeHead(200, {
        'content-type': MIME[path.extname(full).toLowerCase()] ?? 'application/octet-stream',
        'cache-control': 'no-store',
      });
      res.end(body);
    } catch {
      res.writeHead(404);
      res.end('not found');
    }
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

// ---------------------------------------------------------------------------------------------
// Suite one: the manifest and the injected source, checked without a page
// ---------------------------------------------------------------------------------------------

function validateManifest(manifest) {
  const problems = [];
  const fixtures = manifest.fixtures;
  if (!Array.isArray(fixtures) || fixtures.length === 0) {
    problems.push('manifest.fixtures must be a non-empty array');
    return problems;
  }
  const ids = new Set();
  const referenced = new Set();
  const expectShape = (where, expect) => {
    if (typeof expect !== 'object' || expect === null || Array.isArray(expect)) {
      problems.push(`${where}: expect must be an object`);
      return;
    }
    if (typeof expect.filled !== 'boolean') problems.push(`${where}: expect.filled must be boolean`);
    if (!(expect.reason === null || typeof expect.reason === 'string')) problems.push(`${where}: expect.reason must be null or a string`);
    if (!Number.isInteger(expect.fieldCount)) problems.push(`${where}: expect.fieldCount must be an integer`);
    if (typeof expect.secretLanded !== 'boolean') problems.push(`${where}: expect.secretLanded must be boolean`);
    if (typeof expect.census !== 'boolean') problems.push(`${where}: expect.census must be boolean`);
    if (typeof expect.landed !== 'object' || expect.landed === null || Array.isArray(expect.landed)) {
      problems.push(`${where}: expect.landed must be an object`);
      return;
    }
    for (const [half, probe] of Object.entries(expect.landed)) {
      if (half !== 'username' && half !== 'password') problems.push(`${where}: landed key ${half} must be username or password`);
      if (typeof probe !== 'string' || probe.length === 0) problems.push(`${where}: landed.${half} must be a non-empty probe name`);
    }
  };
  for (const fx of fixtures) {
    const where = `fixture ${typeof fx.id === 'string' ? fx.id : '(missing id)'}`;
    if (typeof fx.id !== 'string' || fx.id.length === 0) {
      problems.push('a fixture has no id');
      continue;
    }
    if (ids.has(fx.id)) problems.push(`duplicate fixture id ${fx.id}`);
    ids.add(fx.id);
    if (typeof fx.file !== 'string' || fx.file.length === 0) problems.push(`${where}: file must be a string`);
    else {
      referenced.add(fx.file);
      if (!existsSync(path.resolve(FIXTURES_DIR, fx.file))) problems.push(`${where}: file ${fx.file} does not exist`);
    }
    if (fx.group !== 'static' && fx.group !== 'framework') problems.push(`${where}: group must be static or framework`);
    if (fx.supported !== true && fx.supported !== false) problems.push(`${where}: supported must be true or false`);
    if (fx.mode !== 'both' && fx.mode !== 'username' && fx.mode !== 'password') problems.push(`${where}: mode must be both, username or password`);
    expectShape(where, fx.expect);
    if (fx.preOpen !== undefined) expectShape(`${where}.preOpen`, fx.preOpen);
    if (fx.childFrame !== undefined) {
      if (typeof fx.childFrame.file !== 'string') problems.push(`${where}.childFrame: file must be a string`);
      else {
        referenced.add(fx.childFrame.file);
        if (!existsSync(path.resolve(FIXTURES_DIR, fx.childFrame.file))) problems.push(`${where}.childFrame: file ${fx.childFrame.file} does not exist`);
      }
      expectShape(`${where}.childFrame`, fx.childFrame.expect);
    }
    for (const key of ['readyFlag', 'preClick', 'openButton']) {
      if (fx[key] !== undefined && (typeof fx[key] !== 'string' || fx[key].length === 0)) problems.push(`${where}: ${key} must be a non-empty string`);
    }
    if (fx.postRender !== undefined) {
      if (typeof fx.postRender.trigger !== 'string' || fx.postRender.trigger.length === 0) problems.push(`${where}.postRender: trigger must be a non-empty string`);
      if (typeof fx.postRender.clearsValues !== 'boolean') problems.push(`${where}.postRender: clearsValues must be boolean`);
    }
  }
  // No orphan fixtures: every HTML file under static/ and framework/ is registered in the manifest.
  // A fixture the manifest does not know about is a fixture the gate does not measure.
  for (const group of ['static', 'framework']) {
    const dir = path.resolve(FIXTURES_DIR, group);
    if (!existsSync(dir)) continue;
    for (const name of readdirSync(dir)) {
      if (!name.endsWith('.html')) continue;
      const rel = `${group}/${name}`;
      if (!referenced.has(rel)) problems.push(`orphan fixture file ${rel} is not in the manifest`);
    }
  }
  return problems;
}

async function suiteManifestAndSource() {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const problems = validateManifest(manifest);
  for (const problem of problems) assert(false, `manifest: ${problem}`);
  if (problems.length === 0) assert(true, 'the manifest has the shape every fixture needs');

  // The injection path is part of the gate: the shipped file must be a classic script once `export `
  // is stripped, with no import syntax that would break it and no leftover export keywords.
  assert(!/^import\s/m.test(FILL_SOURCE), 'the shipped fill.js has no import statement');
  assert(!/^export\s/m.test(FILL_SOURCE), 'stripping `export ` leaves no export keyword behind');
  assert(FILL_SOURCE.includes('function fillLoginForm'), 'the injected source defines fillLoginForm');
  return measured;
}

// ---------------------------------------------------------------------------------------------
// Suite two: the matrix, in a real browser
// ---------------------------------------------------------------------------------------------

async function suiteFixtureMatrix() {
  const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
  const fixtures = manifest.fixtures;
  const stats = { forbiddenTouches: 0, submits: 0 };
  const profileBase = process.env.POCKPASS_PROFILE || path.resolve(here, '../../.ci-scratch/autofill-gate-profile');
  mkdirSync(`${profileBase}-autofill`, { recursive: true });

  const serversA = await startFixtureServer();
  const serversB = await startFixtureServer();
  const servers = { portA: serversA.port, portB: serversB.port };

  let launched = null;
  let cdp = null;
  try {
    const cdpPort = await freeCdpPort();
    launched = launchChrome({ userDataDir: `${profileBase}-autofill`, url: 'about:blank', cdpPort });
    await waitForCdp(cdpPort);
    cdp = new Cdp(cdpPort);
    await cdp.connect();

    const supportedFixtures = fixtures.filter((fx) => fx.supported === true);
    const refusedFixtures = fixtures.filter((fx) => fx.supported === false);
    let supportedCorrect = 0;
    let refusedCorrect = 0;

    for (const fx of fixtures) {
      const failuresBefore = failures;
      let summary = null;
      try {
        summary = await runFixture(cdp, fx, servers, stats);
      } catch (error) {
        failures += 1;
        process.stdout.write(`FAIL ${fx.id}: ${error && error.message ? error.message : String(error)}\n`);
      }
      const ok = failures === failuresBefore;
      if (fx.supported === true && ok) supportedCorrect += 1;
      if (fx.supported === false && ok) refusedCorrect += 1;
      const klass = fx.supported === true ? 'supported' : 'refused';
      process.stdout.write(`${ok ? 'ok  ' : 'FAIL'} ${fx.id} [${klass}]${summary ? ` ${summary}` : ''}\n`);
    }

    const supportedPct = supportedFixtures.length === 0 ? 0 : (supportedCorrect / supportedFixtures.length) * 100;
    const refusedPct = refusedFixtures.length === 0 ? 0 : (refusedCorrect / refusedFixtures.length) * 100;
    process.stdout.write(`     supported fixtures: ${supportedCorrect}/${supportedFixtures.length} correct (${supportedPct.toFixed(1)}%) - target >= 95%\n`);
    process.stdout.write(`     refused fixtures: ${refusedCorrect}/${refusedFixtures.length} conforming (${refusedPct.toFixed(1)}%) - target 100%\n`);
    process.stdout.write(`     writes outside the landed set: ${stats.forbiddenTouches} - target 0\n`);
    process.stdout.write(`     form submissions: ${stats.submits} - target 0\n`);
    assert(supportedPct >= 95, `supported-fixture auto-identification is ${supportedPct.toFixed(1)}%, below the 95% target`);
    assert(refusedCorrect === refusedFixtures.length, `refusal conformance is ${refusedCorrect}/${refusedFixtures.length}, below 100%`);
    assertEqual(stats.forbiddenTouches, 0, 'writes to fields outside the landed set');
    assertEqual(stats.submits, 0, 'form submissions across the whole matrix');
    return measured;
  } finally {
    if (cdp) cdp.close();
    if (launched) {
      try {
        launched.proc.kill('SIGKILL');
      } catch {
        /* already gone */
      }
      // Reap the browser before returning: a SIGKILL that is never waited for leaves a process holding
      // the profile lock and the DevTools port (the harness's own lesson, learned the hard way).
      await new Promise((resolve) => {
        if (launched.proc.exitCode !== null || launched.proc.killed) return resolve();
        const timer = setTimeout(resolve, 5_000);
        launched.proc.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
    serversA.server.close();
    serversB.server.close();
  }
}

// ---------------------------------------------------------------------------------------------
// Verdict
// ---------------------------------------------------------------------------------------------

let binary = null;
try {
  binary = chromeBinary();
} catch {
  binary = null;
}

if (binary === null) {
  process.stdout.write('AUTO_FILL_BROWSER_GATE=BLOCKED no browser binary: set POCKPASS_CHROME (or CHROME_PATH, CHROME_BIN)\n');
  process.stdout.write('This gate does not download a browser and does not pass without one.\n');
  process.exitCode = 2;
} else {
  process.stdout.write('     browser: supplied through POCKPASS_CHROME (path not recorded)\n');
  await suite('manifest-and-source-shape', suiteManifestAndSource, 'AUTO_FILL_BROWSER_GATE');
  await suite('autofill-fixture-matrix', suiteFixtureMatrix, 'AUTO_FILL_BROWSER_GATE');
  // `assert` reports a failed check and keeps going, because a browser run is expensive and one bad
  // fixture should not hide the other 32. The verdict is still the verdict: a gate that printed FAIL
  // rows and then PASS was measuring the fixtures, not the assertions, so the accumulation is read here.
  if (failures > 0) {
    process.stdout.write(`\nsuites: ${results.length}/${results.length} ok, checks: ${measured}, assertions failed: ${failures}\n`);
    process.stdout.write('AUTO_FILL_BROWSER_GATE=FAIL\n');
    process.exitCode = 1;
  } else {
    process.stdout.write(`\nsuites: ${results.length}/${results.length} ok, checks: ${measured}\n`);
    process.stdout.write('AUTO_FILL_BROWSER_GATE=PASS\n');
  }
}
