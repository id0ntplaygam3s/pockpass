#!/usr/bin/env node
/**
 * site-inspect.mjs — structural inspection of real public login pages (brief §10, milestone phase 10).
 *
 * What it does, per site:
 *   1. Loads the page in headless Chromium (the same harness the browser gates use).
 *   2. Injects the SHIPPED `extension/content/fill.js` — the same `export `-stripping transformation the
 *      autofill fixture gate performs — into an ISOLATED world, so the page's own scripts can neither see
 *      nor perturb the measurement. The engine does not branch on the world it runs in; the isolated world
 *      is the cleaner of the two here because no fixture-style readiness flag is involved.
 *   3. Runs it in ANNOTATE mode with EMPTY credential strings. The badge pass draws its markers and
 *      returns before any write path exists, so nothing is typed into any field on any page, ever.
 *   4. Records the value-free census (counts, structure, fixed-vocabulary row tokens), the badge
 *      placement counts, and the refusal reason — then removes the badges it drew.
 *
 * What it deliberately does NOT do:
 *   - It never submits, clicks, or types: annotate mode has no write path, and no button is touched.
 *   - It never defeats CAPTCHA, MFA or anti-bot protections. A headless browser is detectable by its
 *      user agent, and sites that answer it with a challenge are recorded as blocked. That is an
 *      observation about reach, not a failure of the engine, and faking a desktop user agent to get
 *      past a protection would be exactly the defeat §10 forbids.
 *   - It never records page text, field values, labels, placeholders or account identifiers: census rows
 *      carry shape tokens from a fixed vocabulary only, and the final URL is recorded without query or
 *      fragment (a login URL can carry a session token in its query).
 *
 * Real fills on live accounts are the owner's step (final report §18); this tool prepares the
 * structural half and records what the engine sees without a credential in sight.
 *
 * Run:
 *   POCKPASS_CHROME=/path/to/chrome node extension/scripts/site-inspect.mjs [url ...]
 * With no URLs it walks the curated representative list below; with URLs it inspects exactly those.
 * Exit 0 when every site produced an observation (inspected or blocked), 1 on a harness-level error.
 */

import { readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { launchChrome, freeCdpPort, waitForCdp, Cdp, chromeBinary } from './browser-harness.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const FILL_JS_PATH = path.resolve(here, '../content/fill.js');

/**
 * The curated representative list (plan.md, phase 10): server-rendered classics, the two custom stacks
 * most likely to defeat keyword discovery, and two SPA frameworks whose inputs appear after the page's
 * own JavaScript runs. Chosen for structural variety, not for any vendor relationship.
 */
const DEFAULT_SITES = [
  'https://github.com/login',
  'https://accounts.google.com/signin',
  'https://login.yahoo.com/',
  'https://id.atlassian.com/login',
  'https://www.dropbox.com/login',
  'https://store.steampowered.com/login',
  'https://www.reddit.com/login',
  'https://www.linkedin.com/login',
  'https://www.ebay.com/signin',
  'https://www.twitch.tv/login',
];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------------------------
// The shipped engine, ready for injection — the same transformation the fixture gate performs.
// ---------------------------------------------------------------------------------------------

const FILL_SOURCE = readFileSync(FILL_JS_PATH, 'utf8').replace(/^export\s+/gm, '');
if (/^export\s/m.test(FILL_SOURCE) || /^\s*import\s/m.test(FILL_SOURCE)) {
  throw new Error('fill.js changed shape: stripping `export ` left an import or export behind');
}
const INJECT_EXPR = `${FILL_SOURCE}
;window.__pockpassFill = fillLoginForm;
(typeof window.__pockpassFill === 'function' ? 'injected' : 'inject-failed')`;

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

/** The committed frame URL without query or fragment: a login URL can carry a token in its query. */
function urlSansSecrets(url) {
  try {
    const parsed = new URL(url);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return '(unparseable url — not recorded)';
  }
}

/** One census row as a compact, values-free token line. */
function rowToken(row) {
  const facts = [
    `type=${row.type}`,
    `ac=${row.autocomplete}`,
    `named=${row.named ? 1 : 0}`,
    `labelled=${row.labelled ? 1 : 0}`,
    `visible=${row.visible ? 1 : 0}`,
  ];
  return row.accepted ? `${facts.join(' ')} -> accepted` : `${facts.join(' ')} -> rejectedBy=${row.rejectedBy}`;
}

/** The rejection-rule tally, the same fixed vocabulary `censusSummary` logs for the product. */
function rejectionTally(census) {
  const counts = new Map();
  for (const row of census.rows) {
    if (row.rejectedBy === null) continue;
    counts.set(row.rejectedBy, (counts.get(row.rejectedBy) ?? 0) + 1);
  }
  if (counts.size === 0) return 'none';
  return Array.from(counts.entries()).map(([rule, count]) => `${rule}:${count}`).join(' ');
}

/**
 * Inspect one site end to end. Never throws for a site-level problem (a challenge page, a timeout, a
 * navigation error): those are observations and are returned as `status: 'blocked'` with the reason.
 * Only a harness-level breakage (the CDP session died) propagates.
 */
async function inspectSite(cdp, sessionId, url) {
  const started = Date.now();
  const record = { url, status: 'blocked', detail: null, finalUrl: null, elapsedMs: 0 };

  const navigation = await cdp.send('Page.navigate', { url }, sessionId);
  if (typeof navigation?.errorText === 'string' && navigation.errorText.length > 0) {
    record.detail = `navigation error: ${navigation.errorText}`;
    record.elapsedMs = Date.now() - started;
    return record;
  }

  // Wait for the document to commit and finish loading. Redirects are fine: the check is the frame's
  // own readyState, wherever it ended up. Bounded, because a hung load is an observation too.
  let loaded = false;
  const loadDeadline = Date.now() + 25_000;
  while (Date.now() < loadDeadline) {
    try {
      const readyState = await evalExpr(cdp, sessionId, 'document.readyState');
      if (readyState === 'complete') {
        loaded = true;
        break;
      }
    } catch {
      /* the navigation is still committing */
    }
    await sleep(200);
  }
  if (!loaded) {
    record.detail = 'the document never reached readyState=complete within 25000 ms';
    record.elapsedMs = Date.now() - started;
    return record;
  }

  // SPAs render their login form after the load event. Give it a bounded window to appear; a page that
  // shows no input at all is still measured (the engine will honestly report what it cannot see).
  const inputDeadline = Date.now() + 12_000;
  while (Date.now() < inputDeadline) {
    try {
      const inputs = await evalExpr(cdp, sessionId, 'document.querySelectorAll("input").length');
      if (typeof inputs === 'number' && inputs > 0) break;
    } catch {
      /* a navigation landed mid-poll; the load check above already passed once */
    }
    await sleep(250);
  }

  // An isolated world per site: the page's own scripts run in the main world and cannot reach this one.
  const tree = await cdp.send('Page.getFrameTree', {}, sessionId);
  const frameId = tree?.frameTree?.frame?.id;
  if (typeof frameId !== 'string') {
    record.detail = 'the frame tree did not name a main frame';
    record.elapsedMs = Date.now() - started;
    return record;
  }
  const world = await cdp.send('Page.createIsolatedWorld', { frameId, worldName: 'pockpass-site-inspect' }, sessionId);
  const contextId = world.executionContextId;

  const injected = await evalExpr(cdp, sessionId, INJECT_EXPR, contextId);
  if (injected !== 'injected') {
    record.detail = 'fill.js injection failed in the isolated world';
    record.elapsedMs = Date.now() - started;
    return record;
  }

  // The page's own origin, read from inside the page: annotate mode writes nothing, but the origin gate
  // still runs first, and passing the page's own origin keeps the measurement about discovery, not about
  // the gate. Empty credential strings: there is no credential here, and annotate has no write path.
  const origin = await evalExpr(cdp, sessionId, 'location.origin', contextId);
  const raw = await evalExpr(
    cdp,
    sessionId,
    `JSON.stringify(window.__pockpassFill(${JSON.stringify({
      username: '',
      password: '',
      originCanonical: origin,
      annotate: true,
      hasUsername: true,
      hasPassword: true,
    })}))`,
    contextId,
  );
  let result;
  try {
    result = JSON.parse(raw);
  } catch {
    record.detail = 'the engine result did not survive serialization';
    record.elapsedMs = Date.now() - started;
    return record;
  }

  // Clean up the marks this inspection drew, the way the product cleans them when a pairing ends.
  try {
    await evalExpr(cdp, sessionId, 'removeLoginBadges(); "cleaned"', contextId);
  } catch {
    /* a page that navigated under us already dropped them */
  }

  const frame = await cdp.send('Page.getFrameTree', {}, sessionId);
  record.status = 'inspected';
  record.finalUrl = urlSansSecrets(String(frame?.frameTree?.frame?.url ?? url));
  record.annotated = result.annotated === true;
  record.reason = typeof result.reason === 'string' ? result.reason : null;
  record.badges = result.badges ?? null;
  record.census = result.census ?? null;
  record.elapsedMs = Date.now() - started;
  return record;
}

/** Print one site's record as values-free lines. */
function printRecord(index, total, record) {
  process.stdout.write(`site ${index}/${total}: ${urlSansSecrets(record.url)}\n`);
  if (record.status !== 'inspected') {
    process.stdout.write(`  BLOCKED — ${record.detail}\n`);
    return;
  }
  const census = record.census;
  process.stdout.write(`  navigation: ok -> ${record.finalUrl}${record.finalUrl !== urlSansSecrets(record.url) ? ' (redirected)' : ''} in ${record.elapsedMs} ms\n`);
  if (census === null || census === undefined) {
    process.stdout.write('  no census came back — the origin gate or an earlier refusal stopped discovery\n');
    process.stdout.write(`  annotate: annotated=${record.annotated} reason=${record.reason ?? 'null'}\n`);
    return;
  }
  const structure = census.structure ?? {};
  process.stdout.write(
    `  census: inputs=${census.totalInputs} password=${census.totalPasswordFields} visiblePassword=${census.visiblePasswordFields} accepted=${census.acceptedCandidates} truncated=${census.truncated ? 1 : 0}\n`,
  );
  process.stdout.write(
    `  structure: forms=${structure.forms ?? 0} frames=${structure.frames ?? 0} (same=${structure.framesSameOrigin ?? 0} cross=${structure.framesCrossOrigin ?? 0} opaque=${structure.framesOpaque ?? 0}) openShadowRoots=${structure.openShadowRoots ?? 0} shadowInputs=${structure.shadowInputs ?? 0} shadowPasswordInputs=${structure.shadowPasswordInputs ?? 0} inputsInsideForm=${structure.inputsInsideForm ?? 0}\n`,
  );
  const badges = record.badges ?? {};
  process.stdout.write(
    `  annotate: annotated=${record.annotated ? 1 : 0} placed=${badges.placed ?? 0} username=${badges.username ?? 0} password=${badges.password ?? 0} reason=${record.reason ?? 'null'}\n`,
  );
  process.stdout.write(`  census rejections: ${rejectionTally(census)}\n`);
  const rows = Array.isArray(census.rows) ? census.rows : [];
  const shown = rows.slice(0, 12);
  for (const row of shown) process.stdout.write(`    row: ${rowToken(row)}\n`);
  if (rows.length > shown.length) process.stdout.write(`    … ${rows.length - shown.length} more row(s) not printed\n`);
}

// ---------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------

const sites = process.argv.slice(2).filter((arg) => !arg.startsWith('--'));
const targets = sites.length > 0 ? sites : DEFAULT_SITES;

chromeBinary(); // fail fast and legibly if no browser is configured
process.stdout.write('chromium: supplied through POCKPASS_CHROME (path not recorded)\n');
process.stdout.write(`engine: extension/content/fill.js (annotate mode, empty credential strings)\n`);
process.stdout.write(`sites: ${targets.length}\n\n`);

const profileBase = process.env.POCKPASS_PROFILE || path.resolve(here, '../../.ci-scratch/site-inspect-profile');
mkdirSync(`${profileBase}-autofill-inspect`, { recursive: true });

const cdpPort = await freeCdpPort();
const launched = launchChrome({ userDataDir: `${profileBase}-autofill-inspect`, url: 'about:blank', cdpPort });
const cdp = new Cdp(cdpPort);
let inspected = 0;
let blocked = 0;
let failedExit = false;

try {
  const version = await waitForCdp(cdpPort);
  process.stdout.write(`browser: ${version.Browser ?? version.product ?? 'unknown'}\n\n`);
  await cdp.connect();

  const targetsList = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
  const page = targetsList.find((t) => t.type === 'page');
  if (!page) throw new Error('no page target appeared');
  const attached = await cdp.send('Target.attachToTarget', { targetId: page.id, flatten: true });
  const sessionId = attached.sessionId;
  await cdp.send('Page.enable', {}, sessionId);

  for (let index = 0; index < targets.length; index += 1) {
    const record = await inspectSite(cdp, sessionId, targets[index]);
    printRecord(index + 1, targets.length, record);
    if (record.status === 'inspected') inspected += 1;
    else blocked += 1;
    process.stdout.write('\n');
  }
} catch (error) {
  failedExit = true;
  process.stdout.write(`HARNESS ERROR: ${error && error.message ? error.message : String(error)}\n`);
} finally {
  cdp.close();
  try {
    launched.proc.kill('SIGKILL');
  } catch {
    /* already gone */
  }
  await new Promise((resolve) => {
    if (launched.proc.exitCode !== null || launched.proc.killed) return resolve();
    const timer = setTimeout(resolve, 5_000);
    launched.proc.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

process.stdout.write(`SITE_INSPECT_DONE sites=${targets.length} inspected=${inspected} blocked=${blocked}\n`);
process.exitCode = failedExit ? 1 : 0;