#!/usr/bin/env node
/**
 * Gate for the one readout the census has that is not the popup: the service worker's console line.
 *
 * Measured reason (2026-12-05, while writing docs/DEVICE_TEST_PLAN.md §12): the plan tells the owner to read
 * `pockpass fill_census` from the service worker's console, and that instruction is false. `service-worker.js`
 * builds its logger as `createLogger(false)` (`background/config.js:202` returns no-op `info`/`warn` for any
 * value other than `true`), and the stored `verboseLogging` setting - which `normalizeConfig` validates
 * (config.js:98) and `saveConfig` writes to `chrome.storage.local` - is never handed to it. Every worker line
 * is silent, in this build and in every build before it: `relay_session_failed`, `close_code_clamped`,
 * `fill_outcome` and the census are all unreachable, even with the options page setting on.
 *
 * So the decision being tested is one line of code, and the suites check the three things that have to hold
 * for that line to mean anything:
 *   1. the setting is really stored and really read back (otherwise a switch would read a default forever);
 *   2. the logger a config produces follows the config, not a constant;
 *   3. the census reaches the console through `safeLogFields`, so enabling the console cannot widen what gets
 *      printed - a diagnostic is printed as counts and rule names, and a value that is not a whitelisted
 *      key stays out whatever the setting says.
 * Suite `worker-wiring` reads the worker source, which is what can be checked without a browser: the shape
 * "the logger is built from the loaded config, at load and at save". A real Chromium console is checked by
 * extension/test/browser.test.mjs, which is run locally and not in CI.
 *
 * Run: node extension/test/logging.test.mjs
 */

import nodeAssert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { censusSummary } from '../content/fill.js';
import {
  STORAGE_KEY,
  createLogger,
  loadConfig,
  loggerForConfig,
  normalizeConfig,
  safeLogFields,
  saveConfig,
} from '../background/config.js';

const RELAY = 'https://relay.example.com';
const TOKEN = `logging-token-${Math.random().toString(36).slice(2, 12)}-padded-to-thirty-two-chars`;

let measured = 0;
const results = [];

const assert = (condition, message) => {
  measured += 1;
  nodeAssert.ok(condition, message);
};
const assertEqual = (actual, expected, message) => {
  measured += 1;
  nodeAssert.strictEqual(actual, expected, message);
};

async function resultsCase(name, fn) {
  try {
    const checks = await fn();
    results.push({ name, ok: true, checks });
    console.log(`ok   ${name}${checks ? ` (${checks} checks)` : ''}`);
  } catch (error) {
    results.push({ name, ok: false, error });
    console.log(`FAIL ${name}: ${error && error.message ? error.message : error}`);
  }
}

/** The chrome.storage.local shape loadConfig/saveConfig expect, kept in memory. */
const fakeStorage = (initial = {}) => {
  const data = { ...initial };
  return {
    local: {
      async get(keys) {
        const out = {};
        for (const key of keys) if (key in data) out[key] = data[key];
        return out;
      },
      async set(obj) {
        Object.assign(data, obj);
      },
    },
    _data: data,
  };
};

/** Runs `fn` with console.info/warn captured, and returns the lines it printed. */
async function captureConsole(fn) {
  const lines = [];
  const realInfo = console.info;
  const realWarn = console.warn;
  console.info = (...args) => lines.push(['info', args]);
  console.warn = (...args) => lines.push(['warn', args]);
  try {
    await fn();
  } finally {
    console.info = realInfo;
    console.warn = realWarn;
  }
  return lines;
}

// --- suite 1: the setting is stored and read back ----------------------------------------------

async function suiteSettingRoundTrips() {
  const storage = fakeStorage();
  await saveConfig(storage, { relayUrl: RELAY, sessionTtlSeconds: 60, extToken: TOKEN, verboseLogging: true });
  assertEqual(storage._data[STORAGE_KEY].verboseLogging, true, 'a save writes the setting to chrome.storage.local');

  const loaded = await loadConfig(storage);
  assertEqual(loaded.verboseLogging, true, 'and a load reads it back');

  const fresh = await loadConfig(fakeStorage());
  assertEqual(fresh.verboseLogging, false, 'a config that never set it is off, so this gate does not turn logging on by default');

  assertEqual(normalizeConfig({ relayUrl: RELAY, verboseLogging: 'yes' }).verboseLogging, false,
    'a non-boolean is not a truthy shortcut into the console');

  const patched = await saveConfig(fakeStorage({ [STORAGE_KEY]: { relayUrl: RELAY, extToken: TOKEN, verboseLogging: true } }),
    { sessionTtlSeconds: 90 });
  assertEqual(patched.verboseLogging, true, 'a patch that does not mention the setting keeps the stored one');
  return 5;
}

// --- suite 2: the logger follows the config, not a constant ------------------------------------

async function suiteLoggerFollowsConfig() {
  const on = await captureConsole(() => loggerForConfig({ verboseLogging: true }).info('fill_census', { reason: 'inputs=4' }));
  assertEqual(on.length, 1, 'verboseLogging true produces a line');
  assertEqual(on[0][0], 'info', 'an info line for info');
  assert(on[0][1][0].includes('fill_census'), 'the line names the event');

  const off = await captureConsole(() => loggerForConfig({ verboseLogging: false }).info('fill_census', { reason: 'inputs=4' }));
  assertEqual(off.length, 0, 'verboseLogging false produces nothing');

  const missing = await captureConsole(() => loggerForConfig(undefined).warn('relay_session_failed', {}));
  assertEqual(missing.length, 0, 'a config that is not there produces nothing: the default stays silent');

  const created = await captureConsole(() => createLogger(true).warn('close_code_clamped', { code: 1013 }));
  assertEqual(created.length, 1, 'createLogger is still the primitive underneath');
  return 5;
}

// --- suite 3: the census reaches the console through the whitelist -----------------------------

async function suiteCensusIsPrintableAndSafe() {
  const census = {
    totalInputs: 41,
    totalPasswordFields: 1,
    visiblePasswordFields: 1,
    acceptedCandidates: 0,
    rows: [{ type: 'email', autocomplete: null, named: false, labelled: false, explicit: false, visible: true, accepted: false, rejectedBy: 'no_identifier_keyword' }],
    truncated: true,
  };
  const summary = censusSummary(census);
  assert(typeof summary === 'string' && summary.length > 0, 'the census renders as one string');
  assert(summary.includes('rejected_shown=[no_identifier_keyword:1]'), 'the string carries the rule that refused the field');

  const fields = safeLogFields({ status: 'census', reason: summary, extToken: TOKEN, census });
  assertEqual(fields.reason, summary, 'the whitelisted reason key carries it');
  assertEqual(fields.status, 'census', 'and the status key');
  assert(!('extToken' in fields), 'the token still cannot be printed, whatever the setting says');
  assert(!('census' in fields), 'the object itself is not printed: only the whitelisted keys are');
  assert(censusSummary(null) === null, 'no census, no line');
  return 6;
}

// --- suite 4: the worker builds its logger from the config it loaded ---------------------------

const WORKER_SOURCE = readFileSync(fileURLToPath(new URL('../background/service-worker.js', import.meta.url)), 'utf8');
// The gate reads code, not prose: the worker's own comment about what it used to say contains the text the
// first assertion looks for, and a comment is not a call. Block comments only - a line-comment strip would
// cut through `https://` inside a string.
const WORKER = WORKER_SOURCE.replace(/\/\*[\s\S]*?\*\//g, '');

async function suiteWorkerWiring() {
  assert(!/createLogger\(\s*false\s*\)/.test(WORKER),
    'the worker may not build a logger from a constant: that is the defect this gate exists to keep fixed');
  assert(/loggerForConfig\(/.test(WORKER), 'the worker builds its logger from the config');
  const uses = (WORKER.match(/log\s*=\s*loggerForConfig\(/g) ?? []).length;
  assert(uses >= 2, `the logger is rebuilt where the config is read AND where it is saved (found ${uses} assignment sites)`);
  assert(/log\.info\('fill_census'/.test(WORKER), 'and the census line is still there');

  // The setting has to have a path from a human to the worker, or the switch is only testable: the options
  // page owns the checkbox, `publicConfig` carries the boolean back, and the save sends it.
  const optionsHtml = readFileSync(fileURLToPath(new URL('../options/options.html', import.meta.url)), 'utf8');
  const optionsJs = readFileSync(fileURLToPath(new URL('../options/options.js', import.meta.url)), 'utf8');
  assert(/id="verboseLogging"/.test(optionsHtml), 'the options page shows the switch');
  assert(/verboseLogging: el\('verboseLogging'\)\.checked === true/.test(optionsJs), 'saving sends what the checkbox says');
  assert(/el\('verboseLogging'\)\.checked = config\.verboseLogging === true/.test(optionsJs), 'opening the page shows what is stored');
  assert(/verboseLogging: config\.verboseLogging === true/.test(WORKER), 'the worker reports it back in publicConfig');
  return 8;
}

// --- driver ------------------------------------------------------------------------------------

const suites = [
  ['setting-round-trips', suiteSettingRoundTrips],
  ['logger-follows-config', suiteLoggerFollowsConfig],
  ['census-printable', suiteCensusIsPrintableAndSafe],
  ['worker-wiring', suiteWorkerWiring],
];

for (const [name, fn] of suites) await resultsCase(name, fn);

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${measured}`);
if (failed.length) {
  for (const f of failed) console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  console.log('LOGGING_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('LOGGING_GATE=PASS');
}
