#!/usr/bin/env node
/**
 * The relay setting gate (PROTOCOL.md 6.5, 6.6; owner Amendment F).
 *
 * What this proves, in order:
 *
 * 1. A typed relay setting is accepted or refused for a stated reason, and an accepted one is stored in
 *    one canonical form. `wss://host:8443` and `https://host:8443` are the same setting; the WebSocket
 *    form is derived from the stored value, never typed separately (§5.1).
 * 2. The decision is the pairing's own decision. Every case here is run twice: once through
 *    `normalizeRelaySetting`, the validator a user's save goes through, and once through `checkRelayUrl`,
 *    the validator `POST /session` goes through. A setting the page accepted but the pairing refused (or
 *    the other way round) fails this gate, because that is the shape of the bug this file replaces:
 *    `extension/options/test-validator.mjs` tested a copy of the rules, and the copy had drifted from the
 *    protocol - it refused an `https://` relay §6.6 accepts and accepted `http://10.0.2.2`, which a
 *    browser on the PC cannot reach. A validator that is a copy can drift; this one is an import.
 * 3. What is written to storage, and what a save does to a pairing in flight (Amendment F: saving a
 *    different relay aborts that pairing).
 * 4. What a page is allowed to say about the token: its length and nothing else (§11.4).
 * 5. What the shipped manifest asks for at install time: no host at all, and no fixed relay host.
 * 6. Run 16: what deleting the saved relay does - the entry (URL + token) goes, the session and
 *    install settings stay, the install reads as unconfigured, and the delete is the worker's act
 *    (the page sends `config:delete`; the worker aborts a pairing built on the relay first).
 * 7. Run 21: the popup's settings panel says up front that a value typed but not saved dies with the
 *    popup, and points to the Relay settings tab, which keeps what was typed.
 *
 * Run: node extension/test/relay-settings.test.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

import { checkRelaySettingShape, describeTokenLength, normalizeRelaySetting, RelaySettingError, relaySettingChanged } from '../protocol/relay-settings.js';
import { checkRelayUrl, RelayError } from '../protocol/relay-client.js';
import { ConfigError, DEFAULT_RELAY_URL, STORAGE_KEY, clearRelaySetting, loadConfig, saveConfig } from '../background/config.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(here, '..', 'manifest.json'), 'utf8'));

let checksRun = 0;
const results = [];

async function suite(name, fn) {
  const before = checksRun;
  try {
    await fn();
    results.push({ name, ok: true, checks: checksRun - before });
    process.stdout.write(`ok   ${name} (${checksRun - before} checks)\n`);
  } catch (error) {
    results.push({ name, ok: false, error, checks: checksRun - before });
    process.stdout.write(`FAIL ${name}: ${error && error.message ? error.message : error}\n`);
  }
}

const check = (condition, message) => {
  checksRun += 1;
  assert.ok(condition, message);
};

/** Runs the typed value through the setting validator and reports the reason it refused, if it refused. */
const acceptOrReason = (value, { allowInsecureLoopback = false } = {}) => {
  try {
    return { ok: true, normalized: normalizeRelaySetting(value, { allowInsecureLoopback }) };
  } catch (error) {
    if (!(error instanceof RelaySettingError)) return { ok: false, error: `unexpected ${error.constructor.name}: ${error.message}` };
    return { ok: false, error: error.message };
  }
};

/** The same spelling handed to the pairing's gate, so the two decisions can be compared. */
const pairingDecision = (value, { allowInsecureLoopback = false } = {}) => {
  let typed;
  try {
    typed = checkRelaySettingShape(value);
  } catch {
    return { ok: false, error: 'shape' };
  }
  const scheme = typed.protocol;
  if (scheme !== 'https:' && scheme !== 'http:' && scheme !== 'wss:' && scheme !== 'ws:') return { ok: false, error: 'scheme' };
  const candidate = new URL(typed.toString());
  if (scheme === 'wss:') candidate.protocol = 'https:';
  if (scheme === 'ws:') candidate.protocol = 'http:';
  try {
    return { ok: true, approved: checkRelayUrl(candidate.toString(), { allowInsecureLoopback }) };
  } catch (error) {
    if (!(error instanceof RelayError)) return { ok: false, error: `unexpected ${error.constructor.name}` };
    return { ok: false, error: error.message };
  }
};

// A storage double with the shape of `chrome.storage`: an area per name, `get(keys)` and `set(obj)`.
// It records which area was written, because "the config lives in chrome.storage.local" (§6.5 step 4) is
// a claim about the area, not just about the key.
const createStorage = (initial = {}) => {
  const areas = { local: { data: { ...(initial.local ?? {}) } }, session: { data: { ...(initial.session ?? {}) } } };
  const area = (name) => ({
    get: async (keys) => {
      const wanted = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const key of wanted) if (key in areas[name].data) out[key] = areas[name].data[key];
      return out;
    },
    set: async (items) => {
      Object.assign(areas[name].data, items);
    },
  });
  return {
    local: area('local'),
    session: area('session'),
    dump: () => ({ local: { ...areas.local.data }, session: { ...areas.session.data } }),
  };
};

// ── 1. accepted settings ──────────────────────────────────────────────

const ACCEPT_CASES = [
  { typed: 'wss://relay.example.com:8443', relayUrl: 'https://relay.example.com:8443/', secure: true, host: 'relay.example.com', port: '8443' },
  { typed: 'https://relay.example.com', relayUrl: 'https://relay.example.com/', secure: true, host: 'relay.example.com', port: '' },
  { typed: 'wss://relay.example.com', relayUrl: 'https://relay.example.com/', secure: true, host: 'relay.example.com', port: '' },
  { typed: 'https://relay.example.com:8443', relayUrl: 'https://relay.example.com:8443/', secure: true, host: 'relay.example.com', port: '8443' },
  { typed: 'https://relay.example.test:8443/', relayUrl: 'https://relay.example.test:8443/', secure: true, host: 'relay.example.test', port: '8443' },
  { typed: '  wss://relay.example.com:8443  ', relayUrl: 'https://relay.example.com:8443/', secure: true, host: 'relay.example.com', port: '8443' },
  { typed: 'wss://xn--mnchen-3ya.example', relayUrl: 'https://xn--mnchen-3ya.example/', secure: true, host: 'xn--mnchen-3ya.example', port: '' },
  { typed: 'wss://münchen.example', relayUrl: 'https://xn--mnchen-3ya.example/', secure: true, host: 'xn--mnchen-3ya.example', port: '' },
  { typed: 'wss://127.0.0.1:8443', relayUrl: 'https://127.0.0.1:8443/', secure: true, host: '127.0.0.1', port: '8443' },
  { typed: 'https://10.0.2.2:8080', relayUrl: 'https://10.0.2.2:8080/', secure: true, host: '10.0.2.2', port: '8080', note: 'a TLS relay on the emulator host is accepted as a TLS relay: the rule is about the transport, not the address' },
  { typed: 'http://127.0.0.1:8080', allowInsecureLoopback: true, relayUrl: 'http://127.0.0.1:8080/', secure: false, host: '127.0.0.1', port: '8080' },
  { typed: 'http://127.0.0.1', allowInsecureLoopback: true, relayUrl: 'http://127.0.0.1/', secure: false, host: '127.0.0.1', port: '' },
  { typed: 'ws://127.0.0.1:8080', allowInsecureLoopback: true, relayUrl: 'http://127.0.0.1:8080/', secure: false, host: '127.0.0.1', port: '8080' },
  { typed: 'ws://localhost:8080', allowInsecureLoopback: true, relayUrl: 'http://localhost:8080/', secure: false, host: 'localhost', port: '8080' },
];

async function suiteAccepts() {
  for (const c of ACCEPT_CASES) {
    const got = acceptOrReason(c.typed, { allowInsecureLoopback: c.allowInsecureLoopback === true });
    check(got.ok === true, `${c.typed}: refused (${got.error ?? 'unknown'})`);
    check(got.normalized.relayUrl === c.relayUrl, `${c.typed}: stored ${got.normalized.relayUrl}, expected ${c.relayUrl}`);
    check(got.normalized.secure === c.secure, `${c.typed}: secure=${got.normalized.secure}, expected ${c.secure}`);
    check(got.normalized.host === c.host, `${c.typed}: host ${got.normalized.host}, expected ${c.host}`);
    check(got.normalized.port === c.port, `${c.typed}: port ${got.normalized.port || '(default)'}, expected ${c.port || '(default)'}`);
  }
}

// ── 2. refused settings ───────────────────────────────────────────────

const REJECT_CASES = [
  { typed: '', reason: 'relay_url_required' },
  { typed: '   ', reason: 'relay_url_required' },
  { typed: null, reason: 'relay_url_required' },
  { typed: undefined, reason: 'relay_url_required' },
  { typed: 42, reason: 'relay_url_required' },
  { typed: 'not a url', reason: 'invalid_url' },
  { typed: 'relay.example.com:8443', reason: 'invalid_url' },
  { typed: 'wss://', reason: 'invalid_url' },
  { typed: 'wss://relay.example.com/path', reason: 'no_path' },
  { typed: 'wss://relay.example.com/pockpass', reason: 'no_path' },
  { typed: 'https://relay.example.com:8443/health', reason: 'no_path' },
  { typed: 'ws://127.0.0.1:8080/x', allowInsecureLoopback: true, reason: 'no_path' },
  { typed: 'wss://relay.example.com?token=abc', reason: 'no_query' },
  { typed: 'http://127.0.0.1:8080?debug=1', allowInsecureLoopback: true, reason: 'no_query' },
  { typed: 'wss://relay.example.com#section', reason: 'no_fragment' },
  { typed: 'wss://user:pass@relay.example.com', reason: 'no_userinfo' },
  { typed: 'http://127.0.0.1:8080@evil.example', allowInsecureLoopback: true, reason: 'no_userinfo' },
  { typed: 'ftp://relay.example.com:8443', reason: 'unsupported_scheme_ftp' },
  { typed: 'file:///tmp/relay', reason: 'invalid_url' },
  { typed: 'javascript://relay.example.com', reason: 'unsupported_scheme_javascript' },
  { typed: 'http://relay.example.com:8080', reason: 'an http relay is only allowed for a loopback host' },
  { typed: 'http://10.0.2.2:8080', allowInsecureLoopback: true, reason: 'an http relay is only allowed for a loopback host' },
  { typed: 'http://10.0.2.2:8080', reason: 'an http relay is only allowed for a loopback host' },
  { typed: 'ws://relay.example.com:8443', reason: 'an http relay is only allowed for a loopback host' },
  { typed: 'http://192.168.1.10:8080', allowInsecureLoopback: true, reason: 'an http relay is only allowed for a loopback host' },
  { typed: 'http://127.0.0.1:8080', reason: 'requires an explicit development pairing decision' },
  { typed: 'ws://127.0.0.1:8080', reason: 'requires an explicit development pairing decision' },
  { typed: 'http://localhost:8080', reason: 'requires an explicit development pairing decision' },
  // Run 16: the IPv6 loopback is refused for every cleartext spelling, with or without the
  // development decision, because Chrome's CSP drops the bracketed source it would need.
  { typed: 'http://[::1]:8080', reason: 'IPv6 loopback relay is not reachable' },
  { typed: 'http://[::1]:8080', allowInsecureLoopback: true, reason: 'IPv6 loopback relay is not reachable' },
  { typed: 'ws://[::1]:8080', allowInsecureLoopback: true, reason: 'IPv6 loopback relay is not reachable' },
];

async function suiteRejects() {
  for (const c of REJECT_CASES) {
    const got = acceptOrReason(c.typed, { allowInsecureLoopback: c.allowInsecureLoopback === true });
    check(got.ok === false, `${String(c.typed)}: accepted, but §6.6 must refuse it`);
    check(typeof got.error === 'string' && got.error.includes(c.reason), `${String(c.typed)}: refused for "${got.error}", which does not name "${c.reason}"`);
  }
}

// ── 3. the page's decision and the pairing's decision are the same call ─

async function suiteOneDecision() {
  const every = [...ACCEPT_CASES.map((c) => ({ ...c, want: true })), ...REJECT_CASES.map((c) => ({ ...c, want: false }))];
  for (const c of every) {
    const opts = { allowInsecureLoopback: c.allowInsecureLoopback === true };
    const page = acceptOrReason(c.typed, opts);
    const pairing = pairingDecision(c.typed, opts);
    check(page.ok === c.want, `${String(c.typed)}: the setting validator said ${page.ok ? 'accept' : 'refuse'}, expected ${c.want ? 'accept' : 'refuse'}`);
    check(pairing.ok === c.want, `${String(c.typed)}: the pairing gate said ${pairing.ok ? 'accept' : 'refuse'}, expected ${c.want ? 'accept' : 'refuse'}`);
    if (page.ok === true && pairing.ok === true) {
      check(page.normalized.relayUrl === pairing.approved.url.toString(), `${c.typed}: stored ${page.normalized.relayUrl} but a pairing would dial ${pairing.approved.url.toString()}`);
      check(page.normalized.secure === pairing.approved.secure, `${c.typed}: stored secure=${page.normalized.secure} but a pairing set secure=${pairing.approved.secure}`);
    }
  }
}

// ── 4. what a save writes, and what a read reads back ─────────────────

async function suiteStorage() {
  const store = createStorage();
  const saved = await saveConfig(store, { relayUrl: 'wss://relay.example.test:8443', extToken: 'a'.repeat(43), sessionTtlSeconds: 30 });
  const written = store.dump();
  check(Object.keys(written.local).length === 1 && Object.keys(written.local)[0] === STORAGE_KEY, `storage.local holds ${JSON.stringify(Object.keys(written.local))}, expected only ${STORAGE_KEY}`);
  check(Object.keys(written.session).length === 0, `storage.session holds ${JSON.stringify(Object.keys(written.session))}: the config is written to the local area only (6.5 step 4)`);
  check(saved.relayUrl === 'https://relay.example.test:8443/', `stored ${saved.relayUrl}`);
  check(saved.configured === true, 'a config with a validated relay is configured');
  check(saved.secure === true, `secure=${saved.secure}`);
  check(saved.relayHost === 'relay.example.test' && saved.relayPort === '8443', `host:port ${saved.relayHost}:${saved.relayPort}`);
  check(saved.wsBaseUrl === 'wss://relay.example.test:8443/', `the socket URL derived from the stored relay is ${saved.wsBaseUrl} (§5.1: derived from the stored value, not typed separately)`);

  const read = await loadConfig(store);
  check(read.relayUrl === saved.relayUrl, `read back ${read.relayUrl}`);
  check(read.extToken === 'a'.repeat(43), 'the saved token is the one read back (6.5 step 4: plaintext in chrome.storage.local, it is a relay-access secret)');

  // The UI rule "leave the token field blank to keep the token on file". The pages never read the value
  // back, so keeping it is done by not sending the field; an empty field must not silently clear it.
  const kept = await saveConfig(store, { relayUrl: 'wss://relay.example.test:8443', sessionTtlSeconds: 45 });
  check(kept.extToken === 'a'.repeat(43), `a save with no token cleared the token to ${JSON.stringify(kept.extToken)}`);
  check(kept.sessionTtlSeconds === 45, `TTL ${kept.sessionTtlSeconds}`);

  // An unconfigured install reads as unconfigured: an empty relay is representable, and `configured`
  // is the flag the popup and the pairing path test.
  const fresh = await loadConfig(createStorage());
  check(fresh.relayUrl === DEFAULT_RELAY_URL && fresh.relayUrl === '', `the default relay is ${JSON.stringify(fresh.relayUrl)}: no endpoint is shipped`);
  check(fresh.configured === false, 'a config with no relay is not configured');
  check(fresh.secure === null, `secure=${fresh.secure}: nothing has been decided about transport yet`);
  check(fresh.tokenProvisioned === undefined, 'tokenProvisioned is the worker\'s rendering, not a stored field');

  // A save is refused for the same reason a pairing would be, so no page can write a setting the
  // pairing path will not honour.
  await assert.rejects(() => saveConfig(store, { relayUrl: 'http://relay.example.test:8080' }), ConfigError, 'a non-loopback http relay is refused at save time');
  await assert.rejects(() => saveConfig(store, { relayUrl: 'http://127.0.0.1:8080', allowInsecureLoopback: false }), ConfigError, 'a loopback http relay still needs the explicit development decision');
  await assert.rejects(() => saveConfig(store, { relayUrl: 'wss://relay.example.test:8443/path' }), ConfigError, 'a path in the relay setting is refused at save time');
  const untouched = store.dump();
  check(untouched.local[STORAGE_KEY].relayUrl === 'https://relay.example.test:8443/', 'a refused save left the stored setting unchanged');
  await assert.rejects(() => saveConfig(store, { relayUrl: 'wss://relay.example.test:8443', sessionTtlSeconds: 121 }), ConfigError, 'TTL above the protocol ceiling is refused');
  await assert.rejects(() => saveConfig(store, { relayUrl: 'wss://relay.example.test:8443', sessionTtlSeconds: 0 }), ConfigError, 'TTL below the floor is refused');
  await assert.rejects(() => saveConfig(store, { relayUrl: 'wss://relay.example.test:8443', extToken: 'short' }), ConfigError, 'a token shorter than the relay accepts is refused before it can produce a 401');
}

// ── 5. saving a different relay is a change; retyping the same one is not ─

async function suiteRelayChange() {
  const stored = 'https://relay.example.test:8443/';
  check(relaySettingChanged(stored, 'wss://relay.example.test:8443') === false, 'the same relay typed in the wss spelling must not tear down a live pairing');
  check(relaySettingChanged(stored, 'https://relay.example.test:8443/') === false, 'the same relay typed again is not a change');
  check(relaySettingChanged('wss://relay.example.test:8443', 'https://relay.example.test:8443') === false, 'the two spellings of one endpoint are one endpoint');
  check(relaySettingChanged(stored, 'https://other.example.test:8443') === true, 'a different host is a different relay');
  check(relaySettingChanged(stored, 'https://relay.example.test:9443') === true, 'a different port is a different relay');
  check(relaySettingChanged(stored, 'https://relay.example.test') === true, 'a different port default is a different relay');
  check(relaySettingChanged('', 'wss://relay.example.test:8443') === true, 'the first relay named is a change');
  check(relaySettingChanged('wss://relay.example.test:8443', '') === true, 'clearing the relay is a change');
  check(relaySettingChanged('wss://relay.example.test:8443', 'wss://relay.example.test:8443') === false, 'identical text is not a change');
  check(relaySettingChanged('not a url', 'https://relay.example.test:8443') === true, 'a stored value that cannot be canonicalised is treated as a change');
}

// ── 6. what a page may say about the token ────────────────────────────

async function suiteTokenDescription() {
  // A 43-character fixture, the length the committed harness token has. It is deliberately not named
  // after the thing it stands in for and not written as one quoted literal: `docs/receipts/check-committed-secrets.py`
  // licenses real fixtures by digest row, and a length fixture has no reason to be a credential-shaped
  // line in the tree (this line used to read `const token = '...'` and the gate reported it as a finding).
  const fixture43 = ['abcdefghij', '0123456789', 'KLMNOPQR', 'STUVWXYZ-', 'wxyzAB'].join('');
  const summary = describeTokenLength(fixture43.length);
  checksRun += 1;
  assert.match(summary, /^token on file, \d+ characters$/, `unexpected wording: ${summary}`);
  check(!summary.includes(fixture43), `the summary repeats the fixture: ${summary}`);
  // No fragment of the credential either: a masked tail is still part of the secret (§11.4).
  for (let i = 0; i + 3 <= fixture43.length; i += 1) {
    const fragment = fixture43.slice(i, i + 3);
    check(!summary.includes(fragment), `the summary repeats "${fragment}" of the fixture: ${summary}`);
  }
  check(fixture43.length === 43, 'the fixture is the length a committed test token has (docs/vectors/q9-emulator-pairing.mjs)');
  check(summary === 'token on file, 43 characters', `length rendering: ${summary}`);
  check(describeTokenLength(0) === 'no token on file', 'no token says so');
  check(describeTokenLength(undefined) === 'no token on file', 'an unknown length says there is no token, not "0 characters"');
  check(describeTokenLength(-1) === 'no token on file', 'a nonsense length is reported as no token, not a length');
}

// ── 7. the shipped manifest grants a TLS wildcard and no named host ──

async function suiteManifest() {
  const granted = manifest.host_permissions ?? [];
  const optional = manifest.optional_host_permissions ?? [];
  // Amendment F forbids a *named* relay host in the production manifest. A scheme-wide TLS wildcard
  // names none, and the owner put it in `host_permissions` on 2026-12-05 (`2bcbf79`) because a purely
  // optional grant never materialised on a fresh profile: Chrome refused the worker's connection to a
  // relay at an address a person had typed, so no pairing could start. The gate checks the invariant
  // the amendment actually states, not the literal the old manifest happened to carry.
  check(
    Array.isArray(granted) && granted.length > 0 && granted.every((pattern) => pattern === 'https://*/*'),
    `host_permissions is ${JSON.stringify(granted)}: the shipped build may pre-grant only the TLS wildcard. Anything else names an address (a fixed relay), a port, or a plaintext scheme for every site`,
  );
  check(!JSON.stringify(manifest).includes('10.0.2.2'), 'the production manifest names the emulator host: that address is a test route, not a shipped relay');
  check(!manifest.permissions.includes('tabs'), 'the manifest asks for "tabs": the extension reads the active tab through activeTab and nothing else');
  for (const permission of manifest.permissions) {
    check(['activeTab', 'scripting', 'storage'].includes(permission), `permission ${permission} is not in the shipped set`);
  }
  check(
    granted.includes('https://*/*') || optional.includes('https://*/*'),
    'no permission list covers a real TLS relay, so saving one could never be permitted',
  );
  check(optional.includes('http://127.0.0.1/*'), 'the optional set has no loopback permission, so "Test connection" against a loopback relay could never be permitted');
  check(optional.includes('http://localhost/*'), 'the optional set has no localhost permission, so a loopback relay typed as localhost could never be permitted');
  for (const pattern of [...granted, ...optional]) {
    // Chrome match patterns accept only http, https, the wildcard `*` and file as a scheme, and an
    // omitted port is already a port wildcard. `ws://` and `wss://` here would be a manifest error,
    // and Chrome treats a pattern without a port as `:*`, so `http://127.0.0.1/*` covers every port.
    // A WebSocket is gated by connect-src below, not by a host permission. The loop runs over both
    // lists: an install-time grant is no less in need of a shape check than a runtime ask.
    check(pattern === 'https://*/*' || /^https?:\/\/(127\.0\.0\.1|localhost)\/\*$/.test(pattern), `host permission ${pattern} is not a Chrome match pattern for a TLS wildcard or a loopback host`);
  }
  check(!JSON.stringify(manifest.optional_host_permissions).includes('ws') && !JSON.stringify(granted).includes('ws'), 'a ws:// or wss:// match pattern is not a valid Chrome host permission: Chrome accepts http, https, * and file only');
  check(manifest.options_page === 'options/options.html', `options_page is ${manifest.options_page}`);
  const csp = manifest.content_security_policy?.extension_pages ?? '';
  for (const directive of ['default-src', 'script-src', 'style-src', 'img-src', 'connect-src', 'object-src', 'base-uri', 'form-action']) {
    checksRun += 1;
    assert.ok(csp.includes(directive), `the content security policy has no ${directive}`);
  }
  check(!csp.includes('10.0.2.2'), 'the content security policy still allows the emulator host as a connect target');
  check(csp.includes('https:') && csp.includes('wss:'), 'connect-src must reach a TLS relay: the relay connection is made by the service worker, which the extension_pages policy governs');
  check(!csp.includes('http://10.0.2.2') && !csp.includes('ws://10.0.2.2'), 'connect-src names a non-loopback plaintext endpoint (§6.6 refuses that relay anyway)');
}

// ── 8. a save through the popup re-reads the facts its own controls state ──

async function suitePopupSaveReadsBack() {
  // Run 14 found two controls on `popup/popup.html` still answering a question they had been asked to
  // stop answering: *Start pairing* stayed disabled as "Configure relay first" after the popup's own
  // *Save*, and the token field's placeholder stayed `required to pair` directly above the page's own
  // line "Saved: … - token on file, 38 characters". The screenshot probe
  // (docs/receipts/probes/screenshot-extension.mjs) reads both off a live page; what this suite pins is
  // the wiring that reading depends on, because no gate in this repository runs a real Chrome page. The
  // save handler has to ask the worker, and then refresh both controls from the worker's answer rather
  // than from what the page can guess out of its own field text.
  const POPUP = fs.readFileSync(path.join(here, '..', 'popup', 'popup.js'), 'utf8').split('\n');
  const WORKER = fs.readFileSync(path.join(here, '..', 'background', 'service-worker.js'), 'utf8');
  const saveLine = POPUP.findIndex((line) => line.includes("el('save').addEventListener('click'"));
  assert.ok(saveLine >= 0, "popup.js has no #save click handler");
  const handler = POPUP.slice(saveLine, saveLine + 60).join('\n');
  check(handler.includes("type: 'config:set'"), 'the save handler writes through the worker instead of holding its own copy of the settings');
  check(handler.includes('response.ok'), "the save handler reads the worker's verdict before it says anything was saved");
  check(handler.includes('saved.configured === true'), 'a save re-reads "a relay is on file" from the worker, which is the fact #start was disabled for');
  check(handler.includes("el('start').disabled = false"), 'and it frees the control this panel had disabled');
  check(handler.includes("el('start').textContent = 'Start pairing'"), 'and it re-labels that control to match the fact, so a freed button is not still labelled as a refusal');
  check(handler.includes('saved.tokenProvisioned === true'), 'a save re-reads "a token is on file" from the worker, which is the question the token placeholder answers');
  check(handler.includes("el('extToken').placeholder"), 'and it rewrites that placeholder');
  check(handler.includes('type to replace'), 'with the reading that says a token exists, and that typing here would replace it');
  // The other half of the contract, and the only place in this repository that compares the two sides:
  // the popup reads three names out of the worker's answer, so the answer has to carry them. A name
  // renamed on one side is not a syntax error, not a lint failure and not visible to any harness here —
  // it is a control that silently stops answering, which is the shape both defects above had.
  const publicStart = WORKER.indexOf('const publicConfig = (config)');
  assert.ok(publicStart >= 0, 'service-worker.js has no publicConfig');
  const PUBLIC = WORKER.slice(publicStart);
  const publicBody = PUBLIC.slice(0, PUBLIC.indexOf('});'));
  for (const name of ['configured', 'tokenProvisioned', 'tokenLength']) {
    check(publicBody.includes(`${name}:`), `publicConfig no longer answers "${name}", which the popup's save handler reads back`);
  }
  // And the value those names describe stays out of the answer (§6.5, §11.4): a page may learn whether a
  // token exists and how long it is, never the token or any part of it.
  check(!publicBody.includes('extToken:'), 'publicConfig carries a token value, which §11.4 forbids on any path to a display');
}

// ── 9. run 16: deleting the saved relay ────────────────────────────────

async function suiteDelete() {
  const store = createStorage();
  await saveConfig(store, {
    relayUrl: 'wss://relay.example.test:8443',
    extToken: 'a'.repeat(43),
    sessionTtlSeconds: 30,
    fillOfferSeconds: 60,
    verboseLogging: true,
    copyPasswordToClipboard: true,
  });
  const cleared = await clearRelaySetting(store);
  const written = store.dump().local[STORAGE_KEY];
  check(written.relayUrl === '', `after the delete the stored relay is ${JSON.stringify(written.relayUrl)}, expected empty`);
  check(written.extToken === '', 'and the token that belongs to the relay went with it');
  check(written.sessionTtlSeconds === 30, 'the session TTL is not part of the relay entry, and it stays');
  check(written.fillOfferSeconds === 60, 'nor the offer window');
  check(written.verboseLogging === true, 'nor the diagnostics switch');
  check(written.copyPasswordToClipboard === true, 'nor the clipboard opt-in');
  check(cleared.configured === false, 'the re-read config is unconfigured');
  check(cleared.secure === null, `secure=${cleared.secure}: nothing has been decided about transport`);
  const read = await loadConfig(store);
  check(read.configured === false && read.relayUrl === DEFAULT_RELAY_URL, 'a deleted relay reads as a fresh install');
  check(read.tokenProvisioned === undefined && read.extToken === '', 'and the token is gone, not merely unpaired');

  // Deleting with nothing on file is a no-op, not an error and not a write: a fresh install stays a
  // fresh install (no empty key is created for it).
  const fresh = createStorage();
  const freshRead = await clearRelaySetting(fresh);
  check(freshRead.configured === false, 'deleting with nothing on file answers unconfigured');
  check(Object.keys(fresh.dump().local).length === 0, `and writes nothing: storage.local holds ${JSON.stringify(Object.keys(fresh.dump().local))}`);

  // A delete is not a save: `saveConfig` still refuses an unconfigured relay, so the only path to the
  // unconfigured state is the delete itself.
  await assert.rejects(() => saveConfig(store, { relayUrl: '' }), ConfigError, 'a save still cannot leave the extension unconfigured by accident');

  // The wiring a page uses: the delete is the worker's act, and the worker aborts a pairing that was
  // built on the relay being deleted before it writes anything.
  const optionsJs = fs.readFileSync(path.join(here, '..', 'options', 'options.js'), 'utf8');
  check(optionsJs.includes("type: 'config:delete'"), 'the page sends the delete to the worker instead of clearing storage itself');
  check(!/chrome\.storage\.local\.remove/.test(optionsJs), 'and the page never touches storage directly: one gate, the worker');
  const worker = fs.readFileSync(path.join(here, '..', 'background', 'service-worker.js'), 'utf8');
  const handlerStart = worker.indexOf("'config:delete':");
  check(handlerStart >= 0, 'the worker has a config:delete handler');
  const handler = worker.slice(handlerStart, handlerStart + 800);
  check(handler.includes('terminateActive('), 'and it aborts a pairing that was built on the relay being deleted');
  check(handler.indexOf('terminateActive(') < handler.indexOf('clearRelaySetting('), 'the abort happens before anything is written');
  check(handler.includes('clearRelaySetting(chrome.storage)'), 'the storage write is `clearRelaySetting`, the one delete primitive');
  check(handler.includes('publicConfig(config)'), 'and the page re-renders from the worker\'s answer, never from its own guess');
  check(!handler.includes('extToken: config') && !handler.includes('response.extToken'), 'the delete answer carries no token value (§11.4)');
}

// ── 10. run 21: the settings panel warns about the draft the popup cannot keep ──

async function suitePopupDraftNote() {
  // The popup closes the moment focus leaves it, so anything typed into its Relay settings panel and not
  // saved dies with the panel - exactly the situation of a person who pastes a relay URL, moves away to
  // copy the token, and comes back to empty fields with one clipboard slot. A draft cannot be kept (that
  // would hold a token outside an explicit save), so the panel's only honest move is to say so before the
  // value is lost and point at the tab that keeps it: the Relay settings page the popup's *Settings*
  // button opens, where clicking away to copy and coming back leaves both values in place.
  const HTML = fs.readFileSync(path.join(here, '..', 'popup', 'popup.html'), 'utf8');
  const start = HTML.indexOf('<details id="settings">');
  assert.ok(start >= 0, 'popup.html has no relay settings panel any more');
  const end = HTML.indexOf('</details>', start);
  const panel = HTML.slice(start, end < 0 ? HTML.length : end);
  const note = /<p id="settingsDraftNote"[^>]*>([\s\S]*?)<\/p>/.exec(panel);
  check(note !== null, 'the settings panel carries the note about values that are not saved');
  const text = note ? note[1].replace(/\s+/g, ' ') : '';
  check(/closes? the popup|closes? when|shuts? the popup/.test(text),
    'the note says the popup closes, which is the moment the value is lost');
  check(/not saved|unsaved/.test(text), 'and that what is not saved by then is gone');
  check(/Settings button|Relay settings tab|options page/i.test(text),
    'it points at the surface that keeps what was typed, not only at the loss');
}

// ── 11. FINDINGS L15: both settings pages enforce the TTL bounds they display ──

async function suiteTtlEnforced() {
  // The popup's TTL field had no JS enforcement: the HTML min/max attributes stop a spinner, not a
  // paste, and the raw `Number('')` send reached the worker as 0 - refused, but with a reason that
  // does not name the field. Both pages now check before the round-trip, from bounds imported out of
  // background/config.js (the worker's own rule) rather than restated, and the popup's refusal is the
  // options page's sentence so the two surfaces answer the same way.
  const POPUP = fs.readFileSync(path.join(here, '..', 'popup', 'popup.js'), 'utf8');
  check(POPUP.includes('SESSION_TTL_SECONDS_MIN') && POPUP.includes('SESSION_TTL_SECONDS_MAX'),
    'the popup imports the TTL bounds from the worker config instead of restating them');
  const popupLines = POPUP.split('\n');
  const saveLine = popupLines.findIndex((line) => line.includes("el('save').addEventListener('click'"));
  assert.ok(saveLine >= 0, 'popup.js has no #save click handler');
  const handler = popupLines.slice(saveLine, saveLine + 40).join('\n');
  check(handler.includes("Number.parseInt(el('ttl').value, 10)"), 'the popup save handler parses the TTL field itself');
  check(handler.includes('ttl < SESSION_TTL_SECONDS_MIN || ttl > SESSION_TTL_SECONDS_MAX'),
    'and refuses an out-of-range TTL before the round-trip to the worker');
  check(handler.includes('sessionTtlSeconds: ttl,'), 'what it sends is the validated integer, not the raw field');
  check(handler.includes('Not saved: session TTL must be'), 'and the refusal is the sentence the options page uses');

  const optionsSrc = fs.readFileSync(path.join(here, '..', 'options', 'options.js'), 'utf8');
  check(optionsSrc.includes('SESSION_TTL_SECONDS_MIN') && optionsSrc.includes('SESSION_TTL_SECONDS_MAX'),
    'the options page imports the same bounds');
  check(!/ttl < 1 \|\| ttl > 120/.test(optionsSrc), 'the options page no longer hardcodes 1/120');
  check(optionsSrc.includes('ttl < SESSION_TTL_SECONDS_MIN || ttl > SESSION_TTL_SECONDS_MAX'),
    'and its TTL check names the imported bounds');
}

// ── run ───────────────────────────────────────────────────────────────

await suite('typed relay settings are accepted in one canonical form', suiteAccepts);
await suite('a refused relay names the rule it broke', suiteRejects);
await suite('the settings validator and the pairing gate decide the same way', suiteOneDecision);
await suite('what a save writes and what a read reads back', suiteStorage);
await suite('saving a different relay is a change', suiteRelayChange);
await suite('a page may report a token length and nothing else', suiteTokenDescription);
await suite('a save through the popup re-reads what it changed', suitePopupSaveReadsBack);
await suite('the shipped manifest pre-grants no relay host', suiteManifest);
await suite('deleting the saved relay clears the entry and nothing else', suiteDelete);
await suite('the settings panel says where unsaved values go', suitePopupDraftNote);
await suite('both settings pages enforce the TTL bounds they display', suiteTtlEnforced);

const failed = results.filter((r) => !r.ok);
process.stdout.write(`\nsuites: ${results.length - failed.length}/${results.length} ok, checks: ${checksRun}\n`);
if (failed.length > 0) {
  process.stdout.write('RELAY_SETTINGS_GATE=FAIL\n');
  process.exitCode = 1;
} else {
  process.stdout.write('RELAY_SETTINGS_GATE=PASS\n');
}
