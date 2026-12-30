/**
 * Tests for the relay setting the options page saves.
 *
 * This file used to contain a copy of the rules and test the copy. That copy had drifted from
 * PROTOCOL.md 6.6 in three places, and because the tests were written against the copy they passed:
 *
 *   - `https://relay.example.com` was refused (`wss_required`). 6.6 accepts https for any host; a user
 *     with a TLS relay could not save one.
 *   - `http://10.0.2.2:8080` was accepted in insecure mode. 10.0.2.2 is the emulator's route to the
 *     host, not a loopback address, and 6.6 allows a plaintext relay on a loopback host only.
 *   - `https://relay.example.com` in insecure mode was refused as "insecure relay requires loopback".
 *     A TLS relay is not an insecure relay.
 *
 * Everything below now calls the code the extension actually runs: `normalizeRelaySetting`
 * (../protocol/relay-settings.js), which hands the transport decision to `checkRelayUrl`, the same
 * function `POST /session` goes through. A validator that is a copy can drift from the protocol; an
 * imported one cannot. `extension/test/relay-settings.test.mjs` is the wider gate and runs the same
 * decision against both validators; this file stays as the unit test of the page's own gate.
 *
 * The 31 cases are the 31 cases this file had, in the same order. Three of them assert the opposite
 * verdict, because the protocol says the opposite; each one cites 6.6.
 *
 * Run: node extension/options/test-validator.mjs
 */

import assert from 'node:assert/strict';

import { normalizeRelaySetting, RelaySettingError } from '../protocol/relay-settings.js';
import { ConfigError, normalizeConfig } from '../background/config.js';

/**
 * The page's gate, as the page calls it: the typed text and the development switch.
 *
 * `allowInsecureLoopback` is the config field 6.6 names; the old file called the same switch `secure`
 * and inverted its meaning, which is part of how the two drifted apart.
 */
function validateRelaySetting(rawUrl, allowInsecureLoopback = false) {
  try {
    const normalized = normalizeRelaySetting(rawUrl, { allowInsecureLoopback });
    return { ok: true, error: null, normalized };
  } catch (error) {
    if (!(error instanceof RelaySettingError)) throw error;
    return { ok: false, error: error.message };
  }
}

/** The TTL field, validated by the same `normalizeConfig` a save goes through. */
function validateTtl(value) {
  try {
    normalizeConfig({ relayUrl: 'wss://relay.example.test:8443', sessionTtlSeconds: value });
    return { ok: true, error: null };
  } catch (error) {
    if (!(error instanceof ConfigError)) throw error;
    return { ok: false, error: error.message };
  }
}

const has = (message, fragment) => typeof message === 'string' && message.includes(fragment);

// ── Tests ─────────────────────────────────────────────────────────────

let passed = 0;
let failed = 0;

function assertOk(r, msg) {
  if (r.ok === true) passed++;
  else { failed++; console.log('  FAIL:', msg, r.error ?? ''); }
}

function assertRefused(r, fragment, msg) {
  if (r.ok === false && has(r.error, fragment)) passed++;
  else { failed++; console.log('  FAIL:', msg, JSON.stringify(r)); }
}

function test(name, fn) {
  console.log(`  ${name}`);
  fn();
}

console.log('Relay setting tests (production validator)');
console.log('');

// A TLS relay: 6.6 accepts https/wss for any host, with or without a port.
test('wss://relay.example.com -> ok', () => {
  assertOk(validateRelaySetting('wss://relay.example.com'), 'expected ok, got');
});

test('http://relay.example.com -> refused (6.6: http needs a loopback host)', () => {
  assertRefused(validateRelaySetting('http://relay.example.com'), 'only allowed for a loopback host', 'expected loopback error, got');
});

// Was `wss_required`. 6.6: "https always". A TLS relay is the setting this product is for.
test('https://relay.example.com -> ok (6.6: https is always allowed)', () => {
  assertOk(validateRelaySetting('https://relay.example.com'), 'expected ok, got');
});

test('wss://localhost:8443 -> ok', () => {
  assertOk(validateRelaySetting('wss://localhost:8443'), 'expected ok, got');
});

// A plaintext loopback relay is a development pairing, and 6.6 requires the decision to be explicit.
test('http://127.0.0.1:8080 + development decision -> ok', () => {
  assertOk(validateRelaySetting('http://127.0.0.1:8080', true), 'expected ok, got');
});

test('http://localhost:8080 + development decision -> ok', () => {
  assertOk(validateRelaySetting('http://localhost:8080', true), 'expected ok, got');
});

// Was `ok`. 10.0.2.2 is the Android emulator's address for the host machine; it is not a loopback
// address, so 6.6 refuses a plaintext relay there even in development mode. A TLS relay on 10.0.2.2 is
// accepted, because the rule is about the transport, not the address.
test('http://10.0.2.2:8080 + development decision -> refused (6.6: not a loopback host)', () => {
  assertRefused(validateRelaySetting('http://10.0.2.2:8080', true), 'only allowed for a loopback host', 'expected loopback error, got');
});

// Was `insecure_relay_requires_loopback`. A TLS relay for a real host is the production setting.
test('https://relay.example.com + development decision -> ok (a TLS relay is not an insecure relay)', () => {
  assertOk(validateRelaySetting('https://relay.example.com', true), 'expected ok, got');
});

test('http://relay.example.com + development decision -> refused (6.6: not a loopback host)', () => {
  assertRefused(validateRelaySetting('http://relay.example.com', true), 'only allowed for a loopback host', 'expected loopback error, got');
});

// Was `loopback_must_be_http`. `ws://` is a spelling of the loopback relay a user is describing; it is
// stored as http://127.0.0.1:8080/ and the socket URL is derived from the stored value (5.1), so the
// page does not have to refuse the spelling.
test('ws://127.0.0.1:8080 + development decision -> ok (stored as http, socket derived)', () => {
  const r = validateRelaySetting('ws://127.0.0.1:8080', true);
  assertOk(r, 'expected ok, got');
  if (r.ok === true) {
    assert(r.normalized.relayUrl === 'http://127.0.0.1:8080/', `stored ${r.normalized.relayUrl}`);
    assert(r.normalized.secure === false, `secure=${r.normalized.secure}`);
  }
});

// Empty/invalid URL
test('empty URL -> relay_url_required', () => {
  assertRefused(validateRelaySetting(''), 'relay_url_required', 'expected relay_url_required, got');
});

test('null URL -> relay_url_required', () => {
  assertRefused(validateRelaySetting(null), 'relay_url_required', 'expected relay_url_required, got');
});

test('not a url -> invalid_url', () => {
  assertRefused(validateRelaySetting('not a url'), 'invalid_url', 'expected invalid_url, got');
});

test('wss://relay.example.com/path -> no_path', () => {
  assertRefused(validateRelaySetting('wss://relay.example.com/path'), 'no_path', 'expected no_path, got');
});

test('wss://relay.example.com?token=abc -> no_query', () => {
  assertRefused(validateRelaySetting('wss://relay.example.com?token=abc'), 'no_query', 'expected no_query, got');
});

test('wss://relay.example.com#section -> no_fragment', () => {
  assertRefused(validateRelaySetting('wss://relay.example.com#section'), 'no_fragment', 'expected no_fragment, got');
});

test('wss://user:pass@relay.example.com -> no_userinfo', () => {
  assertRefused(validateRelaySetting('wss://user:pass@relay.example.com'), 'no_userinfo', 'expected no_userinfo, got');
});

test('http://127.0.0.1:8080/health + development decision -> no_path', () => {
  assertRefused(validateRelaySetting('http://127.0.0.1:8080/health', true), 'no_path', 'expected no_path, got');
});

test('http://127.0.0.1:8080?debug + development decision -> no_query', () => {
  assertRefused(validateRelaySetting('http://127.0.0.1:8080?debug', true), 'no_query', 'expected no_query, got');
});

// Internationalised and punycode hosts are the same host; the stored form is the canonical one.
test('wss://münchen.example -> ok', () => {
  const r = validateRelaySetting('wss://münchen.example');
  assertOk(r, 'expected ok for punycode host, got');
  if (r.ok === true) assert(r.normalized.host === 'xn--mnchen-3ya.example', `stored host ${r.normalized.host}`);
});

test('wss://xn--mnchen-3ya.example -> ok', () => {
  assertOk(validateRelaySetting('wss://xn--mnchen-3ya.example'), 'expected ok for explicit punycode, got');
});

test('http://127.0.0.1 + development decision -> ok (default port)', () => {
  assertOk(validateRelaySetting('http://127.0.0.1', true), 'expected ok for default port, got');
});

test('wss://relay.example.com:8443 -> ok (non-default port)', () => {
  assertOk(validateRelaySetting('wss://relay.example.com:8443'), 'expected ok for non-default port, got');
});

// TTL bounds are the protocol's (PROTOCOL.md 5.2: 1..120 seconds), enforced where a save is validated.
test('ttl: 30 -> ok', () => {
  assertOk(validateTtl(30), 'expected ok for 30');
});

test('ttl: 1 -> ok', () => {
  assertOk(validateTtl(1), 'expected ok for 1');
});

test('ttl: 120 -> ok', () => {
  assertOk(validateTtl(120), 'expected ok for 120');
});

test('ttl: 0 -> refused', () => {
  assertRefused(validateTtl(0), 'outside 1..120', 'expected TTL range error for 0');
});

test('ttl: 121 -> refused', () => {
  assertRefused(validateTtl(121), 'outside 1..120', 'expected TTL range error for 121');
});

test('ttl: -1 -> refused', () => {
  assertRefused(validateTtl(-1), 'outside 1..120', 'expected TTL range error for -1');
});

test('ttl: "" -> refused', () => {
  assertRefused(validateTtl(''), 'outside 1..120', 'expected TTL range error for empty');
});

test('ttl: "abc" -> refused', () => {
  assertRefused(validateTtl('abc'), 'outside 1..120', 'expected TTL range error for non-numeric');
});

// Summary
console.log('');
console.log(`Results: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
