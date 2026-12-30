/**
 * The relay setting a user types, and what may be accepted (PROTOCOL.md 6.5, 6.6).
 *
 * Two separate questions are kept separate here:
 *
 * 1. Shape. A relay setting is a scheme, a host and a port, nothing else. A path, a query, a fragment
 *    or userinfo would silently change which endpoint the extension dials, and a relay URL that is
 *    not scheme+host+port cannot be expressed as a host-permission pattern (`chrome.permissions`
 *    takes `https://host:port/*`), so those are refused before any network rule is consulted.
 *
 * 2. Transport. That decision belongs to `checkRelayUrl` in relay-client.js and to nothing else:
 *    `https` always, `http` only on a loopback host and only when the caller has made the explicit
 *    development decision (§6.6). This module maps the two spellings a user may type (`wss://` and
 *    `ws://`, which is how a relay is usually described) onto the scheme the extension actually
 *    speaks (`https`/`http`, because `POST /session` is HTTP and the pairing socket is derived from
 *    it), and then hands the result to `checkRelayUrl`. A `wss://host` and an `https://host` are the
 *    same setting; the WebSocket form is derived from the stored value, never typed separately.
 */

import { checkRelayUrl, RelayError } from './relay-client.js';

export class RelaySettingError extends Error {}

const fail = (reason) => {
  throw new RelaySettingError(reason);
};

/** Scheme+host+port only. Returns the parsed URL so the caller does not parse it twice. */
export function checkRelaySettingShape(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) fail('relay_url_required: no relay URL typed');
  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    fail('invalid_url: the relay setting is not a URL');
  }
  if (url.hostname.length === 0) fail('invalid_url: the relay setting has no host');
  if (url.pathname !== '' && url.pathname !== '/') fail('no_path: a relay URL is host and port only');
  if (url.search !== '') fail('no_query: a relay URL has no query string');
  if (url.hash !== '') fail('no_fragment: a relay URL has no fragment');
  if (url.username !== '' || url.password !== '') fail('no_userinfo: a relay URL has no username or password');
  return url;
}

/**
 * Validate and canonicalise a typed relay setting.
 *
 * @param {string} rawUrl  `https://host:port`, `wss://host:port`, or (development only)
 *                         `http://127.0.0.1:port` / `ws://localhost:port`.
 * @param {object} opts    allowInsecureLoopback, the explicit §6.6 development decision.
 * @returns {{relayUrl: string, secure: boolean, host: string, port: string}}
 *          `relayUrl` is the canonical http(s) form the extension stores and calls.
 */
export function normalizeRelaySetting(rawUrl, { allowInsecureLoopback = false } = {}) {
  const typed = checkRelaySettingShape(rawUrl);
  const scheme = typed.protocol;
  let candidate;
  if (scheme === 'https:' || scheme === 'http:') {
    candidate = typed;
  } else if (scheme === 'wss:') {
    candidate = new URL(typed.toString());
    candidate.protocol = 'https:';
  } else if (scheme === 'ws:') {
    candidate = new URL(typed.toString());
    candidate.protocol = 'http:';
  } else {
    fail(`unsupported_scheme_${scheme.replace(':', '')}`);
  }

  // checkRelayUrl is the single §6.6 gate: it is what refuses a plaintext relay for a real host, and
  // it is the same function the pairing path uses, so a saved setting cannot be looser than a call.
  // Its reason is passed through unchanged; only the error class is the one this module's callers catch.
  let approved;
  try {
    approved = checkRelayUrl(candidate.toString(), { allowInsecureLoopback });
  } catch (error) {
    if (error instanceof RelayError) fail(error.message);
    throw error;
  }
  return {
    relayUrl: approved.url.toString(),
    canonicalUrl: approved.url,
    secure: approved.secure,
    host: approved.url.hostname,
    port: approved.url.port,
  };
}

/**
 * Does this save change where the extension talks to?
 *
 * A pairing in flight is bound to the relay it was created on: its session id, its socket and the QR
 * the phone is scanning all belong to the old endpoint. Saving a different relay must therefore abort
 * that pairing rather than let it keep running against an endpoint the user has just replaced. The
 * comparison is on the canonical form, so retyping the same relay in the `wss://` spelling is not a
 * change and does not tear down a live session.
 */
export function relaySettingChanged(previousUrl, nextUrl) {
  const before = typeof previousUrl === 'string' ? previousUrl.trim() : '';
  const after = typeof nextUrl === 'string' ? nextUrl.trim() : '';
  if (before === after) return false;
  if (before.length === 0 || after.length === 0) return true;
  const canonical = (value) => {
    try {
      return normalizeRelaySetting(value, { allowInsecureLoopback: true }).relayUrl;
    } catch {
      // An unsaveable previous value is not comparable; treat the save as a change.
      return value;
    }
  };
  return canonical(before) !== canonical(after);
}

/**
 * How a stored token may be described in a UI. It is a relay-access secret (§6.5), and a masked tail is
 * still part of the secret, so the only thing this says about a token is how long it is. The worker
 * reports the length, never the value (§11.4), and the pages render the length through this one function
 * so no page can invent friendlier wording that repeats part of the credential.
 */
export function describeTokenLength(length) {
  const n = Number.isInteger(length) && length > 0 ? length : 0;
  if (n === 0) return 'no token on file';
  return `token on file, ${n} characters`;
}
