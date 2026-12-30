/**
 * Session creation against the relay (PROTOCOL.md 5.2), and the pairing endpoint policy of 6.6.
 *
 * `POST /session` is the only HTTP call the extension makes: it carries the canonical origin and the
 * extension token, and returns the session id and the expiry the QR will advertise. The token is
 * generated here from CSPRNG bytes and is never logged, never stored, and never echoed back in an
 * error message.
 *
 * The response is parsed field by field rather than read opportunistically: an unexpected type or a
 * missing field is a failure, because the values it would have produced feed the HPKE `info` hash
 * (§4.3) and a silently defaulted expiry would silently extend a session.
 */

import { newSessionId, isPrintableAscii } from './bytes.js';
import { QR_MAX_TTL_SECONDS } from './qr.js';

export const DEFAULT_SESSION_TTL_SECONDS = 120;
export const LOOPBACK_HOSTS = Object.freeze(['127.0.0.1', 'localhost']);

export class RelayError extends Error {}

const fail = (reason) => {
  throw new RelayError(reason);
};

/**
 * §6.6: `https`/`wss` always; `http`/`ws` only for a loopback host, and only when the caller has
 * explicitly asked for a development pairing. This function is the single place that decision is
 * made, so no call site can quietly accept a plaintext relay.
 */
export function checkRelayUrl(rawUrl, { allowInsecureLoopback = false } = {}) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    fail('relay URL is not parseable');
  }
  // `URL.hostname` keeps the brackets of an IPv6 literal (`[::1]`), so they are removed before the
  // comparison, for the spelling a user would actually type. Run 16: the cleartext IPv6 loopback is
  // refused even though §6.6 calls it a loopback host, because Chrome's CSP grammar has no source
  // expression for a bracketed IPv6 host: `http://[::1]:*` is reported as an invalid source and
  // dropped, so a cleartext relay there is unreachable from an extension page whatever is typed.
  // A TLS relay on `[::1]` is still reachable through the `https:` connect source, so only the
  // cleartext branch refuses it.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (url.protocol === 'https:') {
    return { url, secure: true };
  }
  if (url.protocol === 'http:') {
    if (host === '::1') fail('the IPv6 loopback relay is not reachable from the extension (Chrome\'s CSP cannot whitelist a bracketed IPv6 source); use http://127.0.0.1 or http://localhost instead');
    if (!LOOPBACK_HOSTS.includes(host)) fail('an http relay is only allowed for a loopback host (PROTOCOL.md 6.6)');
    if (!allowInsecureLoopback) fail('an http relay requires an explicit development pairing decision (PROTOCOL.md 6.6)');
    return { url, secure: false };
  }
  fail(`relay URL protocol ${url.protocol} is not https or loopback http`);
  return null;
}

/** The `ws`/`wss` counterpart of an approved relay URL, with no path assumptions beyond the relay's. */
export function webSocketBaseUrl({ url }) {
  const wsUrl = new URL(url.toString());
  wsUrl.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return wsUrl.toString();
}

/**
 * Run 16: read the relay's own row-F ack window from its `/health` body so the offer a pairing promises
 * can be clamped to the deadline that will actually end it. The configured window never reaches the wire
 * ("no frame carries it"), so a relay left at its own default used to cut the pairing short whatever the
 * popup said; this read makes the promise true instead. Operational only - no protocol frame changes, §5.3.1
 * rule 5 is untouched - and anything unexpected (down relay, non-JSON, out-of-range integer) is `null`,
 * meaning "clamp nothing", never a pairing failure.
 */
export async function fetchRelayAckSeconds({ fetchImpl, relayUrl, timeoutMs = 3000 }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(new URL('/health', relayUrl).toString(), { signal: controller.signal });
    if (!response.ok) return null;
    const body = await response.json();
    const seconds = body && typeof body === 'object' ? body.ack_timeout_seconds : undefined;
    if (!Number.isInteger(seconds) || seconds < 5 || seconds > 120) return null;
    return seconds;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * 32 hex characters and printable ASCII only.
 *
 * This is a shape helper for the 32-hex-character session id. It is **not** a way to obtain a session
 * token: section 6.5 requires the token to be provisioned for the deployment and re-typed on the
 * phone, so a token generated here would be a value the phone can never know. `config.js` reads the
 * token from configuration and the service worker refuses to start a pairing without one.
 */
export function newExtToken() {
  return newSessionId();
}

/**
 * Create the relay session.
 *
 * The request and response shapes are the ones section 5.2 names, because that is what
 * `relay/frames.go` and `relay/server.go` implement: the client sends the session id it generated
 * (5.2: "Generated by the client... The relay rejects a session id that is not 32 lowercase hex
 * characters or that already exists") and authenticates with `X-Ext-Token` (6.5), which is a header,
 * not a body field. `relay/frames.go` decodes the body with `DisallowUnknownFields`, so a body that
 * carries `origin` or `token` is a 400 before the relay looks at anything else.
 *
 * @param {object} args  fetchImpl (a fetch function), relayUrl (approved), origin (canonical),
 *                       sessionId, extToken, ttlSeconds, timeoutMs
 * @returns {Promise<{sessionId, expiresAt, ttlSeconds}>}
 */
export async function createRelaySession({
  fetchImpl,
  relayUrl,
  origin,
  sessionId,
  extToken,
  ttlSeconds = DEFAULT_SESSION_TTL_SECONDS,
  timeoutMs = 5_000,
}) {
  if (typeof fetchImpl !== 'function') fail('no fetch implementation');
  if (!isPrintableAscii(origin) || origin.length === 0) fail('origin is not printable ASCII');
  if (typeof extToken !== 'string' || extToken.length === 0) fail('no provisioned relay token (PROTOCOL.md 6.5)');
  if (!isPrintableAscii(extToken)) fail('relay token is not printable ASCII (6.5)');
  if (typeof sessionId !== 'string' || !/^[0-9a-f]{32}$/.test(sessionId)) {
    fail('session id is not 32 lowercase hex characters (5.2)');
  }
  if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > QR_MAX_TTL_SECONDS) {
    fail(`ttl ${ttlSeconds} is outside the 1..${QR_MAX_TTL_SECONDS} seconds the relay accepts (5.2)`);
  }
  const endpoint = new URL('/session', relayUrl).toString();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let response;
  try {
    response = await fetchImpl(endpoint, {
      method: 'POST',
      // The `Origin` header is set by the browser to chrome-extension://<id>, which is what the relay
      // checks against its configured extension origin (5.3, 6.2b); a fetch cannot set it by hand.
      headers: { 'content-type': 'application/json', accept: 'application/json', 'x-ext-token': extToken },
      body: JSON.stringify({ session_id: sessionId, ttl: ttlSeconds }),
      signal: controller.signal,
    });
  } catch {
    // No URL or token in the message: a fetch failure is reported as a failure, not as a leak.
    fail('relay session request failed');
  } finally {
    clearTimeout(timer);
  }
  if (!response || typeof response.status !== 'number') fail('relay returned no response');
  if (response.status === 429) fail('relay is rate limiting new sessions (5.2)');
  if (response.status !== 201) fail(`relay rejected the session request with status ${response.status}`);

  let body;
  try {
    body = await response.json();
  } catch {
    fail('relay session response is not JSON');
  }
  if (body === null || typeof body !== 'object') fail('relay session response is not an object');

  const { session_id: echoed, expires_at: expiresAt } = body;
  if (typeof echoed !== 'string' || !/^[0-9a-f]{32}$/.test(echoed)) fail('relay session_id is not 32 lowercase hex characters');
  if (echoed !== sessionId) fail('relay echoed a different session_id than the one it was sent');
  // 5.2 documents `expires_at` as an RFC 3339 string, which is what the relay emits
  // (`time.RFC3339`). Anything else is a failure rather than a guess: a wrongly parsed expiry would
  // silently extend or shorten the pairing window the QR advertises.
  if (typeof expiresAt !== 'string') fail('relay expires_at is not the RFC 3339 string 5.2 documents');
  const parsed = Date.parse(expiresAt);
  if (!Number.isFinite(parsed)) fail(`relay expires_at ${JSON.stringify(expiresAt)} is not a parseable RFC 3339 time`);
  const seconds = Math.floor(parsed / 1000);
  if (seconds <= 0) fail('relay expires_at is not a positive time');
  const ttl = seconds - Math.floor(Date.now() / 1000);
  if (ttl < 0 || ttl > QR_MAX_TTL_SECONDS + 5) fail(`relay expires_at implies a ${ttl} s lifetime, over the 120 s bound`);
  return { sessionId, expiresAt: seconds, ttlSeconds: ttl };
}
