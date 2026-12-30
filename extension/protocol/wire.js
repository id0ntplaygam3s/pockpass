/**
 * Text-frame mechanics of PROTOCOL.md 5.4.1 and 5.4.2, plus the relay's own frame limits.
 *
 * The numbers here are read from the relay implementation the extension has to interoperate
 * with, not invented: `maxTextFrameBytes = 1_024`, `maxBinaryFrameBytes = 10_000`,
 * `keepaliveMinGap = 5 s` and the 20 s `relay_keepalive` write are relay/config.go:21-64, and
 * the relay-only frame types are relay/session.go:432-459.
 *
 * Nothing in this module performs I/O. It builds the two frames the extension is allowed to send
 * and turns whatever arrives into a validated object, so the state machine in
 * background/pairing-state.js never inspects raw JSON and never has to trust a field it did not
 * ask for.
 */

import { isPrintableAscii, utf8 } from './bytes.js';

export const RELAY_MAX_TEXT_FRAME_BYTES = 1_024; // relay/config.go maxTextFrameBytes
export const RELAY_KEEPALIVE_WRITE_INTERVAL_MS = 20_000; // 5.3.1 row H
export const PEER_KEEPALIVE_MIN_GAP_MS = 5_000; // relay/config.go keepaliveMinGap

export const FRAME_TYPE_AUTH = 'auth';
export const FRAME_TYPE_KEEPALIVE = 'keepalive';
export const FRAME_TYPE_ERROR = 'error';

/** Frame types only the relay may generate (5.4.1). A peer sending one is a policy violation. */
export const RELAY_ONLY_FRAME_TYPES = Object.freeze(['auth_result', 'peer_joined', 'relay_error', 'relay_keepalive']);
/** Frame types a peer may send and the relay forwards (5.4.2). */
export const PEER_FRAME_TYPES = Object.freeze([FRAME_TYPE_KEEPALIVE, FRAME_TYPE_ERROR]);
/** Close codes of 5.4.5, normative for the pairing UI. */
export const CLOSE_CODE_NORMAL = 1000;
export const CLOSE_CODE_GOING_AWAY = 1001;
export const CLOSE_CODE_POLICY = 1008;
export const CLOSE_CODE_RETRY = 1013;

export const AUTH_STATUS_OK = 'ok';
export const AUTH_STATUS_FAIL = 'fail';
export const PEER_ROLE_PHONE = 'phone';
export const PEER_ROLE_EXTENSION = 'extension';

export class WireError extends Error {}

const fail = (reason) => {
  throw new WireError(reason);
};

/**
 * The first frame an extension connection must send (5.3 step 3). The token is the pairing
 * secret: it is never logged, never stored, and this function never echoes it into an error.
 */
export function buildAuthFrame(token) {
  if (typeof token !== 'string' || token.length === 0) fail('auth token is empty');
  if (!isPrintableAscii(token)) fail('auth token contains characters the relay cannot accept');
  const frame = JSON.stringify({ type: FRAME_TYPE_AUTH, token });
  assertFrameSize(frame, 'auth');
  return frame;
}

/** The only frame the extension may send after auth (5.4.2). */
export function buildKeepaliveFrame() {
  return JSON.stringify({ type: FRAME_TYPE_KEEPALIVE });
}

/**
 * Parse one inbound text frame.
 *
 * Returns `{ type, source, status, role, code, message, unexpectedFieldCount }` where `source` is
 * 'relay' for the 5.4.1 types, 'peer' for the 5.4.2 types and 'unknown' for anything else, which
 * the caller must ignore rather than act on. Field values are returned as strings or null; the
 * relay's own frames carry fixed strings, and peer frames are untrusted hints (5.4.2), so the
 * state machine keys off `type` and never echoes a value into a log.
 */
export function parseInboundTextFrame(text) {
  if (typeof text !== 'string') {
    fail('text frame is not a string; a binary frame must not be routed here');
  }
  if (utf8(text).byteLength > RELAY_MAX_TEXT_FRAME_BYTES) {
    fail(`text frame is over ${RELAY_MAX_TEXT_FRAME_BYTES} bytes`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail('text frame is not JSON');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) fail('text frame is not a JSON object');
  const type = parsed.type;
  if (typeof type !== 'string' || type.length === 0) fail('text frame has no type field');

  const source = RELAY_ONLY_FRAME_TYPES.includes(type)
    ? 'relay'
    : PEER_FRAME_TYPES.includes(type)
      ? 'peer'
      : 'unknown';

  const out = { type, source, status: null, role: null, code: null, message: null, unexpectedFieldCount: 0 };
  const known = new Set(['type', 'status', 'role', 'code', 'message']);
  for (const [key, value] of Object.entries(parsed)) {
    if (!known.has(key)) {
      out.unexpectedFieldCount += 1;
      continue;
    }
    if (value === undefined || value === null) continue;
    if (typeof value !== 'string') fail(`text frame field ${key} is not a string`);
    out[key] = value;
  }

  // Field values the protocol fixes are checked, so a relay or peer that invents a status or a
  // role cannot be mistaken for a legal frame.
  if (type === 'auth_result' && out.status !== AUTH_STATUS_OK && out.status !== AUTH_STATUS_FAIL) {
    fail('auth_result has no status of "ok" or "fail"');
  }
  if (type === 'peer_joined' && out.role !== PEER_ROLE_PHONE && out.role !== PEER_ROLE_EXTENSION) {
    fail('peer_joined has no role of "phone" or "extension"');
  }
  return out;
}

export function assertFrameSize(frameText, label) {
  const bytes = utf8(frameText).byteLength;
  if (bytes > RELAY_MAX_TEXT_FRAME_BYTES) fail(`${label} frame is ${bytes} bytes, over ${RELAY_MAX_TEXT_FRAME_BYTES}`);
  return bytes;
}

/** Close-code semantics of 5.4.5, phrased as the pairing UI phrases them. */
export function describeCloseCode(code) {
  switch (code) {
    case CLOSE_CODE_NORMAL:
      return { action: 'complete', text: 'credential delivered' };
    case CLOSE_CODE_GOING_AWAY:
      return { action: 'retry_new_qr', text: 'the other side went away; pair again with a fresh QR' };
    case CLOSE_CODE_POLICY:
      return { action: 'error', text: 'the relay rejected this connection; pair again with a fresh QR' };
    case CLOSE_CODE_RETRY:
      return { action: 'retry_new_qr', text: 'a phase deadline or the session expiry fired; show a new QR' };
    default:
      return { action: 'error', text: `the relay closed the connection with code ${code}` };
  }
}
