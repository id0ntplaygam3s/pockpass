#!/usr/bin/env node
/**
 * Relay request-shape probe (M1). NOT a gate: nothing in this repository runs it, no CI job runs it, and
 * no floor depends on its output. It exists because the extension and the relay are written in two
 * languages and a mismatch between them is invisible until a real pairing is attempted: the extension's
 * own test suite cannot see a 400, and the relay's own test suite speaks its own request shape.
 *
 * What each case measures is the shape of a request against a live relay, read from the response the
 * relay actually returns. The claims it is cited for, in extension/background/pairing-state.js and
 * extension/test/protocol.test.mjs:
 *   unknown_body_key   a body key the relay does not declare is refused before anything else is looked at
 *   token_absent       a pairing with no token is refused (6.5)
 *   token_wrong        a pairing with the wrong token is refused (6.5)
 *   session_created    the response keys a client has to read (5.2)
 *   bare_base_url      the WebSocket upgrade is not served at the base URL (5.3: it is /connect)
 *   connect_ok         the upgrade is served at /connect for the extension role, with the extension Origin
 *   phone_with_origin  a phone connection that carries an Origin is refused (6.2b: a web page cannot
 *                      claim to be an extension, so the relay uses the absence of an Origin as the phone's
 *                      identity)
 *   duplicate_id       a session id that already exists is refused (5.2)
 *
 * Nothing here prints the session token: it is reported by length and by whether the relay accepted it.
 * Session ids are throwaway values this script generates.
 */

import { randomBytes } from 'node:crypto';
import http from 'node:http';

const BASE = process.env.PROBE_BASE || 'http://127.0.0.1:8080';
const EXT_ID = process.env.PROBE_EXT_ID || '';
const EXT_TOKEN = process.env.PROBE_EXT_TOKEN || '';
const CASE = process.env.PROBE_CASE || '';
const TTL = Number(process.env.PROBE_TTL || 60);
const ORIGIN = `chrome-extension://${EXT_ID}`;
const target = new URL(BASE);

const newId = () => randomBytes(16).toString('hex');

/** POST /session with an explicit body object and an explicit token (null omits the header). */
function postSession({ body, token }) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const headers = { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) };
    if (token !== null) headers['X-Ext-Token'] = token;
    if (!process.env.PROBE_NO_ORIGIN) headers.Origin = ORIGIN; // 6.2b: POST /session is a web-page call
    const req = http.request(
      { host: target.hostname, port: target.port, path: '/session', method: 'POST', headers },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { text += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, body: text.trim(), headers: res.headers }));
      },
    );
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

/** A raw WebSocket upgrade, so the status code the relay answers is observable instead of a library error. */
function rawUpgrade({ path, origin }) {
  return new Promise((resolve, reject) => {
    const headers = {
      connection: 'Upgrade',
      upgrade: 'websocket',
      'sec-websocket-version': '13',
      'sec-websocket-key': randomBytes(16).toString('base64'), // gorilla requires 16 random bytes here
    };
    if (origin) headers.origin = origin;
    const req = http.request({ host: target.hostname, port: target.port, path, method: 'GET', headers }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => resolve({ status: res.statusCode, body: text.trim() }));
    });
    // A 101 is not a response: Node emits `upgrade` and never calls the response callback, so a client
    // that only listens for responses hangs instead of reporting the success it asked for.
    req.on('upgrade', (res, socket) => {
      socket.destroy(); // the upgrade succeeded; nothing here tests a frame on the open socket
      resolve({ status: 101, body: 'switching_protocols' });
    });
    req.on('error', reject);
    req.end();
  });
}

const describe = ({ status, body }) => `status=${status} body=${body || '<empty>'}`;

async function main() {
  if (CASE === 'unknown_body_key') {
    const res = await postSession({ body: { session_id: newId(), ttl: TTL, origin: ORIGIN }, token: EXT_TOKEN });
    const refused = res.status >= 400;
    console.log(`unknown body key "origin": ${describe(res)}`);
    console.log(refused ? 'CLAIM_HELD an undeclared body key is refused' : 'CLAIM_FAILED the relay accepted an undeclared key');
    return refused ? 0 : 1;
  }

  if (CASE === 'token_absent') {
    const res = await postSession({ body: { session_id: newId(), ttl: TTL }, token: null });
    console.log(`no X-Ext-Token header: ${describe(res)}`);
    const held = res.status === 401;
    console.log(held ? 'CLAIM_HELD a pairing without a token is refused' : 'CLAIM_FAILED a pairing without a token was accepted');
    return held ? 0 : 1;
  }

  if (CASE === 'token_wrong') {
    const res = await postSession({ body: { session_id: newId(), ttl: TTL }, token: `${EXT_TOKEN}x` });
    console.log(`token of the same length with one character changed: ${describe(res)}`);
    const held = res.status === 401;
    console.log(held ? 'CLAIM_HELD a pairing with the wrong token is refused' : 'CLAIM_FAILED the relay accepted the wrong token');
    return held ? 0 : 1;
  }

  if (CASE === 'session_created') {
    const res = await postSession({ body: { session_id: newId(), ttl: TTL }, token: EXT_TOKEN });
    const parsed = JSON.parse(res.body || '{}');
    console.log(`valid request: status=${res.status} response keys=${Object.keys(parsed).sort().join(',')}`);
    console.log(`expires_at looks like RFC 3339: ${/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(String(parsed.expires_at || ''))}`);
    console.log(`ttl_seconds in the response: ${'ttl_seconds' in parsed} - 5.2 names session_id and expires_at, `
      + `the relay does not echo the ttl, and extension/protocol/relay-client.js derives the lifetime from expires_at`);
    const held = res.status === 201 && 'session_id' in parsed && 'expires_at' in parsed;
    console.log(held ? 'CLAIM_HELD the response carries the fields 5.2 names' : 'CLAIM_FAILED the response shape is not what 5.2 names');
    return held ? 0 : 1;
  }

  if (CASE === 'bare_base_url') {
    const created = await postSession({ body: { session_id: newId(), ttl: TTL }, token: EXT_TOKEN });
    const id = JSON.parse(created.body || '{}').session_id;
    const res = await rawUpgrade({ path: `/?session_id=${id}&role=extension`, origin: ORIGIN });
    console.log(`upgrade at the base URL for a session that exists: ${describe(res)}`);
    const held = res.status === 404;
    console.log(held ? 'CLAIM_HELD the upgrade is not served at the base URL' : 'CLAIM_FAILED the base URL answered the upgrade');
    return held ? 0 : 1;
  }

  if (CASE === 'connect_ok') {
    const created = await postSession({ body: { session_id: newId(), ttl: TTL }, token: EXT_TOKEN });
    const id = JSON.parse(created.body || '{}').session_id;
    const res = await rawUpgrade({ path: `/connect?session_id=${id}&role=extension`, origin: ORIGIN });
    console.log(`upgrade at /connect with the extension Origin: ${describe(res)}`);
    const held = res.status === 101;
    console.log(held ? 'CLAIM_HELD /connect upgrades for the extension role' : 'CLAIM_FAILED /connect refused the extension role');
    return held ? 0 : 1;
  }

  if (CASE === 'phone_with_origin') {
    const created = await postSession({ body: { session_id: newId(), ttl: TTL }, token: EXT_TOKEN });
    const id = JSON.parse(created.body || '{}').session_id;
    const withOrigin = await rawUpgrade({ path: `/connect?session_id=${id}&role=phone`, origin: 'http://127.0.0.1:8099' });
    const withoutOrigin = await rawUpgrade({ path: `/connect?session_id=${id}&role=phone`, origin: '' });
    console.log(`phone upgrade carrying an Origin: ${describe(withOrigin)}`);
    console.log(`phone upgrade carrying no Origin: ${describe(withoutOrigin)}`);
    const held = withOrigin.status === 403 && withoutOrigin.status === 101;
    console.log(held
      ? 'CLAIM_HELD an Origin on a phone connection is refused and its absence is accepted (6.2b)'
      : 'CLAIM_FAILED the phone role did not answer as 6.2b describes');
    return held ? 0 : 1;
  }

  if (CASE === 'duplicate_id') {
    const id = newId();
    const first = await postSession({ body: { session_id: id, ttl: TTL }, token: EXT_TOKEN });
    const second = await postSession({ body: { session_id: id, ttl: TTL }, token: EXT_TOKEN });
    console.log(`first POST /session for this id: ${describe(first)}`);
    console.log(`second POST /session for the same id: ${describe(second)}`);
    const held = first.status === 201 && second.status >= 400;
    console.log(held ? 'CLAIM_HELD a session id that already exists is refused' : 'CLAIM_FAILED the relay allowed a duplicate session id');
    return held ? 0 : 1;
  }

  console.log(`unknown PROBE_CASE ${CASE}`);
  return 2;
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    console.log(`PROBE_ERROR ${err && err.message ? err.message : String(err)}`);
    process.exit(3);
  });
