// Relay disconnect-cause probe (M1, §4 investigation). NOT a gate: nothing in this repository invokes
// it, no CI job runs it, and no gate result depends on it. It exists because the relay's own log said
// only "peer_closed" for a long time, and the demo showed a pairing whose relay session never went away
// at all. Four cases, each against its own fresh relay, each measuring three separate things:
//
//   what the leaving peer actually put on the wire;
//   what the relay then did with the session (measured through GET /health);
//   what close code the peer that stayed behind was given, because §5.4.5 rule 5 makes that code the
//   client's only instruction about whether to reuse the QR.
//
//   illegal_close  a client asks WHATWG WebSocket.close() for 1001. Both Chrome 161 and Node's client
//                  refuse it: 1001 is the code the relay chooses for the peer a closing client leaves
//                  behind (§5.4.5 rules 4-5), and a client is only allowed 1000 or 3000-4999. The socket
//                  stays open, so the relay sees nothing. This is the failure mode, measured.
//   clean_close    the same client, same relay, same session, closing with 1000. The session is gone and
//                  the peer left behind is closed 1001. Positive control: the only difference is the code.
//   tcp_dropped    the peer's TCP connection is destroyed with no close frame at all, to separate a close
//                  frame from a dropped connection in the relay's own labels.
//   silent_wait    an authenticated extension with no phone, ttl 20 s. Row C of §5.3.1 arms no timer, so
//                  nothing may happen before the session lifetime: this case can report "nothing
//                  happened", which is what makes the other three evidence (D39).
//
// This is a test client, not an Android phone. Nothing secret is printed: the extension id and token come
// from the environment the driver exports from docs/smoke/run-smoke.sh, and no frame body is echoed.

import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';

const base = process.env.PROBE_BASE;
const extId = process.env.PROBE_EXT_ID;
const token = process.env.PROBE_EXT_TOKEN;
const caseName = process.env.PROBE_CASE;
const ttl = Number(process.env.PROBE_TTL ?? 60);
if (!base || !extId || !token || !caseName) {
  console.error('PROBE_BASE, PROBE_EXT_ID, PROBE_EXT_TOKEN and PROBE_CASE are required');
  process.exit(2);
}

const target = new URL(base);
const t0 = Date.now();
const elapsed = () => ((Date.now() - t0) / 1000).toFixed(2);
const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex').slice(0, 12);
const line = (...parts) => console.log(`[${caseName} t=${elapsed()}s] ${parts.join(' ')}`);

async function api(path, opts = {}) {
  const res = await fetch(base + path, {
    method: opts.method ?? 'GET',
    headers: { Origin: `chrome-extension://${extId}`, 'X-Ext-Token': token, ...(opts.headers ?? {}) },
    body: opts.body,
  });
  const text = await res.text();
  return { status: res.status, text };
}

async function activeSessions() {
  const res = await api('/health');
  return JSON.parse(res.text).active_sessions;
}

/** A WHATWG client: the shape a browser or a phone app's WebSocket library actually has. */
function roleSocket(role, { withAuth = false } = {}) {
  const url = base.replace(/^http/, 'ws') + `/connect?session_id=${sessionId}&role=${role}`;
  // Section 5.3 puts the discriminator on the upgrade request itself: an extension upgrade must carry
  // chrome-extension://<id> as Origin, and a phone upgrade must carry no Origin at all. WHATWG WebSocket
  // exposes the Origin of a page, not one a script chooses, so this client uses the options-header form
  // Node's implementation provides. Nothing about the close semantics below depends on it.
  const socket = new WebSocket(url, role === 'extension' ? { headers: { Origin: `chrome-extension://${extId}` } } : undefined);
  const events = [];
  const waiters = [];
  const settle = (event) => {
    events.push(event);
    for (const waiter of [...waiters]) if (waiter.matches(event)) { waiters.splice(waiters.indexOf(waiter), 1); waiter.resolve(event); }
  };
  socket.addEventListener('open', () => settle({ kind: 'open' }));
  socket.addEventListener('close', (e) => settle({ kind: 'close', code: e.code, reason: e.reason }));
  socket.addEventListener('error', () => settle({ kind: 'error' }));
  socket.addEventListener('message', (msg) => {
    const text = typeof msg.data === 'string' ? msg.data : '';
    let type = 'binary';
    let relayError = null;
    if (text) {
      try { type = JSON.parse(text).type ?? 'json'; } catch { type = 'unparseable_text'; }
      try { relayError = JSON.parse(text).code ?? null; } catch { relayError = null; }
    }
    settle({ kind: 'message', frame: text ? 'text' : 'binary', type, relayError });
  });
  const waitFor = (label, matches, timeoutMs = 12000) => new Promise((resolve, reject) => {
    const found = events.find(matches);
    if (found) return resolve(found);
    const waiter = { matches, resolve };
    waiters.push(waiter);
    setTimeout(() => reject(new Error(
      `timeout waiting for ${label}; events so far: ${events.map((e) => e.kind).join(',') || 'none'}`)), timeoutMs);
  });
  const client = {
    socket,
    events,
    waitFor,
    ready: () => socket.readyState,
    close(code) {
      try { socket.close(code); return { thrown: null }; }
      catch (error) { return { thrown: `${error.name}: ${error.message}` }; }
    },
    async auth() {
      await waitFor('socket open', (e) => e.kind === 'open');
      socket.send(JSON.stringify({ type: 'auth', token }));
      const result = await waitFor('auth_result frame', (e) => e.kind === 'message' && e.type === 'auth_result');
      return result;
    },
  };
  return client;
}

/**
 * A raw TCP client that finishes the handshake and then breaks the connection without any close frame.
 * node's WHATWG client has no "drop the transport" verb, and §4 needs the difference between a close
 * frame and a dead socket. The phone sends no first frame (§5.3), so this client never has to frame
 * anything: it only has to exist, and then stop existing.
 */
function rawPhoneSocket() {
  const socket = net.connect(Number(target.port ?? 8080), target.hostname);
  const state = { upgraded: false, closed: false };
  let buffered = '';
  socket.on('data', (chunk) => {
    buffered += chunk.toString('latin1');
    if (!state.upgraded && buffered.includes('\r\n\r\n')) {
      state.upgraded = true;
      line(`raw phone upgrade answer: ${buffered.split('\r\n')[0]}`);
    }
  });
  socket.on('close', () => { state.closed = true; line('raw phone: transport closed'); });
  socket.on('error', (error) => line(`raw phone: socket error ${error.code ?? error.message}`));
  const handshake = new Promise((resolve, reject) => {
    socket.on('connect', () => {
      const key = Buffer.from('pockpass-probe16').toString('base64'); // exactly 16 bytes: see the note in demo/run-demo.mjs
      socket.write(
        `GET /connect?session_id=${sessionId}&role=phone HTTP/1.1\r\n`
        + `Host: ${target.host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n`
        + `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${key}\r\n\r\n`,
      );
      const timer = setTimeout(() => reject(new Error('raw upgrade: no answer')), 6000);
      const check = setInterval(() => {
        if (state.upgraded) { clearInterval(timer); clearInterval(check); resolve(state); }
      }, 50);
    });
    socket.on('error', reject);
  });
  return { socket, state, handshake };
}

let sessionId = null;

async function openSession(sessionTtl = ttl) {
  const sessionIdHex = crypto.randomBytes(16).toString('hex');
  sessionId = sessionIdHex;
  const created = await api('/session', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session_id: sessionIdHex, ttl: sessionTtl }),
  });
  // The body carries the session id. It is a throwaway id against a throwaway relay, but a receipt
  // should still carry a fingerprint rather than a value a reader could mistake for a bearer string.
  const createdBody = JSON.parse(created.text);
  line(`POST /session -> ${created.status} expires_at=${createdBody.expires_at} `
    + `session_id_chars=${String(createdBody.session_id ?? '').length} `
    + `session_sha256=${sha256(String(createdBody.session_id ?? ''))}`);
  if (created.status !== 201) throw new Error('session creation failed');
  return sessionIdHex;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** What the peer that stayed behind was told, in the order it was told it. */
function reportTail(client, label) {
  const messages = client.events.filter((e) => e.kind === 'message');
  const closeEvent = client.events.find((e) => e.kind === 'close');
  line(`${label}: frames_seen=${messages.map((m) => `${m.frame}:${m.type}${m.relayError ? `/${m.relayError}` : ''}`).join(',') || 'none'}`);
  line(`${label}: close=${closeEvent ? `${closeEvent.code}${closeEvent.reason ? ` ${closeEvent.reason}` : ''}` : 'none'} `
    + `ready_state=${client.ready()}`);
  return { messages, closeEvent };
}

async function main() {
  if (caseName === 'illegal_close' || caseName === 'clean_close') {
    await openSession(60);
    const ext = roleSocket('extension');
    const auth = await ext.auth();
    line(`extension auth_result: ${auth.type}`);
    const phone = roleSocket('phone');
    await phone.waitFor('phone socket open', (e) => e.kind === 'open');
    line('phone socket open');
    const before = await activeSessions();
    line(`active_sessions before the phone acts: ${before}`);

    if (caseName === 'illegal_close') {
      const attempt = phone.close(1001);
      line(`close(1001) thrown: ${attempt.thrown ?? 'none'}`);
      await sleep(3000);
      const after = await activeSessions();
      line(`ready_state of the phone after the refused close: ${phone.ready()} (1 means still open)`);
      line(`active_sessions 3 s after the refused close: ${after}`);
      const stillOpen = phone.ready() === 1 && after === before && before === 1;
      line(`CASE illegal_close ${stillOpen ? 'REPRODUCED' : 'NOT_REPRODUCED'} `
        + `session_survived_refused_close=${stillOpen}`);
      // And the fix, measured in the same run on the same session: the code the client is allowed to send.
      const fixed = phone.close(1000);
      line(`close(1000) thrown: ${fixed.thrown ?? 'none'}`);
      await sleep(1500);
      line(`active_sessions after close(1000): ${await activeSessions()}`);
    } else {
      phone.close(1000);
      await sleep(1500);
      const after = await activeSessions();
      line(`CASE clean_close ${after === 0 ? 'SESSION_REMOVED' : 'SESSION_LEFT_OPEN'} active_sessions=${after}`);
    }
    reportTail(ext, 'extension left behind');
    return;
  }

  if (caseName === 'tcp_dropped') {
    await openSession(60);
    const ext = roleSocket('extension');
    await ext.auth();
    const phone = rawPhoneSocket();
    await phone.handshake;
    line(`active_sessions with the raw phone attached: ${await activeSessions()}`);
    await sleep(1000);
    phone.socket.destroy();
    await sleep(2000);
    const after = await activeSessions();
    line(`CASE tcp_dropped ${after === 0 ? 'SESSION_REMOVED' : 'SESSION_LEFT_OPEN'} active_sessions=${after}`);
    reportTail(ext, 'extension left behind');
    return;
  }

  if (caseName === 'silent_wait') {
    await openSession(20);
    const ext = roleSocket('extension');
    await ext.auth();
    await sleep(6000);
    const mid = await activeSessions();
    line(`6 s in, no phone has ever joined: active_sessions=${mid}, ready_state=${ext.ready()}, `
      + `closes_seen=${ext.events.filter((e) => e.kind === 'close').length}`);
    line(`CASE silent_wait midflight ${mid === 1 && ext.ready() === 1 ? 'NOTHING_HAPPENED' : 'SOMETHING_HAPPENED'}`);
    const closed = await ext.waitFor('lifetime close', (e) => e.kind === 'close', 25000).catch(() => null);
    const tail = reportTail(ext, 'extension at the end');
    const lifetime = closed && closed.code === 1013 && tail.messages.some((m) => m.relayError === 'session_expired');
    line(`CASE silent_wait at_lifetime ${lifetime ? 'LIFETIME_1013_SESSION_EXPIRED' : 'UNEXPECTED'} `
      + `close=${closed ? closed.code : 'none'}`);
    line(`active_sessions after the lifetime: ${await activeSessions()}`);
    return;
  }

  console.error(`unknown PROBE_CASE ${caseName}`);
  process.exit(2);
}

main().then(() => process.exit(0)).catch((error) => {
  line(`PROBE ERROR ${error.message}`);
  process.exit(1);
});
