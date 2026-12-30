// Pairing-window measurement probe (run 4, Phase E), for docs/proposals/pairing-window-budget.md.
// NOT a gate: nothing in this repository invokes it, no CI job runs it, and no gate result depends on
// it. It exists because finding E2 is an arithmetic claim about two clocks, and an arithmetic claim
// about clocks should be measured rather than argued. Run it through
// docs/receipts/probes/run-pairing-window-probe.sh, which builds the relay it measures and runs two
// cases; one of them must report NO phantom, because a probe that cannot say "nothing happened" is
// not evidence (D39).
//
// §4.8 step 8 as the document and docs/vectors/vectors.json state it: max_ttl = 120,
// clock_tolerance_seconds = 30, accept iff now - 30 <= expiry <= now + 150. The QR modelled here is
// the one §4.8 recommends: expiry = iat + ttl. The phone side of that arithmetic is computed here,
// because the relay never parses the QR (section 5.3).
//
// Nothing secret is printed: the extension id and token come from the environment the driver exports
// from docs/smoke/run-smoke.sh, and the driver masks the relay log's opaque log_ref and client ip.
// Stay inside section 5.6's 5-connects-per-IP cap: each case makes at most 4 /connect attempts.

import http from "node:http";

const base = process.env.PROBE_BASE; // e.g. http://127.0.0.1:18092
const extID = process.env.PROBE_EXT_ID;
const token = process.env.PROBE_EXT_TOKEN;
const ttl = Number(process.env.PROBE_TTL ?? 60);
const joinDelayMs = Number(process.env.PROBE_JOIN_DELAY_MS ?? 65_000);

const t0 = Date.now();
const elapsed = () => ((Date.now() - t0) / 1000).toFixed(2);

async function api(path, opts = {}) {
  const res = await fetch(base + path, {
    method: opts.method ?? "GET",
    headers: {
      Origin: `chrome-extension://${extID}`,
      "X-Ext-Token": token,
      ...(opts.headers ?? {}),
    },
    // The first run of this probe got 400 invalid_request because this line was missing: the relay's
    // strict decode of the POST /session body rejected an empty request. The probe was wrong, not the
    // relay. That failure is recorded in the memo rather than re-run away.
    body: opts.body,
  });
  let json = null;
  try { json = await res.json(); } catch { /* no body */ }
  return { status: res.status, json };
}

// attemptPhoneConnect is the phone's point of view: an upgrade with no Origin header, as section 5.1
// requires of the phone role. Node's WebSocket does not expose the HTTP status of a refused handshake,
// so a refusal shows up as close 1006 (no close frame exchanged). rawConnect below reads the status.
function attemptPhoneConnect(sessionID) {
  return new Promise((resolve) => {
    const out = { upgraded: false, closeCode: null, reason: null, httpError: null };
    let socket;
    try {
      socket = new WebSocket(`${base.replace(/^http/, "ws")}/connect?session_id=${sessionID}&role=phone`);
    } catch (err) {
      out.httpError = String(err?.message ?? err);
      resolve(out);
      return;
    }
    const done = () => resolve(out);
    const timer = setTimeout(() => { out.httpError = "timeout after 8s"; done(); }, 8000);
    socket.addEventListener("open", () => { out.upgraded = true; });
    socket.addEventListener("close", (ev) => { out.closeCode = ev.code; out.reason = ev.reason || null; clearTimeout(timer); done(); });
    socket.addEventListener("error", (ev) => { out.httpError = String(ev?.message ?? "ws error"); clearTimeout(timer); done(); });
  });
}

// rawConnect performs the same /connect request without completing the WebSocket handshake, so the
// relay's answer is readable as a status code and a JSON error code. A 101 would mean "the session was
// there"; the socket is destroyed immediately so an accepted upgrade cannot perturb the case.
function rawConnect(path) {
  return new Promise((resolve) => {
    const u = new URL(base);
    const key = Buffer.from(Array.from({ length: 16 }, () => Math.floor(Math.random() * 256))).toString("base64");
    const req = http.request({
      hostname: u.hostname,
      port: u.port,
      path,
      method: "GET",
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
      },
    });
    const finish = (status, body) => {
      console.log(`t=${elapsed()}s raw GET ${path} -> HTTP ${status} ${body}`);
      resolve({ status, body });
    };
    req.on("upgrade", (res) => finish(res.statusCode, "upgrade accepted"));
    req.on("response", (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => finish(res.statusCode, body.replace(/\s+/g, " ").slice(0, 90)));
    });
    req.on("error", (err) => finish("error", String(err?.message ?? err)));
    req.end();
  });
}

function watchExtension(sessionID) {
  return new Promise((resolve) => {
    const events = [];
    // The extension role is pinned by an Origin header (section 5.1); the second run of this probe
    // omitted it, so the upgrade was refused with connect_rejected_origin and the extension-side close
    // was never observed. Both probe defects are recorded in the memo's section 7 rather than quietly
    // re-run away.
    const socket = new WebSocket(`${base.replace(/^http/, "ws")}/connect?session_id=${sessionID}&role=extension`, {
      headers: { Origin: `chrome-extension://${extID}` },
    });
    socket.addEventListener("open", () => {
      events.push({ t: elapsed(), what: "extension upgrade accepted" });
      socket.send(JSON.stringify({ type: "auth", token }));
    });
    socket.addEventListener("message", (ev) => events.push({ t: elapsed(), what: "frame", frame: String(ev.data).slice(0, 120) }));
    socket.addEventListener("close", (ev) => {
      events.push({ t: elapsed(), what: "extension socket closed", code: ev.code, reason: ev.reason || null });
      resolve(events);
    });
    socket.addEventListener("error", () => events.push({ t: elapsed(), what: "extension socket error" }));
  });
}

const created = await api("/session", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ session_id: "00112233445566778899aabbccddeeff", ttl }),
});
console.log(`t=${elapsed()}s POST /session ttl=${ttl} -> HTTP ${created.status}`);
if (created.status !== 202 && created.status !== 200 && created.status !== 201) {
  console.log(`PROBE FAIL session creation: ${JSON.stringify(created.json)}`);
  process.exit(1);
}
const sessionID = created.json?.session_id ?? "00112233445566778899aabbccddeeff";

// The extension side is watched in the background: its close is the relay's own report of when the
// session died, which is the lower bound of the phantom window.
const extWatch = watchExtension(sessionID);

const waitUntil = t0 + joinDelayMs;
while (Date.now() < waitUntil) await new Promise((r) => setTimeout(r, Math.min(1000, waitUntil - Date.now())));

// Section 4.8 step 8, evaluated with the numbers the document carries: expiry = iat + ttl, tolerance
// 30, cap 150. now - expiry is measured against the relay's own clock, which is the point: the phone
// applies this rule to a value the relay never sees.
const nowSec = Math.floor((t0 + joinDelayMs) / 1000);
const iatSec = Math.floor(t0 / 1000);
const expirySec = iatSec + ttl;
const accepted = nowSec - expirySec <= 30 && expirySec - nowSec <= 150;
console.log(`t=${elapsed()}s phone joins: expiry - iat = ${ttl}s, now - expiry = ${nowSec - expirySec}s, ` +
  `section 4.8 step 8 would ${accepted ? "ACCEPT" : "REJECT"} this QR`);

const phone = await attemptPhoneConnect(sessionID);
console.log(`t=${elapsed()}s phone join result: upgraded=${phone.upgraded} close=${phone.closeCode ?? "-"} ` +
  `reason=${phone.reason ?? "-"} http_error=${phone.httpError ?? "-"}`);

// Read the refusal itself. The never-created id is the comparison section 9 cares about: unknown and
// expired must answer identically. /health is the instrument's own control - if this probe could only
// ever print 403 it would prove nothing.
const NEVER_CREATED = "0123456789abcdef0123456789abcdef";
const wsSessionAlive = phone.upgraded;
if (!wsSessionAlive) {
  await rawConnect(`/connect?session_id=${sessionID}&role=phone`); // the id the WS attempt just failed on
}
const unknown = await rawConnect(`/connect?session_id=${NEVER_CREATED}&role=phone`);
const health = await rawConnect("/health");

const events = await extWatch;
for (const e of events) {
  console.log(`t=${e.t}s extension: ${e.what}${e.code ? ` code=${e.code}` : ""}${e.reason ? ` reason=${e.reason}` : ""}` +
    `${e.frame ? ` frame=${e.frame}` : ""}`);
}

const diedAt = events.find((e) => e.what === "extension socket closed")?.t ?? "?";
console.log(`PAIRING_WINDOW_PROBE session ttl=${ttl}s relay ended it at t=${diedAt}s ` +
  `phone joined at t=${(joinDelayMs / 1000).toFixed(2)}s phone_accepted_qr=${accepted ? "yes" : "no"} ` +
  `phone_reached_session=${phone.upgraded ? "yes" : "no"}`);
console.log(phone.upgraded === false && accepted
  ? "PAIRING_WINDOW_PHANTOM_CONFIRMED (the phone would have accepted the QR it cannot use)"
  : "PAIRING_WINDOW_PHANTOM_NOT_CONFIRMED");
