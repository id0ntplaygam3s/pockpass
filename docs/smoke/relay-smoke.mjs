#!/usr/bin/env node
// End-to-end smoke test for a running pockpass-relay container (PROTOCOL.md §12.2).
//
// Node 22 only, no dependencies: global fetch and global WebSocket. Each group drives
// one behaviour and prints one line per check. Run groups through docs/smoke/run-smoke.sh,
// which restarts the container between groups because §5.6 rate limits are per-IP windows
// (10 sessions and 5 connections per minute) and a single pass would exhaust them.
//
//   node docs/smoke/relay-smoke.mjs --group handshake \
//     --base http://127.0.0.1:18080 \
//     --ext-id abcdefghijklmnopabcdefghijklmnop \
//     --ext-token smoke-test-token-0123456789abcdef0123
//
// The token here is a fake per-run value, never a real credential (§11.6).

const args = process.argv.slice(2);
const opt = new Map();
for (let i = 0; i < args.length; i += 2) opt.set(args[i], args[i + 1]);

const base = opt.get("--base") || "http://127.0.0.1:18080";
const extID = opt.get("--ext-id") || "abcdefghijklmnopabcdefghijklmnop";
const extToken = opt.get("--ext-token") || "smoke-test-token-0123456789abcdef0123";
const group = opt.get("--group") || "http";
const wsBase = base.replace(/^http/, "ws");
const extOrigin = `chrome-extension://${extID}`;

// Close codes the relay uses (see relay/session.go): 1013 = retry with a fresh QR,
// 1008 = policy violation, 1000 = normal close after the credential and ack exchange.
const CLOSE_NORMAL = 1000, CLOSE_POLICY = 1008, CLOSE_RETRY = 1013;

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  ${detail}` : ""}`);
  if (!ok) failures++;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function api(method, path, { body, headers } = {}) {
  const res = await fetch(base + path, { method, body, headers });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON body */ }
  return { status: res.status, json, text };
}
const jsonHeaders = (extra = {}) => ({
  "content-type": "application/json",
  "x-ext-token": extToken,
  ...extra,
});

function newID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)),
    (x) => x.toString(16).padStart(2, "0")).join("");
}

async function createSession(ttl = 60, headers = jsonHeaders({ origin: extOrigin })) {
  return api("POST", "/session", { headers, body: JSON.stringify({ session_id: newID(), ttl }) });
}

/** WebSocket handle that always resolves, even when the upgrade itself is refused. */
function connectWS(path, headers = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(wsBase + path, { headers });
    const frames = [], waiters = [];
    let closeCode = null;
    let reportClose = () => {};
    const closedPromise = new Promise((res) => { reportClose = res; });
    const handle = {
      send(data) { ws.send(data); },
      next(matches, timeout = 12000) {
        const i = frames.findIndex(matches);
        if (i >= 0) return Promise.resolve(frames.splice(i, 1)[0]);
        return new Promise((res, rej) => {
          const timer = setTimeout(() => rej(new Error("timeout waiting for frame")), timeout);
          waiters.push({ matches, resolve: (f) => { clearTimeout(timer); res(f); } });
        });
      },
      closed() {
        if (closeCode !== null) return Promise.resolve(closeCode);
        // 1006 is what a refused upgrade ends as: no close frame was exchanged.
        return Promise.race([closedPromise, sleep(6000).then(() => closeCode ?? 1006)]);
      },
    };
    ws.binaryType = "buffer";
    ws.addEventListener("message", (ev) => {
      const frame = typeof ev.data === "string"
        ? { kind: "text", json: safeJSON(ev.data), text: ev.data, data: ev.data }
        : { kind: "binary", bytes: binarySize(ev.data), data: ev.data };
      const i = waiters.findIndex((w) => w.matches(frame));
      if (i >= 0) waiters.splice(i, 1)[0].resolve(frame);
      else frames.push(frame);
    });
    // The handle is usable as soon as the connection opens, and closed() is known
    // as soon as the close frame (or the refusal) arrives.
    ws.addEventListener("open", () => resolve(handle));
    ws.addEventListener("error", () => resolve(handle));
    ws.addEventListener("close", (ev) => {
      closeCode = ev.code ?? 1006;
      resolve(handle);
      reportClose(closeCode);
    });
  });
}
function safeJSON(text) { try { return JSON.parse(text); } catch { return null; } }
const control = (type) => (f) => f.kind === "text" && f.json?.type === type;

/**
 * Binary message size, whatever the WebSocket implementation hands over: Node 22
 * delivers a Blob, browsers a Blob or ArrayBuffer, Node with binaryType "buffer" a Buffer.
 */
function binarySize(data) {
  if (typeof data === "string") return data.length;
  if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) return data.byteLength ?? data.length;
  if (typeof Blob !== "undefined" && data instanceof Blob) return data.size;
  return -1;
}

/** The bytes of a received binary frame, for byte-for-byte forward checks. */
async function frameBytes(frame) {
  const d = frame.data;
  if (d instanceof ArrayBuffer) return new Uint8Array(d);
  if (ArrayBuffer.isView(d)) return new Uint8Array(d.buffer, d.byteOffset, d.byteLength);
  if (typeof Blob !== "undefined" && d instanceof Blob && typeof d.arrayBuffer === "function") {
    return new Uint8Array(await d.arrayBuffer());
  }
  return null;
}
function sameBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

const groups = {
  // §5.2 POST /session: Origin and ext_token checks, body constraints.
  async http() {
    const health = await api("GET", "/health");
    check("GET /health answers ok", health.status === 200 && health.json?.status === "ok",
      health.text.trim());

    const noOrigin = await createSession(60, jsonHeaders());
    check("POST /session without Origin is 401 (§5.2)", noOrigin.status === 401, `status ${noOrigin.status}`);
    const browserOrigin = await createSession(60, jsonHeaders({ origin: "https://example.com" }));
    check("POST /session with a browser Origin is 401", browserOrigin.status === 401, `status ${browserOrigin.status}`);
    const wrongID = await createSession(60, jsonHeaders({ origin: "chrome-extension://notthepinnedid0000000000" }));
    check("POST /session with an unpinned extension id is 401", wrongID.status === 401, `status ${wrongID.status}`);
    const noToken = await createSession(60, { "content-type": "application/json", origin: extOrigin });
    check("POST /session without X-Ext-Token is 401", noToken.status === 401, `status ${noToken.status}`);
    const badToken = await createSession(60, jsonHeaders({ origin: extToken, "x-ext-token": "wrong" }));
    check("POST /session with a wrong X-Ext-Token is 401", badToken.status === 401, `status ${badToken.status}`);

    const shortID = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin }), body: JSON.stringify({ session_id: "deadbeef", ttl: 60 }),
    });
    check("POST /session with a short session id is 400", shortID.status === 400, `status ${shortID.status}`);
    const longTTL = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin }), body: JSON.stringify({ session_id: newID(), ttl: 121 }),
    });
    check("POST /session with ttl 121 is refused (§4.8 cap 120 s)", longTTL.status === 400, `status ${longTTL.status}`);
    const ok = await createSession(60);
    check("POST /session creates a 32 hex character id", ok.status === 201 && /^[0-9a-f]{32}$/.test(ok.json?.session_id ?? ""),
      `status ${ok.status}`);
    const dup = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin }), body: JSON.stringify({ session_id: ok.json.session_id, ttl: 60 }),
    });
    check("POST /session with a duplicate id is 409", dup.status === 409, `status ${dup.status}`);
    const wrongMethod = await api("GET", "/session", { headers: jsonHeaders({ origin: extOrigin }) });
    check("GET /session is 405, not 404", wrongMethod.status === 405, `status ${wrongMethod.status}`);
  },

  // §5.3 upgrade-time Origin and role checks (refused before the upgrade).
  async upgrade() {
    const created = await createSession();
    const id = created.json.session_id;
    const extBadOrigin = await api("GET", `/connect?session_id=${id}&role=extension`,
      { headers: { origin: "https://example.com" } });
    check("extension upgrade with a browser Origin is 403", extBadOrigin.status === 403, `status ${extBadOrigin.status}`);
    const extNoOrigin = await api("GET", `/connect?session_id=${id}&role=extension`);
    check("extension upgrade without Origin is 403", extNoOrigin.status === 403, `status ${extNoOrigin.status}`);
    const phoneWithOrigin = await api("GET", `/connect?session_id=${id}&role=phone`,
      { headers: { origin: extOrigin } });
    check("phone upgrade carrying any Origin is 403", phoneWithOrigin.status === 403, `status ${phoneWithOrigin.status}`);
    const badRole = await api("GET", `/connect?session_id=${id}&role=tablet`);
    check("unknown role is 400", badRole.status === 400, `status ${badRole.status}`);
    const badID = await api("GET", `/connect?session_id=deadbeef&role=phone`);
    check("malformed session id is 400", badID.status === 400, `status ${badID.status}`);
    const unknown = await api("GET", `/connect?session_id=${newID()}&role=phone`);
    check("unknown session id is 403 before the upgrade", unknown.status === 403, `status ${unknown.status}`);
    // And the WebSocket-level checks: a phone upgrade with an Origin never opens.
    const wsPhone = await connectWS(`/connect?session_id=${id}&role=phone`, { origin: extOrigin });
    check("a phone WebSocket carrying an Origin does not open", (await wsPhone.closed()) !== 1000,
      `close code ${(await wsPhone.closed())}`);
  },

  // §5.3 a phone dialing before its extension waits 10 s, then the session closes.
  async "phone-first"() {
    const created = await createSession(60);
    const id = created.json.session_id;
    const phone = await connectWS(`/connect?session_id=${id}&role=phone`);
    const frame = await phone.next(control("relay_error"));
    check("phone dialing first gets relay_error no_extension_attached",
      frame.json?.code === "no_extension_attached", JSON.stringify(frame.json));
    check("that phone connection closes with 1013", (await phone.closed()) === CLOSE_RETRY,
      `close code ${(await phone.closed())}`);
    const after = await api("GET", `/connect?session_id=${id}&role=extension`, { headers: { origin: extOrigin } });
    check("the session is gone after the attach window", after.status === 403, `status ${after.status}`);
  },

  // §5.3 auth handshake, §5.4.1 announcements, §5.4.2 peer frames, forged relay frames.
  async handshake() {
    const created = await createSession();
    const id = created.json.session_id;
    const ext = await connectWS(`/connect?session_id=${id}&role=extension`, { origin: extOrigin });
    ext.send(JSON.stringify({ type: "auth", token: extToken }));
    const authResult = await ext.next(control("auth_result"));
    check("extension auth answers auth_result ok", authResult.json?.status === "ok", JSON.stringify(authResult.json));

    const phone = await connectWS(`/connect?session_id=${id}&role=phone`);
    const phoneJoin = await phone.next(control("peer_joined"));
    const extJoin = await ext.next(control("peer_joined"));
    check("the phone learns role=extension on its peer", phoneJoin.json?.role === "extension", JSON.stringify(phoneJoin.json));
    check("the extension learns role=phone on its peer", extJoin.json?.role === "phone", JSON.stringify(extJoin.json));

    phone.send(JSON.stringify({ type: "error", code: "no_match", message: "No credential found for this origin" }));
    const forwarded = await ext.next(control("error"));
    check("a peer error frame is forwarded to the extension", forwarded.json?.code === "no_match", JSON.stringify(forwarded.json));
    ext.send(JSON.stringify({ type: "keepalive" }));
    check("a peer keepalive frame is forwarded to the phone",
      (await phone.next(control("keepalive"))).json?.type === "keepalive");

    phone.send(JSON.stringify({ type: "peer_joined", role: "phone" }));
    const forged = await phone.next(control("relay_error"));
    check("a forged peer_joined is refused with frame_type_not_allowed",
      forged.json?.code === "frame_type_not_allowed", JSON.stringify(forged.json));
    check("the connection closes with 1008 after a refused frame", (await phone.closed()) === CLOSE_POLICY,
      `close code ${(await phone.closed())}`);
  },

  // §5.4.3/§5.4.4 binary frames are forwarded unchanged and the session completes with
  // close code 1000; oversized binary frames are refused with 1008.
  async e2e() {
    const created = await createSession();
    const id = created.json.session_id;
    const ext = await connectWS(`/connect?session_id=${id}&role=extension`, { origin: extOrigin });
    ext.send(JSON.stringify({ type: "auth", token: extToken }));
    await ext.next(control("auth_result"));
    const phone = await connectWS(`/connect?session_id=${id}&role=phone`);
    await phone.next(control("peer_joined"));

    const credential = new Uint8Array(200).fill(0x41); // opaque stand-in for enc||ciphertext
    const ack = new Uint8Array(59).fill(0x42);         // opaque stand-in for nonce||ct||tag
    phone.send(credential);
    const got1 = await ext.next((f) => f.kind === "binary");
    check("the credential frame is forwarded to the extension at the right size",
      got1.bytes === credential.length, `${got1.bytes} bytes`);
    check("the credential frame is forwarded byte for byte",
      sameBytes(await frameBytes(got1), credential));
    ext.send(ack);
    const got2 = await phone.next((f) => f.kind === "binary");
    check("the ack frame is forwarded to the phone at the right size", got2.bytes === ack.length,
      `${got2.bytes} bytes`);
    check("the ack frame is forwarded byte for byte", sameBytes(await frameBytes(got2), ack));
    check("both peers close with 1000 once the exchange is complete (§5.4.4, §5.4.5)",
      (await ext.closed()) === CLOSE_NORMAL && (await phone.closed()) === CLOSE_NORMAL,
      `codes ${(await ext.closed())}, ${(await phone.closed())}`);
    const after = await api("GET", `/connect?session_id=${id}&role=phone`);
    check("a completed session is gone from the relay", after.status === 403, `status ${after.status}`);

    const second = await createSession();
    const id2 = second.json.session_id;
    const ext2 = await connectWS(`/connect?session_id=${id2}&role=extension`, { origin: extOrigin });
    ext2.send(JSON.stringify({ type: "auth", token: extToken }));
    await ext2.next(control("auth_result"));
    const phone2 = await connectWS(`/connect?session_id=${id2}&role=phone`);
    await phone2.next(control("peer_joined"));
    phone2.send(new Uint8Array(10_001).fill(0x43));
    const tooBig = await phone2.next(control("relay_error"));
    check("a binary frame over 10 KB is refused with frame_too_large",
      tooBig.json?.code === "frame_too_large", JSON.stringify(tooBig.json));
    check("and the connection closes with 1008 (§5.4.5)", (await phone2.closed()) === CLOSE_POLICY,
      `close code ${(await phone2.closed())}`);
  },

  // §5.3 and §9: first phone wins.
  "phone-race": async () => {
    const created = await createSession();
    const id = created.json.session_id;
    const ext = await connectWS(`/connect?session_id=${id}&role=extension`, { origin: extOrigin });
    ext.send(JSON.stringify({ type: "auth", token: extToken }));
    await ext.next(control("auth_result"));
    const phone = await connectWS(`/connect?session_id=${id}&role=phone`);
    await phone.next(control("peer_joined"));
    const second = await connectWS(`/connect?session_id=${id}&role=phone`);
    const frame = await second.next(control("relay_error"));
    check("a second phone on a live session gets phone_attached",
      frame.json?.code === "phone_attached", JSON.stringify(frame.json));
    check("the second phone closes with 1008 and the session keeps running",
      (await second.closed()) === CLOSE_POLICY);
    ext.send(JSON.stringify({ type: "keepalive" }));
    check("the live session still forwards after the rejected phone",
      (await phone.next(control("keepalive"))).json?.type === "keepalive");
  },

  // §5.3 auth failure: wrong token, malformed first frame, no first frame.
  async "auth-fail"() {
    const a = await createSession();
    const extA = await connectWS(`/connect?session_id=${a.json.session_id}&role=extension`, { origin: extOrigin });
    extA.send(JSON.stringify({ type: "auth", token: "wrong-token-000000000000000000000000ab" }));
    const fail = await extA.next(control("auth_result"));
    check("a wrong token answers auth_result fail", fail.json?.status === "fail", JSON.stringify(fail.json));
    check("the connection closes with 1008", (await extA.closed()) === CLOSE_POLICY,
      `close code ${(await extA.closed())}`);
    const phoneA = await api("GET", `/connect?session_id=${a.json.session_id}&role=phone`);
    check("a session whose extension failed cannot take a phone", phoneA.status === 403, `status ${phoneA.status}`);

    const b = await createSession();
    const extB = await connectWS(`/connect?session_id=${b.json.session_id}&role=extension`, { origin: extOrigin });
    extB.send(JSON.stringify({ type: "keepalive" }));
    const notAuth = await extB.next(control("auth_result"), 6000);
    check("a first frame that is not auth fails the handshake",
      notAuth.json?.status === "fail", JSON.stringify(notAuth.json));
    await extB.closed();

    const c = await createSession();
    const extC = await connectWS(`/connect?session_id=${c.json.session_id}&role=extension`, { origin: extOrigin });
    const timeout = await extC.next(control("auth_result"), 6000);
    check("the 3 s auth window closes a silent extension",
      timeout.json?.status === "fail", JSON.stringify(timeout.json));
    await extC.closed();
  },

  // §5.1.1 transport enforcement, run in a container started with REQUIRE_TLS_HEADER=true and with
  // the one peer this suite really has named as a proxy (docs/smoke/run-smoke.sh reads it from
  // Docker). D37: the header counts as a sidecar assertion only when its sender is named.
  async tls() {
    const id = newID();
    const body = JSON.stringify({ session_id: id, ttl: 60 });
    const bare = await api("POST", "/session", { headers: jsonHeaders({ origin: extOrigin }), body });
    check("plain HTTP without X-Forwarded-Proto is 403 tls_required",
      bare.status === 403 && bare.json?.error === "tls_required", `status ${bare.status} ${bare.text.trim()}`);

    const cleartext = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin, "x-forwarded-proto": "http" }), body });
    check("X-Forwarded-Proto: http does not count as TLS", cleartext.status === 403, `status ${cleartext.status}`);

    const proxied = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin, "x-forwarded-proto": "https" }),
      body: JSON.stringify({ session_id: id, ttl: 60 }) });
    check("the sidecar assertion X-Forwarded-Proto: https is accepted", proxied.status === 201,
      `status ${proxied.status}`);

    const wsNoProto = await connectWS(`/connect?session_id=${id}&role=extension`, { origin: extOrigin });
    check("cleartext WS never opens when the TLS header is required",
      (await wsNoProto.closed()) === 1006, `close code ${(await wsNoProto.closed())}`);

    const ext = await connectWS(`/connect?session_id=${id}&role=extension`, {
      origin: extOrigin, "x-forwarded-proto": "https" });
    ext.send(JSON.stringify({ type: "auth", token: extToken }));
    const auth = await ext.next(control("auth_result"));
    check("the full handshake works through the proxied assertion",
      auth.json?.status === "ok", JSON.stringify(auth.json));
    const phone = await connectWS(`/connect?session_id=${id}&role=phone`, { "x-forwarded-proto": "https" });
    const phoneJoin = await phone.next(control("peer_joined"));
    check("the phone side also needs the assertion and gets it",
      phoneJoin.json?.role === "extension", JSON.stringify(phoneJoin.json));
    await phone.closed();
    await ext.closed();

    // §5.1.1 rule 6: X-Forwarded-For is the rate-limit key for a peer named in
    // TRUSTED_PROXIES (this group names the Docker bridge gateway), so two claimed clients get two
    // windows. The session id is well formed but unknown, which is the
    // only shape that reaches the limiter (§5.6 runs after id validation).
    const unknown = newID();
    let answered = 0, limited = 0;
    for (let i = 0; i < 6; i++) {
      const r = await api("GET", `/connect?session_id=${unknown}&role=phone`,
        { headers: { "x-forwarded-proto": "https", "x-forwarded-for": "203.0.113.1, 10.0.0.1" } });
      if (r.status === 429) limited++; else answered++;
    }
    check("the first X-Forwarded-For entry is the rate-limit key", answered === 5 && limited === 1,
      `${answered} answered, ${limited} limited`);
    let other = 0, otherLimited = 0;
    for (let i = 0; i < 2; i++) {
      const r = await api("GET", `/connect?session_id=${unknown}&role=phone`,
        { headers: { "x-forwarded-proto": "https", "x-forwarded-for": "203.0.113.2" } });
      if (r.status === 429) otherLimited++; else other++;
    }
    check("a different claimed client gets its own window", other === 2 && otherLimited === 0,
      `${other} answered, ${otherLimited} limited`);
  },

  // D37 in its own container: the same REQUIRE_TLS_HEADER=true, but no TRUSTED_PROXIES, so nothing
  // the peer asserts about itself counts. This is the posture a default deployment lands in, and the
  // checks here are the reason D37 exists: with the old code the first row was a 201.
  //
  // There is deliberately no rate-limit row in this group. With the transport rule refusing every
  // request, the limiter never sees one, so "X-Forwarded-For is not the key when no proxy is named"
  // cannot be measured here (the first attempt at this group measured exactly that: 6 answered, 0
  // limited, because all six were 403 tls_required). That property is measured where requests are
  // allowed and the header is ignored - the limits group below, and TestForwardedForNeedsANamedProxy.
  async "tls-unnamed"() {
    const id = newID();
    const body = JSON.stringify({ session_id: id, ttl: 60 });
    const asserted = await api("POST", "/session", {
      headers: jsonHeaders({ origin: extOrigin, "x-forwarded-proto": "https" }), body });
    check("X-Forwarded-Proto: https is refused when no proxy is named",
      asserted.status === 403 && asserted.json?.error === "tls_required",
      `status ${asserted.status} ${asserted.text?.trim()}`);

    const spoofed = await api("POST", "/session", {
      headers: jsonHeaders({
        origin: extOrigin, "x-forwarded-proto": "https", "x-forwarded-for": "203.0.113.7",
      }), body });
    check("a claimed X-Forwarded-For does not buy the session either",
      spoofed.status === 403 && spoofed.json?.error === "tls_required",
      `status ${spoofed.status} ${spoofed.text?.trim()}`);

    // The refusals have to come from the transport rule and not from a rule that happens to run
    // first, so a request that would also fail the Origin rule must still be answered by the transport
    // rule, and the same must hold on the websocket route.
    const noOrigin = await api("POST", "/session", {
      headers: { "content-type": "application/json", "x-forwarded-proto": "https" }, body });
    check("the transport refusal outranks the Origin refusal",
      noOrigin.status === 403 && noOrigin.json?.error === "tls_required",
      `status ${noOrigin.status} ${noOrigin.text?.trim()}`);

    const ws = await api("GET", `/connect?session_id=${id}&role=extension`,
      { headers: { "x-forwarded-proto": "https" } });
    check("WS /connect is refused the same way", ws.status === 403 && ws.json?.error === "tls_required",
      `status ${ws.status} ${ws.text?.trim()}`);
  },

  // §5.3.1 phase deadlines, in its own container with the tunable rows at their minimum
  // (5 s) and the liveness write at its minimum, so a relay_keepalive is guaranteed to
  // arrive inside a session that is bounded only by its lifetime.
  async timeouts() {
    // Row C: an authenticated extension whose phone never arrives. No timer is armed for
    // this row, so the only thing that may close it is the 8 s session lifetime, and the
    // answer must be session_expired/1013, not 1001.
    const sessC = await createSession(8);
    const extC = await connectWS(`/connect?session_id=${sessC.json.session_id}&role=extension`, { origin: extOrigin });
    extC.send(JSON.stringify({ type: "auth", token: extToken }));
    const authedAt = Date.now();
    await extC.next(control("auth_result"), 8000);
    const beat = await extC.next(control("relay_keepalive"), 7000);
    check("row C: the relay keeps writing to an extension that only waits", beat.json?.type === "relay_keepalive");
    const errC = await extC.next((f) => control("relay_error")(f) && f.json?.code === "session_expired", 9000);
    const codeC = await extC.closed();
    const waitedC = Date.now() - authedAt;
    check("row C: the waiting extension is told session_expired", errC.json?.code === "session_expired");
    check("row C: close 1013, not 1001", codeC === CLOSE_RETRY, `close ${codeC}`);
    check("row C: nothing shorter than the session lifetime closed it", waitedC >= 7000 && waitedC <= 11000, `${waitedC} ms`);

    // Row D: a bound phone that never sends a credential. The extension is alive and
    // sends a legal keepalive, which must not buy the phone any silence.
    const sessD = await createSession(60);
    const extD = await connectWS(`/connect?session_id=${sessD.json.session_id}&role=extension`, { origin: extOrigin });
    extD.send(JSON.stringify({ type: "auth", token: extToken }));
    await extD.next(control("auth_result"), 8000);
    const phoneD = await connectWS(`/connect?session_id=${sessD.json.session_id}&role=phone`);
    await extD.next(control("peer_joined"), 8000);
    const boundAt = Date.now();
    extD.send(JSON.stringify({ type: "keepalive" }));
    const errD = await phoneD.next((f) => control("relay_error")(f) && f.json?.code === "phone_send_timeout", 9000);
    const codePhone = await phoneD.closed();
    const codeExtD = await extD.closed();
    const waitedD = Date.now() - boundAt;
    check("row D: the silent phone is told phone_send_timeout", errD.json?.code === "phone_send_timeout");
    check("row D: both peers close with 1013", codePhone === CLOSE_RETRY && codeExtD === CLOSE_RETRY,
      `phone ${codePhone}, extension ${codeExtD}`);
    check("row D: the deadline ran at its own anchor, not later", waitedD >= 4500 && waitedD <= 8000, `${waitedD} ms`);

    // Row F: the credential reaches the extension and the extension never answers.
    const sessF = await createSession(60);
    const extF = await connectWS(`/connect?session_id=${sessF.json.session_id}&role=extension`, { origin: extOrigin });
    extF.send(JSON.stringify({ type: "auth", token: extToken }));
    await extF.next(control("auth_result"), 8000);
    const phoneF = await connectWS(`/connect?session_id=${sessF.json.session_id}&role=phone`);
    await extF.next(control("peer_joined"), 8000);
    phoneF.send(new Uint8Array(Array.from({ length: 59 }, (_, i) => (i % 251) + 1)));
    const fwdF = await extF.next((f) => f.kind === "binary", 8000);
    const forwardedAt = Date.now();
    const errF = await extF.next((f) => control("relay_error")(f) && f.json?.code === "extension_ack_timeout", 9000);
    const codeExtF = await extF.closed();
    const codePhoneF = await phoneF.closed();
    const waitedF = Date.now() - forwardedAt;
    check("row F: the credential was forwarded before the ack deadline ran", fwdF.kind === "binary");
    check("row F: the silent extension is told extension_ack_timeout", errF.json?.code === "extension_ack_timeout");
    check("row F: both peers close with 1013", codeExtF === CLOSE_RETRY && codePhoneF === CLOSE_RETRY,
      `extension ${codeExtF}, phone ${codePhoneF}`);
    check("row F: the ack deadline ran at its own anchor", waitedF >= 4500 && waitedF <= 8000, `${waitedF} ms`);
  },

  // §5.6 rate limits, run last and in its own container: both windows exhaust.
  async limits() {
    let created = 0, limited = 0;
    for (let i = 0; i < 12; i++) {
      const r = await createSession(1);
      if (r.status === 201) created++;
      else if (r.status === 429) limited++;
    }
    check("POST /session allows at most 10 per minute per IP", created <= 10 && limited > 0,
      `${created} created, ${limited} limited`);

    let accepted = 0, refused = 0;
    const id = newID();
    for (let i = 0; i < 8; i++) {
      const r = await api("GET", `/connect?session_id=${id}&role=phone`);
      if (r.status === 429) refused++;
      else accepted++;
    }
    check("WS /connect is rate limited at 5 per minute per IP", refused > 0 && accepted <= 5,
      `${accepted} answered, ${refused} limited`);

    // §5.1.1 rule 6: with no proxy named the relay ignores X-Forwarded-For whatever the TLS switch
    // says, so a spoofed header cannot buy a fresh window on the same socket.
    let spoofLimited = 0;
    for (let i = 0; i < 2; i++) {
      const r = await api("GET", `/connect?session_id=${id}&role=phone`,
        { headers: { "x-forwarded-for": "203.0.113.99" } });
      if (r.status === 429) spoofLimited++;
    }
    check("a spoofed X-Forwarded-For does not reset the window", spoofLimited === 2,
      `${spoofLimited} of 2 limited`);
  },
};

if (!groups[group]) {
  console.log(`SMOKE ERROR unknown group ${group}`);
  process.exit(2);
}
groups[group]().then(() => {
  console.log(failures === 0 ? `SMOKE PASS ${group}` : `SMOKE FAIL ${group} (${failures} checks failed)`);
  process.exit(failures === 0 ? 0 : 1);
}).catch((err) => {
  console.log(`SMOKE ERROR ${group}: ${err?.message ?? err}`);
  process.exit(1);
});
