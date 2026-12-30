# Pairing window budget memo — the arithmetic §5.3.1 does not print, and what B8 leaves open

Status: **proposal only.** No code, no spec text, no constant and no blocker status was
changed to write it. Every number below is either a value the repository already carries,
cited in the block at the end, or a measurement from
`docs/receipts/task9-58-pairing-window-probe.log`, produced by
`docs/receipts/probes/run-pairing-window-probe.sh` against a real relay container.

This memo complements `docs/proposals/pairing-design.md` and does not re-open its findings
F1-F3. That memo answers *what the four clocks mean* and *what removing the read-idle
deadline cost*. This one answers the question Phase E was set up to answer: **add the
budgets up, see what the sum actually bounds, and say which of B8's questions survive D31.**
Where it disagrees with the earlier memo it says so and shows the arithmetic.

Reserved for a human, unchanged: B8/D27, B5, B7, B4, B9 chase-depth, B10, D26, D43, the
pairing construction itself, license, project name, publishing.

---

## 1. The numbers, and the object each one bounds

| Value | Written in | What it actually bounds |
|---|---|---|
| 60 s | §5.2 `ttl` default; `defaultSessionTTL` | how long a session lives, on the relay clock |
| 120 s | §5.2 cap; `maxSessionTTLSeconds` | the longest a session may live |
| 30 s | §4.8 step 8; `clock_tolerance_seconds` | how far a **phone** stretches its own clock to believe an `expiry` |
| 150 s | §4.8 step 8 (`now + 120 + 30`); `accept_rule` | how far in the **future** an `expiry` may sit and still be believed |
| 3 s | §5.3.1 row A; `authTimeoutExtension` | the extension's first frame after its upgrade: a **read deadline on that connection** (`serveExtension`), armed for every extension connection |
| 10 s | §5.3.1 row B; `attachTimeoutPhone` | a phone that connected to a session whose extension has **not** authenticated yet: armed in `servePhone`, only reached in the phone-first ordering |
| 10 s | §5.3.1 rows D and F; `sendTimeoutPhone`, `ackTimeoutExtension` | one protocol stage each: credential delivery, then the ack. These are the only rows `armPhaseLocked` arms |
| no timer | §5.3.1 rows C and E; `phaseTimeout` returns 0 for them | a peer waiting for the other peer. Row C: "no deadline (§5.2 …)". Row E: "no deadline (bounded by row F)" |
| 20 s | §5.3.1 row H; `relayKeepalive` | how often the relay writes; explicitly not a deadline, and measured below |
| 1 s | `reapInterval` | how coarsely the relay notices that a session expired |
| 2 s | `deadlineSlack = 2 * reapInterval` | the margin by which the reap loop is guaranteed to beat `socketReadDeadline` |
| 45 s | `2 * cfg.relayKeepalive + 5 * time.Second` in `relay/main.go` | an idle **HTTP** keep-alive connection that never upgraded; not a pairing deadline. See E4 |
| 45 s | nothing | the deleted read-idle default. See E4 |

---

## 2. Finding E1 — "150 s pairing window" is a collision of three different 150 s

B8's headline pairs a 45 s deadline with a 150 s pairing window. Three unrelated numbers
answer to 150:

1. **§4.8's QR freshness cap.** `expiry > now + max_ttl + tolerance = now + 150` is
   rejected *by the phone*. No phone exists in this repository (B4), so nothing here
   enforces it; what exists is the arithmetic, and `check-doc-vectors.mjs` recomputes all
   6 boundary rows of the §4.8 table from `max_ttl_seconds` and `clock_tolerance_seconds`
   in `docs/vectors/vectors.json` and fails if a row disagrees. 2. **The historical
   session-lifetime reading.** Run 1 read §5.2's 120 s TTL plus §4.8's 30 s tolerance as
   "a session can therefore last up to 150 s". It cannot: the relay enforces TTL on its
   own clock (§5.2), and the tolerance belongs to a different machine judging a different
   field. `pairing-design.md` F1 established this. 3. **B8's window**, which inherited
   (2). The relay has never enforced a 150 s pairing window: the longest pairing it will
   host is `ttl`, 60 s by default and 120 s at the cap.

For the decision: **the pairing window is not a knob, and it was never 150 s.** The knob is
`ttl`; the rows A/B/D/F decide *which reason* a pairing ends inside it.

---

## 3. Finding E2 — measured: the recommended QR outlives the session it belongs to

§4.8 tells an implementation "you SHOULD set `expiry = iat + ttl`". Take that as written,
because it is the configuration a careful client will actually ship. Create the session at
`t0` with `ttl = T`:

- the relay ends the session at `t0 + T`, noticed within one `reapInterval`;
- the phone's step-8 rule accepts that QR for every `now ≤ expiry + 30 = t0 + T + 30`.

So for `now ∈ (t0 + T, t0 + T + 30]` the phone accepts the QR, canonicalises and displays
the origin, asks for biometrics and HPKE-seals a credential — and the relay refuses the
phone's upgrade with 403 `session_unavailable`, one answer for "unknown" and "expired" so
the difference is not disclosed (§9).

`docs/receipts/task9-58-pairing-window-probe.log` measures this at `T = 60`, against a
relay image built from `9e91549` (digest `sha256:35a4a77c…` in the receipt header, 0 dirty
files under `relay/` at that run):

| measured | value |
|---|---|
| `session_created` → `session_expired` in the relay log | 60.71 s |
| extension saw `relay_error{session_expired}`, then close **1013** `session_expired` | 60.73 s, 60.79 s |
| phone joined at | 65.00 s |
| `now - expiry` at that moment, with `expiry = iat + 60` | **+5 s**, so §4.8 step 8 **accepts** |
| the phone's WebSocket upgrade | refused: close **1006**, meaning no close frame was exchanged, so the refusal happened before the upgrade |
| the same `/connect` request, handshake not completed | **403** `{"error":"session_unavailable"}` |
| that request again for a session id that was never created | **403** `{"error":"session_unavailable"}`, byte for byte identical — §9's "one answer for unknown and expired", measured |
| `GET /health` at the same instant | `active_sessions: 0` |
| control case, phone joined at 20.00 s | upgrade **accepted**, `peer_joined{role:"phone"}` delivered, `/health` reports `active_sessions: 1` |

Node's `WebSocket` does not expose the HTTP status of a refused handshake, which is why the
probe reads the refusal a second time with a request that never finishes the upgrade
(`rawConnect` in the probe's source). The two readings agree.

The control case matters twice: the same code path reported
`PAIRING_WINDOW_PHANTOM_NOT_CONFIRMED` when the session was alive, so the refusal above is
about a dead session and not about the probe; and `/health` answered 200 with a live session
in that case, so a probe whose only vocabulary were 403 would have been caught (D39).

`pairing-design.md` F1 reached the wasted-biometric failure through a *mismatched*
configuration (`expiry = t0 + 120`, `ttl = 30`). The measurement says something sharper:
**the mismatch is not a mistake a client makes; it is what the recommended configuration
produces.** F1's closing line — a shorter `expiry` is the safe direction — is right, and the
honest `expiry = iat + ttl` is not shorter than the session: it is exactly co-extinct with
it, which is the worst of the three cases, because the tolerance then extends the QR past
the session by the whole 30 s.

Size of the phantom tail, as a share of the QR's scannable life (`T + 30` s):

| `ttl` | QR accepted until | session already dead for | tail share |
|---|---|---|---|
| 30 s | `t0 + 60` | 30 s | 1/2 |
| 60 s (default) | `t0 + 90` | 30 s | 1/3 |
| 120 s (cap) | `t0 + 150` | 30 s | 1/5 |

The last row is the coincidence worth naming: a 120 s session can be described **exactly
honestly** by `expiry = t0 + 120`, which sits precisely at the `+150` freshness cap — and
being honest is what produces the phantom. The freshness cap and the phantom are the same 30
s read from opposite sides.

**Proposal, not a decision.** Two ways to close it; both are client-side, because the relay
never sees the QR (§5.3: it does not inspect E2E frame contents):

- **E2-a.** Change §4.8's guidance to `expiry = iat + ttl − 30`, so the QR dies *before* the
session and every accepted scan leaves at least the tolerance worth of live session. Cost:
the QR visibly dies earlier than the pairing it belongs to.

- **E2-b.** Keep `expiry = iat + ttl` and add a phone-side rule: do not prompt until `expiry
− now ≥ 30`. Cost: the phone is reasoning about a relay-side lifetime it is only told
approximately, and a phone already 20 s off still prompts.

E2-a cannot fail open: it needs no clock agreement, only a subtraction. It is also a spec
edit, so it travels with D43 (leaving `3.3.0-draft`) rather than alone.

---

## 4. Finding E3 — the phase rows are sub-caps of the lifetime, not a budget that adds up

`armPhaseLocked` refuses to arm a row whose deadline reaches past the remaining session
lifetime: when `deadline >= remaining` it returns, leaving row G (`expiresAt`) as the only
deadline that can fire for that phase. §5.3.1 rule 3 says the same in prose ("the lifetime
wins the tie"). Two consequences to price B8's options with:

1. **A stage deadline cannot lengthen a pairing.** `armPhaseLocked` is called for two
   rows, D and F, and it returns without arming whenever the deadline would reach the
   remaining lifetime. Summing the table anyway: A(3) + B(10) + D(10) + F(10) = 33 s. In
   the ordering §5.3's lifecycle steps 2-3 describe - the extension connects,
   authenticates, then the phone joins - row B is never armed, so the most a normal
   pairing can spend on stage deadlines is 23 s. Either way, nothing inside
   `minPhaseTimeoutSeconds`..`maxPhaseTimeoutSeconds` pushes a pairing past `ttl`,
   because each arm is capped at the lifetime remaining when the phase event happens.

2. **The wall-clock time a user gets is dominated by the rows with no timer.** Rows C and
   E are where "the user is still reading the QR" lives, bounded by the session lifetime
   minus what earlier stages already consumed. Raising D or F to 120 s would not give a
   user more time to scan; it would give a *stalled stage* more time inside a session
   that row G ends first.

The control case shows the direction of the cap concretely: the phone joined at 20.00 s, the
relay logged `phase_deadline phase=phone_send timeout=10s` 29.97 s after its own
`session_created`, the extension saw `relay_error{phone_send_timeout}` at 30.01 s and closed
**1013** at 30.06 s — **30 s into a 60 s session**. The stage ended the session; the
lifetime never got the chance. (The phone side of that close is not observable here: the
probe is not a client, it has no credential to send, and its own 8 s wait on the phone
socket expires at 28.01 s.)

Two asymmetries worth pricing before a human touches the rows:

- **Rows A and B are not session timers.** Row A is a WebSocket read deadline set once on
the extension connection (`serveExtension`), armed for every extension connection whether or
not a phone has arrived. Row B is a `time.AfterFunc` created inside `servePhone` and guarded
against `expiresAt` by hand, because it bypasses `armPhaseLocked`, which is where rule 3's
cap lives. A change to `armPhaseLocked` therefore does not touch two of the four rows.

- **Row B usually does not run.** It is armed only when the phone connects first, which
§5.3's own lifecycle steps 2-3 do not describe. A decision that budgets 10 s of "phone waits
for the extension" into every pairing is budgeting a row a normal pairing never arms.

So there is no "pairing window" total to tune: there is `ttl`, and inside it four stage
caps. This agrees with `pairing-design.md` F3 from the other side — F3 showed removing the
idle deadline did not raise any resource ceiling; this shows it did not lower the pairing
budget either, because the budget was `ttl` all along.

And row H is a write, not a deadline, measured as such: `relay_keepalive` frames arrived at
19.73 s, 39.73 s and 59.73 s of the phantom case — a 20 s cadence — and the session was
still reaped at 60.71 s.

---

## 5. Finding E4 — the 45 s side of B8's headline names a deadline that no longer exists

`IDLE_TIMEOUT_SECONDS` now appears in the live tree in one role only: `loadConfig` refuses
to start the relay when it is set at all, with an error naming the phase-deadline settings
as its replacements. The 45 s default survives in history (`docs/PROGRESS.md` around the
run-1 measurement, and the startup-rejection case of `docs/smoke/run-smoke.sh`, which
asserts exactly that refusal).

A reader who searches the relay for 45 s today finds a *different* 45 s: `relay/main.go`
sets `IdleTimeout: 2*cfg.relayKeepalive + 5*time.Second` = 45 s on the **HTTP** server,
which its own comment says is not part of §5.3 — it bounds an idle keep-alive connection
that never upgraded, and an upgraded connection is hijacked and gets its deadlines from the
phase rows plus `socketReadDeadline`. The numeric coincidence is worth stating because B8's
title is the kind of text a later reader verifies against the code, and the code now answers
with an unrelated 45.

B8's status line already says "implemented as §5.3.1, awaiting review", so the blocker is
not wrong — its **title** invites re-litigating a closed question. **Proposal:** when a
human next touches B8, retitle it to what is actually open: which `ttl`, and which values
for rows D and F, given that rows C and E are lifetime-bounded.

---

## 6. What is genuinely left for B8/D27

Four questions. None is decided here.

1. **What `ttl` should a pairing get by default?** Today 60 s. That is a budget for:
   extension starts the pairing, user scans, phone canonicalises and displays the origin,
   biometric, join, credential, ack. E2 says the last 30 s of the matching QR's visible
   life cannot succeed, so the *usable* window is `ttl` and the *trustworthy* one is `ttl
   - 30`. A human choosing between 60 s and 90 s should do it knowing the phantom, not
   afterwards.

2. **Are rows D and F human budgets or machine budgets?** F2 left this open and this run
   does not close it: **no phone or extension client exists in this repository** -
   `android/crypto-core` is credential, QR and ack crypto plus the vector harness, with
   no transport and no prompt. Until one exists, 10 s for D and F is a guess about a
   human, and B4 says there is no device to measure. Recommendation: leave both at 10 s
   and record that the number is unmeasured rather than re-tuned in the dark. The
   measurement above shows what 10 s costs a machine: in the control case row D fired
   10.0 s after a join that was itself already machine-fast.

3. **Should §4.8's `SHOULD` become a `MUST`, and with which margin?** That is E2-a versus
   E2-b, and it is a spec edit, so it belongs with D43 rather than alone.

4. **Should the relay send WS pings?** It answers them (`SetPingHandler`) and does not
   send them, so a half-open peer is noticed by a failed `relay_keepalive` write or by
   expiry. F3 already bounded that at <= 120 s with §5.6's per-identity caps, and a probe
   would change session hygiene, not the pairing window. Recommendation: not as part of
   B8.

There is a fifth item that is not B8's but fell out of the arithmetic and belongs to whoever
owns the spec: §5.3.1 row G says the session lifetime is **`expiry - iat`**. The relay
cannot compute that. It never parses the QR (§5.3), and the only lifetime it receives is
`ttl` in `POST /session` (`decodeCreateSessionRequest`, `ttlAllowed`, `newSession`). Row G
is therefore correct only under §4.8's *recommendation* `expiry = iat + ttl`: a MUST-level
row of the timeout table currently rests on a SHOULD-level client behaviour, and if a client
ever sets them differently the table's own cell is unobservable. **Proposal:** make row G
read `ttl` (what the relay enforces) and say separately that the QR's `expiry` is the
client-side view of the same budget - which is exactly the relationship E2-a would make
normative. Either way this is a spec edit and so a human decision (D43).

## 7. What this memo did not do, and what the probe got wrong first

- It changes nothing: no constant, no spec line, no blocker status, no test, no gate.

- **The probe was wrong twice before it was right, and both failures are kept.** The first
  run got 400 `invalid_request` from `POST /session` because its `api()` helper never sent
  a body: the relay's strict decode (`decodeCreateSessionRequest`) rejects an empty
  request, which is documented behaviour doing its job. The second run had the extension
  socket refused (`connect_rejected_origin`) because the probe did not present the pinned
  `Origin` header that §5.1 requires of the extension role, so the extension-side close
  was never observed. The driver also failed once on its own: it computed the repository
  root two directories up instead of three, and its own guard stopped it rather than
  guessing which token file to read. All three are recorded in the committed scripts and
  here; only the fourth run produced the receipt this memo cites.

- **Node's `WebSocket` does not report the HTTP status of a refused handshake**, so the
  refusal is read twice: once as close 1006, once by `rawConnect`, which sends the upgrade
  headers and stops there. The two readings agree.

- It reasons about the *phone's* acceptance of `expiry` from §4.8 and
  `docs/vectors/vectors.json`, because the relay never parses the QR. A client that
  re-reads the QR after the prompt, or validates at send time rather than at scan time,
  moves E2's tail. The arithmetic here is the spec's, not an observed client's.

- The probe measures a **modelled** QR (`expiry = iat + ttl`); no QR is generated or
  scanned anywhere in this run (B4). The relay side is real: a container, a real session,
  a real reap.

- The driver builds the image it then measures, from `relay/` in the working tree, and
  writes the commit, the image digest and the number of dirty files under `relay/` (0)
  into the receipt header. The receipt therefore says which relay it talked to without
  depending on a tag another harness left behind.

- `armPhaseLocked`'s cap is read from the code as it stands at this commit. If a later
  change re-arms a phase or re-reads the clock, consequence 1 of E3 weakens - which is why
  the citation block names `armPhaseLocked` and `expiresAt`: `check-proposal-citations.py`
  fails this memo if either disappears from `relay/session.go`. The gate earned its keep
  while this memo was written: it rejected five citation rows that named symbols which do
  not exist (`cancelPhaseLocked`, `phaseWaitingForPhone`, `phaseCredentialWaiting`,
  `defaultSessionTTLSeconds`, and `clock_tolerance` where the document says
  `clock_tolerance_seconds`).

- Timing figures are configuration defaults plus one measurement of each, on a loopback
  container network on one machine. There is no device, browser or tailnet in this run
  (B4), and the run-to-run spread of these figures is not measured. Two earlier
  invocations of the driver are not the source of any number here: one ended when its own
  120 s command timeout expired mid-case, and a second was started by mistake while the
  first was still running, truncated the same receipt path, and was terminated (exit 143)
  with its container and stray probe process removed. The receipt in this commit is from a
  single clean run of the corrected driver: its header carries its own commit, image
  digest and dirty-`relay/` count, and its last three lines record the teardown
  (containers 0, image 0).

<!-- citations:begin
relay/session.go	newSession
relay/session.go	expiresAt
relay/session.go	armPhaseLocked
relay/config.go	defaultSessionTTL
relay/config.go	maxSessionTTLSeconds
relay/config.go	ttlAllowed
relay/config.go	loadConfig
relay/config.go	authTimeoutExtension
relay/config.go	attachTimeoutPhone
relay/config.go	sendTimeoutPhone
relay/config.go	ackTimeoutExtension
relay/config.go	minPhaseTimeoutSeconds
relay/config.go	maxPhaseTimeoutSeconds
relay/config.go	relayKeepalive
relay/config.go	IDLE_TIMEOUT_SECONDS
relay/server.go	phaseTimeout
relay/server.go	socketReadDeadline
relay/server.go	reapInterval
relay/server.go	deadlineSlack
relay/server.go	serveExtension
relay/server.go	servePhone
relay/server.go	session_unavailable
relay/server.go	connect_rejected_origin
relay/server.go	SetPingHandler
relay/frames.go	decodeCreateSessionRequest
relay/main.go	IdleTimeout
relay/main.go	relayKeepalive
docs/PROTOCOL.md	max_ttl
docs/PROTOCOL.md	clock_tolerance_seconds
docs/PROTOCOL.md	relay_keepalive
docs/PROTOCOL.md	session_expired
docs/PROTOCOL.md	peer_joined
docs/PROTOCOL.md	phone_send_timeout
docs/PROTOCOL.md	no deadline
docs/vectors/vectors.json	max_ttl_seconds
docs/vectors/vectors.json	clock_tolerance_seconds
docs/vectors/vectors.json	accept_rule
docs/vectors/check-doc-vectors.mjs	max_ttl_seconds
docs/receipts/task9-58-pairing-window-probe.log	session_expired
docs/receipts/task9-58-pairing-window-probe.log	phone_send_timeout
docs/receipts/task9-58-pairing-window-probe.log	session_unavailable
docs/receipts/task9-58-pairing-window-probe.log	phase_deadline
docs/receipts/probes/pairing-window-probe.mjs	rawConnect
docs/receipts/probes/pairing-window-probe.mjs	PAIRING_WINDOW_PHANTOM_NOT_CONFIRMED
docs/proposals/pairing-design.md	F1
docs/proposals/pairing-design.md	F2
docs/proposals/pairing-design.md	F3
docs/DECISIONS.md	D27
docs/DECISIONS.md	D31
docs/DECISIONS.md	D39
docs/DECISIONS.md	D43
docs/BLOCKERS.md	B8
citations:end -->
