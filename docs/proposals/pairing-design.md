# Pairing design memo — the four clocks of a pairing, and what B8 still has to decide

**Status: proposal. Nothing here is implemented.** No code in `relay/`, no change to
`docs/PROTOCOL.md`, no change to `docs/DECISIONS.md`, no test moved. This file exists to give the
reviewer of **B8** (and of Phase 0 in **B5**) one page that says what a pairing actually costs in
seconds, which numbers are proposals, which are measurements, and which numbers no measurement has
touched yet. Every claim about the relay below is cited to a file and line in Appendix A so it can be
checked against the tree rather than trusted.

Decisions this memo feeds: **B8** (are the §5.3.1 numbers right), **B5** (Phase 0 sign-off), **B4**
(no device has ever run this protocol), **D27/D31** (the read-idle question, already resolved),
**D43** (amend versus bump).

---

## 1. What is already settled, so this memo does not re-open it

| Settled property | Where |
|---|---|
| A peer that is only waiting for the other peer is **not** dropped by any silence deadline. The read-idle deadline is gone; `IDLE_TIMEOUT_SECONDS` now makes the relay refuse to start. | `docs/PROTOCOL.md` §5.3.1 rule 1; `relay/config.go:159-167`; `relay/timeout_test.go:330-335` |
| A live peer cannot buy silence for a silent peer: deadlines are armed and cancelled only by protocol events. | §5.3.1 rule 2; `relay/timeout_test.go:27`, `relay/timeout_test.go:242` |
| No phase deadline can outlive its session: every armed deadline is capped at the remaining lifetime, and if the deadline would run at least that long, no timer is armed and the reap loop reports `session_expired`. | §5.3.1 rule 3; `relay/session.go:322-336` |
| Every deadline that fires tells **both** peers the row's `relay_error` code and closes both with `1013`, so the client learns "regenerate the QR" rather than "the other peer vanished". | §5.3.1 rule 4; `relay/timeout_test.go:116`, `relay/timeout_test.go:169` |
| Only rows **D** and **F** are tunable, within **5..120 s**; a value outside that band stops the relay. Rows A, B, G are spec constants. | §5.3.1 rule 6; `relay/config.go:45-46`, `relay/config.go:143-157` |
| No session lives longer than it used to: the 120 s TTL cap and the §5.6 rate limits were untouched by the change that removed the idle deadline. | `docs/BLOCKERS.md` B8; `relay/config.go:17` |

The only part of B8 that is open is **the numbers themselves**, and B8 says so: "10 s is a proposal
with tests, not a measurement." This memo's job is to make that sentence precise enough to act on.

---

## 2. How a pairing actually runs, event by event

The sequence is §4.4's diagram. The second column is what the relay does at that moment; the third
column is the deadline that the event arms or cancels.

| # | Event | Relay code | Deadline effect |
|---|---|---|---|
| 1 | Extension calls `POST /session` with `ttl` (1..120 s) | `relay/server.go:186-204`, `relay/session.go:160-169` | Session lifetime starts: `expiresAt = now + ttl` (row G) |
| 2 | Extension WebSocket opens | `relay/server.go` `connect` | Row **A** armed, 3 s |
| 3 | Auth frame verified (constant time), extension bound | `relay/session.go:208-229` (`completeExtAuth`) | Row A cancelled; row **D** armed if a phone is already waiting (`session.go:229`) |
| 4 | QR displayed in the extension UI | client side | nothing armed; row **C** has no deadline by design |
| 5 | **User scans the QR; phone validates origin and expiry; user approves with biometrics** | client side (`docs/PROTOCOL.md` §4.8 steps 1-10) | nothing armed. This is the human step, and no relay timer runs during it |
| 6 | Phone WebSocket opens and is bound | `relay/server.go:371-372` (`servePhone` → `attachPhone`) | Row **D** armed at binding when the extension is already authenticated (`session.go:250`); row **B** armed when it is not (`server.go:378-408`, 10 s) |
| 7 | `peer_joined` to both peers | §5.4.1 | none |
| 8 | Phone sends `enc || ciphertext` | forwarded to the extension | Row D cancelled; row **F** armed at the moment of forwarding (`relay/session.go:424`) |
| 9 | Extension sends the exporter-keyed ack | forwarded to the phone | Row F cancelled; E2E cap (2) closes the session |

Two things fall out of that table and they matter more than the number 10:

- **The human step (#5) is not inside any phase deadline.** It sits in row C, which the relay
  deliberately gives no timer (`relay/session.go:146-149`: "the pairing window must survive a user who
  takes a minute to read the origin and approve with biometrics"). What bounds the human is the session
  lifetime from step 1 — at most 120 s, whatever `ttl` the extension asked for.
- **Rows D and F start after the human has already acted** — *in the client shape the spec draws*.
  §4.4 key rule 2 says "the phone connects after the user scans the QR and approves with biometrics".
  If a client follows that shape, row D times a machine (decrypt the vault, sign, HPKE-seal) and row F
  times a machine plus whatever the extension's own confirm prompt costs. If a client connects first
  and prompts afterwards, the same 10 s becomes a human budget. §3 finding F2 is about that gap.

---

## 3. The four clocks, and what each one actually bounds

| Clock | Owner | Window | Source |
|---|---|---|---|
| **C1 QR expiry** | the **phone**, validating what the QR claims | accepts `expiry` iff `now − 30 ≤ expiry ≤ now + 150` | §4.8 step 8 and the §4.8 boundary vectors |
| **C2 session lifetime** | the **relay**, from its own clock | `ttl`, 1..120 s (`maxSessionTTLSeconds = 120`) | §5.2; `relay/config.go:17,67-69`; `relay/server.go:186` |
| **C3 phase deadlines** | the relay, armed by protocol events | A 3 s · B 10 s · D 10 s · F 10 s; **D and F tunable 5..120 s**; C and E none | §5.3.1; `relay/config.go:28-46` (defaults and the 5..120 bounds), `relay/config.go:143-157` (the env validation) |
| **C4 socket read deadline** | the relay, transport hygiene | `until(expiresAt) + 2 × reapInterval` — i.e. it is always later than the session's own end, so it can never be the reason a pairing fails | `relay/server.go:75-82` |

C4 deserves one sentence because it is the residue of the removed idle deadline and a reader can
mistake it for one: it is derived from the session's expiry, not from peer activity, and its slack is
`2 × reapInterval` = 2 s.

### 3.1 The arithmetic a user actually gets

Let the extension create the session at `t0` with `ttl = T` (T ≤ 120). The QR it prints carries an
`expiry` field. The phone accepts that QR while `scan_time − 30 ≤ expiry ≤ scan_time + 150`. The relay
accepts the phone's WebSocket only while `t0 < scan_time < t0 + T`; after that the upgrade is refused
with HTTP 403 before the socket exists (§5.3, §5.2).

So the **phone's promise to the user outlasts the relay's ability to keep the promise by up to 30
seconds of clock tolerance, plus whatever the extension put in `expiry` beyond `T`** — see F1. Inside
the window the relay does keep, the interaction budget after approval is:

| Step | Budget today | What it is really timing |
|---|---|---|
| phone connect → credential sent (row D) | 10 s, capped by remaining lifetime | HPKE seal + one WebSocket write. Machine time, if §4.4 rule 2 is followed |
| credential forwarded → ack (row F) | 10 s, capped by remaining lifetime | extension open, decrypt, autofill, **optionally a confirm prompt the user reads**, ack. Potentially human time |
| entire pairing (row G) | `T`, ≤ 120 s | all of it, including the human reading the origin |

### 3.2 Finding F1 — `expiry` in the QR and `ttl` in `POST /session` are not connected by the spec

§4.8 gives the QR an `expiry` (4-byte Unix timestamp) and the phone validates it against a ±30 s
tolerance around a 120 s TTL. §5.2 gives `POST /session` a `ttl` of 1..120 s and says the relay
"enforces TTL from relay's own clock (not the client-provided value)". **Nothing in the spec says the
extension must set `expiry = issue_time + ttl`.** Both fields are the extension's choice, and they can
disagree by design.

Consequences, in the order a user meets them:

1. `expiry = t0 + 120`, `ttl = 30`: the QR the user is holding says "valid until 12:00:02" and the
   relay's session died at 12:00:30 minus 90 s. The phone's step-8 check passes, the user reads the
   origin, approves with biometrics, and *then* gets a refused upgrade or 1013 `session_expired`. The
   protocol spent a biometric approval on a session that did not exist.
2. `expiry = t0 + 150` is inside the phone's acceptance window (§4.8 vector: "exactly
   `now + max_ttl + tolerance`"), but `ttl` cannot exceed 120, so a 150 s QR is a QR that always lies.
3. The reverse mismatch is harmless: `expiry` shorter than `ttl` makes the phone refuse first, which is
   the safe direction and is the direction a client can be written to always land in.

This is a spec gap, not a code bug: the relay never sees the QR payload, so it cannot be the one to
reconcile the two fields. Only the extension's choice and §4.8's wording can.

### 3.3 Finding F2 — B8's reason for the 10 s defaults is half right, and the difference is a client shape

B8 says rows D and F are the tunable ones "because they bound how long a human may take to read a
confirmation dialog". From the code and §4.4 rule 2:

- **Row D** is armed at phone binding (`relay/session.go:235-250`, and `relay/session.go:229` when the
  phone connected while the extension was still authenticating), and the phone connects *after*
  biometric approval (§4.4 rule 2, §4.8 step 10). So in the drawn shape row D bounds **machine** work.
  10 s for HPKE seal + one write on a tailnet is enormous.
- **Row F** is armed when the credential is forwarded to the extension (`relay/session.go:424`). §7.4 /
  §5.4.4 do not say whether the extension may show its own confirmation before autofilling. If it does,
  row F is human time and 10 s is tight.
- The spec **neither requires nor forbids** a phone client that connects first and prompts afterwards.
  Such a client burns row B's 10 s while it waits for the extension (`relay/server.go:371-408`), and then
  burns row D's 10 s while its user reads its own prompt. The same numbers mean two different things
  depending on a client decision the spec does not make.

So before choosing a bigger number, there is a cheaper fix: make the ordering normative, or accept that
D and F are human budgets and set them as human budgets. The number alone does not decide which.

### 3.4 Finding F3 — removing the idle deadline traded a 45 s bound for a TTL-sized one, and that trade is cheap

With no read-idle deadline, a **half-open** peer (app crashed, socket never closed, no FIN observed) is
noticed when a `relay_keepalive` write fails or when the session expires. The relay answers WS pings
(`relay/server.go:296-298`) but does not send them, so it has no proactive liveness probe of its own.
The bound on how long such a peer holds state is therefore the session TTL, ≤ 120 s.

Bound the worst case: §5.6 gives 10 `POST /session` per minute per client identity and 5 `WS /connect`
per minute (`relay/config.go:55-56`, and the window itself is hard-bounded at 64 entries per identity
by `rateWindowEntries`, `relay/config.go:57`); TTL ≤ 120 s. So one client identity can hold at most
~20 live sessions, and **no setting of rows D or F changes that ceiling** — D and F change which reason
a session ends with, not how many sessions exist or how long any session may live. The
resource-exhaustion objection that made D27's option 3 uncomfortable is already answered by §5.6 plus
the 120 s cap, which is what D31 relied on.

---

## 4. Options for B8, with their costs

| ID | Option | Protocol cost | State cost | What it fixes |
|---|---|---|---|---|
| **P1** | Keep A/B/D/F as written (3/10/10/10 s) **and** make §4.4 rule 2 normative: a phone client MUST NOT open its WebSocket before the user has approved. | One MUST about ordering, on a client that does not exist yet (B4). Cheaper than D27's rejected option 2, which was a MUST about *traffic*. | none | F2: makes 10 s mean one thing. D becomes provably machine time |
| **P2** | P1, and raise **row F only** to 30 s so the extension is allowed to ask the user before autofilling. | A changed default in one table row. | none beyond §3.4: a session may live to its TTL instead of dying at 10 s into row F | F2's human side, without loosening a row that times a machine |
| **P3** | Raise both D and F to 30 s. | none | same bound as P2, applied to a phase that is machine-bound | nothing P2 does not already fix; it hides the distinction F2 found |
| **P4** | Close F1 in the spec: require the extension to set `expiry = issue_time + ttl`, and drop the phone's upper bound from `now + 150` to `now + 120 + 30` **with the additional rule that the phone's usable window is `min(expiry, the expiry the relay reports)`** — i.e. the phone learns the real lifetime from the relay's 403/1013 rather than from the QR's claim. | Amends §4.8 step 8 and its boundary vectors, which are committed artifacts in `docs/vectors/vectors.json`; regeneration and the doc gates must move in the same commit (the machinery D43 describes). | none | F1, the only finding here that wastes a user's biometric approval |
| **P5** | Add a relay-side WS ping every `RELAY_KEEPALIVE_SECONDS` and treat a missing pong as a closed peer. | Amends §5.3 (liveness) and adds a transport behaviour that is currently only answered, never asked. | detection bound shrinks from ≤ 120 s to ≤ 40 s | F3's residue, if the reviewer wants an explicit bound instead of an emergent one |

**Recommendation (this memo's proposal, not a decision):** **P1 + P2** for B8, and **P4-lite** as its
own small spec amendment. Order matters: P1 is what makes the numbers mean something, and choosing
numbers before fixing the ordering question would make a 30 s default a hedge against an ambiguity
rather than an answer to it. **P3 is not recommended.** **P5 should not be bundled with B8** — it is a
relay behaviour change with a security review of its own (a pong is a frame the relay must not let a
peer imitate, and §5.4.2 is where that argument lives).

Nothing here re-introduces an idle deadline, relaxes a rate limit, lengthens a TTL, or adds a client
obligation about sending traffic.

---

## 5. What would replace these proposals with measurements

B4 is the blocker: no phone, no browser extension, no tailnet has ever run this. Until then every
number in §5.3.1 is a proposal with tests. The measurements that would settle it, in the order they
become cheap:

| # | Measurement | Instrument | What it would settle |
|---|---|---|---|
| 1 | Phone-side: milliseconds from "HPKE seal complete" to "credential frame written" | client-side log, one line per pairing | whether row D needs 10 s, 2 s, or 500 ms. Today nobody knows |
| 2 | Extension-side: milliseconds from credential received to ack written, **with** and **without** a user confirm prompt | client-side log | whether row F is machine time or human time, and therefore whether P2's 30 s is generous or still tight |
| 3 | Wall-clock from QR display to biometric approval, over n ≥ 30 real pairings | phone-side timestamps | the real value of `ttl` the extension should ask for, and the honest size of F1's damage |
| 4 | Time from QR display to *scan* | phone-side | whether a 120 s session is already too short, which is a different failure than B8's |
| 5 | Half-open peer detection latency: kill a phone process mid-pairing and record when the relay notices | relay log `phase_deadline` / close reason | whether F3's ≤ 120 s bound is theoretical or observed, and whether P5 is worth its spec cost |
| 6 | Clock skew between PC and phone across a real tailnet | NTP-style comparison | whether §4.8's 30 s tolerance is large enough, which is the other half of F1 |

Measurement 1, 2 and 5 can be produced **without devices**: the shape is already exercised by
`relay/timeout_test.go` (rows A-H), and the same shapes with a synthetic client that measures its own
steps would produce numbers with the same structure. They would be numbers about a simulation, and
B4's caveat stays attached to them. That is stated here so a later run cannot quietly upgrade
"simulated" to "measured".

---

## 6. If the reviewer approves, the exact edits (deliberately not made in this run)

| Approved option | Files that would change | Gates that must be re-run |
|---|---|---|
| P1 | `docs/PROTOCOL.md` §4.4 key rule 2 (MUST NOT connect before approval), §5.3.1 row D wording; a phone-side obligation row in §12.2 | `run-doc-gates.sh`, and a new `check-origins`-style consistency check if the rule gets a code-side counterpart |
| P2 / P3 | `docs/PROTOCOL.md` §5.3.1 rows D/F, §12.2 default column; `relay/config.go:41` and the phone default; `relay/timeout_test.go` expectations that hard-code 10 s | `run-go-gates.sh`, `run-canary-gates.sh`, `run-gate-minimums.sh` if any gate's *count* changes (D41) |
| P4 | `docs/PROTOCOL.md` §4.8 step 8 + its boundary vector table; `docs/vectors/vectors.json` regeneration; `docs/vectors/check-doc-vectors.mjs` | full doc-gate sweep plus `git diff --exit-code` on the regenerated artifacts (§11.5). D43 applies: this is an amendment to 3.3.0-draft, and whether it also raises the version is the same decision D43 records |
| P5 | `docs/PROTOCOL.md` §5.3, §5.4.2 (pong is relay-side, never peer-imitable); `relay/server.go` | `run-go-gates.sh`, the smoke suite (`tls` and a new group), `run-canary-gates.sh` |

---

## Appendix A — evidence for every claim above

| Claim | Evidence |
|---|---|
| Read-idle deadline removed; the setting now stops the relay | `relay/config.go:159-167`; refusal asserted by `relay/timeout_test.go:330-335` |
| Rows C and E carry no timer, by design, with the pairing-window reason written in the code | `relay/session.go:144-153` |
| Row D is armed at phone binding | `relay/session.go:229` (`completeExtAuth`, the extension-after-phone ordering), `relay/session.go:235-250` (`attachPhone`, the phone-after-extension ordering) |
| Row B is armed by the phone WebSocket opening on a session whose extension has not authenticated yet, and cancelled by the extension authenticating | `relay/server.go:371-408` (`servePhone`, `phasePhoneAttach`, capped at `expiresAt` in the same block), cancelled in `relay/session.go:220-223`; refusal path `no_extension_attached` |
| Row F is armed when the credential is forwarded | `relay/session.go:424` |
| Every armed deadline is capped at the remaining session lifetime | `relay/session.go:322-336` (`if remaining := s.expiresAt.Sub(now); deadline >= remaining`), pinned by `relay/timeout_test.go:219` |
| TTL ceiling is 120 s and `ttl` is validated 1..120 | `relay/config.go:17,67-69`; `relay/server.go:186-187` |
| Phase timeouts are validated 5..120 s | `relay/config.go:45-46,143-157` |
| Defaults: A 3 s, B 10 s, D 10 s, F 10 s, relay keepalive 20 s | `docs/PROTOCOL.md` §5.3.1 table; `relay/config.go:28-41` (`authTimeoutExtension`, `attachTimeoutPhone`, `sendTimeoutPhone`, `ackTimeoutExtension`) and `relay/config.go:100` |
| The socket read deadline is derived from session expiry, not peer silence | `relay/server.go:75-82`, and the comment at `relay/server.go:414-417` |
| The relay answers pings and does not send them | `relay/server.go:296-298` (`SetPingHandler` writing a pong); `websocket.PingMessage` appears nowhere in the relay's own code — the only matches are in `relay/vendor/github.com/gorilla/websocket/` |
| The phone validates `expiry` in `now − 30 … now + 150` | `docs/PROTOCOL.md` §4.8 step 8 and the boundary vector table immediately below it |
| The relay enforces TTL from its own clock, rejecting `ttl > 120` | `docs/PROTOCOL.md` §5.2 "Relay behavior" |
| §4.4 rule 2: the phone connects **after** scan and biometric approval | `docs/PROTOCOL.md` §4.4 diagram and key rules 2 |
| §5.6 limits: 10 sessions/min, 5 connects/min, keyed by peer address unless a proxy is named | `docs/PROTOCOL.md` §5.6 |
| D31's change did not lengthen any session | `docs/BLOCKERS.md` B8 "What has not changed"; `docs/DECISIONS.md` D31 |

## Appendix B — what this memo deliberately does not do

- It does not change a single default, test, or spec sentence. B8 stays OPEN.
- It does not argue for a longer session, a bigger TTL, or a relaxed rate limit; §3.4 shows the state
  bound is already elsewhere.
- It does not propose a client obligation about *sending* frames (D27 option 2 stays rejected); P1 is a
  rule about *ordering*, which is why it is affordable where option 2 was not.
- It does not decide the version question. If P4 is approved, §4.8 changes, and D43 (amend 3.3.0-draft
  versus bump) applies to that edit exactly as it applied to §5.1.1 and §5.6.

## Appendix C — the machine-readable citation block

Every code claim in this memo is cited to a file and a symbol. `docs/receipts/check-proposal-citations.py`
reads the block below and requires each named symbol to still exist in the named file, so a later run that
deletes `armPhaseLocked`, renames `socketReadDeadline`, or inverts the §5.3.1 row tests fails a gate instead
of leaving this memo asserting something the tree no longer does. Line numbers in the tables above are a
convenience and are deliberately **not** gated: gating a document to line numbers would make every future
code edit a document edit, which is a coupling that costs more than the drift it prevents. What is gated is
the existence of the thing the claim rests on.

<!-- citations:begin
relay/session.go	newSession
relay/session.go	completeExtAuth
relay/session.go	attachPhone
relay/session.go	armPhaseLocked
relay/session.go	phasePhoneSend
relay/session.go	phaseExtensionAck
relay/session.go	expiresAt
relay/config.go	maxSessionTTLSeconds
relay/config.go	ttlAllowed
relay/config.go	authTimeoutExtension
relay/config.go	attachTimeoutPhone
relay/config.go	sendTimeoutPhone
relay/config.go	ackTimeoutExtension
relay/config.go	minPhaseTimeoutSeconds
relay/config.go	maxPhaseTimeoutSeconds
relay/config.go	maxSessionsPerIP
relay/config.go	maxConnectsPerIP
relay/config.go	rateWindowEntries
relay/config.go	relayKeepalive
relay/config.go	IDLE_TIMEOUT_SECONDS
relay/server.go	socketReadDeadline
relay/server.go	readLoop
relay/server.go	SetPingHandler
relay/server.go	servePhone
relay/server.go	phasePhoneAttach
relay/server.go	no_extension_attached
relay/timeout_test.go	TestExtensionAuthDeadlineIsNotExtendedByRelayKeepalives
relay/timeout_test.go	TestPhoneAttachDeadlineClosesWithTryAgainLater
relay/timeout_test.go	TestPhoneAttachDeadlineIsCappedBySessionLifetime
relay/timeout_test.go	TestExtensionWaitForPhoneIsBoundedOnlyBySessionLifetime
relay/timeout_test.go	TestPhoneSendDeadlineDropsAPhoneThatNeverSendsACredential
relay/timeout_test.go	TestExtensionAckDeadlineDropsAnExtensionThatNeverAcks
relay/timeout_test.go	TestPhaseDeadlineIsCappedBySessionLifetime
relay/timeout_test.go	TestKeepaliveBudgetIsPerPeer
relay/timeout_test.go	TestTimeoutTableConfiguration
docs/PROTOCOL.md	Phase Deadlines
docs/PROTOCOL.md	QR Payload Schema
docs/PROTOCOL.md	Rate Limiting
docs/PROTOCOL.md	peer_joined
docs/BLOCKERS.md	B8
docs/DECISIONS.md	D27
docs/DECISIONS.md	D31
docs/DECISIONS.md	D43
citations:end -->

