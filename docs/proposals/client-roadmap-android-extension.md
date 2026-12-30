# Client roadmap memo — what an Android app and an MV3 extension still have to build, in which order, and what each step is waiting on

Written on 2026-12-01 during run 5, at `d725e26`/`59f4844` on `overnight/run5-20261201`. It
is a sequencing memo, not an approval and not a design document: no client code is written
here, because §12.3 forbids client HPKE code until Phase 0 is signed off, and that sign-off
is a human act (B5). Everything below is either measured in this run, quoted from the
specification, or labelled as a question.

## 1. What exists today, counted rather than described

| Area | Tracked files | State |
|---|---|---|
| relay | 39 | runs in a container, 11 smoke groups plus a startup-rejection group pass |
| Android | 13 | a pure-function crypto core plus a vector harness; no app, no UI, no I/O |
| extension | 0 | nothing exists: no manifest, no service worker, no content script |
| vectors and gates | the rest of 321 tracked files | corpus, cross-implementation harness, 159 `.log` receipts |

The Android side is 8 Kotlin sources under `android/crypto-core/src/pockpass/crypto/` plus 2
under `pockpass/vectors/` — 10 `.kt` files in all, which is the number the grammar gate
floors — re-measured in this run at `514 checks, 0 failed`
(`docs/receipts/task9-92-kotlin-recheck.log`). What that core covers is bytes, hex, origin
canonicalisation, the QR payload, the credential layout, the info parameter, HPKE seal/open
and the ack (`Qr`, `Origin`, `CredentialLayout`, `Info`, `Hpke`, `AckFormat`, `Bytes`). What
it does not contain is any of: a camera or QR scanner, a biometric prompt, a Keystore or
Tink vault read, a WebSocket client, a TLS stack, or any Android API at all. Every one of
those is where the protocol meets the platform, and none of it is written.

The extension side is not "early". It is absent, so §8 of the specification is a plan with
zero implementing files, and the only extension-shaped code in the repository is the smoke
harness's pretend extension id and token in `docs/smoke/run-smoke.sh`.

## 2. The gate that gates both tracks

§12.3 forbids any Android or extension HPKE implementation until the §11.3
cross-implementation gate passes **and** the reviewer approves Phase 0 (§12.1). Both halves
of that sentence are worth separating because only one is done:

- the gate runs and passes — Node against Bouncy Castle in
  `docs/vectors/verify-cross-impl.mjs` and `docs/vectors/jvm/run-hpke-interop.sh`, and the
  Kotlin core against the same corpora;
- the approval has not happened, and with it the Android dependency choice: Bouncy Castle's
  lightweight `crypto.hpke` API (which the draft uses, `org.bouncycastle.crypto.hpke.HPKE`
  in `Hpke.kt`, and which §3.1 records as working on every API level) versus the platform
  `android.crypto.hpke` classes, which §3.1 measures as requiring API level 37 for the
  classes this protocol needs.

Consequence for this memo: a run may write a roadmap and may measure the relay, and that is
the whole extent of what it may do for the clients. Steps 3 and 4 below are therefore
written as ordered work that starts **after** a signature, and the parts that do not need
HPKE are marked as such, because they are the only parts a follow-up run could legally start
on.

## 3. Track A — Android, in the order that makes each step testable

**A-0 (human, blocking).** Phase 0 sign-off and the HPKE dependency choice (B5, brief 1 of
`docs/proposals/human-decision-briefs.md`). Until then the draft stays a draft on its own
branch.

**A-1 Prove the Kotlin gate would notice a wrong core. Closed by measurement in this run.**
Today `514 checks, 0 failed` says the harness agrees with a corpus it is given. Run 5
measured the other half in a scratch tree with a scratch copy of the toolchain cache
(`docs/receipts/task9-95-kotlin-sensitivity.log`): one second added to the §4.8 expiry
window makes the harness name `qr_window_1709683200_1709683351` and exit 1; an 11-character
§4.3 label swapped for another 11-character label makes it report both digests and exit 1; a
corpus row edited by hand stops the run before the Kotlin core is even compiled. The sampled
components are the QR window and the info label. Not sampled: the origin grammar, the
credential layout, the ack, and the `Bytes` helpers. The floors now certify sensitivity in
the parts tested, which is a weaker and truer statement than the one this memo started with.

**A-2 The corpus's provenance: half of it is already gated, and the gate was made to bite.**
The question this memo was going to ask - can a client depend on a corpus its own client can
regenerate - turns out to be enforced already: `run-kotlin-vectors.sh` regenerates
`vectors.tsv` from the committed corpora inside the pinned Node image and diffs it before
compiling, the same rule the doc gates apply to `docs/vectors/vectors.json`. Run 5 proved
that stage is not decorative (the third control in
`docs/receipts/task9-95-kotlin-sensitivity.log`: a one-digit edit to a row id, exit 1, "is
not what gen-kotlin-cases.mjs generates"). What remains open is upstream: where
`docs/vectors/vectors.json` and the RFC 9180 text under `docs/receipts/rfc9180/` came from
is B7's and B13's question, and a client gate inherits it.

**A-3 The I/O layer, ordered by how early it can be tested without a device.** In order: 1.
QR payload consumption already exists as pure code (`Qr.parse`, `Qr.parseBytes`,
`Qr.expiryAllowed`); what is missing is a scanner. §4.8 requires byte-mode QR whose content
is a base64url string, and names ZXing or ML Kit as examples. A scanner choice is testable
on a host only against generated QR images, not against a camera: that part is B4. 2. The
transport client for `role=phone` (§5.3): the phone never calls `POST /session`, it dials
`GET /connect?session_id=...&role=phone`, and §5.3 plus `handleConnect` reject a phone
upgrade that carries any browser `Origin`. A Kotlin/OkHttp client that adds an `Origin`
header by default would be refused by a correct relay; the roadmap needs a smoke group that
proves the phone-role client sends none. 3. Credential release and biometrics: §3.4 names
Tink with Android Keystore and `BiometricPrompt` with a `CryptoObject`. None of this is
testable here (B4), so it must be written behind an interface the pure tests can drive. 4.
The origin the user is shown (`Origin.canonicalise`, `Origin.rejectionCode`, and the pinned
label table `docs/vectors/unicode-label-classes.tsv` loaded by `loadLabelClasses`) is the
most tested part of the whole client design and is the part a device run should not have to
re-learn.

**A-4 Phone-side timing, which is a client obligation, not a relay detail.** §5.3.1 is a
table of deadlines the relay enforces, and each row implies what the app must do: a phone
that dials and never sends a credential is dropped by row D; a phone that dials before its
extension has authenticated waits under row B; a QR whose `expiry` is outside `now − 30 ≤
expiry ≤ now + 150` is rejected by the phone itself (§4.8 step 8, `Qr.expiryAllowed`),
before any network call. The pairing-window arithmetic is already measured in
`docs/proposals/pairing-window-budget.md`, and the app's own timeout values should be read
from that memo rather than invented in code.

**A-5 The Android unknowns, kept labelled.** §3.1's own UNVERIFIED note is that a bundled
`bcprov-jdk18on` coexisting with the Conscrypt copy of Bouncy Castle has never been checked
on a device. A minimum-API decision is forced by the dependency choice, not by preference:
the platform HPKE classes need API 37, Bouncy Castle does not. StrongBox availability,
Keystore behaviour without a screen lock, and camera permission UX are all in the same
category. None can be closed on this host; each belongs in a device test plan, and until one
exists every Android claim in this repository is a claim about JVM behaviour (B4, brief 4).

**A-6 A gate consequence nobody has priced yet.** The Kotlin-grammar gate floors its own
scan at 10 Kotlin files (`docs/gate-minimums.txt`, row `kotlin-grammar kotlin files
scanned`). The moment the app layer is written, that floor is describing a different tree.
Raising it is a floor change and therefore a human decision: it must not happen as a quiet
edit inside a client PR. The same applies to any new Android floor row added later.

## 4. Track B — the MV3 extension, in the order that makes each step testable

**B-0 (human, blocking).** The same B5 approval as A-0. What does not need it: manifest,
messaging, storage, and origin-capture scaffolding, which contain no HPKE.

**B-1 Pin the extension id first, not last.** §6.2b pins the id through the manifest `key`
field so the id is stable across installs, and the extension is required to verify its own
id at startup. The relay is configured with the same id (`relay/config.go` reads
`POCKPASS_EXT_ID`), and every smoke run today uses a pretend one. Because the id follows
from the key, choosing it late means changing it means re-pinning on the relay and
re-installing on the phone-side expectations. This is the single decision in the extension
track that is expensive to reverse.

**B-2 Service worker owns the connection.** §8.1 puts the WebSocket in the background
service worker (minimum Chrome 116), §8.2 fixes the messaging surface to `chrome.runtime`
APIs, §8.5 makes the X25519 private key memory-only and never persisted, and §8.6 states the
hard truth: a service worker that dies cannot wake itself to reconnect, so a dead session is
a user-visible failure that needs a new QR. §8.4 explains why relay keepalives matter — the
idle timer resets on message events, and protocol-level ping/pong frames never reach
JavaScript. All four are testable as static properties of a manifest and a worker file long
before a browser is involved.

One ordering the worker has to survive, measured in this run rather than assumed: the relay
will forward a phone credential to an extension connection that has not yet sent its `auth`
frame, and in that ordering §5.3.1 row F is never armed
(`docs/receipts/task9-96-relay-review-probes.log`). The worker therefore cannot be written
as a sequence - `auth_result`, then `peer_joined`, then a binary frame - because the binary
frame can arrive first, and the deadline the worker would otherwise rely on does not exist
for that session. Whether the relay should hold the credential is a protocol decision; the
worker must be written so it does not care which way that decision goes.

**B-3 Origin capture, canonicalisation, and fill.** §7.3 and §6.4 require the extension to
check the origin at fill time against the QR's canonical origin, and §7.4 is the shared
grammar the Kotlin core already implements (`Origin.canonicalise`, `Origin.isCanonical`, the
table loader). The extension needs the same grammar in JavaScript, which is a
cross-implementation surface for the first time in the client tracks: the corpus that
already exists (`docs/vectors/origins.json`) is the natural test bed.

**B-4 QR rendering, in extension-owned UI only.** §4.8 defines the payload the extension
produces (`version`, the raw 16-byte session id, the 32-byte public key, `origin_len`, the
canonical origin, the 4-byte `expiry`), and §6.2c forbids rendering it inside a page. Note
the encoding seam the phone must handle: the QR carries a raw 16-byte session id, while
`POST /session` and `WS /connect` use 32 hex characters (`relay/frames.go`
`validSessionID`). Two representations of one value, and the client pair must not mix them.

**B-5 Token entry, and a spec claim the relay does not implement.** §6.5 says rotation
accepts both the old and the new token "for a grace period (configurable, default 5
minutes)". The relay holds one token (`relay/config.go` `extToken`, compared in
`relay/server.go` with `constantTimeEqual` for both `X-Ext-Token` and the first `auth`
frame); searching `relay/` for a grace period or a second token finds nothing, and no test
mentions one. So a user who rotates `POCKPASS_EXT_TOKEN` in `.env` breaks every extension
that has not yet been updated. **Finding R1:** a normative sentence in §6.5 has no
implementation and no test. This memo records it and changes nothing: adding a second
accepted token is a behaviour change and a human decision, and until that decision exists
the extension track must treat rotation as a stop-the-world operation rather than a graceful
one.

**B-6 Dependency pinning, which is already half done.** The extension's HPKE route is
`hpke-js` at the versions §3.2 pins, and the same pair is already the corpus generator's
dependency (`docs/vectors/package.json`). A client that imports the pinned pair at those
versions can reuse the corpus machinery; a client that floats versions cannot.

**B-7 Gates the extension track needs, before it has code.** A manifest-shape check (the
keys §8 implies, plus the pinned `key` field); a headless-browser group in the smoke suite
that runs the service worker against a real container (today §12.2's smoke suite has no
browser in it, and B4 is exactly this gap); and a transport-posture group that runs the
relay behind the compose file's sidecar so `TRUSTED_PROXIES` (§5.1.1, `docker-compose.yml`)
is exercised rather than assumed.

## 5. What each step is waiting on

| Step | Blocked by | Unblocked by |
|---|---|---|
| A-1, A-2, B-7 static checks | nothing | a run with the same tools as this one |
| Any HPKE client code | B5 / Phase 0 sign-off | a reviewer signature, and the dependency choice |
| Minimum API level | B5 (the dependency answer) | the same signature |
| Any device claim (camera, Keystore, BiometricPrompt) | B4 | a device test plan and a device |
| Any browser claim (service worker lifetime, fill) | B4 | a browser test plan, and a smoke group |
| Token rotation behaviour | finding R1, above | a decision about §6.5 versus the relay |
| New Android or extension floors | floor-change policy | a human decision, as with every floor |

## 6. Three measurements from this run that the client plan inherits

**The mutable image hazard.** Run 5's first smoke run failed one group, and the cause was a
local mutable tag holding the relay binary of an older commit — measured by reproducible
builds in `docs/receipts/probes/run-smoke-image-staleness.sh` and receipted as
`docs/receipts/task9-93-smoke-image-staleness.log`. Every future client smoke group inherits
this: a client test that runs against "whatever image is tagged locally" can certify a
binary that no longer exists in the tree. CI is not exposed, because
`.github/workflows/ci.yml` builds its own image and passes the tag in; a client harness must
do the same thing for the same reason.

**A review that turned into measurements, and the findings it produced.** Run 4's relay
review was a reading. Run 5 probed the same questions in a container against a scratch copy
of `relay/`, and the results are receipted as
`docs/receipts/task9-96-relay-review-probes.log`: a credential is forwarded to an
unauthenticated extension socket; row F is not armed in that ordering; two frames from one
role close the session as complete; the §5.6 limiter bounds rows per key and not keys; the
peer that never authenticated gets the close code but no `relay_error` frame; the log calls
that expiry `auth_timeout`; and one concern the earlier review raised turned out to be
unreachable through the pinned WebSocket library. The client tracks inherit the first three
as behaviour they must tolerate, and inherit the rest as things they must not quietly "fix"
while writing client code.

**A fresh checkout is not a working test bed.** The same run measured that a new worktree
fails two doc-gate sections until `npm ci --ignore-scripts` installs the pinned Node
dependencies (`docs/receipts/task9-94-run5-gate-sweep.log`). The extension track is the
place that matters most: its corpus and its future client both depend on `@hpke/core`, so
"how do I get a working tree" belongs in the extension's own setup notes, not in a footnote.

## 7. Recommended order

1. A human signs Phase 0 (B5) or explicitly extends the draft-only regime; nothing else in
this memo is worth doing before that decision, and two things below do not need it. 2. A-1
and A-2 now: two scratch-copy controls, no device, no HPKE code, and they decide whether
"514 checks" should be trusted as a client gate at all. 3. A-6 and the floor question,
decided on paper before anyone writes app files, so that a floor change is a decision and
not a side effect. 4. B-1 (extension id) and B-7's manifest-shape check: the id is the
irreversible choice, and the check needs no browser. 5. B-2/B-3/B-4 scaffolding without
HPKE, behind an interface, so that §8's claims become testable statements about files rather
than about intentions. 6. A-3's transport client and A-4's timing constants, with the
phone-role smoke group added in the same change, so the client never ships without the test
that proves it sends no `Origin`. 7. Then, and only then, the HPKE calls on both platforms,
reusing the corpora rather than making new ones.

## 8. What this memo does not do

It writes no client code, no manifest, no gate, no floor, and no blocker status. It changes
no timeout, no dependency pin and no assertion. Its own finding is R1: §6.5's grace period
has no implementation and no test. R2 to R7 are recorded in
`docs/receipts/task9-96-relay-review-probes.log` and are named here only because the client
plan inherits them; they belong to that receipt, not to this memo. A-6's floor consequence
is priced here and decided nowhere. All of them are decisions rather than defects an
overnight run may resolve. Its device and browser statements are UNVERIFIED by construction
(B4), and its relay statements cite files this run measured. Every number quoted here comes
from a receipt on this branch or from the specification.

<!-- citations:begin
docs/PROTOCOL.md	12.3
docs/PROTOCOL.md	11.3
docs/PROTOCOL.md	3.1
docs/PROTOCOL.md	3.2
docs/PROTOCOL.md	3.4
docs/PROTOCOL.md	4.8
docs/PROTOCOL.md	5.1.1
docs/PROTOCOL.md	5.3.1
docs/PROTOCOL.md	6.2b
docs/PROTOCOL.md	Extension-Owned UI Only
docs/PROTOCOL.md	6.4
docs/PROTOCOL.md	6.5
docs/PROTOCOL.md	7.3
docs/PROTOCOL.md	7.4
docs/PROTOCOL.md	8.1
docs/PROTOCOL.md	8.2
docs/PROTOCOL.md	8.4
docs/PROTOCOL.md	8.5
docs/PROTOCOL.md	8.6
docs/PROTOCOL.md	grace period
docs/PROTOCOL.md	3.3.0-draft
docs/BLOCKERS.md	Phase 0 sign-off
docs/BLOCKERS.md	API level 37
docs/DECISIONS.md	D22
docs/DECISIONS.md	D37
docs/DECISIONS.md	D43
docs/proposals/human-decision-briefs.md	Phase 0 sign-off
docs/proposals/pairing-window-budget.md	5.3.1
docs/receipts/task9-92-kotlin-recheck.log	KOTLIN VECTORS
docs/receipts/task9-93-smoke-image-staleness.log	tls-unnamed
docs/receipts/task9-94-run5-gate-sweep.log	DOC_GATES_ALL_GREEN
docs/receipts/probes/run-smoke-image-staleness.sh	BUILD_COMMITS
docs/receipts/check-proposal-citations.py	MIN_CITATIONS
docs/receipts/canary-proposal-citations.sh	probe-baseline-green
docs/receipts/run-canary-gates.sh	citation canaries
docs/gate-minimums.txt	kotlin-grammar
docs/gate-minimums.txt	CANARIES_PASS
docs/PROGRESS.md	Run 5 (2026-12-01, local-only regime)
docs/smoke/run-smoke.sh	SMOKE_GROUPS
docs/smoke/relay-smoke.mjs	tls-unnamed
docs/vectors/package.json	@hpke/core
docs/vectors/gen-vectors.js	expiry_window
docs/vectors/check-doc-vectors.mjs	qr.expiry_window
docs/vectors/verify-cross-impl.mjs	ciphersuite
docs/vectors/jvm/run-hpke-interop.sh	HpkeInterop
docker-compose.yml	TRUSTED_PROXIES
.github/workflows/ci.yml	a-label-grammar
relay/config.go	extToken
relay/config.go	POCKPASS_EXT_ID
relay/config.go	parseTrustedProxies
relay/server.go	constantTimeEqual
relay/server.go	handleConnect
relay/frames.go	validSessionID
relay/session.go	armPhaseLocked
relay/timeout_test.go	TestExtensionAckDeadlineDropsAnExtensionThatNeverAcks
android/crypto-core/src/pockpass/crypto/QrPayload.kt	expiryAllowed
android/crypto-core/src/pockpass/crypto/QrPayload.kt	parseBytes
android/crypto-core/src/pockpass/crypto/Origin.kt	canonicalise
android/crypto-core/src/pockpass/crypto/Origin.kt	rejectionCode
android/crypto-core/src/pockpass/crypto/Origin.kt	loadLabelClasses
android/crypto-core/src/pockpass/crypto/Hpke.kt	HPKE
android/crypto-core/src/pockpass/crypto/Ack.kt	verify
android/crypto-core/src/pockpass/crypto/Credential.kt	CredentialLayout
android/crypto-core/scripts/run-kotlin-vectors.sh	POCKPASS_KOTLIN_CACHE
android/crypto-core/testdata/vectors.tsv	session_id_hex
docs/vectors/gen-kotlin-cases.mjs	vectors.tsv
docs/receipts/task9-95-kotlin-sensitivity.log	KOTLIN VECTORS
docs/receipts/task9-96-relay-review-probes.log	PROBE1
docs/PROTOCOL.md	5.4.4
docs/PROTOCOL.md	5.4.5
relay/session.go	phaseExtensionAck
relay/session.go	e2eFrameCap
citations:end -->
