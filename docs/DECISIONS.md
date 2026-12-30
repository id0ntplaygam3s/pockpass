# DECISIONS

Design and process decisions taken while completing PROTOCOL.md v3.3 and Phase 1.
Each entry is a decision plus the reason it was taken. Rejected options are listed
so a reviewer can challenge them.

*A note on receipt identifiers: the internal-run receipt logs cited in these entries (`task3-…` through `task9-…`) were purged from the tree and from the repository history on 2026-12-30, ahead of the repository going public; they survive only in the owner's pre-publication backup. The identifiers are kept as the historical record of what measured what, and each entry summarises the measurement itself.*

## D1 — WHATWG URL origin algorithm is the canonicalisation basis (§7.4)

The extension reads origins from `location.origin` / `URL.origin`, which are WHATWG
`URL` serialisations, so the canonical form must be the WHATWG one or the extension
would compare two different strings. Kotlin therefore reproduces the WHATWG rules on
top of `java.net.URI` + `java.net.IDN.toASCII` rather than the other way round.

**Audit note (2026-12-25):** superseded in part by D32 and D44. The canonical-form principle stands for the extension (`location.origin` is a WHATWG serialisation), but the Kotlin mechanism described here is gone: D32 replaced it with the shared A-label grammar, and D44 transcribes that grammar with no platform parser at all.

## D2 — Trailing dots are rejected, not stripped

WHATWG keeps the root label of a host (`https://example.com./` →
`https://example.com.` for a DNS name but strips it for an IPv4 literal),
`java.net.URI` keeps it, and IDNA handling of the empty root label differs between
stacks. Any rule that *rewrites* a trailing dot therefore produces different bytes on
Kotlin and TypeScript depending on host type. Rejecting the input closes the
divergence, and a canonical origin produced by a browser never contains one.

## D3 — Canonicalisation accepts ASCII hosts only

`java.net.IDN.toASCII` applies IDNA2008 mappings (U+00DF `ß` → `ss`, fullwidth and
Katakana mappings) that the WHATWG URL parser does not apply, so accepting a
non-ASCII host would give the two stacks different origins for identical bytes. Browsers
already hand the extension punycoded ASCII, so non-ASCII input is either a hostile
construction or a bug: reject it. Punycode labels are passed through unchanged.
Rejected alternative: implement a shared punycode+IDNA2008 mapping in both languages —
too much custom algorithm for a rule the protocol never needs.

## D4 — Origin is not stored in the credential plaintext

The origin is bound into the HPKE `info` (§4.3), which is the AES-GCM AAD, and travels
in the QR text payload (§4.8) so the phone can show it before approving. Storing it a
third time inside the encrypted credential added 50+ bytes for no security gain and
created a third copy that could disagree. The freed space became the `padding` field at
offset 262 (§7.1).

**Audit note (2026-12-25):** the clause "which is the AES-GCM AAD" is wrong; D62 corrects it - the Seal/Open calls carry an empty AAD and the origin is bound through the HPKE key schedule. The decision itself is unaffected.

## D5 — Compact binary payload + length-prefixed UTF-8 credential

The v3.2 JSON/ASCII payload made the QR too large and the credential fixed-length fields
ambiguous. The v3.3 schema is a binary QR payload (`54 + origin_len` bytes) and a binary
credential with UTF-8 length-prefixed fields (§7.1), which is what the vector generator
emits and the phone parser validates.

## D6 — E2E binary frame cap is 2, text frames are exempt (§5.4.4)

One credential (phone → extension) and one ack (extension → phone) is the entire protocol.
A cap of 4 would allow two extra encrypted messages that no implementation needs.
Control, keepalive and error frames are text and exempt, so keepalive cannot consume the
credential budget.

## D7 — Application-level keepalive replaces WebSocket pings (§5.4.1)

MV3 service workers do not reliably answer WebSocket protocol pings, and a relay-side ping
would need a per-connection timer with no effect on the peers' NAT state. A `keepalive`
text frame every ~20 s from each peer is visible to both sides and to the relay's idle
timer.

**Audit note (2026-12-25):** the stated reason is corrected by D63 - Chrome 116+ extends the extension service worker's lifetime on WebSocket data frames, and protocol pings surface no service-worker event - while the conclusion above stands unchanged.

## D8 — Ack is 31 plaintext bytes / 59 byte encrypted frame (§7.2)

`status(1) + session_id_prefix(4) + error_code(1) + reserved(25)`; the frame is
`nonce(12) + ciphertext(31) + tag(16)`. The prefix is compared against
`session_id[0..3]` of the QR the extension rendered. The ack carries no origin: the
exporter key it is authenticated under is already origin-bound (§4.6).

## D9 — Threat model rows describe credential *injection*, not theft (§9)

The credential is end-to-end encrypted and single-use, so an on-path adversary cannot read
it; what such an adversary can attempt is to inject a credential for a *different* origin,
or to reuse a live session. The §9 rows were rewritten around that, matching §2.

## D10 — §7.3 stays as verification, §7.4 is canonicalisation

`### 7.3` appeared twice in v3.2. The duplicated heading was resolved by moving the
canonicalisation algorithm to §7.4 and rewriting §7.3 as the fill-time verification that
uses it. Cross-references now point at §7.4.

## D11 — The origin corpus is generated, not hand-written

`docs/vectors/origins.json` is produced by running `docs/vectors/origins-candidates.json`
through **both** reference stacks — `docs/vectors/check-origins.mjs` (WHATWG `URL`) and
`docs/vectors/jvm/OriginCanonicalise.java` (`java.net.URI` + `java.net.IDN.toASCII`) —
and keeping only inputs where the two agree byte-for-byte. Divergences and mutual rejects
become `expect_reject` cases with a `reason`. Hand-written expectations would encode what I
believe the parsers do rather than what they do.

## D12 — Divergent inputs are rejected by list, not by parser

Two candidates could not be made to agree (`https://xn--xah292c.xn--fiqs8s/` and
`https://xn--b0g500b.example/`): the WHATWG parser rejects the invalid punycode,
`java.net.IDN` accepts it. They are recorded in the corpus `divergences` array and marked
`reject_via: "shared_corpus_divergences_list"`, which is normative: an implementation MUST
reject every listed input instead of trusting its own parser. Each stack validates the case
by asserting the *other* stack rejects it.

**Audit note (2026-12-25):** superseded by D32 and D44 - the divergences list and the `Origin.DIVERGENT_INPUTS` constant are gone, and both recorded candidates are now refused by the shared §7.4 grammar itself, so list membership is no longer needed.

## D13 — No hand-rolled punycode/IDNA decoder in the reference implementation

Writing one would be custom crypto-adjacent algorithm work with its own bugs, and the
protocol never needs to canonicalise a non-ASCII host (D3). Divergence detection uses
explicit code-point rules on the raw input plus the empirical Node-vs-Java comparison.

**Audit note (2026-12-25):** superseded in part by D44 - measured, neither platform helper could decide §7.4, so the Android transcription writes its own RFC 3492 codec into `Origin.kt` (grammar transcription, not a general-purpose canonicalising decoder). The Node-vs-Java divergence comparison is gone with D32.

## D14 — Everything runs in Docker because there is no local Go/JVM toolchain

No `go`, `java`, `javac`, `mvn` or `gradle` exists on this machine and Docker is
available, so the Go relay and the JVM harness run in pinned images. The JVM image is
pinned by digest: `eclipse-temurin:21.0.5_11-jdk@sha256:d59ca4960a17035592a5c928343ba56862ea6067929da4e776d7a0f4ec26aa44`
(published 2025-01-23, satisfying the ≥2-week-old pin rule).

## D15 — Docker bind mounts are limited to `$HOME`, so sources are copied to a scratch dir

Docker Desktop here refuses mounts outside `/home/...`, so the JVM build copies its
sources to `/home/.../.cache/pockpass-jvm` and mounts that. The Go container build
uses the same scratch technique. Nothing outside the repo is modified.
## D16 — Relay-generated frames get frame types peers may not send

§5.4.1 named the frame `relay_error` but showed `{"type":"error",...}`, the same type a
peer is allowed to forward (§5.4.2). The relay now emits `{"type":"relay_error",...}` and
`{"type":"relay_keepalive"}`, both outside the peer allowlist, so a peer cannot forge a
frame that looks relay-generated (for example a `peer_joined` or an `auth_result`). Peer
`error` frames remain untrusted hints that leave the session open; a `relay_error` is
always followed by a close. Implemented and covered by the allowlist tests.

## D17 — The phone waits for the extension inside a 10 s attach window

§5.3 said a phone is rejected when no authenticated extension is attached, while §12.2
required a 10 s timeout for `role=phone`. Rejecting immediately would make the phone race
the extension's own 3 s auth window and fail whenever the phone dials first, which is the
normal QR-scan order. The relay therefore accepts the phone WebSocket, holds it unbound,
and binds it when the extension authenticates; if that has not happened within 10 s it
closes the phone connection and the session with `no_extension_attached`. A phone is never
bound to a session whose extension failed or never authenticated.

## D18 — Log lines carry a random per-session reference instead of the session id

§5.7 allowed `session_id` in logs; §12.2 forbids it. Logs are the operator-facing
artefact that a hostile relay operator or a log aggregator keeps, and a `session_id` is
the value an attacker already needs to attach to a session, so it is dropped from logs and
replaced by a random 8-byte `log_ref` the relay generates, never derives from the
`session_id` and never accepts as input. Log retention is a property of the container or
host log pipeline, not something the relay (in-memory, no log store) can promise.
## D19 — Close codes are protocol constants, and frame violations close with 1008

The relay closes connections, but the specification did not say with which close code, and a
client cannot distinguish "the other side walked away" from "you broke the framing rules" without
it. §5.4.5 now pins four codes: 1000 (credential and ack exchanged), 1001 (a peer went away),
1008 (frame rules or the auth handshake failed, or a second phone joined), 1013 (no
authenticated extension within 10 s, or the TTL expired). The relay never emits 1006 and never
echoes a peer-supplied close code or reason. Implemented in `relay/server.go` (`detachPeer` takes
the code) with close-code assertions in the tests.

## D20 — The E2E cap closes the session with 1000, not with an error

§5.4.4 says the session ends after the credential and the ack. The relay therefore closes both
peers with 1000 when the second binary frame has been forwarded; the `e2e_cap_reached` refusal
is only reachable if a binary frame arrives after the cap is already reached, which the session
close makes impossible in practice, so it stays as a defensive branch and is not asserted as
observable behaviour by the smoke test.

## D21 - WSS is enforced through the proxy assertion, not by the relay holding a certificate

Requiring the relay itself to serve TLS would mean every self-hoster generates a certificate and
opens a port, which is exactly the setup Tailscale Serve exists to avoid. The relay instead serves
cleartext on a private interface and enforces section 5.1 from the proxy's `X-Forwarded-Proto:
https` assertion when `REQUIRE_TLS_HEADER=true` (403 `tls_required`, refused before any other
handling, WebSocket upgrades refused at the HTTP layer). The same flag is the only condition under
which `X-Forwarded-For` is believed, and then only as the rate-limit key, so the header that makes
per-client limiting possible behind a proxy cannot be used by a direct client to buy itself a bigger
budget. Specified in section 5.1.1.


## D22 — Bouncy Castle HPKE is usable as-is; three measured quirks are implementation notes, not spec changes

The cross-implementation gate ran `org.bouncycastle.crypto.hpke` (bcprov-jdk18on 1.87, JDK 21)
against the Node hpke-js reference and produced byte-identical output for every encapsulation,
ciphertext, plaintext, exporter value and ack frame. Three details matter for the Phase 2 Kotlin
core and are recorded here rather than in PROTOCOL.md, because they are library behaviour and the
spec describes the wire, not a library:

1. `deriveKeyPair(ikm)` returns a *clamped* X25519 scalar: for the AES-256-GCM RFC vector BC
   serialises the private key as `487b4502...337d` where RFC 9180 prints `497b4502...333d`. The
   public key, encapsulation, exports and ciphertexts all match the RFC, which is expected (X25519
   masks the scalar), so implementations must bind to the public key and never compare raw private
   key bytes across libraries. `deserializePrivateKey(sk, pk)` accepts the RFC value and derives the
   same public key.
2. `AEAD(short, key, nonce)` is stateful: the sequence number advances per operation, so a fresh
   `AEAD` instance is required for every seal *and* every open. Reusing one instance yields
   `InvalidCipherTextException: mac check in GCM failed`. Each ack is therefore a new instance.
3. `AEAD.processByte`/`seal` return ciphertext||tag (47 bytes for the 31-byte ack), not the wire
   frame. The frame is `nonce(12) || ciphertext || tag(16)` = 59 bytes, so the nonce is prepended
   by the caller; the harness records both lengths to keep the distinction explicit.

## D23 — The 4.8 expiry-window table contradicted step 8; the contradictory pair was replaced, and CI now re-derives the table

`docs/vectors/check-doc-vectors.mjs` was extended to recompute every row of the section 4.8
boundary-vector table from the rule it quotes (`accept iff now - 30 <= expiry <= now + 120 + 30`).
On the first run it reported one disagreement, which was a defect in the document rather than in the
check: the row `now = 1709683200, expiry = 1709683231` was labelled **reject** with the reason
"1 s past the grace window", but 1709683231 is inside the window the same section defines, and its
partner row (`expiry = 1709683230`, labelled "the maximum allowed lateness") describes a bound that
does not exist anywhere in the specification. The pair looks left over from an earlier draft with a
symmetric plus/minus 30 s window; the window step 8 actually describes is asymmetric, because an
expiry in the future is the normal case (a session lives for up to 120 s).

The pair was replaced rather than relabelled, so that each row brackets a bound that really exists:

- `expiry == now`: accepted, consumes no tolerance.
- `expiry = 4294967295` (maximum uint32): rejected, 40 days past the upper bound. This also pins the
  behaviour of the largest expiry the field can encode, which a 32-bit parser is free to mishandle.

No acceptance rule changed, and nothing became more permissive: the normative text of step 8, the
`accept iff` sentence, and the relay-side TTL cap are untouched. The vectors themselves are now
generated (`docs/vectors/vectors.json`, `qr.expiry_window`, each pair as a full base64url payload),
the document's table is compared against that corpus, and every verdict is re-derived from the quoted
`max_ttl` and `tolerance`, so a contradictory row cannot silently return. A phone implementation that
followed the old row 4 literally would reject a perfectly valid QR 31 s after the session was created;
this is recorded because it is exactly the kind of spec bug the cross-implementation gate exists to find.

## D24 — Kotlin toolchain and harness shape for the Phase 2 draft (2026-11-30)

Phase 2 §11.2 requires the vector corpora to be consumable by a Kotlin implementation with no
network access at test time and no toolchain beyond a pinned one. What the draft settled on, and why:

- **Compiler**: Kotlin 2.2.0, from the JetBrains GitHub release
  (`kotlin-compiler-2.2.0.zip`, 78,044,187 bytes). Maven Central publishes a `.sha1` and no
  `.sha256` for the Kotlin artifacts, so a published-checksum pin like the Bouncy Castle one is not
  available. The checksum of the release artifact is therefore **vendored in the repository**
  (`android/crypto-core/tools/kotlin-compiler-2.2.0.zip.sha256` =
  `1adb6f1a5845ba0aa5a59e412e44c8e405236b957de1a9683619f1dca3b16932`) and the runner refuses to
  unpack anything else. This is one trust decision made visibly instead of implicitly: the artifact
  comes from JetBrains' release page, and after the first fetch the pin is what matters.
- **Where it runs**: inside the same digest-pinned `eclipse-temurin:21.0.5_11-jdk` image the JVM half
  of the cross-implementation gate already uses (`kotlinc-jvm 2.2.0 (JRE 21.0.5+11-LTS)`), with the
  Bouncy Castle jar on the classpath. Nothing is installed on the host, which is the point: a CI
  runner needs Docker and the pinned digests, not a JDK or a Kotlin distribution.
- **Harness**: a plain `main()` that prints `KOTLIN VECTORS <n> checks, <m> failed` and exits non-zero,
  in the same shape as `HpkeInterop.java`. No JUnit: adding a test framework would mean pinning a
  runner as well, and §11.2's requirement is that the *vectors* are the contract, not the framework.
  A rejection is only counted when it is one of this codebase's own `Rejection` subtypes, so a crash
  from a harness bug aborts the run instead of being scored as a passing rejection.
- **Case files**: one flattened file for everything protocol-specific
  (`android/crypto-core/testdata/vectors.tsv`, 234 rows, generated from `vectors.json`,
  `origins.json`, `cross-impl.json` and `cross-impl-bc.json`), and the RFC 9180 rows read from the
  shared `docs/vectors/jvm/hpke-cases.tsv` rather than duplicated. Duplicating the RFC rows would
  create two copies of the same primary inputs that could drift apart.
- **`Hpke.suite(kem, kdf, aead)` is public** and every protocol path uses the pinned private suite.
  The public form exists only so the harness can reproduce the RFC vectors, which use AES-128-GCM as
  well as AES-256-GCM. Callers that could choose a ciphersuite are the thing to review in this draft.

Result: `KOTLIN VECTORS 482 checks, 0 failed` (`docs/PROGRESS.md`, 2026-11-30 03:10Z). This is a draft
branch, not a Phase 2 sign-off: the dependency choice itself is still the blocked decision in
BLOCKERS.md B5.

## D25 — Three things the Kotlin draft forced into the open (2026-11-30)

**(a) The corpus divergences list has to be carried across, not re-derived.** `java.net.URI` plus
`java.net.IDN.toASCII` accept `https://xn--xah292c.xn--fiqs8s/` and `https://xn--b0g500b.example/`;
the WHATWG URL parser, which §7.4 chose as the canonicalisation basis and which the extension uses
through `URL.origin`, refuses both. §7.4 already says the right thing about that ("an implementation
MUST reject every input it contains instead of trusting its own parser"), so the Kotlin canonicaliser
carries `Origin.DIVERGENT_INPUTS` and refuses them, and `docs/vectors/gen-kotlin-cases.mjs` refuses
to generate the Kotlin case file unless that constant and the corpus `divergences` list are
byte-identical. Verified both ways: typo the constant and the generator exits 1 naming both lists.

**Audit note (2026-12-25), part (a) only:** superseded by D32 - the shared A-label grammar replaces the carried divergences list, and the `DIVERGENT_INPUTS` constant is gone (D44). Parts (b) and (c) stand.

**(b) HPKE does not remember; a session does.** The `open_cred_*` rows originally asked for "a second
open on the same ciphertext must fail", and the Kotlin core correctly refused it — the *same*
ciphertext opens fine again on a *freshly built* recipient context. That is HPKE behaving normally, not
a defence. The anti-replay property §10.5 depends on is "one recipient context per session, opened
once", which a protocol implementation has to enforce itself. The harness now states both halves: the
repeat open on the same context must fail, and the reopen on a fresh context must succeed. If Phase 2
ever gets a "we replayed the credential frame and it failed" claim, this is the row that decides
whether the claim is about the library or about the session.

**(c) `credential.padding` is not a validation field.** The obvious negative rows — non-zero padding,
padding shorter than 250 bytes — were deliberately *not* added, because §7.1 tells the reader to ignore
the padding bytes. Adding them would make the Kotlin core stricter than the specification, which is
the same failure mode as the §4.8 boundary row that contradicted step 8 (D23): an implementation
tested against an over-strict corpus rejects valid input. `CREDNEG` therefore covers only what §7.1
states outright: wrong total length, wrong type byte, a length byte above 127, and a field that is not
valid UTF-8. The §7.2 session-prefix rule, by contrast, is enforced in code and checked across every
pair of ack rows in the corpus (20 derived checks), because there the spec states a rejection rule and
the corpus has no row for it.

## D26 - What "pin the image by digest" actually compares, measured on the relay image (2026-11-30)

The pinning rule for this project says: pin base images by digest, pin dependency artifacts by
checksum. Applying it to the image the project *builds* turned out to need a measurement first.

Rebuilding `relay/` twice from an unmodified working tree:

- image config digests: `sha256:721eed9556d1…` and `sha256:3a1e2fdc43b1…` - different;
- layer set (`RootFS.Layers`) over both images: `b688867691ace5fd22fc6f783f8f1f99394cd4055d061c6d48247bf3a2ca99a9` - identical.

So the layers are reproducible with the pinned base images, but `docker build -q` prints the image
*config* digest, and the config carries a build timestamp (`Created`, and BuildKit build refs). What
that means for the rule:

1. A digest recorded from a local `docker build -q` line is evidence about **that build**, not a
   comparison key across machines or rebuilds. Earlier entries in `docs/PROGRESS.md` record such a
   digest; they are correct as a record of one build, and they must not be read as "this build is
   reproducible". The comparable quantity is the layer set.
2. `docker-compose.yml` should pin the digest the **registry reports for the published image**, once
   publishing exists. The `publish-image` job is inert, so today there is no such digest to pin, and
   `deploy/compose.yml` pins the base images it pulls instead (`tailscale/tailscale:v1.104.7@sha256:…`).
   That is the part of the rule that can be honoured now, and it is honoured.
3. Attempting `SOURCE_DATE_EPOCH` (as a build arg) did **not** make the build deterministic in this
   environment; recorded as UNVERIFIED rather than as a recipe, because a build-reproducibility claim
   needs a registry push and two independent builds to mean anything.

The same measurement is why the CI smoke job's Node download was rewritten (commit a10c484): it
fetched `dist/latest/node-v22-linux-x64.tar.xz`, which is a 404 - `dist/latest` is Node 26 - and the
shape of the request was "resolve a moving tag, then hash whatever it moved to". It now pins
v22.23.4, the version the vectors job already runs, and checks the tarball against the checksum
nodejs.org publishes for that release: published and computed sha256
`1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce`.

## D27 - The read-idle deadline and the pairing window disagree; which side wins is a reviewer decision (2026-11-30)

Found by writing a test for a behaviour the relay has always had, rather than by changing it.

Measured facts, all from the shipped code:

- `relay/server.go` `readLoop`: `_ = p.conn.SetReadDeadline(s.now().Add(s.cfg.idleTimeout))` before
  every `ReadMessage`. The deadline is on **reads from that peer**, and it is refreshed only by a
  frame that peer sends.
- `relay/config.go`: `cfg.idleTimeout = 2*cfg.relayKeepalive + 5*time.Second`, i.e. **45 s** at the
  default 20 s keepalive; `IDLE_TIMEOUT_SECONDS` may set 10..600.
- `relay/server.go` `keepaliveLoop` and `sendPeerError` write frames *to* a peer. Writes do not
  reset that peer's read deadline.
- `relay/session.go` `keepaliveAllowedLocked`: 1 `keepalive` per 5 s, and the counter lives on the
  **session**, so whichever peer sends first consumes the slot for both.

Consequence: in a session where one peer sends nothing - which is the normal state of a phone
waiting for a user to read a confirmation dialog, and the pairing window of §4.8 allows an expiry
up to 150 s in the future - the relay drops that peer at the idle deadline with 1001, and the
session closes with it. Nothing in §5.3 or §5.4.2 requires a peer to send anything, so a
spec-following client is not protected from this.

The two new tests in commit 691723a pin the behaviour as it is (`TestReadIdleDeadlineDropsAPeerThatSendsNothing`,
`TestLegalKeepaliveFromOnePeerCannotSaveASilentPeer`) so that changing it later is a deliberate
edit with a diff, not a surprise.

Three ways out, in order of how much they change the protocol:

1. **Leave it.** A 45 s silence *is* a dead peer. Cost: a slow user loses the pairing and has to
   rescan the QR. Cheapest, and the current behaviour.
2. **Make peer liveness normative in the spec:** every peer MUST answer `relay_keepalive` with
   `{"type":"keepalive"}`. The §5.3 budget (1 per 5 s per session) comfortably allows one answer
   per 20 s keepalive from each peer. Cost: a new MUST in §5.3 and a client-side change in Phase 2.
3. **Make the relay hold the deadline open for the remaining session TTL.** Cost: a half-open
   session lives longer, which is a resource-exhaustion surface; the §5.6 rate limits and the TTL
   cap bound it, but it is the option with a security trade-off rather than a pure fix.

**Resolution (2026-11-30, DECISIONS D31):** option 3, in the form that does not extend any
session — the read-idle deadline was removed instead of extended, so a peer that is only waiting
for the other peer is bounded by the session lifetime it was already bounded by. Option 2 was not
adopted because it would add a normative obligation to clients that do not exist yet. Option 1
was rejected because the behaviour it keeps closes a spec-following client's session. B8 remains
open for the reviewer: the numbers in §5.3.1 are the proposal, the code and tests implement it.

## D28 — The 14-day rule becomes a measured gate, and three committed release dates in §3.2 were wrong (2026-11-30)

The rule ("no dependency newer than two weeks") was a sentence in §3.2 with dates attached to it.
Checking those dates against the registries that publish the packages found three of them wrong.

| Claim in §3.2 (written in `93377b9`, never re-read since) | What the registry says |
|---|---|
| `@hpke/core` last release **2026-11-18** | `1.10.1` published **2026-11-08T00:21:31.961Z**; nothing newer exists in the registry |
| `@hpke/dhkem-x25519` last release **2026-11-14** | `1.8.1` published **2026-11-08T01:04:32.499Z**; nothing newer exists |
| `@hpke/common` (transitive) not dated at all | `1.13.0` published **2026-11-07T21:53:42.059Z** |

All three pinned versions are also the registry's current `latest` tag, and the registry contains no
version published after the pin (`versions_published_after_the_pin: []` in
`docs/receipts/provenance/dates.json`). So the pins were already the newest available; the dates in
the document were simply not what the registry says. The direction of the error matters: the
unverified claim made the pins look **newer** than they are, which is the direction that would make a
reviewer relax the rule rather than tighten it.

Decisions taken:

1. **§3.5 exists** and states the rule as a measurement: cutoff date, age per pin, and the URL each
   date came from. §3.2 now says which packages are older than two weeks rather than asserting it in
   prose.
2. **The check is a gate, not prose.** `docs/receipts/provenance-summary.py --check` exits non-zero if
   a dated pin is younger than 14 days or has no verifiable publication date, and CI runs it
   (`provenance` job). It reads only `docs/receipts/provenance/dates.json`, so CI performs no network
   call: a pin becomes too new only when a human re-runs `docs/receipts/provenance-fetch.sh` +
   `trim-cache.py` and commits the result.
3. **Age and authenticity are separate claims.** `docs/receipts/verify-pin-content.py` answers the
   second question ("are these the bytes upstream says they are") for the vendored Go module, the npm
   lockfile hashes, the commit pin for `actions/checkout`, the Bouncy Castle jar, the Node tarball
   hash recorded in the smoke job, and the Kotlin compiler zip.
4. **No pin was changed by this task.** Every pin passes the age rule today (youngest:
   `tailscale/tailscale:v1.104.7` at 17 days). Changing a pin is still a deliberate human act (§12.4);
   this task only makes the rule checkable.

Rejected: fetching the registries from CI. It would make CI fail on network flaps and would let a
registry's *current* state silently redefine what "two weeks old" means for a pin committed months
earlier. The dated snapshot in `dates.json` is the record; re-measuring is a commit.

## D29 — What "verified against upstream" can and cannot mean here (2026-11-30)

Every upstream value used in §3.5 is published by the same party, on the same channel, that publishes
the artifact: JetBrains publishes `kotlin-compiler-2.2.0.zip.sha256` next to the zip, Maven Central
publishes `bcprov-jdk18on-1.87.jar.sha256` next to the jar, nodejs.org publishes `SHASUMS256.txt`
next to the tarball. Such a checksum detects truncation, a bad mirror, or a later replacement of a
download. It does **not** survive the publisher itself being compromised, and it is not a signature.

Measured variation across these registries, which is why the claim cannot be made uniform:

* `sum.golang.org` **signs** the `h1:` hashes for `github.com/gorilla/websocket v1.5.3`; that is a
  trust path separate from the module download (verified by `verify-pin-content.py`).
* Container registries report the digest of the manifest for the tag they serve, which is what the
  pinned digests were compared against (5 MATCH, 0 MISMATCH).
* Maven Central publishes a **detached PGP signature** (`tink-android-1.17.0.jar.asc`) for
  `tink-android` and no `.sha256` at all for it — the strongest provenance mechanism found in any of
  these registries, on the one artifact nothing in this repository uses.
* `go.mod`/`package-lock.json`/`actions/checkout@<sha>` pins are content-addressed or commit-addressed,
  which is stronger than a version tag but still says nothing about the publisher's honesty.

Consequence recorded rather than glossed: a Phase 0 task is to decide whether the project requires
detached signatures (and for which dependencies), because the registries in use do not offer them
uniformly. This run does not add a signing requirement to the spec; it records which pins have one.

## D30 - RFC 9180 erratum 7121 is recorded beside the vectors, not folded into them (2026-11-30)

The HPKE anchor in `docs/vectors/rfc9180-vectors.json` is a transcript of a published document, and a
published document is not necessarily its own last word. `docs/receipts/rfc9180/rfc9180-errata.html`
(sha256 `b4676f828846f5683c8a3a31e1a58f480fe63a0b83572f20e43cfac40888251c`) carries eight errata: six
Verified, two Held for Document Update. Exactly one names Appendix A.

Measured, from `docs/vectors/rfc9180-errata.mjs` over the committed page and the committed RFC text:

- Erratum **7121**, reported 2022-09-07, **Verified** 2026-01-28 by Nick Sullivan, replaces every X25519
  `skEm`/`skRm`/`skSm` in Appendix A with the RFC 7748 section 5 clamped form.
- It covers **12 subsections**, which is derived rather than assumed: `docs/vectors/rfc9180-rfc-text.mjs`
  records the ciphersuite of each of the seven Appendix A groups from its heading (A.1-A.2 and A.7 are
  `DHKEM(X25519, HKDF-SHA256)`, A.3-A.5 are P-256, A.6 is the export-only group), and the erratum names
  exactly the 12 X25519 key subsections of A.1, A.2 and A.7. A.5 is P-256, and no P-256 value is touched.
- That is **30 published values**. Applying `b[0] &= 0xf8; b[31] &= 0x7f; b[31] |= 0x40` to each published
  scalar reproduces the erratum's replacement byte for byte, all 30 times.
- Neither published source carries the correction: the RFC text and the CFRG `test-vectors.json` both still
  print the derived (unclamped) scalar. So for A.1.1 the sources say `skRm = 4612c550...4e8ac8` while the
  erratum says it should read `4012c550...4e8a48`.
- The correction does not move anything a peer sees. Clamping masks bits X25519 masks during the scalar
  multiplication anyway, and `node:crypto` (not hpke-js, not Bouncy Castle) derives the identical `pkEm`
  and `pkRm` from both scalars. Bouncy Castle's own `serializePrivateKey` output is byte for byte the value
  the erratum publishes, which `verify-cross-impl.mjs` now asserts instead of stating.

Decision: **the fixture keeps what was published, and the correction is stored beside it** -
`docs/vectors/rfc9180-errata.json` plus `anchor.errata` in the fixture. Substituting the clamped scalars
would have produced a vector set that matches no published document, and a diff that looks like a hand
edit: precisely the thing §11 is supposed to make impossible. It would also have hidden the one genuinely
interesting fact here, which is that a conformance claim against RFC 9180 is a claim against a document
with an open correction.

Consequences: §11.2 now states the erratum and the two-source basis; `docs/vectors/jvm/HpkeInterop.java`
cites it at the point where the two serializations are printed; the clamping and public-key helpers moved
into `docs/vectors/x25519-clamp.mjs` so the errata gate and the cross-implementation gate use one
implementation of RFC 7748 section 5, not two; and coverage of the erratum is read from the parsed RFC
headings rather than from a hard-coded list of sections.

What would reopen this: if the RFC Editor republishes Appendix A with clamped scalars, the pinned digests
of `rfc9180.txt` and `test-vectors.json` move, `docs/receipts/rfc9180-fetch.sh` refuses to overwrite the
committed sources, and both fixtures have to be regenerated and re-pinned by a human.
## D31 - The §5.3.1 phase-deadline table replaces the single read-idle deadline (2026-11-30)

D27 recorded the defect; this records what was built instead, and what the build actually proved.

**Chosen shape.** §5.3.1 is now a table of eight rows, each with an anchor event, a deadline, a
close code, a `relay_error` code and (for two rows) an env override. Three rules do the work:

1. A deadline is **armed by the protocol event that opens a phase and cancelled by the event that
   closes it**. `session.armPhaseLocked` is called from `handleCreate`/`attachPhone`/`completeExtAuth`/
   `forward`, and a timer is stopped by the event that ends its phase (`completeExtAuth` cancels the
   phone's row-B wait timer, a binary frame cancels row D/F). Nothing else touches a deadline.
2. **Rows C and E have no timer at all.** An authenticated extension waiting for a phone, and a
   phone waiting for an ack, are bounded only by the §4.8 lifetime. This is the direct answer to
   D27: the relay writes `relay_keepalive` to a peer for exactly as long as that peer's session is
   alive, and the connection is not considered stale because it is quiet.
3. **The lifetime wins a tie.** `armPhaseLocked` refuses to arm a phase whose deadline is not
   strictly inside the remaining lifetime, so a session is closed by the reap loop with
   `session_expired` rather than by a phase timer that would have fired at the same instant. Which
   reason a client sees is then a property of the spec, not of goroutine scheduling.

**Why this is the safer side of D27's three options.** No bound was loosened: the TTL cap is still
120 s, the §5.6 rate limits are unchanged, and every phase that previously had a deadline still has
one. Option 2 would have added a MUST for Phase 2 clients; option 3 as literally worded would have
extended how long a half-open session lives. What was done extends nothing.

**Row B is not the bug it looked like, and the receipts say so.** `task3-01-old-code-behavior`
shows the 3.3.0 relay already behaved correctly for a 1 s session TTL with a 10 s attach window:
the phone was closed at 1.00 s with 1013 and `no_extension_attached` because the *socket* deadline
of `socketReadDeadline` was bounded by the expiry. Capping the row-B window at the remaining
lifetime is therefore explicit ordering and tidiness, not an observed behaviour fix: it removes the
window in which the attach timer wins the race against the reap loop at a TTL near 10 s, which made
the reported reason scheduling-dependent. The claim recorded here is only that.

**Two real defects were found by the row tests, not by reading the code:**

- `handleCreate` never called `sess.bindServer(s)`, so `session.srv` was nil and *no* phase
  deadline could ever be armed. The row A test passed for the wrong reason: the extension's 3 s
  window was enforced by the read deadline taken directly in `serveExtension`, and every other row
  was silently unenforced.
- The phase-timer callback ran `srv.phaseTimeout` while holding `session.mu`, then the same lock
  was taken again by `closeSession`. It did not deadlock (no lock order violation: `store.mu` is the
  leaf), but it made a timer callback take a server method that could grow into one. The callback
  now captures the deadline it was armed with and logs a `phase_deadline` WARN carrying `log_ref`
  and the row name; the session then closes through the normal path.

**Keepalive budget is per peer.** `session.keepaliveAt` was a session-level 1-per-5-s slot, so the
phone's first keepalive consumed the extension's allowance and the extension was closed with
`frame_rate_limited`/1008 for doing the one thing §5.4.2 permits. The counter is now on `peer`, and
the relay's own `relay_keepalive` writes never touch it (§5.3 rule: a write to a peer is not a frame
from a peer). This was found by the row-D test, which sends a legal keepalive from the live peer
while the silent peer's deadline runs.

**`IDLE_TIMEOUT_SECONDS` is rejected, not ignored.** A deployment that still sets it exits at
startup with a message naming the replacement knobs. Silently ignoring it would have left operators
with a compose file whose documented knob does nothing, which is how a removed deadline survives.
`main.go` still sets an `http.Server.IdleTimeout` of `2*RELAY_KEEPALIVE_SECONDS+5s`; that bounds
non-upgraded HTTP keep-alive connections on the listener and is documented as outside §5.3, because
it is not a pairing deadline.

**Test infrastructure finding, worth keeping.** gorilla/websocket v1.5.3 makes a connection
unreadable once a read attempt hits its read deadline: the `i/o timeout` is sticky and a later
`SetReadDeadline` does not recover it. Every "assert nothing was sent in this window" helper built
on a short read deadline therefore poisons the connection for the rest of the test. `expectNoClose`
was deleted for that reason; `waitForClose(conn, within)` reads with one generous deadline and
returns the close code, the time it took, and the control frames seen on the way, so "not dropped
early" is a lower bound on the close's arrival and "still being written to" is an observed frame.
The four failures before the final green run were all this bug, not the relay: the diagnostics in
the scratch harness showed row C's extension surviving to the TTL with `relay_keepalive` frames
arriving, then `session_expired`, then 1013.

**What would reopen this:** a real device measurement showing a phone legitimately needs more than
10 s between joining and sending the credential (then row D's default moves, which is why it is a
knob); or a decision that peer liveness is normative after all (option 2 of D27), which would add a
row to this table rather than resurrecting an idle deadline.

Option 2 looks like the intent of §5.4.1's "a peer liveness frame is the `{"type":"keepalive"}`
frame of §5.4.2" - the frame exists, but no rule requires anyone to send it. Choosing between 1, 2
and 3 changes either the spec or the client contract, so it is left for the Phase 0 sign-off
(B5) rather than decided in this run.

## D32 - One shared A-label grammar replaces the corpus divergences list; `java.net.IDN` leaves the reference (2026-11-30)

D25 closed the §7.4 divergence problem the only way available at the time: two candidates the two
stacks disagreed on were put in a `divergences` array with `reject_via:
"shared_corpus_divergences_list"`, and implementations were told to reject them because the corpus
names them. That is list membership doing the work a parser should do, and it does not scale: every
future punycode disagreement would need a new entry, and an implementation that agrees with the list
by accident is indistinguishable from one that never checks anything.

Measured first, on the pinned JDK image (`eclipse-temurin:21.0.5_11-jdk@sha256:d59ca496…`):

- `java.net.IDN.toASCII` returns ASCII input **unchanged** and does not validate it: it hands back
  `a_b`, `a--b`, `-a`, `a-`, `""`, `xn--`, `xn--a-`, `xn--mnchen3ya`, `xn--xah292c` and `xn--b0g500b`
  as given, and throws for none of them. `IDN.toUnicode` does decode and does reject some of them.
- So `IDN.toASCII` cannot be the deciding rule for an `xn--` label: every case this corpus argues
  about is one it passes through. The Kotlin-side reference therefore drops it entirely, and §7.4
  names `java.net.URI` plus the shared grammar instead.

Then the grammar, implemented twice - `docs/vectors/punycode.mjs` (TypeScript side) and the matching
block of `docs/vectors/jvm/OriginCanonicalise.java` (Kotlin side) - RFC 3492 decode/encode plus: LDH
labels only; the IDNA2008 hyphen rule (no leading or trailing hyphen, no hyphen in both the third and
fourth position, which is why `ab--cd` is rejected and `a--b` and `exa--mple` are accepted); an
encoding part matching `[a-z0-9]+(-[a-z0-9]+)*`; a decode that neither truncates nor overflows the
RFC 3492 accumulator; decoded values that are Unicode scalar values (at most U+10FFFF - RFC 3492's
accumulator allows more, which is how `xn--999999999999999999999999999999` was found); no decoded
value in the disallowed class table of D33; a decoded label that is non-empty with no leading,
trailing or doubled delimiter; and NFC of the decoded label re-encoding to the identical bytes.

Two choices are deliberate:

- **DAMP is 700, not 70.** The published RFC 3492 bias-adaptation constant was checked against the
  published algorithm rather than remembered. A wrong DAMP silently changes which encodings are
  canonical, and canonicality is the whole point of the last rule.
- **Class check, not a permitted-script check.** An IDNA2008-strict `L* + M* + Nd` variant would have
  rejected `xn--a-ecaa` (U+00A5 U+00A5 U+0061, `Sc`) and other labels the corpus already accepts as
  positive vectors. Choosing the stricter rule would have moved vectors in a direction nobody asked
  for, so the grammar only rejects what is unambiguously unusable (D33).

Measured effect on the corpus: the two inputs that used to sit in the `divergences` array now fail
the grammar on both sides - `xn--xah292c` decodes to U+009B U+0759 U+0097 (C0 controls) and
`xn--b0g500b` to U+2AA2 U+20C5 (unassigned) - so both are recorded as `rejected_by_both_stacks`.
Regeneration reports `candidates: 141`, `accepted_cases: 86`, `reject_cases: 98`,
`stack_disagreements: 0`, `PASS 184/184` on the Node side and `PASS 184 cases, 0 failures` on the JVM
side, and `gen-origins.mjs` exits non-zero if `stack_disagreements` is ever non-zero. The
`divergences` array and every `reject_via` field are gone, and `check-doc-vectors.mjs` now fails if
either reappears.

The grammar was then differential-fuzzed rather than spot-checked: `node docs/vectors/fuzz-origins.mjs`
(seed 20261130) builds 1517 labels - valid punycode round-tripped through the codec, mutated
encodings, and hand-written noise shapes - and compares the Node grammar with the Java grammar
running in the pinned JDK image. Result: `FUZZ PASS 1517 labels, 0 disagreements`, with the verdict
tally `ok 527, punycode_shape 484, punycode_truncated 235, punycode_code_point 200,
punycode_not_scalar 61, punycode_not_canonical 7, punycode_overflow 3`. That gate is what found the
missing scalar-range check: the Node codec threw `RangeError: Invalid code point 11884607` where the
Java side reported `punycode_not_scalar`.

## D33 - The disallowed host-label code points are a committed table, not each runtime's Unicode tables (2026-11-30)

The grammar of D33 has to decide whether a decoded code point is usable in a host label, and the two
runtimes do not have the same answer available: the pinned Node image is **Unicode 17.0** (Node
22.23.4, ICU 78.2) while JDK 21 - which is what Android's `java.lang.Character` behaviour is being
mirrored - is **Unicode 15.0**. A rule expressed as "ask your own Unicode tables" is a rule with two
different implementations, which is the exact failure mode §7.4 exists to prevent.

So the answer is a file: `docs/vectors/unicode-label-classes.tsv`, 742 ranges in 748 lines (6 `#`
header lines, then `start<TAB>end` in lowercase hex padded to five digits, pure ASCII), generated by
`docs/vectors/gen-unicode-label-classes.mjs`, whose `--check` mode is part of the doc gate. The header
records `Unicode 17.0, Node 22.23.4` so the table's own provenance is in the file, and both references
read it: `readLabelClasses` in `punycode.mjs` and `loadLabelClasses(Path)` in
`OriginCanonicalise.java`, each with the same binary search over the same sorted ranges.

Disallowed classes, chosen to be the set no DNS label can carry:

- `Cc` C0 and C1 controls, `Cf` format characters (U+200B zero-width space is the one that the fuzz
  gate reaches most often), `Co` private use, `Cs` surrogates, `Cn` unassigned (this is what rejects
  `xn--b0g500b`, whose U+20C5 is unassigned);
- `Zs` space separators, `Zl` U+2028, `Zp` U+2029;
- the Unicode noncharacters: U+FDD0-U+FDEF and any code point whose last hex digits are `FFFE` or
  `FFFF`.

Deliberately **not** disallowed: scripts, categories, or combining-mark counts. `Mn` combining marks
are allowed - `xn--e182hba` (U+0430 U+0301 U+0430) round-trips to a canonical A-label and is kept as a
positive vector - because "is this a sensible domain name" is a registry question, and "would these
bytes mean the same host in two implementations" is the question this protocol answers. `Sc` symbols
(`xn--a-ecaa`) and Emoji (`xn--e28h`, U+1F600) stay accepted for the same reason; the WHATWG parser
accepts both, so rejecting them here would be a new restriction rather than a closed divergence.

**Consequence to remember:** a Unicode upgrade changes the table only when someone regenerates it, and
`--check` fails loudly if the committed table and the generator disagree. That is the intent - a Unicode
version bump becomes a reviewed corpus change with a visible diff, not a silent shift in what two
runtimes reject.

## D34 - The label table's pinned identity is the Unicode version, not the runtime that computed it (2026-11-30)

D33's header sentence - "The header records `Unicode 17.0, Node 22.23.4`" - made the gate unrunnable, and
the failure is worth recording because the two halves of it were each easy to miss.

**Symptom, measured (`task4-02-docgates-b31562f`, run at `b31562f`):** the host run of
`gen-unicode-label-classes.mjs --check` passed, and the same check inside the pinned CI image exited
non-zero (`punycode-pinned-status: 1`). A gate that is green on a laptop and red in CI is worse than a
red gate: it looks like a machine problem.

**Cause:** `--check` is a byte-for-byte comparison against the committed file, and the committed file's
header named the runtime that produced it. That table was generated by a developer host running Node
22.22.1 and so says `Node 22.22.1`; the pinned CI image is Node 22.23.4 and regenerates the same ranges
under a header saying `22.23.4`. The table content was never in question - the header was.

Measured on 2026-11-30: `process.versions.unicode` is **17.0** in the host Node 22.22.1 and **17.0** in
the pinned image Node 22.23.4, and the 742 data rows generated by each are byte-identical (`cmp` over the
`grep -v '^#'` bodies: identical, 742 ranges). Two Node releases, one Unicode version, one table.

**Second half of the defect:** the writer who started the fix edited the generator's header text and ran
out of time before regenerating the committed table. At the next HEAD the generator and the committed file
disagreed in *both* runtimes, and the check's diff report pointed at line 13 - a data row - because the
new header is three lines longer, so every data row shifted by three. A byte-exact comparison of a file
whose header length changed reports a content difference. That is why the fix below regenerates, rather
than edits, the table.

**Decision:**

- the header states the Unicode version, which is what the table is a claim about, and says in words that
  the runtime is printed by the generator rather than stored in the artifact;
- the committed table is what the generator produces, regenerated whenever the generator or the pinned
  image changes - `node docs/vectors/gen-unicode-label-classes.mjs` then `git diff` - not hand-patched;
- the authoritative run of `--check` is the one inside the pinned image, which is what CI runs
  (`vectors` job); a host-node pass is a developer convenience, never a verified claim.

**Consequence to remember:** a gate that compares generated text must not embed the identity of the
machine that generated it, or the gate is comparing machines instead of artifacts. If a runtime
identifier belongs anywhere, it belongs in the receipt next to the run, not inside the fixture.

## D35 - CI regenerates the origin corpus and the A-label differential in three pinned steps (2026-11-30)

Run 2's shared grammar (D32/D33) had three reference implementations and only two of them were gated in
CI: the corpus itself was committed and *checked* (`check-origins.mjs` re-runs the Node stack over it), but
nothing in CI regenerated it from the JVM stack, and the 1518-label grammar differential
(`docs/vectors/fuzz-origins.mjs`) ran only on a developer machine. A corpus nobody regenerates is a corpus
whose second stack is asserted.

**The obstacle is structural, not conceptual:** a container that is running Node cannot start another
container, so `gen-origins.mjs --jvm-docker` and `fuzz-origins.mjs` (both of which shell out to `docker`)
cannot run as a CI step inside the pinned Node image. The fix is three steps against one shared directory,
with two small harness flags rather than a nested-daemon hack (no Docker socket mounted into a build
container, no installing a second toolchain into a pinned image):

1. `gen-origins.mjs --prepare-only` derives `docs/vectors/jvm/candidates.tsv` - a generated file,
   deliberately gitignored - and copies `OriginCanonicalise.java`, `OriginCorpus.java` and the pinned code
   point table into `--jvm-build-dir`;
2. a pinned JDK step compiles them and writes `java OriginCorpus --emit candidates.tsv` into
   `docs/vectors/jvm/java-results.tsv`;
3. `gen-origins.mjs --jvm-none` merges the two stacks and validates the corpus, then a fourth JDK step runs
   `java OriginCorpus --check origins-corpus.tsv` over the corpus Node just produced, and a final step
   fails if `docs/vectors/origins.json`, `origins-candidates.json` or `unicode-label-classes.tsv` changed.

`fuzz-origins.mjs` gets the same shape: `--emit-jvm-cases` writes the seeded label list (a function of the
seed alone) beside the JVM driver, the pinned JDK judges it, `--jvm-results` compares. The label set is
regenerated by the third step, so a JVM verdict with no matching Node label is a mismatch, not a pass.

**Verified locally by running exactly that sequence** (`task4-03-ci-mode`): 143 candidates
-> 188 cases, 0 disagreements, corpus byte-identical to the committed file after regeneration
(`git diff --exit-code` clean), JVM-side `--check` `PASS 188 cases, 0 failures`, and the grammar
differential `FUZZ PASS 1518 labels, 0 disagreements` with the same per-reason tally the Docker mode
produces (528 ok, 484 shape, 235 truncated, 200 code point, 61 non-scalar, 7 non-canonical, 3 overflow).
The old `--jvm-docker` path still works and is what a developer runs; the three-step path is what CI runs,
and both were run here rather than assumed.

**Consequence to remember:** "the gate exists" and "CI runs the gate" are different claims. Every gate that
needs two toolchains needs an explicit multi-step shape, and the step that *regenerates* is what catches a
stale committed artifact; the step that only *checks* cannot.


## D36 - A gate is its exit status, and a quote is a gate too (2026-11-30)

Task 4b audited every harness this repository uses to convince itself it is correct. Four mechanical
rules came out of that audit, and all four are now enforced by
`docs/receipts/check-ci-status-propagation.py`, which runs on the CI workflow file and, in `--shell`
mode, on the committed harnesses.

**Rule 1 - a red row that exits 0 is not a gate.** Every harness here ended its `run()` helper with
`return 0`, and `run-hpke-interop.sh` set `rc=${rc:-1}` *after* printing the failing line, so the value
was already 0 and could never become 1. Both now aggregate the failing gate names into `FAILING` and
exit non-zero (`GO_GATE_FAILURES:n …`, `DOC_GATE_FAILURES:n …`).

**Rule 2 - read the status from the command, not from the last thing that touched the pipe.**
`gate 2>&1 | tail -3` followed by `${PIPESTATUS[0]}` reads `tail`'s status: `PIPESTATUS` is reset by
every command that runs afterwards, and the `echo` on the next line had already reset it. In
`run-doc-gates.sh` the same shape made a genuine compose refusal look like an acceptance, because
`REFUSAL=$?` after `docker compose config | head -4` is head's status. Now the status comes from the
assignment (`out=$(…); rc=$?`) or from `PIPESTATUS[0]` on the line where the pipeline ran.

**Rule 3 - a container shell needs `bash -c`, not the default `/bin/sh`.** In both pinned images `/bin/sh`
is dash, and dash aborts on `set -o pipefail`, which is how a gate could die halfway and leave the
harness reporting the previous command's status.

**Rule 4 - an apostrophe inside a single-quoted container body closes the body.** This is the one that
cost the most time and the easiest to write by accident. `bash -c '…'` is one argument; a `'` anywhere
in it - including one in a comment, as in "the module's vendor tree" - ends that argument. Everything
after it then runs in the runner shell, and the container is left holding half a script. The live
symptom in `run-go-gates.sh` was `go: command not found` from the host and `test functions: 0`: a fuzz
stage with zero targets, which passes by doing nothing. The same shape was latent in `ci.yml`, and
`env GOFLAGS='' …` is a hidden instance of it: two adjacent quotes are not an empty-value splice, they
are a close and a reopen.

**The rule adopted:** no apostrophes inside container bodies, no exceptions. Only the
`'"$VAR"'` splice is legal, because there the quote touches a double quote and concatenates instead of
closing. Prose in container comments is written without contractions.

**Verified:** the meta-gate reports `CI_STATUS_PROPAGATION_OK` for `ci.yml` (37 commands, 13 container
shells) and for all seven committed harnesses; three mutants built from the real text - an apostrophe
in a CI comment, a second one, and an apostrophe in a harness comment - each exited 1 naming the line
(`docs/receipts/task4b-01-canary.log`, `task6-06-docgates`). Canary run 1 measured 20
PASS / 14 FAIL against the harnesses as they were at `c59c539`, which is what "the harness was not a
gate before" looks like in numbers.

**Consequence to remember:** an unchecked command substitution feeds rule 2 a second time - a `for`
loop over a command that failed runs zero iterations and exits 0 - so the counts gates depend on are
asserted, not assumed (`EXPECT_FUZZ_TARGETS=5`, `FUZZ_TARGET_COUNT_LOW`).

## D37 - `TRUSTED_PROXIES`: the peer address decides, not the header (2026-11-30)

§5.1.1 said the relay trusts `X-Forwarded-Proto` and `X-Forwarded-For` when `REQUIRE_TLS_HEADER=true`.
That is a rule about a header, and a header is chosen by whoever sends it: any client that could reach
the relay directly could assert `X-Forwarded-Proto: https` and satisfy the transport rule, pick its own
rate-limit key with `X-Forwarded-For`, and - behind the Tailscale sidecar, which forwards to the relay
over the tailnet - obtain a certificate for an `@` origin it was never issued (§12.1 attack 2).
`REQUIRE_TLS_HEADER=true` therefore proved that the operator had switched something on, not that a
proxy had seen the request.

**Decision.** A new row, `TRUSTED_PROXIES`, is a comma-separated list of CIDR prefixes or bare
addresses. Both header rules now depend on the peer's address, not on the switch:

1. `X-Forwarded-Proto` counts only when the TCP peer is inside a named prefix **and** the header says
   `https`. No prefix named, no header accepted, so `REQUIRE_TLS_HEADER=true` with an empty
   `TRUSTED_PROXIES` means "plain HTTP is refused, full stop" - the fail-closed reading of §5.1.1.
2. `X-Forwarded-For` is read only when a proxy is named, and no longer depends on
   `REQUIRE_TLS_HEADER` at all: rate-limit spoofing is a separate problem from transport, and a plain-
   HTTP deployment that terminates a sidecar on the same host should still be able to name it.
3. Parsing is strict in the ways that matter: every entry must name an address, `0.0.0.0/0` is refused
   with `would trust every address; name the proxy instead`, prefixes are stored `Masked()`, a bare
   address becomes /32 or /128, zones are dropped, and every error text names `TRUSTED_PROXIES`.
4. `main.go` logs the count and, when it is zero while `REQUIRE_TLS_HEADER=true`, warns
   `no_trusted_proxies_named`, because that combination is the one operators land in by accident.

**What this changes for a deployment.** tailscale-only (no host port): leave `TRUSTED_PROXIES` unset,
and keep `REQUIRE_TLS_HEADER=false`, since nothing in front of the relay speaks HTTP. Reverse proxy on
the same host: name it (`TRUSTED_PROXIES=127.0.0.1`) and set `REQUIRE_TLS_HEADER=true`. Both postures
are now tested rather than described.

**Verified (`task6-02-go`, `GO_GATES_ALL_GREEN`, exit 0):** 55 test functions and 5
fuzz targets - five new `proxy_test.go` cases (`TestForwardedProtoNeedsANamedProxy`,
`TestForwardedProtoFromAnUnaddressedPeerIsRefused`, `TestForwardedForNeedsANamedProxy`,
`TestTrustedProxiesConfiguration`, `TestOriginCheckedBeforeUpgrade`) and two existing tests rewritten,
because `TestRequireTLSHeaderRefusesCleartext` and `TestForwardedForOnlyTrustedBehindTLSSidecar` had been
asserting the old semantics: the first sent `X-Forwarded-Proto: https` from the test process itself, and
the second trusted `X-Forwarded-For` whenever the switch was on. A test that asserts the unsafe behaviour
is how the unsafe behaviour stays plausible, so the rewrite is part of the decision, not a side effect.
go vet, staticcheck and `gofmt` clean; 15 s of fuzzing across all 5 targets.

**Not yet done, stated as the exact next step:** the documentation half is untouched. `docker-compose.yml`
still publishes only through the sidecar, the README has no reverse-proxy setup, `.env.example` has no
`TRUSTED_PROXIES` row, and §5.1.1/§5.6 still describe the header rule rather than the peer rule. The
smoke suite now has a `tls-unnamed` group that runs `REQUIRE_TLS_HEADER=true` with no proxy named and
asserts the refusals (`task6-07-smoke`); the spec text that group encodes has to move
into §5.1.1 before the version bump to 3.4.0-draft can be called finished.

## D38 - Committed evidence names no machine (2026-11-30)

The push to the private repository turned a latent question into a measurable one: this repository's
proof is its receipts, and a receipt is a record of one machine running one gate. Two different leaks
were found in `git ls-files`, and neither was in the harness code itself.

- **An account name.** 21 occurrences of `/home/<user>/` across 11 tracked files at the
  `overnight/fixes` tip: two prose lines (`docs/BLOCKERS.md`, `docs/DECISIONS.md`) and the rest inside
  committed receipt logs (`task8-22-scrub-count` counts them per occurrence over the
  `HEAD` blobs; the tally made while scrubbing said 22 across 20 files, and the blob recount is the one
  to trust). The harnesses had always resolved their scratch directories from `${SCRATCH:-$HOME/.cache/...}`;
  the username reached the log only when a harness printed the *resolved* path.
- **One checkout path.** 21 occurrences of the absolute path of this working copy across 14 tracked
  files, including four harnesses that *defaulted* `REPO` to it (`run-doc-gates.sh`,
  `run-ci-mode-gates.sh`, `run-canary-gates.sh`, `rfc9180-negative-controls.sh`). That is not only
  private, it is wrong on every other machine, the CI runner included: the harness would have had to be
  overridden to run at all.
- `cd43dd7`, the commit that is already public, contains neither. The username has never been pushed.
- `main` (`99ae02e`) contains neither either: the leak is confined to the `overnight/*` branches.

**The rules adopted.**

1. A harness locates the repository from its own path: `REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"`.
   An override (`REPO=…`) is still honoured.
2. A path that a harness *prints* is printed in portable form, `${HOME}/.cache/...`, never the resolved
   value. `portable()` in the harnesses and a `$HOME` filter in `run-canary-gates.sh`'s `say()` do this;
   the work itself continues to use the resolved path. Node generators print
   `path.relative(process.cwd(), …)` for the same reason.
3. Committed prose and receipts use `/home/.../` for an elided home directory: an elision names nobody,
   so it is neither a leak nor something the gate should flag when it re-reads the file.
4. `docs/receipts/check-no-machine-paths.py` enforces all three over every text file in the tree, and
   asserts how many files it actually scanned. It runs in CI and inside `run-doc-gates.sh`.

**Rule 3 generalised, and where it still has to be applied.** A gate that scans zero files, parses zero
scripts or fuzzes zero targets passes by doing nothing, so each gate now states a minimum count:
`MACHINE_PATH_SCAN_TOO_SMALL`, `SHELL_PARSE_SWEEP_TOO_SMALL`, `FUZZ_TARGET_COUNT_LOW`, and the existing
"checks executed" rows the vector gates already print. The older gates in `run-doc-gates.sh` still
inherit their counts from whatever the pinned image printed; adding an explicit floor to each of those
rows is the remaining half of this rule.

**Verified here:** `task8-01-docgates` (`DOC_GATES_ALL_GREEN`, `shell scripts parsed: 11`,
`MACHINE_PATH_SCAN_OK … 154 files`, `CI_STATUS_PROPAGATION_OK 38 commands, 13 container shells`);
`task8-06-metagate` (rule 4 over all 11 committed shell scripts, each exit 0);
`task8-05-ci-mode` (`CI_MODE_GATES_ALL_GREEN`) and `task8-02-rfc9180-negative-controls`
(`NEGATIVE_CONTROLS_ALL_CAUGHT`) after those two harnesses were edited; the two new gate rows are canaried
by injecting an expanded home path into a mirrored `docs/BLOCKERS.md` and an unterminated `if` into a
mirrored `docs/smoke/run-smoke.sh`. Every harness this decision edited was then run again from the edited
tree: `task8-19-ci-mode`, `task8-20-docgates` (`DOC_GATES_ALL_GREEN`, 178 files scanned),
`task8-13-go-gate-15s` (`GO_GATES_ALL_GREEN`) and `task8-21-canary` (`CANARIES_PASS=42 CANARIES_FAIL=0`).

**Limit stated plainly, because it is the part a reader is most likely to miss:** the scrub is textual
and applies to the tips of the branches. The commits before it are still reachable, and pushing full
history to the private repository publishes the pre-scrub blobs — 21 account-name occurrences and 21
checkout paths at the `overnight/fixes` tip before the scrub, 2 more on `overnight/phase1` and 4 more on
each `overnight/phase2-draft*` tip, which the scrub does not reach because those branches are drafts that
must not be merged. Removing any of it from history would mean rewriting history, which this project does
not do. The account name is a local Linux username, not a credential or a GitHub identity, and nothing
secret was found in the separate secret scan (63 matches over all commits, 7 distinct locations, all of
them the `.env.example` placeholder and quotes of it).

## D39 - A check has to be shown able to fail, including the checks about checks (2026-11-30)

Run 3 built a gate for D38 and then had to prove the gate was not decoration. Three findings, all of
the same shape: a check that cannot fail is worse than no check, because it reads like evidence.

**1. A pre-fix shape is pinned to a commit, never read from `HEAD`.** Two canaries compare "the harness
before the fix" with "the harness in the working copy", and both took the pre-fix side with
`git show HEAD:<path>`. `HEAD` is the fixed code. `go-harness-prefix-swallowed-test-failure` therefore
extracted a harness with `set -eo pipefail` in every container body, could not reproduce the swallow, and
failed loudly. The lint canary next to it did not fail, which is the important part: the fixed `ci.yml`
carries the old `test -z "$(gofmt ...)"` shape **inside the comment explaining why it is wrong**, so the
filter `"gofmt" in l and "test -z" in l` returned a comment, the "pre-fix" script became `set -e`, one
comment and `echo PROOF_OF_SWALLOW`, and it exited 0 on an unparseable file for a reason unrelated to
gofmt. A canary that passes because its input is the wrong input reports a guarantee it never measured.

Adopted: `PREFIX_GO_COMMIT=15eb40f5eca878b6f42f0c627c7eafa6086d4fe3` (the last revision of
`docs/receipts/run-go-gates.sh` with no `pipefail`) and
`PREFIX_CI_COMMIT=b7ba00e0197ae2e734f17dae48b9e5b13ae39446` (the last `.github/workflows/ci.yml` whose
lint step holds a real `test -z "$(gofmt ...)"` command), each with a guard that the extracted text still
has the shape the canary expects: no `pipefail` in the Go harness, the extracted lint line is a command
rather than a `#` comment, and the pre-fix block does not already contain `GOFMT_CRASHED`. If a pin stops
pointing at the shape it names, the canary says so instead of passing.

**2. A report about a leak must be publishable, and refusing to publish is not the same as reporting.**
`docs/receipts/check-no-machine-paths.py` prints its own findings through `redact()`, and
`redaction_is_sufficient()` re-checks each printed line with the same rules before printing it. Three defects
were found by planting leaks in a file and reading what came back:
- two elision passes written against the original text instead of each other's output, which undid the first
  elision and printed the leak; and a `C:\Users\<account>\` shape invisible to both passes (they match a
  leading slash), where the gate hit its own safety check and aborted the scan, leaving 15 other findings
  unreported (`task8-18-machine-paths`);
- an elision whose replacement swallowed the trailing slash its leak ended with, which is also the slash the
  *next* leak starts with: `redact()` turned `/home/<account>/home/<account>/x` into `/home/.../home/<account>/x`,
  and the second leak was then invisible to every later pass (`task8-23-redaction-nesting`
  measures this against a copy of the pre-fix gate, with the pre-fix `redaction_is_sufficient()` reporting that
  the leaked line was safe);
- `search()` where `finditer()` is required, in the scan and in the re-check: a line can carry an elision and a
  real leak, and the first match would have been the harmless one.
Now the passes are applied to each other's output, repeated to a fixed point, the trailing slash is a lookahead
so an elision cannot eat the next leak, the Windows shape is elided with its separators intact, and a line that
cannot be made safe is reported as `REDACTION_INSUFFICIENT, line text withheld` while the scan continues and the
run still exits 1. Fourteen detector controls run on every invocation, four of them about the redaction itself.

**3. A planted defect has to be committed where the gate can see it.** Four gates in
`run-doc-gates.sh` decide drift by comparing a regenerated artifact against what the tree already contains.
Mutations applied to the working files of a scratch worktree, but left uncommitted, are invisible to exactly
those gates: they compare against `HEAD`, and `HEAD` was clean. `commit_defects()` commits the mutations
inside the detached worktree, which is what made `origins-candidate-case`, `vectors.json`,
`cross-impl-bc.json` and `unicode-label-classes.tsv` drift be detected (`DIFFERS` on one side,
`artifact-identical` on the clean side, one canary row per direction).

**Void evidence is labelled void.** `task8-16-fuzzcontrol-repeat` records six attempts
that never fuzzed anything: the scratch tree was the repository root, which has no `go.mod` (the Go module
is `relay/go.mod`), so every attempt failed at setup. It is kept and marked, rather than deleted, because
the reason it was wrong is the same reason `run-go-gates.sh` mirrors `relay/` flat into `/work`.

**Verified here:** `task8-18-machine-paths` (four planted leak shapes, all four reported redacted, gate
output itself clean), `task8-23-redaction-nesting` (the same probe run against a copy of the pre-fix gate
and against the fixed one: the pre-fix report contained 1 line naming this account, the fixed report contains 0,
both leaks reported in both runs), `task8-21-canary` (`CANARIES_PASS=42 CANARIES_FAIL=0`, `CANARY_RUN_OK`,
including the two canaries that were vacuous an hour earlier and the extraction line they measured),
`task8-24-docgates` (`DOC_GATES_ALL_GREEN`, `machine-paths-status: 0`, 182 files scanned, 11 detector
controls, 11 shell scripts parsed, 38 CI commands and 13 container shells).

**Not fixed by this decision:** `task8-08-go-gate` records one `FuzzControlFrameShape`
failure that 10 further runs and the corpus forensics in `task8-14-fuzz-corpus-forensics` did not
reproduce, with no crasher written. It is carried as `B9` in `docs/BLOCKERS.md`, not folded into the green
sweep.

## D40 - A check must keep the evidence that would let a later run audit it (2026-11-30)

D39 is about a check being shown able to fail. B9 shows the other half: a check can fail for real and the
harness can throw away everything needed to audit that failure afterwards. Two independent destructions happened
to the same event, the only fuzz failure this repository has recorded:

1. **the log was truncated.** The stage piped each target through `tail -3`, so the receipt kept the `--- FAIL`
   header and the package summary and discarded the assertion text and the printed input. Fixed under D36.
2. **the reproducer was deleted.** Go writes a fuzz reproducer to `testdata/fuzz/<Target>/<hash>` inside the
   package directory - here, inside the scratch tree the harness builds with `rsync -a --delete`. The next run
   erased the file the engine had carefully saved. No cache volume held a crasher either, so after that next run
   there was nothing left to bisect.

**The rule.** A gate may destroy its working tree, but not the evidence a failure produced. `run-go-gates.sh`
now mounts a durable evidence directory into the fuzz container, copies every reproducer there on a FAIL, and
when there is no reproducer prints `no reproducer file was written: the engine reported a failure without saving
an input` rather than leaving a later reader to infer one. It also prints the per-target corpus seed count,
because "seeded from a saved corpus" and "seeded from `f.Add` only" are different experiments and a receipt has
to say which ran.

**Committed inputs, not cached ones.** A build-cache corpus lives on one machine and is invisible to CI. The five
inputs the engine wrote during the failing window are now `relay/testdata/fuzz/FuzzControlFrameShape/`, which Go
replays on every `go test`, so an input that was once interesting is permanently part of the gate.

**Verified here:** `task9-01-b9-corpus-forensics` (the two destructions, the corpus inventories of both
volumes, zero crasher entries in either), `task9-02-b9-seed-replay` (405-entry union replay, 0 FAIL; a
verbatim copy of the oracle over 223 inputs, 0 firings; the reachability table that shows six of the oracle's
seven assertions do fire on planted defects), `task9-04-bounded-fuzz` (330 s and 667,397 execs on the target
that failed, zero reproducers; the evidence path exercised end to end), `task9-05-go-gate-10s`
(`GO_GATES_ALL_GREEN`, `go-fuzz-status: 0`, corpus seed rows 406/225/513/387/337).

**Not claimed:** that the 19:41Z failure was spurious, or that B9 is closed. The failing input is unrecoverable;
what changed is that the next occurrence will not be.

## D41 - A gate needs a minimum count as well as an exit status (2026-11-30)

D36 made a gate its exit status. D39 made a check prove it can fail. Neither answers the third way a
gate lies: **it runs less than it used to and still exits 0.** Every one of these is a green run:

- a fuzz stage whose target list comes out empty (`run-go-gates.sh` found that in its own target
  discovery and now prints `FUZZ_TARGET_COUNT_LOW`);
- a scanner given an empty file list - the D38 machine-path gate prints `0 files scanned` and a clean
  report;
- a cross-implementation run that quietly drops a category and prints `CROSS-IMPL PASS` with a
  smaller number;
- a canary suite that lost a canary, printing a smaller `CANARIES_PASS` and a `CANARIES_FAIL=0`;
- a workflow audit whose step list shrank because a step was deleted from the YAML.

**The rule.** Every count a receipt prints is floored in `docs/gate-minimums.txt`, and the floors are
enforced by `docs/receipts/check-gate-minimums.py`, whose exit code is a gate: 0 all met, 2 the floor
file is unusable, 3 a count is below its floor, 4 a required count is absent or appeared too few
times, 5 a receipt is unreadable or empty. `docs/receipts/run-gate-minimums.sh` runs the three
harnesses, feeds their combined output to the checker, and exits non-zero if any of the four statuses
is non-zero.

**A missing count is not zero and not "not applicable"**: it is its own failure class, because the
usual way a sweep shrinks is by the line that reported it disappearing.

**Floors are measured, never guessed.** Each row names the receipt that measured it and carries a
literal `example` line copied from that receipt. The checker verifies each example matches its own
pattern and meets its own floor at parse time, so a pattern that would match nothing real fails
immediately instead of failing every future run for the wrong reason. Floors equal to today's
measurement where a single lost item matters (5 fuzz targets, 359 cross-impl checks, 742 label ranges,
42 canaries, 14 CI-mode status rows) and a stated fraction where a machine legitimately varies (100
corpus entries per target against today's 225-513). Raising a sweep means raising its floor in the
same commit.

**Verified here:** `task9-08-canary-minimums` (`MINIMUMS_CANARIES_PASS=16 MINIMUMS_CANARIES_FAIL=0`,
`MINIMUMS_CANARY_EXIT=0`): empty floor file, floor file with no rows, an uncompilable pattern, a floor lowered
to 0, an example that does not match its own pattern, a missing floor file, no receipt given, an empty
receipt, an unreadable receipt, a header-only receipt, a receipt where every count is 0, a receipt
where every floor is short by one item, a mangled label whose line stops matching, one label range
missing (741 of 742), and one CI status row missing - all refused with the expected exit class - plus
one fixture that meets every floor and must pass. The fixture is generated from the floor file itself
(`--emit-fixtures`), so raising a floor raises the fixture, and deleting a row removes a fixture
rather than leaving an unfloored gate. Two mistakes this suite caught in the tools rather than in the
code are recorded in `task9-07`: fixture generation that blanked every digit mangled labels
(`erratum 265` became `erratum 0`) and turned a floor violation into a missing-count violation, and a
shrink-by-one fixture that legitimately trips both classes at once.

**Which matches count:** a `number` row reads every matching line in every receipt and requires the **worst**
one to clear the floor (`worst = min(values)`), so one shrunken run among three is a violation. A `count` row
requires at least `min_matches` matching lines, which is how a per-harness status row (`run-doc-gates-status: 0`)
is proved present rather than inferred from a green exit.

**Floors inside the canary suite too** (`run-canary-gates.sh` section 6, 11 canaries, printed as
`MINIMUMS_CANARIES_PASS=11 MINIMUMS_CANARIES_FAIL=0`): the floor checker is run against receipts with every count
zeroed and with every floor short by one, produced by the checker's own `--emit-fixtures`. The sweep
(`task9-07-gate-minimums-sweep`) is `GATE_MINIMUMS_ALL_MET` / `GATE_MINIMUMS_GATE_EXIT=0` over 368 receipt
lines from the go, doc, ci-mode and canary receipts.

**Known weakness, stated rather than hidden:** the canary floor is met by handing a fresh canary receipt to the
checker through `EXTRA_RECEIPTS`; re-running a 13-minute suite inside a 13-minute suite would not finish. The
wrapper therefore trusts that receipt's own harness status rows, and a floor can be satisfied by a canary receipt
that shows a harness correctly refusing a *planted* defect.

## D42 - Committed receipts are text that gets checked, not just produced (2026-11-30)

Run 3's `task8-21-canary` is a green canary receipt - `CANARIES_PASS=42 CANARIES_FAIL=0`,
`CANARY_RUN_OK` - that also contains this line:

    docs/receipts/run-canary-gates.sh: line 151: portable: command not found

next to an empty `canary root:` row. Run 3 added a `portable()` call to that harness (D38 work) without defining
the helper. The harness printed the truth, the summary it printed was still green, no gate read the receipt, and
the file was committed as evidence. A receipt is a program's output; a program that failed on the way to its
summary produces a summary that is not evidence.

**The rule.** A harness whose stdout becomes committed evidence MUST be auditable for its own errors: the
harness duplicates its output to a file it can read back, and `no_shell_errors()` refuses a receipt containing
`command not found` or `syntax error near unexpected token`. `run-canary-gates.sh` section 6b plants a broken
harness line (refused) and then audits this run's own output (accepted), so the audit is shown able to fail.
The defective run 3 receipt is left committed as the artefact; it is not rewritten (no history rewrite, and the
defect is the point).

## D43 - A spec text amendment can ship without a version bump, if the bump is named (2026-11-30)

Run 4 rewrote `docs/PROTOCOL.md` §5.1.1 and §5.6 to describe the peer-address rule D37 put in the
relay. The document changed materially; the version string did not. That is a real decision, not an
oversight, and it has to be written down because the temptation is to bump the number and leave the
tree inconsistent.

**Why not bumped.** `3.3.0-draft` is not a label in a header: it is a value emitted by five generators
(`docs/vectors/cross-impl-lib.mjs`, `gen-origins.mjs`, `gen-vectors.js`, `jvm/HpkeInterop.java`,
`rfc9180-extract.mjs`) and carried by the artifacts they commit (`vectors.json`, `origins.json`,
`cross-impl.json`, `cross-impl-bc.json`, and the JVM and RFC receipts). The doc gates compare the
committed artifacts against regenerated output, so a bump must change five emitters, regenerate every
artifact, and re-run the cross-implementation harness **in the same commit**. D26 separately refuses to
pin an image digest before the image is published. Doing half of that in a time-boxed run would leave a
tree where the document, the generators, and the artifacts disagree - the exact inconsistency §11.5
11.5's committed-artifact diff exists to catch.

**What is unambiguous meanwhile.** §5.1.1 and §5.6 now describe the relay that ships; D37 records the
code change; Appendix C carries an explicit "3.3.0-draft amended 2026-11-30" block saying which
sections moved and that the version string was left alone deliberately. A human raises the version by
moving the five emitters and regenerating in one commit.


## D44 - the Android half of §7.4 transcribes the shared grammar; no platform origin parser (2026-11-30, run 4 task 5)

**Decision.** `android/crypto-core/src/pockpass/crypto/Origin.kt` decides §7.4 by transcription, not by
delegation. It calls no `java.net` origin parser at all: the structural split (scheme, `//` authority,
port), the LDH/A-label grammar, the RFC 3492 codec and the RFC 5952 IPv6 compression are written in the
file, and the disallowed code point ranges are read from the committed table
`docs/vectors/unicode-label-classes.tsv`. `java.net.IDN`, `java.net.URI`/`URL`, host lookups and the
`DIVERGENT_INPUTS` exception list are gone. `docs/receipts/check-kotlin-origin-grammar.py` keeps it that
way, inside `docs/receipts/run-doc-gates.sh` section I.

**Why, measured.** Both platform helpers were measured against this spec and neither can decide it. The
IDN helper returns an `xn--` label unchanged, invalid punycode included, and applies IDNA mapping the
WHATWG parser §7.4 is written against does not apply. `java.net.URI` is a permissive general-purpose
parser, and it is not the same parser on Android as on the pinned desktop JDK; a rule two stacks are
cross-verified against cannot depend on which runtime loaded the class. The pinned JDK reports Unicode
15.0 and the pinned Node image reports Unicode 17.0, so a category lookup would disagree on any code
point assigned in between (D33/D34): the committed table is the only version both stacks can be held to.

**How the Kotlin side is now held to a reason, not to a refusal.** `docs/vectors/origins.json` records,
for every rejected input, what each stack said, Kotlin included (`kotlin: https=<code> http=<code>`).
`docs/vectors/gen-kotlin-cases.mjs` puts that code into a column of
`android/crypto-core/testdata/vectors.tsv`, and `VerifyVectors` compares this file's rejection code with
it. Accept-where-reject, reject-where-accept and reject-for-the-wrong-rule are three distinct failures
and all three are counted: 514 checks, 14 more than the 500 floor (`docs/gate-minimums.txt`). Both
planted defects were caught (15 FAIL rows, exit 1, `task9-28-kotlin-negative-controls`)
before any of it was claimed green.

**Branch.** The work lives on `overnight/kotlin-core-draft-r2`, branched from `overnight/fixes` at
`74bf654` with `overnight/phase2-draft` merged into it (`1732b2f`, `--no-ff`). The older draft branches
forked at `e11be09`, before run 2 rewrote the origin grammar, so they do not contain the pinned table,
`punycode.mjs`, the RFC 3492 errata or the current `OriginCanonicalise.java`; a Kotlin core written against
them would be cross-verified against a corpus that no longer exists. Nothing was merged into
`overnight/phase2-draft` or `-r2`, no history was rewritten, and none of it is merged into `main`. It is
DRAFT, B5 and the Phase 0 sign-off are still open, and Bouncy Castle remains the Android HPKE dependency
in the draft because the platform HPKE API is API-level-gated for this ciphersuite (D22, B5).

## D45 - the secret scan is a gate, and its exemptions are read from the corpus (2026-11-30, run 4 task 6)

Run 3 ran a one-off grep over git history to look for committed credentials. It found a username blob that
no worktree contained, and then it stopped existing: nothing re-ran it, nothing recorded what it had looked
at, and a check that runs once cannot tell a clean repository from a scan that read nothing. It is now
`docs/receipts/check-committed-secrets.py`, run by `docs/receipts/run-doc-gates.sh` section J on every sweep
and by a CI step.

**What it looks for.** Four rules: a PEM private key block, provider token shapes (GitHub, AWS, Slack,
Tailscale auth key, JWT), a credential name assigned a literal value, and a long hex literal. Two of them are
corpus-scoped: a private key block or a long hex secret is expected inside the vector corpus and a finding
anywhere else. A provider token shape is exempt nowhere, not even inside `docs/vectors/`. The assignment rule
takes `[:=]{1,2}` so a Go `session_password := "..."` is matched, and it allows a closing quote on the key name
so a JSON or YAML `"password": "..."` is matched; the first version missed the JSON shape outright, and the
planted control in `task9-32-secrets-negative-controls` is what proved it.

**How a match is decided to be test material.** `docs/vectors/` and `docs/receipts/rfc9180/` are the corpus
every implementation is checked against, and they contain credential fixtures deliberately: the protocol's
worked example has a username and password, the RFC 9180 vectors have shares and private keys. The exemption
set is read out of four committed corpus artifacts at scan time - `docs/vectors/origins.json`, `vectors.json`,
`cross-impl.json`, `cross-impl-bc.json` - so an exemption cannot drift from the corpus it is supposed to
describe, and there is no allow list inside the scanner to forget. Three declared values today; a literal that
is one of them is
reported as DECLARED wherever it appears, including in the normative document that defines it. A literal that
is *not* one of them is a finding even inside `docs/vectors/`, which is the difference between corpus material
and a credential that happens to be sitting in a test directory.

**Tree plus history, and honest about which one CI runs.** Run 3's blob was not in any worktree, so the
default scan reads every blob reachable from HEAD (`rev-list --objects`, types resolved with `--batch-check`,
content read with `--batch` on blob oids only): 431 blobs over 77 commits. CI checks out at depth 1, so its
step runs `--no-history` and says so in the step comment rather than implying a history it does not have; the
full-history scan is measured locally in section J. A tree-only scan was measured against the same planted
defects and could not see the defect in a deleted file at all (4 findings, and the planted AWS key appears in
zero rows) - which is the run 3 result, reproduced on demand.

**Coverage is an invariant, not a remembered count.** Every tracked file that is committed has its content as
a blob reachable from HEAD, so the scan prints `tracked files also read from history: n/total` and refuses if
any committed file was not read. A blob over 2 MB, or one whose first kilobyte contains a NUL byte, is skipped
for reviewability; a scan that skipped one silently would be reporting coverage it does not have. Planting a
2 MB binary blob makes the gate FAIL with `HISTORY_SCAN_INCOMPLETE` and names the file. `docs/gate-minimums.txt`
floors the count at 230 rather than asserting a number a legitimate 2 MB asset would break.

**And the invariant caught a state the gate had not considered.** `git ls-files` lists the index, so between
`git add` and `git commit` a file is tracked while no commit contains it. The first version of the coverage
check counted those files and then accused the history scan of skipping blobs history has never seen. Both
halves of that are wrong: the files were read, from the wrong place, and the tree being described was one no
commit had made. The scan now reads such a file from the index (`git show :path`) so a secret cannot hide in
the window before a commit, names every file it read that way (`INDEX_AHEAD_OF_HEAD`), and still refuses the
mixed state - "236 committed files and 431 blobs are clean" is not a claim about a 240-file tree. Measured in
`task9-33-secrets-refusals`.

**A refusal states its reason.** Writing the gate surfaced a defect in it: too-few-files, too-few-blobs and
short-corpus refusals were collected into the scanner's internal notes and then it exited 1 without printing
them, because the notes were printed early - before those checks had run. All notes are now printed
immediately before the verdict. A gate that refuses without saying why is not a gate.

**Limits, stated.** The rules are shape-based. An obfuscated or concatenated secret is invisible to them, and
so is any blob the scan refuses to read - which is why that refusal is loud. And the history this scan reads
already contains the pre-scrub text D38 records plainly: a bare username is not a credential shape under these
rules, so `FINDINGS=0` is a statement about credential shapes, not a claim that the history is free of
personal information. One more, found by comparing the two scanners rather than by measuring one: this scan has
no path exclusions and reads all 20 committed files under `relay/vendor/`, while the machine-path scanner's
`SKIP_DIRS` excludes `vendor` and `node_modules` entirely. Two gates that both claim to check committed text
disagree about 8.5 % of the committed tree, and that is a decision rather than an oversight to smooth over:
it is B10 in `docs/BLOCKERS.md`.

## D46 - credential exemptions are a reviewable table, and a licence needs two independent records (2026-12-01, run 4 Phase C)

Run 3's secret scan reported the RFC 9180 worked examples as findings, and the reply was "those are supposed to
be there". A gate whose correct answer is "ignore half of what it says" trains a reviewer to wave it through, so
the exemptions became text in the repository: `docs/receipts/secrets-exemptions.txt`, five pipe-separated fields
per row - `kind | match | rules | source | reason`. The scanner honours a row only if it parses, and refuses the
run otherwise. D45 is the decision that made the scan a gate; this one is about the part D45 left as a constant
inside the scanner.

**A licence needs two records, not one.** Three credential fixtures are test material: they are declared by the
committed corpus artifacts (`docs/vectors/vectors.json`, `cross-impl.json`, `cross-impl-bc.json`,
`origins.json`, read at scan time) and each is separately licensed by a `sha256` row. The scan enforces both
directions. Remove the row and the fixture comes back as a finding with `CORPUS_VALUE_NOT_EXEMPT` (measured: the
row deleted from a scratch copy of the table, 2 findings and `corpus values licensed by the table: 2/3`); keep a
row whose value appears nowhere and the run is refused with `EXEMPTION_UNUSED`; keep a `path` row that matches no
tracked file and it is refused with `EXEMPTION_PATH_MATCHES_NO_TRACKED_FILE`. Those three refusals exist because
the failure mode of an exemption system is not a noisy report: it is a clean report from a licence that stopped
meaning anything (`task9-49-secrets-table-controls`).

**A path is not evidence that a string is a password.** `path` rows may scope only `private-key-block` and
`long-hex-secret`: shapes a protocol document legitimately contains many of, in a directory that is itself the
explanation. They may never scope `credential-assignment` or `provider-token`. The rule is enforced in the parser
and by a control that plants exactly the row this reasoning would produce and refuses it (`provider token shapes
are not exemptible`). Digests are preferred over literals so the table does not republish a fixture the corpus
already publishes, and `--list-exemptions` renders a `value` row as its sha256 and length for the same reason.

**A row is five fields, and a pattern may not contain the delimiter.** The first draft of the table used six
fields with a trailing `|`. Because the parser split on `|` first, every malformed-row control "passed" on field
count before any of them reached the rule actually under test - twelve planted rows, twelve identical complaints,
none of them the one each case was written to check. The grammar is now parsed field by field, a pattern
containing the delimiter is refused as a six-field row, and each of the twelve shapes refuses with its own reason
(unknown kind, 63-character digest, empty source, empty rules, a rule that does not exist, a reason shorter than
24 characters, an uncompilable pattern, a row for a shape-only rule, a path row over `credential-assignment`, a
token row, a delimiter inside a pattern, a row naming a machine's home directory). `task9-33-secrets-refusals`
is the pre-table behaviour, and its rows print `detector controls: 20/20`: there were no row-parser controls at
all. There are 17 now (13 refusals, 4 acceptances), plus 3 rendering controls and 2 loader disclosures, and the
total prints on every scan as `secrets detector controls: 44/44`.

**A row may not name a machine.** A row whose `match` or `source` resolves one machine's home directory is a
licence nobody else can read, and an exemption nobody can read is an exemption nobody can audit: the parser
refuses it with the D38 reason, and the refusal names the offending fragment. `check-no-machine-paths.py` catches
the same shape in committed prose; catching it in the gate that depends on the row means the licence and its
reader are checked by the same thing.

**The scanner says which copy of the table it read - and until this phase it was not saying it.** Committed
content first, then the index, then the working tree, and any copy that is not HEAD's is refused with
`EXEMPTIONS_FROM_STAGED` or `EXEMPTIONS_FROM_WORKING_TREE`. Both disclosure notes were built into a local list
inside `load_exemptions()` and then dropped by its `return`, so the disclosure could never reach a report: a
licence that existed only on disk was honoured silently, which is precisely the state the disclosure was written
for. The fix returns the disclosure in the same list as the row refusals, and two loader controls now load a
scratch table outside the repository and require the named refusal to arrive. A licence that is only on disk is
not the licence the next commit carries, and a scan that quietly used it would describe a repository state nobody
else can reproduce.

**The gate was wrong about its own history, and the fix is pinned.** The history half of the scan prefixes a
blob's name with `(history) `; the path-scoping code searched that decorated name, so an anchored row like
`^docs/receipts/rfc9180/` matched nothing in the history half while the tree half was clean. Same table, same
tree: 8 findings pre-fix (`task9-48-secrets-prefix-defect`), 0 after, and the scanner's own
history-prefixed path-scoping control failed on the pre-fix copy, which is what shows the 8 findings are the
*same* matches rather than a different defect (`task9-49-secrets-table-controls`). Prefix
handling now lives in one place, and `docs/receipts/prefix-shape-control.py` reconstructs the pre-fix shape by
replacing that single line - asserting the anchor exists exactly once and refusing otherwise, so the control
cannot quietly survive the shape it measures. The reconstruction is run by the canary in
`docs/receipts/run-canary-gates.sh` section 5b, which installs it over the tracked scanner rather than beside it:
the gate has to be the program that behaves wrongly.

**Rejected.** (a) Exempt by filename alone: the whole point of a finding is the line, and a filename licence
turns one exempted file into an exempted file. (b) Keep the exemptions as constants in the scanner: the scanner
would then be the only place a reviewer could disagree with, and a `sha256` row in a table is reviewable diff.
(c) Skip files wholesale: `check-no-machine-paths.py`'s `SKIP_DIRS` is the shape this rejects, and whether the
credential scan should inherit it is open as B10 rather than copied here. (d) Let rows carry regular expressions
over whole lines: a row that matches "anything like a secret" is not a licence, it is a second scanner.

**Evidence about a finding is a place the finding can live.** The first draft of the two receipts describing
the prefix defect copied the pre-fix `FAIL` lines verbatim, and the scan then reported 16 findings in those
two receipts: a `path` row licenses the RFC 9180 document, and no row licenses a receipt - which is the
intended behaviour, because a report that reprints a credential is a second copy of it in the repository.
The first version of that elision rule keyed on `:` followed by hex, and so it also ate `@sha256:` after an
image name: four receipts were committed at `7ab51ca` with the pinned `golang:1.25.14-bookworm` digest cut
into a 12-character fragment. A pin is the opposite of a secret - its whole value is that anyone can name it
exactly - so the rule now keys on the same keywords the gate's own rules key on (`secret`, `seed`, `salt`,
`token`, `nonce_key`, `master_key`), and the corrected receipts are the ones the sweep reads. No gate caught
the mangling; a floor counts numbers, and a truncated digest is not a wrong number. That is stated as a limit
rather than patched with a new row, because the row would have counted the pin in the harness log and stayed
green while the receipt was broken.

**The canaries found three defects in themselves, not in the gate.** Section 5b of
`docs/receipts/run-canary-gates.sh` went red twice before it went green. A case asserting the
literal `provider-token` asked for the *rules field of the row it planted*, which the gate never
prints: a refusal names the row by file and line and then the reason. A case called
`docs/receipts/prefix-shape-control.py` with a positional path when the helper takes `--in-place`,
so the planted defect never applied. A case wrote `FAIL  long-hex-secret (history)` as a literal
while `log_has` greps with `-E`, where parentheses are a group, so the assertion matched nothing
while the gate printed exactly the eight history findings the case existed to catch. In every one
of the three the fix was to the assertion, never to the gate or the table, and each corrected
assertion is paired in `task9-52-canary-harness-defects` with a run that shows
it still fails when it should. The third is the general shape: an assertion written as prose text
against a regex matcher is a check whose failure means nothing, and the only reason it was
findable is that `log_has` prints the pattern it could not match.

**Limits, stated.** The `reason` field is not machine-checkable: a table can be honest-looking and wrong, and the
only defence is that every row names the artifact that makes the claim. A `sha256` row stops licensing when the
fixture text changes - intended, but it means a benign edit to a vector file turns the secrets gate red until a
human writes a new row. `docs/gate-minimums.txt` floors the table itself (`exemption rows loaded`, `corpus values
licensed by the table`, `path suppressions`, `declared matches`, `secrets detector controls`) and section 5b of the
canary suite (`SECRETS_CANARIES_PASS`) because the empty-table case is indistinguishable from a clean repository
in every other row the scan prints. What is *not* covered: a row whose reason is true-sounding but factually
wrong. No check here can read a justification.
## D47 - a guard is only a guard if its reason is reachable in the order the stages run (2026-12-01, run 4 Phase D)

`docs/receipts/run-go-gates.sh` runs four labelled stages inside pinned images under `set
-eo pipefail`. Its
fuzz-target-count guard - the check that exists because "a fuzz job with no targets passes
by doing nothing" -
sat *after* the race suite in the test stage. Under errexit that placement made it
unreachable whenever any test
failed: the container exited at the failing test, and the harness reported `go-test-status:
1` while quoting a
test that had nothing to do with why it was called.

The canary that proves the placement is `go-harness-reports-missing-fuzz-targets`, which
deletes
`relay/fuzz_test.go` in a scratch worktree and requires the harness output to contain
`FUZZ_TARGET_COUNT_LOW`. At
the previous commit it produced a red harness whose log showed `GO_GATE_FAILURES:2 go-test-
status
go-staticcheck-status` and no fuzz-count row at all: the mutation the case planted was
invisible in its own
evidence, and the failure it quoted was a pre-existing flake (B11) rather than the deleted
file.

**Decision: `go test -list .` and its guard run first.** The listing compiles the package
and prints the test and
fuzz names without executing a test, so it is cheap, it is unaffected by test outcomes, and
it names the fuzz
targets the guard counts. The race run follows it, unchanged, and every stage still records
its own status line.
Nothing was reworded and no threshold moved: the same five targets, the same `-race`, the
same 300 s timeout.

**Collateral fact, recorded rather than fixed.** Deleting `relay/fuzz_test.go` also removed
the only caller of
`(*session).state` (`relay/fuzz_test.go:233`), so staticcheck reported `func
(*session).state is unused (U1000)`
in the mutated scratch. The canary is satisfied twice over by one deletion, which is fine
for a case that asserts
a nonzero status, but it exposes a real fragility: a production method counts as used only
because a fuzz test
calls it. Whether that method should be used, exported or deleted is a code question this
run does not answer.

**Rule this establishes.** Stage order is part of a gate's honesty, not an implementation
detail. A check whose
output can be preempted by an earlier stage's exit is a check that silently stops existing
under exactly the
conditions it was written for, and D39's "show the check failing" test is the only way to
notice: this defect
survived every green run before it because green runs never reach the ordering problem.

## D48 - a flaky test is a blocker with a measured rate, not a gate to loosen (2026-12-01, run 4 Phase D)

`TestPhaseDeadlineIsCappedBySessionLifetime` failed 3 of 100 repetitions of a clean tree in
the pinned image under
`-race`, and it failed inside a canary run that had deleted a file for an unrelated reason.
The temptation is to
widen a window in the test, which is exactly the edit a gate freeze exists to prevent: the
assertion encodes §5.3
row G, and a wider window would assert less.

**Decision: record the rate, leave the test alone, and measure it properly in Phase G.**
Phase G plans 25
`-race` runs of the suite; at the measured rate a red run is expected, and both the red and
the following green
are kept as receipts. B11 in `docs/BLOCKERS.md` carries the signatures, the repetition
counts and the mechanism
the code reading suggests, and the choice between a longer test TTL, a relay that does not
race its own setup, and
a serialised harness is a human decision because each changes what the test proves.

**What this does not do.** It does not add a retry to the harness, does not mark the test
skip-able, and does not
exclude it from any floor: a suite that re-runs a flaky test until it passes reports a
measurement it never made.


## D49 - a checkpoint is verified by reading the repository, not by the output of the command that wrote it (2026-12-01, run 4 Phase D)

A `git commit` in this run printed a normal commit line, a hash, a file count and a clean-
tree report. The repository
does not contain that commit: HEAD was unchanged, `git cat-file -t` refuses the hash, the
branch reflog's newest entry
is the previous commit, and no repository reachable from this machine contains an object
with that message. The
working tree still held the entire change set, so nothing was lost except the checkpoint
itself - and the fact that a
session had recorded it as taken. `task9-56-commit-verification` carries
both readings.

**Decision: a checkpoint is only claimed after a separate read of the repository says it
exists.** For the rest of
this run, every commit and push is followed by commands that do not share a shell with the
command that made the
change: `git log -1 --format='%H %ad %s' --date=iso`, `git cat-file -t <hash>`, `git status
--porcelain`, and after a
push `git ls-remote --heads origin` compared against the hash being claimed. A command's own
stdout is a claim about
itself; the repository is the only record of whether the claim is true.

**How this was caught at all.** The stale-value hunt reported `README.md` stale because
`docs/DECISIONS.md` had 48
decision headings while README named `D1...D46`. That is only detectable in a working tree
where D47 and D48 exist but
the commit that carries them does not. A check that reads the repository found the gap
between "I committed this" and
"the repository contains this", which is exactly the failure the run-4 rules assume can
happen. The hunt was written to
police numbers a harness contradicts; it caught a missing commit by accident, and that is an
argument for checks that
read state rather than logs.

**Limit.** The four verification commands prove existence and position. They do not explain
the phantom output, and no
cause is claimed here. What the run changes is not trust in `git` but the shape of a claim:
from now on a checkpoint
in this run is two facts, the write and the later read, and only the second one is reported
as evidence.
## D50 - a floors sweep is only comparable when its receipt set is the documented one

**Decision: when `docs/receipts/run-gate-minimums.sh` reports a violation, the first thing read is the
list of receipts it checked, and a red caused by an omitted documented receipt is recorded as an
invocation error, not a gate failure.** At `fd609f9` the sweep reported `violations 2`, both naming the
Kotlin vector gate (`GATE_MINIMUM_COUNT_ABSENT row 75`, `row 76`). Those two rows say on their own face
that they can only be met "by handing a fresh Kotlin receipt to the sweep through `EXTRA_RECEIPTS`", and
the invocation in this run's chain did not hand it one. Adding `task9-29-kotlin` made
the same sweep check 49 rows against 823 receipt lines with 0 violations. Nothing in the gate set, the
corpora, the canaries, the grammar or the spec changed between the red and the green run.

**Why the log made this easy to get wrong, and easy to check.** The sweep's summary line names the
harnesses it ran itself - "go gates + doc gates + ci-mode" - which reads like a complete description of
the set and is not one. The per-receipt rows above it are the record: `check-gate-minimums.py` prints
`receipt <portable path>: <N> lines` once per file it actually opened, and in the red run the last of
them is the sweep's own scratch log, while the green run additionally lists the Kotlin receipt. A
violation is therefore attributable to a missing input before it is ever read as a regression, provided
the reader looks at the rows rather than the summary. `task9-57-postcommit-remeasurement`
carries both logs and the exact `EXTRA_RECEIPTS` value, so a later run can reproduce the set verbatim
rather than rediscover it.

**What this unlocked.** Ten floors in `docs/gate-minimums.txt` were raised to values measured in the same
commit's receipts: canaries 63 -> 86, secrets canaries 9 -> 23, secrets detector controls 30 -> 44,
tracked files 230 -> 260, historical blobs 400 -> 470, tracked files also read from history 230 -> 260,
path suppressions 8 -> 16, declared matches 28 -> 50, machine-path files 217 -> 240, shell scripts 14 ->
15. Each row's derivation text was rewritten in the same edit: a row whose prose still says "runs nine
cases" under a floor of 23 is the file contradicting itself, which is the drift class
`docs/receipts/check-doc-stale-values.py` was written to catch. The fixture round-trip stayed green in
both directions - `--emit-fixtures` emits 198 lines that the checker then accepts against its own floors
(`GATE_MINIMUMS_ALL_MET`, exit 0), and the real sweep against real receipts reports 0 violations.

**Cost, stated honestly.** Two of these floors (canaries, smoke) can only be met if a canary receipt and
a smoke receipt are handed to every documented sweep, which is roughly the cost of running them. The
alternative - floors that any partial sweep can satisfy from the fixture - is the failure mode D41 exists
to prevent. One floor cannot be met freshly on this host at all: the Kotlin rows rest on a receipt from
an earlier commit, because the Kotlin harness needs kotlinc, Bouncy Castle and a JDK image and its script
still prints a resolved home path. That limitation is written on the rows themselves and repeated in the
receipt, rather than left for a reader to discover as an unexpected red.
## D51 - a floors sweep is only comparable when its documented receipt set is handed to it

**Decision: when `docs/receipts/run-gate-minimums.sh` reports `GATE_MINIMUM_COUNT_ABSENT`, the first thing
read is the list of receipts the checker printed, and a red caused by an omitted input is recorded as an
invocation error, not a gate result.** At `fd609f9` the sweep reported six violations, all naming the
stale-value hunt (`row 108`-`row 113`: `^stale check ... claims inspected:`, `^documents in scope:`). The
cause is a prefix mismatch, not a missing measurement: `docs/receipts/run-doc-gates.sh` prints section K's
output indented by three spaces, while those six patterns are anchored at line start. `cat -A` on the two
logs says it plainly - `"   stale check smoke-groups   claims inspected: 2$"` in the sweep,
`"stale check smoke-groups   claims inspected: 2$"` from a standalone run. Handing the sweep a standalone
`check-doc-stale-values.py` log made the identical 49-row check report 0 violations.

**Two other groups behave the same way and are now written into the script's own comment.** The two Kotlin
floors can only be met by a Kotlin log, which this sweep never runs (the Kotlin harness needs kotlinc,
Bouncy Castle and a JDK image); the canary floors can only be met by a canary log, which this sweep
deliberately does not run inside itself; the `SMOKE PASS` floor needs a smoke log. And when the sweep is
invoked with `fuzz_seconds 0` or without its `ci` argument, its own log stops covering the go or ci-mode
floors - the run that produced this decision showed `row 95 (count '^[a-z0-9_-]+_status: 0$'): matched 0`
for exactly that reason. So the shape of a comparable invocation is now written above the line that splits
`EXTRA_RECEIPTS`, with the reason for each group.

**What I did not do, and why that is the point of the decision.** The two ways to make the six reds vanish
without running anything are to un-anchor the patterns or to un-indent section K, and both would weaken the
claim rather than the invocation: `^` exists so that a floor cannot be satisfied by a sentence in prose, and
section K is indented because every other section is. The third option - lowering the floors - is the
failure mode D41 exists to prevent. So the fix is documentation and invocation, recorded with the red log
and the green log side by side in `task9-57-postcommit-remeasurement`.

**Floors raised in the same commit, all from numbers in that receipt.** canaries 63 -> 86, secrets canaries
9 -> 23, tracked files 230 -> 260, historical blobs 400 -> 470, tracked files also read from history 230 ->
260, machine-path files 217 -> 240, shell scripts parsed 14 -> 15, secrets detector controls 30 -> 44, path
suppressions 8 -> 16, declared matches 28 -> 50. The proposal-citation floor stayed at 39 (43 resolve today):
Phase E adds a second memo, and the per-file floor of 30 inside `check-proposal-citations.py` is the row that
governs a memo's own evidence, so raising the sweep row would not raise anything. Each raise came with its derivation rewritten in the same
edit, because a row whose prose still says "floored at 217" under a floor of 240 is a file contradicting
itself - the exact drift class `docs/receipts/check-doc-stale-values.py` exists to catch, and the hunt would
not have caught it because `docs/gate-minimums.txt` is not in its document set. Two floors were deliberately
left alone: the go test and fuzz counts (the go harness changed in this very commit, which is the worst time
for its author to move its floors) and the Kotlin rows (measured at an earlier commit). The fixture
round-trip stayed green in both directions: `--emit-fixtures` emits 198 lines the checker accepts against
its own floors (`GATE_MINIMUMS_ALL_MET`, exit 0), and the real sweep against real receipts reports 0
violations.

## D52 - a canary harness may not hand-pick the files it measures

**Decision: the proposal-citation canary's scratch tree is built from the gate's own parse
of its input, and the harness keeps no fallback list.**
`docs/receipts/canary-proposal-citations.sh` now asks
`docs/receipts/check-proposal-citations.py --list-paths` for the files the citation blocks
resolve to, copies exactly those plus the memos and the checker, and if listing is refused
it prints `CITATION_SET_UNLISTED`, counts one canary failure, and exits 1. Measured at this
step: the gate's parse names 61 distinct paths (227 citation rows, 4 proposals); the harness
at `67487e6` copied 10 of them. 51 cited paths were absent from the baseline scratch, so the
baseline case `probe-baseline-green` was red for a reason that had nothing to do with the
repository, and the seven refusals built on top of it were measuring the harness.

**Why the mode prints the way it does.** `--list-paths` writes the paths to stdout and
nothing else; the tally (`# citation paths: 227 rows, 61 distinct files, from 4 proposals`)
and `PROPOSAL_CITATIONS_STATUS=` go to stderr. A caller can therefore pipe stdout into a
copy loop without scraping prose off the gate's report, and a human still sees the verdict
on the terminal. Structural failure is exit 2, the same class the default mode uses for a
block that opens and never closes: an unusable input is not a violated claim, and the
harness distinguishes the two.

**What I did not do.** Three other ways to make `probe-baseline-green` go green were
available and all three were rejected. Narrowing what a memo may cite would make the
baseline green by making the gate weaker. Copying the whole tracked tree into scratch would
make the baseline fair but would make the suite measure a mirror of the repository, so a
defect that only exists in a subset would be invisible and the suite would take minutes
instead of seconds. Lowering `docs/gate-minimums.txt` row 57 from 86, or row 59 from 8, to
match a known-broken harness is the failure class D41 exists to prevent, and neither row was
touched: the floors are met at 101 and 13 by measurement
(`docs/receipts/m1-2026-12-02-canary-run-b14.log`), and raising them to those numbers is a
separate strengthening step for the end-of-run sweep.

**And the merge question.** `overnight/run5-patchcandidates-20261201` (`aa1a8c1`) contains a
candidate for this same defect. It was not merged, cherry-picked, or used as authority: B14
was reimplemented in this branch from the measurements above, which is the option the owner
chose, and `aa1a8c1` is not an ancestor of this commit.

## D53 - a pin-age rule is measured at the commit that made the pin

**Decision: the 14-day rule measures an artifact's age at the moment this repository pinned
it, and the anchor for that measurement is a commit recorded in `dates.json` and verified
against git history.**

`docs/receipts/m1-2026-12-02-b12-pin-age-design-evaluation.md` measured the failure. On
2026-12-02 `check-spec-pin-dates.py` went red on 7 of 13 rows while `provenance-summary.py
--check` stayed green, and both were reading the same `dates.json`. Neither was wrong about
the data: one subtracted the publication dates from a hard-coded spec snapshot date
(`2026-11-30`), the other from the wall clock (`RUN_DATE`). Two days of calendar drift, with
no change to any dependency, was enough to fail a gate that claims to measure dependencies.

Under the calendar reading the number is not a fact about the repository: every row ages one
day per day, every gate report rewrites its own table, and a pin can drift from passing to
failing between two runs with the same inputs. That is the class of defect D41 exists to
keep out of this repository.

**What is recorded instead.** `docs/receipts/provenance/anchor-dates.py` writes four fields
per pin into `dates.json`: `pinned_at_commit`, `pinned_at_commit_date`, `age_at_pin_days`,
`pin_declared_in`. `python3 docs/receipts/provenance/anchor-dates.py` printed 13 anchors
with 0 refusals; the youngest margins are `tailscale/tailscale:v1.104.7` at 17 d and
`bcprov-jdk18on:1.87` at 18 d, so every pin clears the 14-day rule with a margin of at least
3 days under the anchored reading.

**Who is allowed to trust those fields.** `docs/receipts/check-spec-pin-dates.py` verifies
them from history rather than accepting them: each anchor must be an object, an ancestor of
HEAD, the oldest commit that added the pin's version string to the file that declares it,
and that commit must contain the string while its parent does not. A shallow clone is
refused (`PIN_AGE_HISTORY_UNAVAILABLE`) rather than treated as a pass, so
`.github/workflows/ci.yml` now uses `fetch-depth: 0` in the `provenance` job: with the
Actions default shallow clone this gate could not have verified anything.
`provenance-summary.py --check` reads the same recorded anchors and fails closed with
`PIN_AGE_ANCHOR_MISSING` when one is absent, instead of falling back to the clock.

**Thresholds, unchanged.** 14 days minimum age, 2 days of tolerance between the table and
the measurement, 5 days of staleness, 24 months for a pin's record. The anchor changes what
the age is measured *from*; it does not make the rule cheaper.

**Not done.** `docs/PROTOCOL.md` §3.5 still states its own fetch date (2026-11-30) and the
registry values were last read on that date. Re-fetching the registries is the provenance
chain's job, and `docs/receipts/provenance/trim-cache.py` now refuses to rewrite
`dates.json` from an incomplete cache (D53 and D54 are the two halves of the same pair: an
age that cannot drift, and a record that cannot shrink).

## D55 - the Android crypto dependency, measured on the artifact the spec names (run 6)

**Status: PROVISIONAL - pending owner ratification.** This section records measurements and
a recommendation. It does not amend `docs/PROTOCOL.md` §3.4 or §3.5, it does not close B5,
and it does not claim Phase 0 sign-off: D22 and B5 are owner decisions, and nothing measured
here was built into a shipping client. Each artifact below was fetched read-only from Maven
Central and verified against a published checksum; the jars stay in a scratch directory and
are not committed.

**1. Bouncy Castle `org.bouncycastle:bcprov-jdk18on:1.87` - provisionally recommended.**
7,337,657 bytes, sha256 `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa`,
byte-for-byte the value already recorded in
`docs/receipts/provenance/bcprov-1.87.jar.sha256`. The jar is signed, `META-INF/LICENSE.md`
is the MIT licence, and its pom declares zero dependencies. It is also what the gated Kotlin
corpus already runs: `android/crypto-core/scripts/run-kotlin-vectors.sh` resolves this exact
artifact and reports `KOTLIN VECTORS 514 checks, 0 failed`, a set that already includes
`KOTLIN EXPORT rows=10 checks=30 failed=0`, so §4.7's exporter is measured on this route
rather than assumed. Packaging facts, measured from the jar: 12 classes under
`org/bouncycastle/crypto/hpke/`, every class file major version 52 (Java 8), and no HPKE
class in the jar's `META-INF/versions/` variant directories (9, 11, 15, 17, 23, 25), so `d8`
can dex it and no Java 9+ bytecode can be selected at runtime on Android. Its reach is now
measured by parsing class-file constant pools, in
`docs/receipts/run6-2026-12-02-bc-hpke-closure.log`: those 12 classes pull 352 Bouncy Castle
classes and 72 outside them - ASN.1 129 (9 curve algorithm-identifier classes), math 49 (37
EC, 7 raw), crypto params 42, engines and modes 46, post-quantum KEM code 8 - and the JDK
side is `BigInteger`, `SecureRandom`, exceptions, `java.io` streams, `java.util`,
`java.util.logging`, `java.security.AccessController` and `javax.security.auth.Destroyable`.
Still 0 network-shaped references. An earlier claim of "78 classes, `BigInteger` and
`SecureRandom` only" is superseded: no method reproduces it, and the crude string scan in
the companion log reported 0. No provider shadowing either: `android.jar` for API 37
contains 0 `org/bouncycastle/**` entries and 0 conscrypt entries.

**2. Platform `android.crypto.hpke` - the zero-dependency alternative, kept open.** Read
from `android-stubs-src.jar` and `data/api-versions.xml` in the local SDK: every public
class is `since="37.0"` (`Hpke`, `Sender`, `Recipient`, `Message`, `KemParameterSpec`,
`KdfParameterSpec`, `AeadParameterSpec`) while `HpkeSpi` is `since="35"` - which is what the
2026-11-30 package page in `docs/receipts/provenance/android-hpke-api-levels.txt` recorded
as "API level 35", and the `Hpke` page as 37. The two readings are the SPI and the public
class, not a contradiction. The named constants are
`KemParameterSpec.DHKEM_X25519_HKDF_SHA256`, `KdfParameterSpec.HKDF_SHA256` and
`AeadParameterSpec.AES_256_GCM`: the frozen suite, by name, and `Hpke.getSuiteName(kem, kdf,
aead)` plus `Hpke.getInstance(String suiteName)` build the suite string from them.
`Sender.seal(byte[], byte[])`, `Sender.export(int, byte[])`, `Recipient.open(byte[],
byte[])`, `Recipient.export(int, byte[])` and `Message` cover both the pairing and §4.7's
exporter with no third-party artifact at all. It is not chosen now for two reasons: a floor
of API 37 is an owner decision this run cannot make (the repository names no minSdk
anywhere), and whether a device provider actually implements that suite is UNVERIFIED. Phase
4 asks exactly that question of an API 37 emulator. If the provider answers, this is the
route for an API-37 demonstration and Bouncy Castle remains the route for a shippable floor.

**3. Google Tink, the artifact §3.4 names - measured, and provisionally disqualified.**
`com.google.crypto.tink:tink-android:1.17.0`: 3,055,619 bytes, sha1
`cbaf55d944b5d066e29dc1a81fa15ee9aa62271a`, byte-for-byte the value in
`docs/receipts/provenance/tink-android-1.17.0.jar.sha1`. 1,784 class files, all major
version 52, no `META-INF/versions/` directories, protobuf shaded inside the jar
(`com/google/crypto/tink/shaded/protobuf/`, 523 classes), and a pom declaring four
dependencies (`annotation-jvm`, `jsr305`, `gson`, `error_prone_annotations`) whose versions
are parent-pom placeholders. HPKE is genuinely there: 78 classes under
`com/google/crypto/tink/hybrid/`, 61 of them mentioning hpke, with
`HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256`, `KdfId.HKDF_SHA256` and
`AeadId.AES_256_GCM`, so the frozen suite is nameable. The disqualifier is the export
function: the string `export` appears in 0 of the 1,784 class files, and no export-shaped
member exists anywhere in the jar, while the public surface is
`HybridEncrypt`/`HybridDecrypt` with the encapsulated key prepended (`getEncapsulatedKey`)
and the HPKE machinery lives under `…hybrid.internal…` (`HpkeUtil`, `HpkeContext`,
`HpkeKem`). §4.7's confirmation exporter cannot be derived from it. The same scan over
`com.google.crypto.tink:tink:1.24.0` (2,976,935 bytes, sha256
`463bb0cddc8131379c4f87d8185a0314f651286c28e52a8dea5df206d8a3e175`) found predefined HPKE
parameters only for AES-128-GCM and ChaCha20-Poly1305 - none for AES_256_GCM - and declared
dependencies on protobuf-java 4.36.2 (1,795,062 bytes) and gson 2.13.1 (286,972 bytes).

**Why the number is D55 and D54 is left empty.** D53's closing paragraph already spends the
name D54 on a `docs/receipts/provenance/trim-cache.py` refusal to rewrite `dates.json` from
an incomplete cache. That decision was never written as a section, and the refusal is not in
this tree - the file contains no such refusal, which is consistent with B13 staying BLOCKED.
The gap is recorded here instead of reusing the number: reusing it would silently restate
what D53 claims.

**Not decided here.** Phase 0 sign-off (D22), any revision of PROTOCOL.md §3.4's library
row or §3.5's pin row, and whether a shipping APK carries Bouncy Castle. B5 stays open;
what this run can do is hand the owner a dependency choice measured on the artifacts, not
a proposal.


## D56 - a control asks the thing that owns the state it depends on (run 14)

**Status: implemented, built and unit-tested; the device half is unmeasured.** Nothing here moves a
wire byte, a deadline, a close code, a TTL, a permission or a test vector.

**The rule.** Three controls in this product each depend on a fact some other component owns. The
three defects run 14 fixed were all the same mistake: the control answered for the fact instead of
asking the component that owns it.

**1. The camera.** `cameraPermissionGranted` is a fact about what the OS allows; `cameraWanted` is a
fact about what the person asked for. The shell used to conflate them - `onCreate` requested CAMERA
before anyone asked for a camera, and a camera2 failure could reopen a device nobody wanted - so
"the camera is off by default" was not falsifiable from the phone: the only difference a person could
see between on and off was a preview that was already running. Now `maybeOpenCamera` refuses on
`missing=scan_toggle` before it looks at the permission, `scheduleReopen` refuses while
`cameraWanted` is false, `toggleCamera` is the only writer of `cameraWanted` and the only place this
app asks for CAMERA (the ask and the open are one act), and a QR that decoded closes the camera from
the main looper with `cameraWanted` cleared in the same block. Off became a state a gate holds -
`camera off default=true reason=permission_not_asked`, `camera close ok reason=qr_decoded` - rather
than the absence of a picture. The visible half is display only: a 200 dp square, centre-crop through
`TextureView.setTransform` off the buffer size camera2 reported, `INVISIBLE` rather than `gone` while
closed so the texture camera2 needs still exists. The decoder reads the separate `ImageReader`
surface, which no view transform touches.

**2. The fingerprint prompt.** This bug was a default value reaching a permission. `BiometricGate`
seeded its outcome with `CODE_PROMPT_UNAVAILABLE` *after* the prompt was shown; that code belongs to
the set meaning "this device cannot do biometrics", and a debug build permits exactly that set, so a
prompt interrupted by a Back press or a pause ended as "no biometric here" and the credential went
out. Now an attempt is an object with exactly one terminal outcome (`BiometricAttempt`), held in a
registry the lifecycle can reach (`BiometricAttempts.close(reason)` from `onPause`, `onDestroy` and
the Back guard), and an interruption records `CODE_CANCELLED` or `CODE_ATTEMPT_CLOSED`: refusal codes
whose meaning is *nobody answered*. Those two are deliberately outside the set a debug fallback may
rescue, while `CODE_NO_HARDWARE`, `CODE_NOT_ENROLLED` and `CODE_LOCKED_OUT` remain inside it - the
fallback answers "this device has no biometric", never "this person did not answer". `releasePermitted`
gained the two codes because a release build must be able to print them; being releasable is not being
permitted, and the gate returns `allowed = false` for both, ahead of the debug branch.

**Audit note (2026-12-25):** `CODE_LOCKED_OUT` has since left that set (D60) - a lockout is not a device absence: the device has a sensor and the prompt has been failed enough times. The sentence above states the contract the removal enforces.

   Back is intercepted rather than followed. `onBackPressed()` is deprecated on the Android this shell
   builds for, and a deprecated hook is one a later Android stops calling, which is how a Back press
   becomes "the prompt is unaffected" again: the guard is an `OnBackPressedCallback` on
   `onBackPressedDispatcher`. With a live attempt it closes the attempt and does not finish the
   activity, so a retry needs no app restart; with none it disables itself, re-dispatches and exits
   exactly as before. Back during the *approval* window needed no new rule - the activity ends and
   `onDestroy` already releases the pairing and clears the credential. What stays unmeasured is the
   half only a device answers: 15 JVM cases prove the gate's decisions and the registry's one-winner
   race, and prove nothing about whether Android delivers `onPause` while the system prompt stands, or
   whether a Back press reaches this callback instead of the prompt's own dialog. §12p of
   `docs/DEVICE_TEST_PLAN.md` is that reading.

**3. The popup's own controls.** `loadConfig` disables *Start pairing* and renames it to "Configure
relay first" while no relay is on file, and the popup's *Save* handler never re-read that fact: a
first-run popup kept the refusal on screen beside a relay this very panel had just saved, and pairing
stayed unreachable until the popup was reopened. The token field's placeholder - the page's answer to
"is a token already on file?" - was stale the same way, sitting directly above the line that had just
printed "Saved: … - token on file, 38 characters". Both readings now come from the worker's answer to
the save (`configured`, `tokenProvisioned`, `tokenLength`: the same fields `publicConfig` already
returns, and no third reading of the field values), so nothing is inferred, and no token value travels
anywhere it did not already (§11.4). `docs/receipts/probes/screenshot-extension.mjs` refuses its own
run if either control is still wrong after a save, which is how both were found: a cold Chrome profile
walks a first-run popup, and no earlier run of this product had ever walked that state.

**Why one entry.** All three are the same fix: the control stops asserting and starts asking the
authority that owns the fact - the camera gate, the attempt registry, the worker's config - and the
evidence is the row that authority prints, not the picture beside it.

**Not decided here.** Whether the camera should stay closed after a decode on a device where a person
scans twice in a row (12p.6 asks the phone); whether the debug fallback should exist at all (its
reach is unchanged, only which codes may reach it); whether the popup's explanation notes should be
collapsed, which §12q.8 hands to a person with a real toolbar popup.


## D57 - a rule the platform refuses is not a change; read the rendered page (run 14)

**Status: implemented, built, and measured in a browser; the person's reading of the page is open (§12q.9).**
Nothing here moves a wire byte, a deadline, a close code, a TTL, a permission or a test vector.

**The rule.** Editing a file is not the same act as changing what a person sees, and on an extension page the
manifest's CSP decides which forms a style may take. A form the policy refuses is not applied, partially or with
a warning on the screen: it is absent, silently, and what stands in its place is the browser's own default sheet.
No gate fails, no test notices, the diff is full of rules that do nothing. So a visual change is proven by a
reading of the loaded page - `document.styleSheets`, what a custom property resolves to, what `getComputedStyle`
answers for the body - and by looking at a picture of it. A screenshot that is the same as the one taken before
the change is evidence that the change did not happen.

**What this run measured.** `manifest.json` carries `content_security_policy.extension_pages = "default-src
'self'; script-src 'self'; style-src 'self'; …"`. The run-14 redraw put its palette in a `<style>` element inside
`extension/options/options.html`. On the loaded page `document.styleSheets` had 0 sheets, `--bg` resolved to the
empty string, `document.body` computed to `rgba(0, 0, 0, 0)` behind `rgb(0, 0, 0)` text, and the page's screenshot
came out byte-identical between two runs of `docs/receipts/probes/screenshot-extension.mjs` and visually the same
as the base commit's page - which had 13 rules in an inline block and the same 0 applied sheets. The popup never
had this problem: `popup/popup.css` has always been a file the page links, and its measured sheet carries 50 rules
with `--bg` `#0a0e17`. In other words the Relay Settings page has never had the look its source described, on
either side of this run.

**The change that applies.** The rules now live in `extension/options/options.css`, loaded through
`<link rel="stylesheet" href="options.css">`. The manifest's `options_page` is unchanged
(`'options/options.html'`), as are the ids, labels and sentences on the page, and `options.html` itself fell
from 246 lines to 95. The four `style="margin-top:…"` attributes the markup carried are `.spaced` and
`.tight` classes, because a `style`
attribute is refused by the same clause as a `<style>` element. Re-measured the same way: 1 sheet, 24 rules,
`--bg` `#0a0e17`, body `rgb(10, 14, 23)` on `rgb(241, 245, 249)`. Nothing is fetched: the extension serves the
file, which is also what `scripts/check-vendor.mjs` counts (`files=75` before and after).

**Why `options.js` changed in the same breath.** The redraw made a second defect visible. `refreshValidation` ran
the moment the page loaded, so a first-run page read "relay_url_required: no relay URL typed" in red, with a red
border on a box nobody had touched, printed over the "No relay configured. Pairing is refused until one is saved
here." sentence `loadSetting` had just written. An empty field is not an error a person has made; it is the state
D56's third entry is about - a control asserting a fact it does not own. A field with something in it is always
checked and always told what is wrong with it; an untouched one leaves the honest sentence standing. The border is
the `.invalid` class now, because `options.js` had been writing `style.borderColor` through the DOM - legal from
JavaScript, invisible in the page's source, and the same thing the CSP refuses when the markup asks for it.

**Not decided here.** The palette is duplicated: `popup/popup.css` and `options/options.css` each carry the same
hex values from `android/a1-shell/a1-shell/res/values/colors.xml`. One shared stylesheet would remove the drift
risk, and it is not decided or done - a shared file is a page-layout and build decision this run did not take,
and the two pages are different shapes (a 344 px popup, a 520 px settings page). Whether the dark page is legible
is §12q.9's question, and only a person reading it answers.

## D58 - the camera is opened by an act of will, and the act that ends it writes its own row (run 14)

**Status: implemented, built, unit-tested, and read on an emulator (Android 11, API 30). No phone reading exists:
§12p.1-12p.5 have emulator readings, §12p.6-12p.11 have none, and all eleven stay open as device items.** No wire
byte, deadline, close code, TTL, credential format or test vector
moved. No permission was added or widened: the CAMERA ask is the same `requestPermissions` call as before, only
reached later, and `FLAG_SECURE`, Keystore, the biometric policy and the loopback relay settings are untouched.

**The rule, in two halves.** (1) Holding a permission is not a request to use it. A launch, a resume, a surface
becoming available, a granted dialog or a QR that has already been read may not open a camera; only a press of
the scan control may. So "does the person want the camera now" is an object with a reason attached to its end
(`ScanRequest`), not a `@Volatile Boolean` some path happened to leave set. `maybeOpenCamera` refuses on the
request *before* it looks at the permission, which is why a launch with CAMERA already granted still reads *Scan*.
(2) Whatever ends that request prints its own row. A row written by the code that made the decision is evidence;
a row inferred from a side effect is not, and a claim no log can answer is a claim a person cannot check.

**What the first version of this branch did, and how it was caught.** `@Volatile cameraWanted` was set by the tap
and cleared by `closeCamera`, but the reopen path read the *camera-caused* closes (`camera_error=3`,
`open_failed_attempt=2`) as "still wanted", so a §12p.5 failure mode survived inside a build whose other readings
looked correct. `e4437c5` replaced the flag with `ScanRequest`, whose `closeEndsRequest` keeps a request standing
only for the four camera-caused closes (`camera_disconnected`, `camera_error`, `open_failed_attempt`,
`session_throw`) and ends it for every other reason: a close this shell chose does not get to keep asking on
someone's behalf. Reason names are compared before the `=`, so `camera_error=3` is still a camera-caused close and
`scheduleReopen` keeps its budget - comparing whole strings would turn every retry into a refusal that tells the
person to tap *Scan* again.

**Then the evidence half failed, on this branch's own build.** Emulator pass 7, on the APK built at `e4437c5`,
pressed *Stop scanning*: the camera closed (`camera_close status=ok reason=scan_toggle_off session=true
device=true`) and the camera service held no client, but no `scan_request status=released reason=scan_toggle_off`
row was printed - `request_released_on_stop=False`, `CAPTURE7_FAIL`, 21 checks of 22. The behaviour was right and
the record was not. `3a77823` made every release a row the releasing call itself writes - each
`scanRequest.release(...)` call site asks the boolean and prints its own row (`permission_denied`,
`scan_toggle_off`, `retries_exhausted`, `qr_decoded`), with the guarded release inside `closeCamera` the single
call allowed to stay silent because that act already printed one - and
`ScanRequestTest.everyReleaseOfTheScanRequestIsARowTheCallItselfWrites` reads the source and pins that set, so a
future call site that releases in silence fails a test instead of a person's reading. Pass 8 measured the row,
137 ms before the close it preceded.

**Not decided here.** Whether a camera should reopen for someone who pressed *Home* mid-scan is a product question,
and this run answers no: reopening a feed a closed panel cannot show is what §12p.2 exists to forbid. §12p.5 and
§12p.6 on the phone remain owed, and the emulator receipt says plainly that an emulator is not the Pixel 9 Pro.

## D59 - the same-site site model lives inside the injected function and fails closed (run 24)

**Date:** 2026-12-11
**Status:** RESOLVED - companion to owner decision D-SAME-SITE-FRAMES

### The decision

The frame gate's widening to same-site frames (D-SAME-SITE-FRAMES) is decided by a site model that
lives **inside `fillLoginForm`'s body**, not in a module: Chrome serializes the injected function into
the page, so nothing closed over or imported survives the injection. The model is a pinned subset of
the public suffix list - 37 multi-label suffixes (co.uk, com.au, co.jp, ...) and 16 single-label
TLDs - and it fails closed everywhere it is unsure: IP literals (including IPv6, whose origin
serializes with brackets and a colon the port split cannot see), single-label hosts (`localhost`,
intranet names), TLDs outside the pinned sets, multi-label suffixes without a label in front,
mismatched schemes, and identical hosts on different ports. A registrable domain is eTLD+1: the one
label in front of the suffix plus the suffix, so `login.bbc.co.uk` and `www.bbc.co.uk` both resolve
to `bbc.co.uk` while `evil.co.uk` resolves to nothing and stays refused.

### What was deliberately not done

No `localhost` special case: `*.localhost` names carry no first-party signal any more than loopback
ports do, so they keep the frozen refusal, and the browser fixtures keep pinning the negative and the
wiring while the positive same-site path is covered by the simulated frame contexts in
`fill.test.mjs` suiteFrameOrigin (16 new checks: 12 -> 28 measured). No public-suffix-list dependency: the pinned
subset is auditable in one screen of source, and an unknown suffix refusing is the safe direction -
the cost is that a site on an unpinned suffix keeps the old behaviour rather than gaining a wrong
one. Badge drawing and targeted writes stay main-frame-only (fill-outcome.test.mjs pins the absence
of `allFrames` in those blocks), so the widening reaches only the untargeted fan-out and no badge
ever promises a targeted press into a frame.

### Evidence

`test/fill.test.mjs` 12/12 suites, 364 checks, frame-origin suite 28 checks; all ten extension gates
green (autofill-browser 389 checks unchanged - no matrix expectation flipped); the cross-origin
loopback child fixture stays `frame_origin_mismatch` because its host equals the paired host.

**Audit note (2026-12-25):** superseded in part by D66 - the pinned subset's single-label-TLD fallback leaked B20 (every tenant of github.io, appspot.com and seven more platforms resolved to the platform itself, so unrelated tenants were same-site). D66 replaces the subset with a dated, pinned full public suffix list; the two constraints this entry records - the model lives inside `fillLoginForm`'s body, and it fails closed everywhere it is unsure - both stand.

## D60 - a biometric lockout is a refusal, not a device absence; it leaves the debug rescue set (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** RESOLVED - code fixed test-first

### The decision

`FillGate.UNAVAILABLE` no longer contains `CODE_LOCKED_OUT`. A prompt that answers
`BIOMETRIC_ERROR_LOCKOUT` is refused (`biometric_required`, credential cleared, nothing sent) in
both debug and release builds: the code falls through the debug branch because it is no longer in
the set. The set is the three absences a device can have - `biometric_no_hardware`,
`biometric_not_enrolled`, `biometric_prompt_unavailable` - and nothing else.

### Why, measured

D56's own sentence states the contract the set enforces: "the fallback answers 'this device has no
biometric', never 'this person did not answer'". A lockout is the third case the membership never
accounted for: the device has a sensor, and the prompt has been failed enough times that the
platform has closed it. Falling back over a lockout would open the fill exactly when the platform
has closed it - and on a debug build it is reachable by anyone who fails the prompt on purpose,
which turns the rescue path into a biometric bypass. The set's doc comment ("absences a device can
have, as opposed to a person's refusal") already said so; the membership did not match the
comment.

Tests, red first then green: `FillGateTest.theUnavailableSetIsDeviceAbsencesAndNotAPersonsRefusal`
pins the three-element set and asserts `CODE_LOCKED_OUT` is outside it;
`FillGateTest.aLockoutIsRefusedInBothBuildsAndNeverRescuedAsAnAbsence` pins the refusal in both
builds. `BiometricGateTest`'s lockout-to-code mapping is unchanged, and the two tests that
iterate `UNAVAILABLE` adapt automatically. Full JVM suite: 228 tests, 0 failures. D56 is
annotated, not rewritten.

## D61 - the corpus "WHATWG" verdict is the parser plus the shared grammar, not pure WHATWG (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** PROPOSED - the limitation is recorded here; the vector change is spec-affecting and is NOT implemented

### What the audit measured

The origin corpus labels the Node-side verdict "WHATWG" (the `rejected_by_both_stacks (WHATWG: ...)`
reason strings, generated at `docs/vectors/gen-origins.mjs`). That label covers the extension-side
pipeline, not a pure WHATWG parse: `docs/vectors/check-origins.mjs` runs `new URL` (rule 1) and
then the shared §7.4 label grammar (`checkLDHLabel`/`checkALabel` from `docs/vectors/punycode.mjs`),
and the corpus `purpose` field says so. Measured against Node 22.22.1, pure `new URL` accepts hosts
the grammar refuses: a leading hyphen (`-example.com`, `-abc.example.com`), `--` at IDNA2008
positions 3-4 (`ab--cd`), and underscore ASCII hosts (`my_host`, `exa--mple`). The corpus never
accepts those, because the grammar runs after the parser.

### Why this is not a behavioural divergence

Both stacks apply the same grammar - the extension through the pipeline above, Android through
D44's transcription - so the verdicts agree by construction (`summary.stack_disagreements` is 0)
and every refusal fails closed. The defect is labelling: a reader who takes "WHATWG" literally
would conclude the grammar is enforced by the parser alone, and that the two stacks' verdicts come
from different authorities.

### The proposal (vector effects; not done)

Make the composition explicit where the verdicts are produced and consumed: rename the reason
labels (e.g. `WHATWG+grammar`), and state in the `origins.json` metadata and in §7.4 that a corpus
verdict is joint - WHATWG parse AND shared grammar. Vector effects: `gen-origins.mjs` reason
strings, the committed `origins.json` (CI regenerates it and fails on drift), `check-origins.mjs`
and any fixture that reads the labels, plus one §7.4 sentence. Spec-affecting, so the audit leaves
PROTOCOL.md and the vectors untouched and puts the choice to the owner.

## D62 - the origin is bound through the HPKE key schedule, not as an AES-GCM AAD (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** RESOLVED - wording fixed in three places; no wire change

### The decision

The credential's Seal/Open calls carry an empty AAD (`Hpke.kt` seals with `ByteArray(0)`; `hpke.js`
with an empty buffer). The binding D4 wanted is real, but it happens inside the HPKE key schedule:
RFC 9180 authenticates `info` through the key schedule and the key-confirmation and exporter
bindings, so a ciphertext sealed for one origin fails to authenticate at another even though no
AAD carries it. Three places called `info` "the AES-GCM AAD": the §7.1 origin-binding paragraph,
the §11.4 worked-example note, and `Info.kt`'s doc comment. All three now say the binding is the
key schedule (§4.3). The protocol's only real AES-GCM AAD is the ack's `"pockpass-ack"` (§7.2) -
untouched.

### What was deliberately not done

D4's reasoning is not rewritten: the decision stands (origin travels in the QR payload, never in
the plaintext); only the clause identifying the mechanism was wrong. `docs/MORNING_REPORT.md`
carries the same wrong phrase but is a dated historical report and stays as written (receipt
culture). No code path, wire format, deadline or test vector changes: the fix is documentation and
comments.

## D63 - Chrome 116+ extends the service worker on WebSocket data frames; D7's conclusion stands, its reason does not (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** RESOLVED - no code change; D7 is annotated, not rewritten

### The correction

D7 rejected WebSocket protocol pings on the ground that "MV3 service workers do not reliably answer
WebSocket protocol pings". The mechanism is real but the reason misstates it. Chrome 116 changed
the extension service-worker lifecycle (Chrome for Developers, service-worker lifecycle
documentation, developer.chrome.com): sending or receiving WebSocket messages - data frames - from
the extension service worker resets its idle timer, and an active WebSocket connection extends its
lifetime. Protocol-level pings and pongs are handled by the browser's network stack and surface no
event to the service worker at all, so they cannot reset the timer: the service worker never sees
them. §8.1's rationale already states the correct behaviour - WebSocket activity resets the
30-second idle timer.

### Why the decision stands

The protocol's keepalive is an application-level `keepalive` text frame every ~20 s (§5.4.1):
data-frame traffic, visible to both peers and to the relay's idle timer - exactly the traffic that
resets the service worker's timer, and exactly what a protocol ping is not. D7's second ground (a
relay-side ping would need a per-connection timer with no effect on the peers' NAT state) is
unaffected. The conclusion - app-level keepalive replaces protocol pings - needs no code change;
this entry corrects the sentence justifying it.

## D64 - the claimed-session sentence carries the warning §9 promises (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** RESOLVED - code fixed test-first

### The decision

`RelaySettings.relayMessage("phone_attached")` now answers "session already claimed, possible
interception - another phone joined this session first". §9 promises the phone shows a loud
"session already claimed, possible interception" error when its join is rejected (the
shoulder-surfing and race-injection rows): winning the race to a session may not be benign, so the
sentence carries the warning, not just the bare fact. The old sentence ("a phone has already joined
this session") stated the fact and dropped the warning.

### What was deliberately not done

The mechanism is unchanged: the relay's `phone_attached` refusal reaches `relayRefusal` and is
shown via status text, deliberately kept on screen. Only the wording moves, to match the spec -
spec wins, so the code changed and §9 did not. The relay is not touched: it already sends the code
the sentence is built from. Test, red first:
`RelaySettingsTest.aClaimedSessionWarnsAboutInterceptionAsSection9Promises` pins the sentence.

## D65 - proposal: gate and toolchain decisions move out of DECISIONS.md into a TOOLING.md (2026-12-25, decisions audit)

**Date:** 2026-12-25
**Status:** PROPOSED - not performed; owner decision required

### The proposal

DECISIONS.md mixes spec-affecting decisions (why §7.4 reads as it does) with gate and toolchain
decisions (D14, D15: everything in Docker, scratch-dir bind mounts; the pin and floor mechanics;
which harness proves what). The audit found exactly one machine reader of the file:
`docs/receipts/check-doc-stale-values.py` section R2 parses the `## Dn` headings and checks the
`D1...D65`-style range claims in README.md, docs/STATE.md and docs/PROTOCOL.md. Proposal: move the
gate/tooling entries to a new `docs/TOOLING.md`, keep the spec decisions here, and update the R2
heading parse, the range claims and the `docs/README.md` index in the same change. Vector effects:
none. Not done by the audit - the move is a doc reorganisation the owner should bless, and it
touches the R2 gate, which is a deliberate-edit area.

## D66 - the same-site site model is a dated, pinned full public suffix list (2026-12-25, B20 closure)

**Date:** 2026-12-25
**Status:** RESOLVED - owner chose B20 option (a); implemented test-first, version 0.2.3

### The decision

B20 option (a), chosen by the owner on 2026-12-25 (D-SAME-SITE-FRAMES annotation): the frame
gate's site model becomes a dated, pinned snapshot of the full Public Suffix List instead of the
hand-pinned subset D59 recorded. The pin is `publicsuffix/list` commit
`46320cb23b6d1c992705ca025e47ff1ec3e2e3a5` (committed 2026-12-08T20:44:53Z; `.dat` sha256
`4d0a367574d89792bf8f3ec4b6b7cc5676fb8f4af21e796bb391a00bcbcdc503`; 10575 rules - 8 exceptions,
326 wildcards, 459 Unicode rules), vendored like an npm pin: an `extension/vendor/PINS.json`
entry plus a regenerated `VENDOR.tsv` row, enforced by `check-vendor.mjs`, fetched by
`vendor-sync.mjs`'s github-commit branch from the pinned raw-commit URL. The 14-day provenance
rule is met with a 17-day margin at vendoring time; MPL-2.0 is the in-file header, and
`measured_on` moved to 2026-12-25 with the re-verification.

D59's two constraints are kept whole. The data lives **inside `fillLoginForm`'s body** between
generated markers, because Chrome serialises the injected function and nothing imported survives
it; `extension/scripts/gen-psl-rules.mjs` parses, validates and splices the vendored `.dat` into
the markers (`--check` mode, spawned by `check-vendor.mjs` like the label-classes generator). The
model still **fails closed everywhere it is unsure**: IP literals (including IPv6), single-label
hosts, mismatched schemes, same-host-different-port, unparseable input, trailing dots and - new
since D59 - any host the list does not cover (`ntldtest` and friends) keep the frozen refusal.
There is no bare `*` rule in the pinned `.dat`, so "no matching rule" is implemented directly as
"not a valid domain" (PSL wiki, formal-algorithm Note 2): no match, no registrable domain,
refusal. No catch-all is synthesised.

Matching follows the wiki's formal algorithm: a rule line is read up to its first whitespace;
wildcards are leftmost-only and whole-label; a domain matches a rule when it has at least the
rule's label count and the right-aligned labels are equal (or the rule's label is `*`); an
exception always prevails over any rule; failing an exception, the rule with the most labels
prevails; a prevailing exception strips its leftmost label; the registrable domain is the suffix
plus one label; a host equal to its suffix has no registrable domain. The 459 Unicode rules are
converted to A-labels at generation time with the repo's own punycode encoder
(`docs/vectors/punycode.mjs`), cross-checked label-by-label against Node's WHATWG URL parser.

Every reproduced leaking pair now refuses: `alice.github.io` vs `bob.github.io` and the same for
appspot.com, herokuapp.com, vercel.app, netlify.app, pages.dev, blogspot.com and web.app, and the
bare-host form (`alice.github.io` paired with `github.io` - the suffix itself has no registrable
domain). The legitimate cases keep working: `login.bbc.co.uk` and `www.bbc.co.uk` still resolve to
`bbc.co.uk`, and the gog.com modal-frame case D-SAME-SITE-FRAMES exists for is unchanged
(`login.gog.com` and `www.gog.com` are same-site under the full list). The `*.ck` / `!www.ck`
exception pair is pinned as a test. Test-first: `suitePslSiteModel` (49 checks) was red against
the subset before the fix.

### What was deliberately not done

- Option (b), revert to the frozen exact-origin rule: zero maintenance and fail-closed by
  construction, but it re-breaks the gog.com login-modal case and reverses an owner decision. The
  owner chose (a).
- The middle option B20 recorded (extend the pinned subset with the known tenant platforms): it
  narrows the measured leak but not the class - any platform outside the list leaks again, which
  is what the audit measured on 8 of the 9 pairs tested.
- No runtime fetch of the live list: the pinned-toolchain invariant and the injected function's
  self-containment both forbid it. A refresh is a deliberate recorded re-vendor - the PINS.json
  entry and `vendor-sync.mjs` make the next one a reproduction, not a rediscovery.
- The phone-side registrable-domain opt-in (§7.4) is untouched; this decision is the extension's
  frame gate only. Badge drawing and targeted writes stay main-frame-only exactly as D59 left them.

### URL-spec caveat

The wiki's formal algorithm is written against Unicode domain labels, but the extension matches
against what the browser serialises: `location.origin`'s host is ASCII (punycode) for any
internationalised name. The two forms are equivalent only if the browser's IDNA serialisation is
the standard `xn--` form the generation-time conversion produces; the 459/459 round-trip against
Node's WHATWG URL parser and the `公司.cn` test pair pin that equivalence at generation time
rather than leaving it to runtime. The site model is also not a pure WHATWG parse - it is PSL
matching over the hostname of an already-WHATWG-parsed origin, the same pipeline distinction D61
records for the origin corpus, which stays PROPOSED.

### Evidence

`test/fill.test.mjs` 13/13 suites, 413 checks (psl suite 49, red first); `check-vendor.mjs` PASS
files=76 rows=76 failures=0, PSL pin age 17 days; `fanout-browser` 5 checks and `autofill-browser`
389 checks (2/2 suites, matrix expectations unflipped) in real Chromium, with the generated body
(175,653 bytes of rules; `fill.js` 229,236 bytes) actually serialised through
`chrome.scripting.executeScript`; `check-version-parity.py` 3/3 controls at 0.2.3 (D-VERSION-BUMP:
the version moved in the same commit as the code; versionCode stays 3). Leak history: the leaking
model landed in `042712f` (2026-12-11) and is in `main`; the `run18`/`run19` debug builds predate
any same-site code, so no released build ever carried the leak. The tags were not moved at the
time; on 2026-12-30 the owner deleted the `run18` / `run19` tags and their GitHub releases
outright (D-PUBLIC), ahead of the repository going public.

## D67 - the 2026-12-24 history rewrite orphaned the provenance pin anchors; re-anchor, do not relax the gate

**Date:** 2026-12-25
**Status:** RESOLVED

### The decision

The 2026-12-24 history rewrite replaced every commit object, so the `pinned_at_commit`
anchors in `docs/receipts/provenance/dates.json` point at shas that exist on no branch.
The provenance gate (`check-spec-pin-dates.py`) therefore fails with the same 26 errors on
`main` and on every branch cut from it - a pre-existing failure, not a regression from any
pending change.

The anchors are re-anchored with `docs/receipts/provenance/anchor-dates.py`: each of the 13
pins moves to the oldest commit in the post-rewrite history that introduced the pinned
version into its declared file (`git log --reverse -S` over that file). Published dates,
`age_at_pin_days`, pinned versions and `pin_declared_in` are unchanged - the rewrite
preserved committer dates, so the recorded semantics of every pin are identical and only
the sha strings move. Each new anchor is verified to be an ancestor of `main` and to still
carry the pinned version at HEAD.

Deliberately not done: no change to the gate, its thresholds, or the pin dates themselves.
Relaxing the gate would hide a real integrity break - the anchors stopped resolving because
history was rewritten, and the fix is to make them resolve again against the history that
exists.

## D68 - going public: scrubbed history, purged internal-process docs, history-aware citation gates

**Date:** 2026-12-30
**Status:** RESOLVED

### The rulings

The owner's rulings of 2026-12-30, folded into one decision because they interact:

1. **Public repository.** This repository goes public. Before it did, the entire history was
   scrubbed of privacy-bearing material (personal names, hostnames, IP addresses, machine-
   specific paths) and rewritten; the pre-scrub history is kept only as an off-repository
   bundle. Public-repo Actions consume free public minutes; the local mirror
   (`docs/receipts/run9-local-ci-mirror.sh`) remains the offline path of record. The deletion
   of the `run18` / `run19` tags and their releases is recorded at D66 (D-PUBLIC); tags are
   never re-created without an owner decision.

2. **Debug releases.** A GitHub Action builds debug releases - the Android debug APK and the
   extension bundle - on `workflow_dispatch` and on pushes of `v*` tags, so updates are
   visible without cloning the repository. The workflow itself is a separate change; this
   ruling fixes the triggers and the artifact set.

3. **Purge scope.** The tier-1 process documents and the historical receipts are purged in
   full - the owner chose the full purge over keeping the cited logs. Documents that existed
   only to record the internal working process go; the surviving tree is what a public
   reader needs.

4. **History-aware citations.** The two gates that cite purged material - the stale-values
   receipt-refs sweep and the proposal-citations check - resolve a citation against the tree
   and the git history: a citation passes when it is present in the tree or existed in any
   historical revision; a phantom reference (one that never existed in any revision) still
   fails. With git absent, or the tree not the repository root, the check degrades to
   tree-only.

5. **Dead-pointer rule.** Evidential provenance citations - code, tests and scripts recording
   where a decision or a measurement was made - stay when the cited document is purged; they
   resolve from history. Living-guidance pointers to purged documents (READMEs, install
   guides, tool output telling a reader to go and look somewhere) are fixed or re-pointed.

6. **Floors.** A D41 floor whose measured subject no longer exists after the purge is
   removed, and a floor whose measurement dropped is lowered in the same commit as the change
   that moved it. Each row of `docs/gate-minimums.txt` carries the post-purge measurement in
   its why column. The canary count rose with the new history case, so its floor and its
   planted-defect text rose with it.

### Consequences

- `docs/receipts/` keeps the harnesses that still run; the raw logs of the internal runs they
  cite are history-resolvable and are not re-added.
- The machine-path gate grew with the scrub so the cleaned state is enforced, not just achieved
  once: it now refuses volume and mount paths (`/media/<volume>/...`, `/run/media/<account>/...`)
  as well as home and checkout paths, with a planted-shape and an elision control each, and
  AGENTS.md carries the portable-path rule. The detector-control floor moved 11 -> 14 with the
  measurement.
- The citation canary suite gained a history case: a citation to a path absent from the tree
  but present in history must resolve, and a citation that exists nowhere must fail loudly
  rather than pass on an empty tree.
- A gate run on a `git archive` tarball of the purged tree cannot materialise the purged
  citations (there is no history to read); that is the documented degradation, not a
  regression.

## D69 - the relay image publishes to Docker Hub on gated main merges and version tags (2026-12-30)

Owner ruling (2026-12-30, after the repository went public): wire CI to push the relay
image to Docker Hub, so `latest` tracks gated `main` and each `v*` release also gets
its version tag. This amends the recorded stance in D26 and the `publish-image` job
comment, both of which treated publishing as inert until digest-pinning and registry
credentials existed.

What was decided, and what was not:

- **Registry**: Docker Hub (`id0ntplaygam3s/pockpass-relay`), not GHCR. The README
  badge and `deploy/compose.yml` already reference the Hub image; GHCR would have
  broken both for no gain.
- **Trigger shape**: `latest` moves on a push to `main` only, behind every gate
  (`needs:` all twelve gate jobs in ci.yml; the inert job carried only eight, and a
  red extension, provenance or Android gate must block the publish too). Version
  tags (`v*`) are release.yml's business: the tag push builds the same image and
  adds the version-named tag. A manual `workflow_dispatch` run publishes nothing.
- **Asset set unchanged**: D68 stands - the GitHub Release keeps exactly the debug
  APK and the extension bundle. The image tag is a registry publication, not a
  release asset; the unsigned release APK stays off Releases.
- **Credentials**: `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` repository secrets
  (owner-provided Docker Hub PAT, verified against the registry auth endpoint and a
  `docker login` before being stored). The workflow logs in with `--password-stdin`;
  the token is never echoed.
- **No new action pins**: the jobs use the runner's docker CLI directly instead of
  `docker/login-action` / `docker/build-push-action`, so no SHA pin or provenance
  entry is added (the checkout pin is the existing one every other job uses).
- **D26 relationship**: D26 resolved the chicken-and-egg as "publish first, then pin
  the digest the registry reports." Publishing now exists; pinning the
  registry-reported digest in `deploy/compose.yml` is the follow-up decision this
  ruling unblocks, deliberately not taken here. The Hub's `latest` before this change
  was a manual push from 2026-12-09; the first gated CI publish replaces it, and that
  digest change is the verification signal.
