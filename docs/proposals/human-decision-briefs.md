# Human decision briefs — what each open question actually costs, measured where possible

Phase F of overnight run 4. This document decides nothing. Every section states: the
question a human owns, what run 4 measured about it, what run 4 could not measure, the
options, and a recommendation. A decision is only made when it is written into
`docs/DECISIONS.md` with its own number and the blocker row in `docs/BLOCKERS.md` moves.
Until then the recommendation here is a draft input, and `check-proposal-citations.py`
audits every symbol this document claims exists.

Two conventions used throughout:

- **measured** = a command ran in run 4 and its output is a committed file in
`docs/receipts/`;

- **UNVERIFIED** = no such command ran, with the reason named. `GATE_MINIMUMS_EXIT=4` in an
earlier receipt is an invocation error (D51), not a measurement, and is not cited as one
here.

---

## 1. B5 — Phase 0 sign-off, and with it the Android HPKE dependency

**The question.** §12.3 gates any Android or extension HPKE implementation behind the
cross-implementation gate passing **and** the reviewer approving Phase 0. The gate passes.
The approval has not been given, and the approval is where the Android dependency choice
lives.

**Measured.** `docs/vectors/verify-cross-impl.mjs` ran 359 Node (`hpke-js`) checks and
`docs/vectors/jvm/run-hpke-interop.sh` ran 67 Bouncy Castle checks against the same corpora.
The smoke harness passed 11 groups plus the startup-rejection case. The canary suite
reported `CANARIES_PASS=86 CANARIES_FAIL=0`.

**UNVERIFIED.** The Kotlin crypto-core figures a reviewer will see in `docs/BLOCKERS.md` B5
(514 checks) rest on a receipt from an earlier commit: this host has no `kotlinc`, no JDK
and no Maven, so the Kotlin half could not be re-run at this commit.
`android/crypto-core/scripts/run-kotlin-vectors.sh` also still prints a resolved home path,
which committed text may not do (D38), so it is not submittable as-is. B4 says there is no
device, browser or tailnet here.

**Options.** 1. Sign Phase 0 off for the specification and the two reference stacks, with
the Android draft explicitly outside the sign-off. Cost: nothing to build; the cost is a
stated limit. 2. Hold Phase 0 until a device run exists. Cost: the Android route stays a
draft branch, and every later Android decision (D22's Bouncy Castle versus the Android Key
Wrapping API, unusable below API level 37 for this ciphersuite) waits behind a test harness
rather than behind a review. 3. Sign Phase 0 off *and* name the Android dependency now.
Cost: D22's measured route gets chosen before anything runs it on a device.

**Recommendation.** Option 1, with two sentences recorded in the sign-off text: the sign-off
covers §1-§11 as implemented by the Go relay and the Node reference client, and does not
cover any client that has never been executed (B4). The dependency choice should follow the
sign-off, not be folded into it, because the only measured Android-side data today is a
compile-and-vector result on a draft branch.

**What would change this.** A Kotlin run at this commit with a D38-clean script, or any
device run at all, makes option 2 affordable and option 1 weaker.

---

## 2. B8 / D27 — what is genuinely left after §5.3.1 was implemented

**The question.** The blocker title still reads "read-idle deadline vs pairing window". Run
4's pairing memo (`docs/proposals/pairing-window-budget.md`) measured that the two clocks in
that title are not the same object, and `pairing-design.md` F3 already showed the read-idle
removal changed no resource ceiling.

**Measured, in that memo and in `docs/receipts/task9-58-pairing-window-probe.log`.** With
`ttl = 60`, the relay ended the session 60.71 s after creating it, and a phone that joined
at 65.0 s still satisfies §4.8 step 8 (`now - expiry = +5 s`, tolerance 30) and got `403
session_unavailable` - read twice, because Node's `WebSocket` hides a refused handshake's
status: once as close 1006, once by the probe's `rawConnect`. In the control case the same
phone joined at 20.0 s, reached the session, and row D ended it at 30.0 s - a stage
deadline, not the lifetime. `armPhaseLocked` caps rows D and F at the remaining lifetime, so
no stage value inside `minPhaseTimeoutSeconds`..`maxPhaseTimeoutSeconds` lengthens a
pairing.

**UNVERIFIED.** Whether 10 s is enough for a human being: there is no phone client and no
extension client in this repository, and no device to measure on (B4).

**Options.** 1. Retitle B8 to what is open - which `ttl`, and which values for rows D and F
- and decide nothing else. Cost: one line in `docs/BLOCKERS.md`. 2. Raise `ttl` (60 s to 90
s) so the last 30 s of a QR's visible life are not wasted. Cost: every abandoned pairing
holds a session, and its peers, 30 s longer, against §5.6's per-identity caps. 3. Make
§4.8's `expiry = iat + ttl` a MUST with a margin. Cost: a spec edit, therefore D43's
territory.

**Recommendation.** Option 1 now, and treat 2 and 3 as one paired decision taken with D43,
because raising `ttl` without fixing the `expiry` relationship widens the window in which a
QR looks valid and cannot be used. Leave rows D and F at 10 s and label the number
unmeasured.

---

## 3. B7 — three digests, and one 5.9 MB file

**The question.** B7 is resolved in the sense that the RFC 9180 fixtures are now derived
from published sources rather than from literals in the harness. What remains is a human
checking the pinning, and a choice about the large file.

**Measured.** `docs/receipts/rfc9180-fetch.sh` fetched and digested the CFRG
`test-vectors.json` (5,892,257 B, 128 vectors, gitignored, digest pinned) and the RFC Editor
text and errata page, which are committed. `verify-cross-impl.mjs` compares 51 Appendix A
values against the parsed RFC text and re-derives erratum 7121's effect (D30).

**UNVERIFIED.** Nobody has re-fetched those three digests from a second network path. The
claim "these are the published values" is only as strong as one fetch, made by this project,
from this machine.

**Options.** 1. A human re-runs the fetch independently and compares digests. Cost: minutes,
and it is the only option that closes B7 rather than leaving it "resolved by one
measurement". 2. Commit the 5.9 MB CFRG file so CI re-derives everything offline. Cost:
repository size, and the fetch script's digest guard becomes a formality rather than a
necessity. 3. Leave it gitignored. Cost: CI cannot re-derive the Appendix A comparison if
the committed RFC text is ever corrected, and the fetch must be trusted.

**Recommendation.** Option 1 before any Phase 0 sign-off (it pairs with §1 above), and
option 3 for now: keep the file gitignored, keep the digest pinned, and say in the blocker
that a second fetch path is the missing evidence.

---

## 4. B4 — what this repository is allowed to claim without a device

**The question.** B4 is the reason several numbers in this repository are configuration
defaults rather than measurements. It is not a tooling bug; it is a scope question about
what the project's own documents may assert.

**Measured.** Everything run 4 measured was measured against a container on loopback: the
smoke harness, the probe, the Go gates, the fuzz stages. `android/crypto-core` is
credential, QR and ack crypto plus a vector harness - it has no transport and no prompt, so
no code path here has ever displayed an origin to a person or asked a person to approve one.

**UNVERIFIED.** Biometric approval time, QR scan time under real light, browser extension
installation and update behaviour, Tailscale tailnet behaviour (`tailscale/tailscale` is
pinned but no tailnet was joined), Chrome's Origin behaviour on a real install.

**Options.** 1. Record a "claims boundary" paragraph in `docs/PROTOCOL.md` §11 or in the
morning report: which statements in this repository are measured and which are defaults.
Cost: prose. 2. Buy the capability: a device run, a real tailnet, a browser. Cost: hardware
and time, and it is the only option that turns B4 from a note into a closed item. 3. Keep
status quo. Cost: every review of a timing constant (rows D, F, `ttl`) is a review of an
unmeasured guess, and the reviews will keep re-opening.

**Recommendation.** Option 1 now - it is the cheapest honest option and it makes the
unmeasured constants visible where they are actually used, which is §5.3.1 - and schedule
option 2 before any claim about user-facing timing is made normative.

---

## 5. B10 — whether the committed-text scanners read third-party text

**The question.** `check-no-machine-paths.py` walks the tree minus `SKIP_DIRS`, which names
`vendor`, so `relay/vendor/` is outside its file count. `check-committed-secrets.py` has no
path exclusion and does read it. Two scanners of the same class disagree about 8.5 % of the
committed tree.

**Measured.** The disagreement itself: 221 files in the sweep receipt, 223 standalone, none
vendored; 236 tracked files in the credential scan, 20 of them under `relay/vendor/`
(verified vendoring of `gorilla/websocket`, `modules.txt` included). Nothing measured today
says a vendored file contains credential or machine-path material.

**Options.** 1. Drop `vendor` from `SKIP_DIRS`, so both scanners read it, and add a floor
row for the vendored file count so a silent shrink is visible (D41's shape). Cost: one set
entry, one row in `docs/gate-minimums.txt`, and possibly findings to triage. 2. Keep the
disagreement and state it as a limit of the machine-path scanner. Cost: a documented gap. 3.
Exclude `vendor` from the credential scan too, on the grounds that a credential-shaped
literal in a vendored library is the vendor's fixture. Cost: the scan that found run 3's
leak gets narrower.

**Recommendation.** Option 1. The cheapest of the three, it makes two gates agree, and it
converts an undocumented blind spot into a floored measurement. Option 3 is the only one
that makes a scanner weaker, and a scanner that a later run can silently narrow is the
failure class D39 exists for.

---

## 6. D26 — publish the image, then pin its digest

**The question.** The pinned image digests in this repository were read off local builds. A
digest that only exists on this machine proves that *this* build produced it, not that the
pinned image is obtainable by anyone else.

**Measured.** The pins and their digests, and the fact that the probe driver builds the
image it measures from `relay/` and prints the digest it built - its receipt header carries
it, and its final status line is `PAIRING_WINDOW_PROBE_DRIVER`.

**UNVERIFIED.** That any of those digests resolves from a registry. There is no `gh`, no
token and no HTTPS credential here, which is also why B2 (whether CI actually ran on GitHub)
is still open.

**Options.** 1. Publish the relay image to a registry the reviewer controls, then pin the
published digest. Cost: one publish action, and it makes D26 a fact rather than an
intention. 2. Keep building from source in CI and pin nothing. Cost: the CI job carries the
build time, and the pin table in §12 loses its meaning for images. 3. Keep the current
state. Cost: every "pinned" row for an image is a claim about a build, not about an artefact
anyone else can fetch.

**Recommendation.** Option 1, done once, before the pin table is described as a supply-chain
control. Order matters: publish, then pin, then re-run the gates that read the pin table -
pinning first would make the table look verified before it is.

---

## 7. D43 — the spec is still `3.3.0-draft`

**The question.** §5.1.1 and §5.6 now describe `TRUSTED_PROXIES`, `docs/PROTOCOL.md`,
`README.md`, `.env.example` and `docker-compose.yml` all name it, and
`check-compose-trusted-proxies.py` keeps the deployment table and the runtime behaviour
agreeing. The version line still says `3.3.0-draft`, and a draft marker on a document whose
behaviour the relay enforces is a claim about maturity, not about content.

**Measured.** The doc gates pass over the amended text, including the compose/proxy
consistency gate, and the stale-value hunt reports `STALE_VALUES_FOUND=0`.

**Options.** 1. Bump to a named version and record the bump in `docs/DECISIONS.md`. Cost:
the changelog rows that describe the amendment become history rather than pending. 2. Stay a
draft until a human has read §5.1.1 and §5.6 end to end. Cost: the relay keeps shipping
behaviour that its own spec calls draft. 3. Bump only the two amended sections (a
section-level maturity label) and leave the document version. Cost: two maturity systems in
one document, which is how documents start lying.

**Recommendation.** Option 1, taken together with §2's option 3 and §5's option 1, in one
review sitting: those three are one document change with three sections touched, and
separating them costs three review sittings.

---

## 8. B9 — how hard to chase a fuzz failure nobody can reproduce

**The question.** One `FuzzControlFrameShape` failure in run 3 has not been reproduced
since: two investigations (run 3 and run 4 Phase B) with receipts, a corpus of 1857 entries
with zero crashers, and a passing long stage. The question is how much further to spend.

**Measured.** The two investigations are committed as `task9-01`..`task9-05` and
`task9-41`.. `task9-47`. Run 4's six experiments narrowed the shape; the closest measured
analogue differs from B9 in a way recorded in `docs/BLOCKERS.md` B9.

**Options.** 1. Accept "unreproduced, with evidence", keep the floors that make the fuzz
stage expensive, and stop spending. Cost: an open blocker with a name nobody can close. 2.
Fund one more bounded chase with a stated budget (wall-clock, not "until green"). Cost: the
measurement time comes out of every other gate's budget in the same run. 3. Restructure the
harness so a failing fuzz stage keeps its exact inputs - the corpus entry, the seed, the Go
version - in the receipt. Cost: harness work, and it is the only option that would have made
this chase shorter.

**Recommendation.** Option 3 first (it is a gate defect, and gate defects are the one thing
the gate freeze lets a run fix), then option 1 with a written stop condition. Option 2
without a budget is how an unreproducible report eats a night.

---

## 9. B11 — a whole-suite failure rate that moves with `GOGC`, and which side to fix

**The question.** Suite-mode `-race` runs fail on an unmodified tree, and the failure is
not one test: at `GOGC=1` five different tests fail. The question is which side of the
client/server boundary is being measured, and whether the fix belongs in the test harness
or in the relay.

**Measured.** Phase D: 4 failures in 150 repetitions
(`docs/receipts/task9-54-go-gate-stage-order.log`). Phase G: 0 red in 260 repetitions of
the §5.3 test on its own (`task9-60`, `task9-62`, the second with the container capped to
one CPU); 3 and 1 red in 25-repetition whole-suite runs (`task9-64`, `task9-66`); 17 red
in 25 whole-suite repetitions with `GOGC=1` (`task9-71`), and 0 red in 25 with `GOGC=off`
(`task9-72`). A probe with no relay in it
measures that go1.25.14 closes a connection nothing refers to (`task9-70`). And the
two-arm experiment measured option 4 directly: at `GOGC=1` on one commit, the committed
harness was red 21 times in 25 and the same harness holding every client connection it
dialed was red 0 times in 25 (`task9-73`, Fisher exact p = 3.8e-10). All of it is
in `docs/BLOCKERS.md` B11.

**Options.** 1. Give the test a longer `ttl` and a wider window. Cost: the invariant is
asserted at looser resolution, which is the fix the gate freeze forbade this run. 2. Make
the relay's expiry not race its own connection setup. Cost: a behaviour change to a
spec-gated component. 3. Serialise the harness so the suite is never under load. Cost: the
suite stops measuring concurrent behaviour, which is one of the reasons `-race` is there.
4. Keep a reference to every connection a test dials (`dialOK` records each one in the
test env). Cost: it edits a test file, so it is a human decision, and it may hide a real
relay defect instead of fixing one. Measured by
`docs/receipts/probes/run-b11-hold-experiment.sh`: at `GOGC=1` it took the rate from 21/25
to 0/25 (`task9-73`), so on this evidence the trigger is the harness letting its own
connections become unreachable, and what option 4 would hide is not the flake mechanism but
anything the relay does with a peer that vanishes. 5. Separately:
`servePhone` answers every `attachPhone` error with the fixed pair
`phone_attached`/"session already has a phone" (`relay/server.go:372-376`), so a phone
dial that races a session close is told a reason that did not happen. Cost: it changes
what the relay tells a client, and a test asserts that exact frame
(`relay/relay_test.go:273`, `:917`).

**Recommendation.** Option 4 is the one to apply, and it needs a human because it edits
`relay/relay_test.go`: the experiment separates the two candidate explanations, and 0 red
in 25 at the pressure that made the committed harness red 21 times in 25 is the strongest
separation this run produced. Two things must be said with it: a sample of 25 bounds the
rate below 1/25 and is not a proof of zero, and a suite with held references no longer
produces a client disappearing mid-test - a behaviour §5.4.5 exists to describe, so a green
suite under option 4 is testing less, not more. Option 5 is worth deciding on its own
merits - it is a message that misdescribes its own cause, independent of which B11 fix is
chosen, and the hold experiment never reached the branch that produces it.


## 10. B2 — whether CI has ever run

**The question.** Every CI-related claim in this repository is about CI *configuration*: the
workflow parses, the job set is coherent, the exit codes propagate in `CI_MODE_EXIT`-style
local simulation. None of it is a GitHub run.

**Measured.** The local CI-mode gates over 13 statuses - the job set the workflow declares,
from gofmt and `go vet` and `staticcheck` through `go test -race`, the doc gates and the
smoke suite - and the fact that pushes are verified with `git ls-remote --heads origin`
rather than assumed (D49).

**UNVERIFIED.** That a single Actions run has executed, that its 13 statuses were green, or
that the pinned `actions/checkout` digest resolves. There is no `gh` binary, no token and no
HTTPS credential on this host, so this cannot be closed from inside a run.

**Options.** 1. A human opens the Actions page once and reports what is there. Cost: one
browser visit; it converts a whole class of claims from UNVERIFIED to measured. 2. Give a
future run a credential. Cost: a token with repository access, which is its own decision. 3.
Keep simulating. Cost: the repository's CI claims keep needing the sentence "locally
simulated".

**Recommendation.** Option 1, first thing in the morning review. It is the cheapest measured
evidence available anywhere in this project, and until it happens every "CI green" sentence
in the morning report should carry the word "simulated".

---

## 11. B12 — a CI step predicted to go red on 2026-12-02 with no file changed

**The question.** `docs/PROTOCOL.md` 3.5 states an age for every pinned dependency.
`check-spec-pin-dates.py` compares those claims with the dates recorded in
`docs/receipts/provenance/dates.json` - committed from a 2026-11-30 fetch - measured
against the day the check runs, and accepts `abs(claimed - measured) <= 2`. The claimed
ages are text, the recorded dates are committed, and the clock is neither. The drift
therefore grows by one every day while no file in the repository changes.

**Measured.** Today 7 of the 13 rows sit exactly at the 2-day tolerance and 6 at 1, with
the check green (`docs/receipts/task9-76-pin-chain.log` part A2: `SPEC_PIN_DATES PASS`).
A probe that mutates only a `git archive HEAD` copy
(`docs/receipts/probes/run-pin-age-drift.sh`,
`docs/receipts/task9-65-pin-age-drift.log`) planted a wrong claim and the check caught
it, then re-ran with the clock advanced 24 h: 7 rows fail and the check exits 1. The
check is wired only at `.github/workflows/ci.yml`; `run-doc-gates.sh` does not run it
and no floor in `docs/gate-minimums.txt` names it, so the local sweep stays green while
the CI step is predicted to fail.

**UNVERIFIED.** That the CI step runs at all, and therefore that anything goes red: this
machine has no `gh`, no token and no HTTPS credential (B2). The prediction is a measured
local run of the real check with a shifted clock, applied to a step nobody has observed.

**Options.** 1. Refresh `dates.json` and re-date the spec table. Cost: the chain is not
rebuildable from committed text (brief 12), so this option is B13 before it is B12. 2.
Make the check measure ages against the fetch date recorded in `dates.json` instead of
against `now`, so the check grades the spec against the record it ships with. Cost: the
claim becomes "at least 14 days old as of 2026-11-30", which is weaker and stable. 3.
Widen the tolerance. Cost: a date becomes a fudge factor, and it buys days, not
correctness. 4. Drop the age check and keep the declaration check. Cost: the ≥14-day
rule in 3.5 loses its only gate.

**Recommendation.** Option 2, and state the fetch date next to the age table in 3.5. It
is the only option that needs no live registry (brief 12), does not widen a tolerance to
hide drift, and makes the CI step deterministic: the same checkout grades the same way
on any day. It also matches what this repository can actually prove today - a dated
record, not a daily measurement.

---

## 12. B13 — the pin record is a committed cache, not a rebuildable chain

**The question.** Every pin claim in 3.5 and every pin digest in the build files rest on
`docs/receipts/provenance/dates.json`. Can that file be produced again from committed
text, or is it an artifact handed down from a fetch nobody committed?

**Measured** (`docs/receipts/probes/run-pin-chain-comparison.sh`,
`docs/receipts/task9-76-pin-chain.log`, run end to end in a scratch copy against
`dab1239`, leaving `dirty files under docs/receipts/provenance afterwards: 0`): offline
the chain is green - 13 dated pins `PIN_AGE_OK`, `PIN_DECLARATION_OK`, five
`DIGEST_MATCH`, `SPEC_PIN_DATES PASS`. Re-fetched today it fails three ways:
`provenance-fetch.sh` downloads all 11 of its URLs and then exits 1 on a `TypeError` in
its own date summary; `trim-cache.py` reads 14 named inputs and the committed fetcher
writes 11 of them, six of the 14 - including the Adoptium file, where the two disagree
about name and endpoint - are only present because they are committed; and with the
fresh cache `provenance-summary.py --check` prints 16 `PIN_AGE_FAIL` and 12
`PIN_DECLARATION_FAIL` lines while `check-spec-pin-dates.py` crashes on `KeyError:
'pinned_published'`. One value moved: bcprov 1.87 is dated from the jar's
`Last-Modified` header in the committed record and from `<lastUpdated>` in the metadata
XML in today's fetch, 200 seconds apart.

**UNVERIFIED.** Whether the six unfetched inputs were produced by a fetcher that is no
longer committed or assembled by hand. `dates.json` carries values and source URLs; no
committed text reproduces them.

**Options.** 1. Repair the fetcher so it produces every input the trimmer reads, then
refresh and re-date. Cost: gate work on the chain that grades this run's own pin claims
(D39, D41), plus a gate that depends on live registries - a Maven or Adoptium outage
turns CI red for reasons unrelated to this code. 2. Name the cache the source of record:
keep `dates.json` committed, stop claiming the chain is rebuildable, and state the fetch
date wherever an age is claimed. Cost: a stale record stays green, so the honest
statement has to carry the date. 3. Run the fetch in CI on a schedule and treat it as
observation rather than a gate. Cost: CI network dependence, and a red that means "a
registry changed", not "the code changed".

**Recommendation.** Option 2 now, paired with brief 11 option 2: state the date the
record was taken, and let the age check grade the spec against that record. Option 1 is
the right long answer, but it changes what a pin is claimed *from* and it is the same
decision D26 has already reserved for a human - fetch, publish, pin, in that order.
Option 3 alone is not enough: a fetch nobody compares to is a log, not evidence.

---

## 13. B14 - the citation gate is green, its own baseline canary is red since `4eb1631`

**The question.** `probe-baseline-green` is the first case of the proposal-citation
canary suite, and the other seven cases only mean something if it is green. It has been
red at every tip since `4eb1631` - a commit from this run - while the gate it wraps is
green in the repository. Fix the harness's copy set, or stop the memos citing so much of
the tree?

**Measured** (`docs/receipts/probes/run-citation-baseline-drift.sh`, self-hash
`a9484980c89d631b3be42e7556bb13c47aabf001f49c3e1bdce2bad5f19a0eb1`, four `git archive`
copies, `docs/receipts/task9-80-citation-baseline-drift.log`): in the repository the
gate resolves 149/149 citations and exits 0; in the harness's baseline scratch it
resolves 113/149 and exits 1, because the harness copies nine named files plus
`docs/proposals/*.md`, and the memos cite 26 distinct files that list does not contain.
The case was green at `fd609f9` and is red at `4eb1631`, `dab1239` and `d1f8793` - so
the drift began with the memo this run added, and the floors that notice it are rows 57
and 59 of `docs/gate-minimums.txt`, which floor `CANARIES_PASS` at 86 and
`CITATION_CANARIES_PASS` at 8 against the smallest number in the receipt set: today's
`docs/receipts/task9-79-canary.log` prints 85 and 7, and no older green canary receipt
can cancel that minimum.

**Option 1 - make the baseline a fair copy.** Replace the fixed list with the whole
tracked tree of the commit under test (`git archive` into scratch, as this probe already
does). Keeps D40's purpose, costs one `git archive`, edits the harness that grades this
run.

**Option 2 - derive the copy set from the citation block.** Have the harness read the
memo's own `file<TAB>symbol` rows and copy exactly those files. Self-maintaining: a memo
gaining a citation widens the baseline instead of breaking it. Also a harness edit, and
it changes what the suite measures - the baseline stops being a frozen snapshot and
starts tracking the memos.

**Option 3 - lower rows 57 and 59** to 85 and 7. Matches a floor to a known-broken
harness, and destroys the reason row 57 carries ("a smaller green total means a lost
canary").

**Option 4 - restrict what a memo may cite** to the nine files the baseline copies.
Makes the baseline green by making the gate weaker, which is the direction this run is
not allowed to go.

**Recommendation.** Option 1, and only as a harness change with its own canary: copying
the whole tree is what a baseline is for, it is the one option that does not narrow what
the gate looks at, and the drift this probe measured becomes impossible rather than
merely detected. Option 2 is the same fix in a weaker form. Reject 3 and 4. Whatever is
chosen, row 57 should gain a sibling row flooring `CANARY_RUN_INCONCLUSIVE`'s absence:
today a failing canary is visible only in the aggregate exit, and the floors file has no
row for it.

**UNVERIFIED.** Whether any canary run between `4eb1631` and today happened elsewhere:
no receipt in this tree records a run at `4eb1631` or `dab1239` (B2).

## 14. What these briefs did not do

Sections 1-10 were written by Phase F; sections 11 and 12 were added by Phase H, after
the pin chain was measured end to end; section 13 was added by Phase G, after the canary
suite was run for the first time since `4eb1631`. No constant, spec line, blocker
status, test or gate was changed by this document. No recommendation here was applied to
the tree: `docs/BLOCKERS.md` still carries every one of these as OPEN or awaiting
review, and `docs/DECISIONS.md` carries no new number for them.

The recommendations share one shape, which is the honest summary of run 4's decision
surface: the cheap options are all *recording* options - retitle a blocker, name a claims
boundary, state a measurement's limits - and the expensive options all need something this
machine does not have: a device (B4), a registry publish (D26), a credential (B2), or a
second network path (B7). Two of them (B10, B9's option 3) are gate work, and they are the
only two a future overnight run is allowed to do on its own.

Two limits of this document, stated plainly. Its citations are audited for existence, not
for line numbers: if a symbol moves, the prose's hint drifts and nothing pretends otherwise.
And every timing figure in it is a configuration default plus one measurement, on loopback,
on one machine, with run-to-run spread unmeasured.

<!-- citations:begin
docs/receipts/canary-proposal-citations.sh	probe-baseline-green
docs/receipts/probes/run-citation-baseline-drift.sh	self-hash
docs/receipts/task9-80-citation-baseline-drift.log	PROPOSAL_CITATION_FAIL
docs/receipts/task9-79-canary.log	CANARY_RUN_INCONCLUSIVE
docs/gate-minimums.txt	CANARIES_PASS
docs/receipts/run-canary-gates.sh	citation canaries
docs/PROTOCOL.md	3.3.0-draft
docs/PROTOCOL.md	TRUSTED_PROXIES
relay/config.go	TRUSTED_PROXIES
relay/config.go	minPhaseTimeoutSeconds
relay/config.go	maxPhaseTimeoutSeconds
relay/server.go	session_unavailable
relay/session.go	armPhaseLocked
relay/timeout_test.go	TestPhaseDeadlineIsCappedBySessionLifetime
docs/BLOCKERS.md	B4
docs/BLOCKERS.md	B5
docs/BLOCKERS.md	B7
docs/BLOCKERS.md	B8
docs/BLOCKERS.md	B9
docs/BLOCKERS.md	B10
docs/BLOCKERS.md	B11
docs/BLOCKERS.md	B12
docs/BLOCKERS.md	B13
docs/receipts/check-spec-pin-dates.py	pinned_published
docs/receipts/provenance/trim-cache.py	adoptium-temurin21-releases.json
docs/receipts/provenance-fetch.sh	adoptium-21.0.5_11.json
docs/receipts/probes/run-pin-chain-comparison.sh	self-hash
docs/receipts/task9-76-pin-chain.log	PIN_AGE_FAIL
docs/receipts/task9-65-pin-age-drift.log	SIMULATED_TOMORROW
.github/workflows/ci.yml	check-spec-pin-dates.py
docs/BLOCKERS.md	B2
docs/BLOCKERS.md	514
docs/DECISIONS.md	D22
docs/DECISIONS.md	D26
docs/DECISIONS.md	D27
docs/DECISIONS.md	D30
docs/DECISIONS.md	D38
docs/DECISIONS.md	D39
docs/DECISIONS.md	D41
docs/DECISIONS.md	D43
docs/DECISIONS.md	D49
docs/DECISIONS.md	D51
docs/receipts/check-compose-trusted-proxies.py	TRUSTED_PROXIES
docs/receipts/check-no-machine-paths.py	SKIP_DIRS
docs/receipts/run-canary-gates.sh	CANARIES_PASS
docs/vectors/jvm/run-hpke-interop.sh	hpke
docs/receipts/rfc9180-fetch.sh	test-vectors.json
docs/receipts/task9-54-go-gate-stage-order.log	race
docs/receipts/task9-55-proxy-docs-verification.log	TRUSTED_PROXIES
docs/receipts/task9-58-pairing-window-probe.log	session_unavailable
docs/receipts/probes/pairing-window-probe.mjs	rawConnect
docs/receipts/probes/run-pairing-window-probe.sh	PAIRING_WINDOW_PROBE_DRIVER
docs/proposals/pairing-window-budget.md	armPhaseLocked
docs/proposals/pairing-design.md	F3
docker-compose.yml	TRUSTED_PROXIES
.env.example	TRUSTED_PROXIES
README.md	TRUSTED_PROXIES
relay/vendor/modules.txt	gorilla/websocket
.github/workflows/ci.yml	staticcheck
docs/PROTOCOL.md	3.3.0-draft
citations:end -->
