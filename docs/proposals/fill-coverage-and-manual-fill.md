# Fill coverage and manual fill — what "no username field on this page" actually means, and what the popup may safely offer

Status: **proposal, with one slice built.** §1–§5 are proposals: no constant, no protocol text and no
blocker status was changed to write them, and §5's three options were put to the owner on 2026-12-05 — A and
C adopted, **B declined** (that paragraph is amended by round 1.14, which is the fourth thing built from this
document). §6's
diagnostic was approved and **was built on 2026-12-05** (Round 1.9: `fill.js` census + `verdict`,
`extension/test/fill-census.test.mjs`, the popup's closed-section block); it changed no wire byte, no
deadline and no credential custody. Every other value below is either a value this repository already
carries (cited in §9) or a measurement from the 2026-12-05 device capture
(`~/.config/opencode/evidence/20261205T154359Z-r18-device-capture.log`).
Protocol and crypto are frozen (the standing rule in `docs/STATE.md`); nothing here proposes a wire
change, and §6 shows which of the proposed features would change the credential's *custody* rather than
its bytes — that half is a human decision, not an implementation detail.

---

## 1. What the phone measured on 2026-12-05

The run-13 build (installed 15:39:18) ran the scan‑then‑tap order on the Pixel for the first time.

| Attempt | Rows on the phone | What it proves |
|---|---|---|
| loaded.com, session `a6142b70c8f0` | `pairing_open ok seconds_to_send=116` → `pairing_send ok code=ready source=typed seconds_remaining=98` → a second tap → `pairing_send denied code=send_in_flight` → `approval denied code=approval_expired window_seconds=60 open_seconds=61` | The sequencing works, and the guards work. This attempt died on the **phone's own 60 s approval window**, not on the page: no `exchange`, no `credential_send`, nothing left the phone. |
| loaded.com, session `f38f87a4e67f` | `pairing_open ok` → `pairing_send ok source=typed` → `approval ok open_seconds=2` → `biometric_gate ok` → `credential_send ok frame_bytes=560` → `ack_receive ok` → `ack_verify ok status=1 error_code=0` → **`pairing fail result=fill_refused ack_status=1`** | The whole chain works, and the ack's status byte is now read as the outcome it reports (Round 1.7). The popup on the same session said `no_username_field` and closed 1013. |
| Same QR, still in front of the camera after the send | `pairing_open fail code=pairing_qr_already_used` ×18 | A consumed code cannot re-open a pairing. Correct behaviour, noisy log. |
| discord.com (user's own round, after this capture) | popup: `Pairing closed (credential_delivered, close code 1000)`, form autofilled | The extension side is not broken: the same build fills a real login page when the page matches what `fill.js` looks for. |

The one fact worth holding onto: the popup said **`no_username_field`**, and `fill.js` checks the
password field **first** (`extension/content/fill.js`, the password gate in `fillLoginForm`). So on loaded.com the extension *did* find
exactly one live `input[type=password]` in the top frame. Only the username candidate search failed. That
narrows the problem to one half of the matcher, and it is measurable rather than guessable.

---

## 2. What `fill.js` requires of a page today

Read as a checklist a page must pass, in the order the code applies it:

| # | Gate | Code | How a real page fails it |
|---|---|---|---|
| G1 | Exactly one live `input[type="password"]` in the injected frame | `fill.js` (`ambiguousPasswordFields`, `no_password_field`) | Field not yet rendered (two-step login) → `no_password_field`. Login+register on one page, or "current password" + "new password" → `ambiguous_password_fields`. |
| G2 | Field is *visible* by `getBoundingClientRect()` width>0 && height>0, not `disabled`, not `readOnly`, not `type=hidden`, not inside `[hidden]` or an inline `style*="display: none"` | `fill.js` (`isVisible`) | Form inside a modal/tab that is closed until clicked; a form that animates in (`height:0` → height); `readonly` used as an anti-autofill trick (removed on focus); off-screen `-9999px` positioning; a SPA that has not rendered the form yet at fill time. |
| G3 | Username candidate must be an `<INPUT>`, and its type must not be password/hidden/submit/button | `fill.js` (`classify`) | A `<contenteditable>` or a custom element wrapping an input. |
| G4 | ~~`autocomplete="off"` **disqualifies** a field from being the username~~ — **repaired 2026-12-05: F5 is the measurement that found it, F6 is the measurement that confirms the repair on the same page** | was the `autocomplete_off` arm of `classify`; now `USERNAME_TYPES` and `EVIDENCE_RANK` | It was not the strongest suspect, it was the cause. loaded.com's identifier field was a visible, named, labelled `input[type=email]` whose only unusual feature was `autocomplete="off"`: a note addressed to the browser's password manager, which this extension is not. A candidate now needs evidence about the field itself, and a `type` that names what the field holds counts as that evidence when the field is also named or labelled. |
| G5 | Name matched only from `name`, `id`, `placeholder`, `aria-label` joined and matched against a keyword list | `fill.js` (`classify`, `hasOwnLabel`) | A field labelled only by an associated `<label for=…>`, or only by surrounding text, or only by a `data-*` attribute, has nothing to match and is invisible to the matcher. |
| G6 | Anything whose name contains `password|passwd|passcode|pin|otp|secret|token` is never a username | `fill.js` (`classify`) | A field named `user_pin` or `login_token` on a page where that *is* the identifier. |
| G7 | `location.origin` must equal the paired canonical origin, checked in the worker and again in the page | `service-worker.js` (`fillCredential`: `chrome.scripting.executeScript` origin check), `fill.js` (`origin_shape`) | A page that redirected to a different host between QR draw and fill: correct refusal, `origin_changed`. |
| G8 | Injection goes to **the top frame only** | `service-worker.js` (`fillCredential`: `target: { tabId }`, no `allFrames`), Chrome: "By default, it's false and is only injected into the top frame" | A login form embedded in an iframe (hosted auth widgets) is not seen at all. |

Findings, in the order they most likely explain the reported sites:

- **F1 — the detection gap is real and it is mostly G2/G4/G5/G8**, not the credential path. Discord
  passing with the same build is the control: the wire, HPKE, ack and close path are fine.
- **F2 — two-step logins are not a bug, they are the design.** G1 runs once, at the moment the credential
  arrives, against the DOM at that instant. A page that renders the password field only after the username
  is submitted cannot be filled by a single-shot write, no matter how good the matcher is. The user's
  observation ("username field, then a password field after submitting") is the protocol behaving as
  written, and fixing it means changing *when a fill may happen*, which is §5 of this memo.
- **F3 — today a refusal is a single word.** `no_username_field` is the only thing the page tells the
  user, and it does not say *which* of G2/G4/G5/G6 rejected the field, nor how many candidates the page
  had. There is no way to answer "why not loaded.com" from inside Chrome without a diagnostic. That is the
  cheapest thing in this memo and it is the one that should be built first.
- **F4 — two limits are not bugs and no matcher can beat them.** (a) An input inside a **closed** shadow
  root is unreachable from any extension script, open or isolated: only Chrome's own internal autofill can
  write it. (b) A login form in a **cross-origin** iframe is exactly what §6.3/§10.3 origin binding
  forbids filling: filling it would write a credential bound to `https://www.loaded.com` into a document
  whose origin is the auth provider's. Any iframe support therefore has to be "same-origin frames only",
  which is a policy decision, not a `allFrames: true` flag.
- **F5 — the census read a real page, and it named the cause.** Measured 2026-12-05 from the owner's Chrome,
  popup section *Which fields this page offered*, after a `fill_refused` round on `https://www.loaded.com`:
  12 fields, 1 live password field of 1, **0** acceptable username candidates. The two visible fields that
  could have carried a username were `input[type=search][autocomplete=off]` and
  `input[type=email][autocomplete=off]` with `named=true labelled=true visible=true`, and both rows reported
  `rule=autocomplete_off` (G4). So the page passed G1, G2, G3 and G5 for the field that mattered, and G4 is
  what refused it — a guess about the page's intent, made in the shape of a rule. `www.loaded.com` answers a
  non-browser client with 403, which is why no amount of reading from here could have found that, and why the
  diagnostic is worth what it cost. The repair and its tests are §2 G4 and `fill.test.mjs` /
  `fill-census.test.mjs`; whether loaded.com now fills was a device question, and F6 is its answer.
- **F6 — the same census, re-read on the same page after the repair.** Measured 2026-12-05 from the owner's
  Chrome on `https://www.loaded.com`, after `Reload` on the build carrying `USERNAME_TYPES` / `EVIDENCE_RANK`:
  the extension popup read `Pairing closed (credential_delivered, close code 1000)`, and the census was
  `12 field(s): 1 live password field(s) of 1, and 1 acceptable username candidate(s)`, with
  `used input[type=email] autocomplete=off named=true labelled=true visible=true` as the accepted row. The
  refusal and the success differ in one row state on one field, and the row still prints
  `autocomplete=off`: the fact survived, the refusal did not. A paired before/after on one page is the
  cheapest possible proof that a candidate rule changed candidacy rather than permission, and it is the
  measurement this proposal now asks for after every future matcher change.
- **F7 — two real pages reported "0 live password field(s) of 0" while the owner could see a password field
  on them.** Measured 2026-12-05 from the owner's Chrome, round 1.11 build:
  `https://www.gog.com` refused `no_password_field` with `2 field(s): 0 live password field(s) of 0, and 0
  acceptable username candidate(s)`, both rows `input[type=search]` (`no_identifier_keyword`, `invisible`);
  `https://login.yahoo.com` refused `no_password_field` with `8 field(s): 0 live password field(s) of 0, and
  1 acceptable username candidate(s)` — a live, named, labelled `input[type=text]` accepted as the identifier,
  and no password field anywhere the script could see. The owner's description of the second page is the
  mechanism: "it has a username field, then you hit next and then it has a password field".
  Two conclusions, and they are orthogonal. (a) The failure on both pages is **G1, not G3/G4/G5**: the
  username half of the matcher is now fine on yahoo, and the password gate is what refuses. (b) A census that
  counts only the top document cannot say *why* G1 failed: a form in a same-origin iframe, a form built inside
  an open shadow root, a form that only appears after a click, and a page with genuinely no password field all
  report `0 live password field(s) of 0`. That is four different pages and one sentence, so the census gained a
  **structure probe** (§6): forms counted, frames counted and bucketed same-site / other-site / unreadable by
  origin comparison without quoting a URL, open shadow roots counted with the inputs and password fields inside
  them, and inputs counted by whether they sit inside a `<form>`. It is diagnostic only — every test asserts the
  refusal still happens with the probe attached, because a probe that reached into a frame would be a permission
  change wearing a diagnostic. `FILL_CENSUS_GATE` 147 → 182 checks, red first.

- **F8 — the same password sat in the phone's own fields after the pairing ended.** Read from the source
  of the shell, 2026-12-05, after the owner asked for the credential screen to be changed: **both** ack
  outcomes ended in `showManualEntry(decoded)` with no clear, so a verified `0x00` (the browser has the
  value now) left the typed password on screen exactly as long as a `0x01` did; the expiry countdown
  logged `pairing_expiry` and left the typed values in the fields; `onPause` only closed the camera. The
  two fields carried `autofillHints`, but `importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO`, and the
  `android:autofillHints` / `inputType` pair in `res/layout/activity_main.xml` described a screen nothing
  inflates — `MainActivity` builds its views in code. The repair is F8's counterpart decision,
  **D-AUTOFILL-SCREEN** in `docs/OWNER_DECISIONS.md`: one description of the screen
  (`android/a1-shell/src/com/pockpass/android/CredentialScreen.kt`) in two modes, and
  `android/a1-shell/src/com/pockpass/android/MainActivity.kt`'s `clearCredential` as the single point that cancels
  the autofill context before the fields are emptied. It touches no wire byte: the ack the phone reads is
  the same byte as before, and `AckOutcomeTest` still pins it. Two state bugs in the first build of that
  repair were found by reading it back and fixed in `5ec1dac`: the expiry tick cleared the fields but left
  the pairing open (so the next scan was refused by a pairing that could never be sent, while the button
  that would have ended it was hidden), and `clearCredential` hid Clear credential whenever a pairing was
  still open. Button and field visibility now come from one read of `pairingSequence.isPending`.

---

## 3. What the extension already has that the proposal asks for

- **The autofill toggle already exists as a setting**: `config.autoFill` (`extension/background/config.js:97`)
  gates the automatic fill (`service-worker.js:219-224`: "when it is off the offer waits for a click in the
  popup and is discarded when the offer window closes"). What does **not** exist is a control: neither
  `popup.html` nor `options/options.html` exposes it. Ask "a checkbox to toggle page autofilling" is a
  checkbox for a live setting, which is the safest item on the list.
- **A manual fill button already exists**: the offer section of the popup has `Fill the form` /
  `Do not fill` (`extension/popup/popup.html:42-43`), wired to `approveFill()`/`denyFill()`. It is only
  reachable inside `FILL_OFFER_WINDOW_MS` = 10 s (§5.3.1 row F), and after `approve()` the pairing closes.
- **The username is already shown, deliberately narrowed**: `snapshot()` publishes `usernamePreview`
  (`pairing-state.js:452`, built by `previewUsername` at `pairing-state.js:496-501`) and `hasPassword`,
  never the values. That is the current answer to "show me what is going to be filled", and it is the
  shape any new display should keep.

---

## 4. The four asks, one verdict each

| Ask | Verdict | Reason |
|---|---|---|
| Username and password inputs in the popup, password shown as `****` | **Yes, masked, from in-memory session state only.** Never a real `<input>` the user could copy out of by selection, and never persisted. | The values already exist in the worker's memory for the offer window; showing them masked is a *transparency* win — it is how a user confirms the right credential is about to land. What must not change: `snapshot()` stays narrower than the state, and nothing goes to `chrome.storage`. |
| Copy buttons next to them | **Username: yes. Password: no by default — and if it ships, it needs its own decision.** | A copy button writes the credential into the OS clipboard, which is outside every guarantee this project makes: the clipboard is readable by other processes, may be kept in OS history, may be synced to the user's account (Windows clipboard history/sync is on by default on many machines), and survives the extension's own wipe. §8.5/§10.4-style "wiped when the session closes" is a claim about *our* memory, and the clipboard would break it for a credential the user *typed as their real password*. If a copy path is wanted, the safe version is username-only copy plus a password action that fills a field rather than the clipboard (§5 option B). |
| Checkbox to turn page autofilling on/off | **Yes.** Expose the existing `autoFill` setting in the popup, default unchanged. | It is already the design; the control is missing. Turning autofill *off* strictly reduces risk, and "I'll press the button when the page is ready" is the direct mitigation for F2. |
| Button to attempt autofill manually (fill username, go to the password field, press fill again) | **Yes for the mechanism. Whether it may happen after the ack is a custody decision — see §5.** | The mechanism is safe and reuses `fillLoginForm` unchanged. The question is not "may the user press a button twice", it is "may the extension still be holding the credential after the session closed". Today it may not: `approve()` sends the ack and closes, and `close()` blanks both fields (`pairing-state.js:331-332`, `pairing-state.js:425-429`). |
| Toggle to hide / not fill the extension's own fields | **Yes, cheapest of the list, and it composes with everything above.** | "Reveal" default off, auto re-mask after a short timeout, and a separate "show in popup" master switch. It costs no protocol and no new page access. |

---

## 5. Three ways to make a two-step login work, with what each one touches

Row F is 10 s, the fill offer window is 10 s (`pairing-state.js:46-48`), one credential / one fill / one
ack is an invariant (`pairing-state.js:22`, `fillAttempted` at `pairing-state.js:302-303`), and the E2E
frame cap is 2 (`§5.4.4`). Row F is a protocol value, so no option may stretch it.

**Option A — re-fill inside the existing offer window.** `autoFill` off; the user clicks *Fill username*,
the page's own matcher writes only the username, the user clicks the page's Next, and clicks *Fill
password* before the 10 s window closes; the ack then reports the combined outcome.
Touches: popup UI + a per-field fill mode in `fill.js` (a `fields: ['username']` option) + worker plumbing.
No custody change, no protocol change, no owner decision. **Cost:** 10 s is enough for "the form is
already on screen, it just needs a click" and not enough for "the page fetches step 2". It fixes a subset.

**Option B — a bounded post-ack custody window.** After the ack and the socket close, keep
`{username, password, originCanonical, tabId}` in worker memory for a user-set, capped window (never above
the QR's own 120 s cap), and let the user press *Fill this field* (writes into `document.activeElement`)
or *Fill the form* any number of times, each time re-checking `location.origin === originCanonical`
(§6.3), same tab only, no socket re-open, no new frames, no `chrome.storage`, wiped on *Done*, on tab
close, on popup close, and at the deadline.
Touches: **none of the wire** — the cap of 2 frames is untouched, no frame or byte or deadline changes, and
the phone already has its ack. It touches **the extension's credential-custody story**: §10.4 says a
session delivers exactly one credential and wipes after it, and `close()` is where the wipe happens today.
Keeping the credential alive past `close()` is a real, deliberate widening of the exposure window for what
is, since run 12, **the user's real typed password** — not a random per-session value. It needs: an explicit
owner decision, a visible countdown in the popup, a *Done* button, a maximum at least as short as the
protocol's own 120 s cap, and a test that proves nothing is ever written to storage or logged.
**This is the only option that actually solves the reported two-step case**, and it is the only one with a
security cost.

**Option C — re-pair per step.** Do nothing to custody: for a two-step page, pair once for the username
half and again for the password half. No decision needed, no code beyond docs, and the user gets the same
guarantees as today. **Cost:** two QR scans and two phone approvals for one login, which is exactly the
friction the project is trying to remove. Worth naming as the fallback if the owner says no to B.

Not proposed, and worth recording why: stretching row F, sending a second credential frame, or letting the
extension request a re-send from the phone. Each is a protocol change, and the protocol is frozen.

**Decided by the owner on 2026-12-05: A + C, and B is declined.** The staged-login fix this shell ships is
the combination that holds nothing: a fill can be told which half of the credential it may write
(`fillLoginForm`'s `fields` option, a `Fill username only` button in the popup), and the other half of a
two-step page is filled by **a second pairing** after the page has built its own password field. Option B —
keeping the credential alive after the session closes — was put to the owner with its cost spelled out
(§10.4, and that this is now a real typed password) and **refused**: no custody window, no countdown, no
*Done* button exists in this product, and none may be built without a new explicit yes.

What the decision forced into the ack, because §7.2 defines the ack as confirmation of *successful
credential decryption* and offers exactly two status bytes: the status now reports **whether the secret half
landed**. `approve()` returns and records that as `fillSucceeded`, a username-only write acks `0x01`, and the
phone's `AckOutcome.kt` reads it as `fill_refused`. That is deliberate rather than sloppy: the pairing closed
as used (`credential_delivered`, 1000 — the credential was spent on the write) while the phone is told the
login is not complete. A third ack status is a protocol change, and the protocol is frozen; the alternative
mapping (success whenever any field was written) would tell the user their password is on the page when it is
not. `fill-outcome.test.mjs` (`partial-fill-outcome`) pins the mapping, including the pre-existing behaviour
of an outcome object that reports no half at all.

**Amended by the owner on 2026-12-05 (round 1.14): the auto-approved fill may write the half the page has.**
The decision above left one hole, and the owner's own yahoo reading showed it. With `autoFill` on, the worker
auto-approves a full fill; a staged page has no password field yet; the all-or-nothing gate refuses the whole
write; the pairing closes `fill_failed` / 1013 with `no_password_field` and the account is not on the page
either. On that path nobody can press *Fill username only* — the refusal ends the pairing before the control
that exists for exactly this page is reachable, which is the difference between this and the popup case the
decision above built.

So when the worker's own full write is refused because **the half it wanted is not on the page** — the label
`no_password_field`, and that label alone, listed in `AUTO_FALLBACK_REASONS` — it writes the username half
once. Every part of the machinery above is reused rather than paralleled: one `partial` write, the 0x01 that
says the secret did not land, `credential_delivered` / 1000 with the `partial_fill_username_only` detail, the
credential blanked by `close()`, one credential frame and one ack. Option B is still declined, and this is not
a way around that answer: the pairing still ends with the write it performed, and the password half still
needs the page's own *Next* and a second pairing. The guardrails the owner asked for are §7 item 6.

---

## 6. Where a diagnostic pays for itself

A refusal should be able to say *why*, using only facts about the page that are safe to display. Built on
2026-12-05 (Round 1.9). The first version of this section guessed at the output; what follows is instead the
popup readout the owner copied off a real refusal on `https://www.loaded.com` the same day, before the G4
repair (seven of the twelve rows are `input[type=hidden]` and are collapsed here, which is the only thing
about this block that is abbreviated):

```text
The page offered 12 field(s): 1 live password field(s) of 1, and 0 acceptable username candidate(s).
  skip input[type=search]   autocomplete=off    named=yes labelled=yes  visible=yes  rule=autocomplete_off
  skip input[type=email]    autocomplete=off    named=yes labelled=yes  visible=yes  rule=autocomplete_off
  skip input[type=password] autocomplete=off    named=yes labelled=yes  visible=yes  rule=type_excluded
  skip input[type=checkbox] autocomplete=absent named=yes labelled=yes  visible=no   rule=invisible
  skip input[type=email]    autocomplete=absent named=yes labelled=no   visible=no   rule=invisible
  skip input[type=hidden]   autocomplete=absent named=yes labelled=no   visible=no   rule=type_excluded   (x7)
```

which is the shape a diagnosis needs: the page had a live password field, it had a field the page itself
named and labelled, and the only thing between that field and the released credential was a rule id. The
same page, read again from the owner's Chrome after the G4 repair (F6), closed `credential_delivered` with
`1 acceptable username candidate(s)` and a first row that reads `used` instead of `skip`:

```text
The page offered 12 field(s): 1 live password field(s) of 1, and 1 acceptable username candidate(s).
  used input[type=email]    autocomplete=off    named=yes labelled=yes  visible=yes
  skip input[type=search]   autocomplete=off    named=yes labelled=yes  visible=yes  rule=no_identifier_keyword
  skip input[type=password] autocomplete=off    named=yes labelled=yes  visible=yes  rule=type_excluded
  skip input[type=checkbox] autocomplete=absent named=yes labelled=yes  visible=no   rule=invisible
  skip input[type=email]    autocomplete=absent named=yes labelled=no   visible=no   rule=invisible
  skip input[type=hidden]   autocomplete=absent named=yes labelled=no   visible=no   rule=type_excluded   (x7)
```

Same page, same twelve fields, one different row state: `autocomplete=off` is still printed on the row that
now carries the credential, and the search box is still refused because it is a search box. Nothing else in
the block moved, which is the check that a candidate-rule change changed candidacy and nothing else.

Rules for it, non-negotiable, and all four are enforced by `extension/test/fill-census.test.mjs`:

- it reports **attribute names and booleans**, never attribute *values* and never page text — a
  `placeholder` on a real page can contain the account name a user has already typed, and page text can
  contain anything. `type` and `autocomplete` are reported only as tokens from a fixed vocabulary
  (`TYPE_TOKENS`, `autocompleteToken`), so an unusual `type="custom-widget"` comes back as `other` rather
  than as whatever the page called it. The suite seeds every free-form attribute with a random per-run
  token and asserts none of it appears anywhere in the census;
- the rule id is **the same decision the fill made**, not a second opinion: one `classify()` pass produces
  both `accepted` and `rejectedBy`, and the username candidates are the `accepted` verdicts of that same
  pass. A diagnostic computed by a second matcher is free to disagree with the decision it claims to
  explain, and that is the failure mode this whole slice was written to remove;
- it is produced only in the frame whose `location.origin` equals the paired origin — `census` stays `null`
  for `origin_shape` and `origin_changed`, so a document that is not the paired one is never described —
  and its output goes to the popup and the console log the user can read, never to the relay or the phone.
  `close()`'s `detail` is a local label for the popup, never a wire field, and the census is treated the
  same way: `fill-outcome.test.mjs` asserts no rule id and no census value appears in any frame sent;
- the reason vocabulary stays the parser's own names (`no_username_field`, `no_password_field`,
  `ambiguous_password_fields`, `origin_changed`, `origin_unreadable`) with the census attached *next to*
  them, so `fill-outcome.test.mjs` and `CLOSE_DETAIL` keep their current contract.

Where it appears: `result.census` from `fillLoginForm`; `censusSummary()` renders it to one whitelisted log
line (`fill_census`, because `safeLogFields` carries only fixed primitive fields and a census is not one);
`pairing-state.js` keeps it as `state.fillCensus` and publishes it in `snapshot()`; the popup renders it in
a collapsed *Which fields this page offered* block in the closed section, where a refusal is read, with each
rule id spelled out in plain words next to the row it fired on.

### The structure line, and the frame question it exists to answer

Added 2026-12-05 after F7, because the count sentence could not answer the one question two real pages
raised: gog and yahoo both reported `0 live password field(s) of 0` while a password field was visibly on
screen, and **four different page shapes produce that sentence** — the form is inside an iframe, the form is
inside an open shadow root, the field is an `<input>` that is not a form control at all, or the field does not
exist yet. Those four need four different fixes, and the census as built could not tell them apart.

`probePageStructure()` adds `census.structure`: counts only — `forms`, `frames` split by
`framesSameOrigin` / `framesCrossOrigin` / `framesOpaque`, `openShadowRoots`, `shadowInputs`,
`shadowPasswordInputs`, `inputsInsideForm`. No frame URL, no host, no text, no attribute value: the same
values-free rule as the rows, and the `values-free` suite covers the new line (`suiteStructureProbe` in
`fill-census.test.mjs` pins the shape, the closed-frame case, and that a frame is never filled). The popup
prints it as one line under the census.

**The frame decision, on the owner's instruction to choose and explain:** *no frame reach in this round.* The
structure probe is the measurement that decides it. Adding `frameIds` for same-origin frames means injecting
into documents that are not the one the user paired, and §6.3's origin re-check plus the census gate exist to
keep injection bound to a document whose origin this shell has actually read; a widened injection path is a
wider write surface, bought on the strength of an assumption about gog rather than a reading of it. So this
round measures. If a gog or yahoo census comes back `frames=1 framesSameOrigin=1 shadowInputs=0` the frame
path becomes the next slice, with its own origin re-check per frame and one census per frame; if it comes
back `openShadowRoots=1 shadowPasswordInputs=1`, the fix is a shadow walk and no permission change at all; if
it comes back with a live `forms=0 inputsInsideForm=0`, the problem is that yahoo's step-2 field did not exist
when the census ran, and the answer is the partial-fill path (`Fill username only`, the page's own Next, a
second pairing) rather than any reach.

Closed shadow roots stay a documented limit: no extension script can see inside them, and no diagnostic here
pretends otherwise.

### The phone's own credential screen, and the save offer its fields create

The census side of this memo measures a page. The other half of the credential's journey is the phone's two
fields, and the owner's round-1.13 instruction is about them: the hints and input types stated in the
platform's vocabulary, `importantForAutofill = yes`, and an `AutofillManager.cancel()` after a successful
send, a failure, an expiry or `onPause` "so the provider does not offer to SAVE the credential into the
user's password manager".

The lever is a documented one, and it is an order rather than a call. Android shows its autofill save UI
after an autofill context is **committed** — not cancelled — when the value of savable views changed, and a
context also finishes when all savable views are gone. So the shell has to say *no* while the fields still
hold what was typed, which means cancel first and empty the fields second. `clearCredential` is the place
where that order lives, and it is already the single choke point every terminal path in
`MainActivity.kt` reaches (`approval_*`, `fill_gate_*`, `send_threw_*`, `hpke_*`, `exchange_failed`,
`relay_refused`, `no_ack`, `ack_verify_failed`, the Clear credential button, `onDestroy`) — the change added
the two ends that were missing, the expiry countdown tick and `onPause`, and made the confirmed-fill branch
go through it instead of leaving the credential on screen.

Two modes, one description: **ENTRY** (hints `username`/`password`, `text`/`textPassword`,
`importantForAutofill = yes`) is where a person types; **READ_ONLY** (same hints and input types,
`importantForAutofill = no`) is what those same two views become when the credential is finished but still
shown for a human to retype — the manual-entry panel that a refused fill depends on. A field out of the
autofill structure is a field a provider has nothing to save from, so the fallback survives and the save
offer does not. `applyCredentialFieldMode` is what re-applies ENTRY when a new pairing opens, so a previous
pairing cannot leave the screen in READ_ONLY, and each transition logs one values-free row
(`autofill_mode`, `autofill_cancel`) naming the mode, the field count, whether an autofill manager exists on
the device, and which provider the user has enabled.

What this cannot promise is worth as much space as what it does. `cancel()` addresses the save offer; it is
not a claim that a provider will not offer a *stored* credential into these fields while a person types, and
Android commits a context on pause itself, so an `onPause` cancel is best-effort. The device step that
measures whether any of this shows up as a real prompt is `docs/DEVICE_TEST_PLAN.md` §12j, and the one-line
revert is recorded in D-AUTOFILL-SCREEN.

---

## 7. Build order I recommend

1. **Census** (F3) — **built 2026-12-05**: a values-free field census attached to every fill attempt,
   shown in the popup's closed section, tested by `extension/test/fill-census.test.mjs` against the
   hand-built document stand-in `installPage` in `extension/test/fill.test.mjs`, and carried to the view by
   `extension/test/fill-outcome.test.mjs`. No protocol surface, no credential surface. It paid for itself in
   its first reading on a real page (F5), which is the argument for building a diagnostic before the fix it
   explains.
2. **Matcher repairs, each with its own failing test first**, in the order the census confirms them:
   `autocomplete="off"` no longer disqualifies a field the page otherwise labels as the identifier (G4) —
   **built 2026-12-05, from F5, and confirmed on the owner's Chrome the same day by F6**: the rule left the
   decision path, `type=email`/`tel` became evidence of the third and weakest tier (`EVIDENCE_RANK`), and
   `FILL_GATE` went 127 → 159 checks and
   `FILL_CENSUS_GATE` 121 → 147 with the new cases, red first in both files. Remaining, still in the order
   the census confirms them: `<label for>` association and `data-*` name fields as a last resort (G5);
   visibility relaxation for `readonly`-until-focus and zero-height-but-present fields (G2); explicit
   `ambiguous_password_fields` recovery by preferring the field inside the same `<form>` as the username
   (G1). None of them is built on speculation any more: the census says which one a real page needs.
   One consequence recorded rather than hidden: the third tier accepts a visible `input[type=email]` or
   `input[type=tel]` whose name holds no identifier word, so a footer subscribe box named `subscribe` beside a
   page's one live password field is now a last-resort candidate. That exposure is not new - a box named `email`
   was already a keyword-tier candidate - the tier widens it. It is bounded by the tier order (used only when
   nothing better exists), by the fill staying all-or-nothing (a live, unambiguous password field is still
   required before anything is written), and by the rule that nothing is ever submitted. The next candidate rule
   is locality: a type-tier field should have to share a `<form>` with the password field. That has to be a
   measurement before it is a rule, because a SPA login may contain no `<form>` at all, and a locality rule
   loaded.com fails would re-create the refusal this round removed.
3. **Popup controls that need no decision** — **built 2026-12-05**: `autoFill` is a checkbox in the offer
   section (written through `config:set`, applied live to the open pairing, and it never auto-fires a pending
   offer); *Reveal* shows the whole username on demand and re-masks after 10 s, and the value comes from a
   dedicated `pair:reveal` call rather than from the state snapshot, refused outside the popup page and counted
   in `revealDenials`; *Fill username only* is the Option A half of the staged-login decision above. *Fill the
   field I clicked* is **not** built: with option B declined there is no live pairing to write into after the
   session ends, and writing into whatever element has focus inside a live pairing is a reach the census has not
   yet earned. The popup has no DOM harness, so all three are device-verified only (`popup.js` is `node --check`
   clean and otherwise untested — recorded rather than hidden).
4. **Option B's custody window: declined by the owner, so it is not built and stays unbuilt** unless that
   answer changes. The gated alternative this round ships instead is a two-pairing flow: partial write, the
   page's own *Next*, a fresh pairing for the remaining half. `fillAttempted` and the wipe in `close()` are
   unchanged, and `partial-fill-outcome` in `fill-outcome.test.mjs` asserts the credential is `null` after a
   partial fill exactly as after a full one.
5. **The phone's credential screen** — **built 2026-12-05, from the owner's instruction**: the two modes in
   `android/a1-shell/src/com/pockpass/android/CredentialScreen.kt`, the fields built from that description, and the
   cancel-before-clear order in `clearCredential`. It is last in this list because it is the one item here
   whose *effect* is a device observation (§12j) rather than a test result: the JVM test pins the description
   MainActivity builds from, and only the phone can say whether a save offer appeared.
6. **The automatic fill's fallback to the half the page has** — **built 2026-12-05 (round 1.14), from the
   owner's yes**: the amendment to the §5 decision, and the guardrails it came with.
   `approve({ auto: true })` is what the worker's `fillRequest` calls, and it is the only path with a fallback;
   `approveFill`, which is what a press of *Fill the form* or *Fill username only* reaches, passes a mode and
   never asks for one. The list it may work around is `AUTO_FALLBACK_REASONS = ['no_password_field']`.
   What is deliberately left refused, each with its own case in the `auto-fill-fallback` suite:
   `ambiguous_password_fields` and `fill_threw` (the page's shape is not known well enough to write *part* of a
   credential into it), the three origin labels (which page is not known), and `no_username_field` — excluded
   because working around it would mean writing the **password** half and answering 0x00 for a login the person
   can see is unfinished, which is the opposite of what §5's ack mapping is for. `fillFallback` records the
   refusal the fallback worked around, `snapshot()` carries it, and `popup.js` prints it (`FALLBACK_LINE`) only
   when the pairing actually delivered: after a fallback that was itself refused nothing was written, and the
   sentence would describe a write that did not happen. The census the popup shows is the last attempt's, so it
   describes the page as the write that changed something saw it.

Copy-to-clipboard for the password stays out unless you ask for it knowing §4's reason.

---

## 8. What this does not change

No frame, byte, deadline, close code, TTL, HPKE suite, ack shape or `info` binding is proposed here. The
phone's approval window (60 s) and the `pairing_expired` / `send_in_flight` / `pairing_qr_already_used`
guards from run 13 stay as they are; the loaded.com round showed all three behaving. The one thing this
memo asks a human to decide is whether the extension may hold a credential for a bounded, user-visible
window **after** the session has closed, because that is the difference between "one credential, then it is
gone" and "one credential, and the user decides when it is gone".

---

## 9. Values cited

| Value | Where it lives |
|---|---|
| `no_password_field` before `no_username_field`, the three evidence tiers and the order they are tried in, keyword list, visibility test | `extension/content/fill.js` (`isVisible`, `classify`, `USERNAME_TYPES`, `EVIDENCE_RANK`, the password gate, the username gate). `autocomplete="off"` was a disqualifying rule in this list until F5 measured it refusing the page it was refusing |
| the field census, its row cap and its values-free vocabulary | `extension/content/fill.js` (`TYPE_TOKENS`, `CENSUS_ROW_CAP`, `hasOwnLabel`, `autocompleteToken`, `classify`, `censusSummary`) |
| census measured, and measured as values-free | `extension/test/fill-census.test.mjs` (`suiteRules`, `suiteValuesFree`, `suiteBounds`, `suiteOnlyThePairedFrame`) |
| top-frame-only injection | `extension/background/service-worker.js:233` and `:245`; Chrome `extensionTypes.InjectDetails.allFrames` ("By default, it's false and is only injected into the top frame") |
| `ExecutionWorld` `ISOLATED`/`MAIN` (Chrome 95+) | Chrome `scripting` API reference — available if a fill ever needs to run in the page's own world |
| 10 s row F, `FILL_OFFER_WINDOW_MS` | `extension/background/pairing-state.js:46-48` |
| 120 s protocol TTL cap (the ceiling a custody window may not exceed) | `relay/config.go:17` (`maxSessionTTLSeconds`), `:69` (`ttlAllowed`) |
| one credential, one fill, one ack; wipe at `close()` | `extension/background/pairing-state.js:18-24`, `:302-303`, `:331-332`, `:425-429` |
| E2E frame cap 2 | `docs/PROTOCOL.md` §5.4.4 |
| one credential per session, wipe after it | `docs/PROTOCOL.md` §10.4, §10.5 |
| failure ack then close 1013 | `extension/background/pairing-state.js:332`; close-code table §5.4.5 |
| `autoFill` setting with no UI | `extension/background/config.js:97`; `extension/background/service-worker.js:219-224` |
| `usernamePreview`, `hasPassword` in the snapshot | `extension/background/pairing-state.js:452-453`, `:496-501` |
| the log can only carry whitelisted primitives (why the census needs `censusSummary`) | `extension/background/config.js` (`SAFE_LOG_FIELDS`, `safeLogFields`) |
| popup fill buttons, reason text, census block | `extension/popup/popup.html:42-43`, `:47-53`; `extension/popup/popup.js:38-44` (`CLOSE_DETAIL`), `:59-101` (`CENSUS_RULE`, `renderCensus`), `:244-258` (closed section) |
| which half a fill may write, and what the ack means when it writes one | `extension/content/fill.js` (`fields`, `partial`, `passwordLanded`), `extension/background/pairing-state.js` (`approve`, `fillSucceeded`, `close`), `android/a1-shell/src/com/pockpass/android/AckOutcome.kt` (`CODE_REFUSED`), and the `partial-fill` / `partial-fill-outcome` suites |
| the structure counts, and the frame reach they are a measurement for | `extension/content/fill.js` (`probePageStructure`, `safeRootInputs`, `inputsInsideForm`, `shadowPasswordInputs`), `extension/test/fill-census.test.mjs` (`suiteStructureProbe`, `FakeFrame`, `FakeHost`) |
| the reveal path (a value shown only to the popup page, on demand) | `extension/background/pairing-state.js` (`revealUsername`), `extension/background/service-worker.js` (`POPUP_PAGE_URL`, `revealDenials`, `pair:reveal`) |
| 60 s approval window, `approval_expired`, `send_in_flight`, `pairing_qr_already_used` | `android/a1-shell/src/com/pockpass/android/Approval.kt` (`CODE_EXPIRED`), `android/a1-shell/src/com/pockpass/android/PairingSequence.kt` (`CODE_REUSED_QR`), `MainActivity.kt` (`pairing_send`), and the run-18 capture rows in §1 |
| what an autofill save offer is built from, and the call that prevents one | Android `android.view.autofill.AutofillManager` — the save UI follows a **committed** (not cancelled) context whose savable views changed, a context ends on `commit()`, when all savable views are gone, or on `cancel()`, and `cancel()` is not needed on ordinary lifecycle methods (checked 2026-12-05) |
| the two modes the credential fields are built in, and the single point that cancels before clearing | `android/a1-shell/src/com/pockpass/android/CredentialScreen.kt` (`Mode`, `FieldSpec`, `fields`, `cancelEvents`, `row`), `android/a1-shell/src/com/pockpass/android/MainActivity.kt` (`newCredentialField`, `applyCredentialFieldMode`, `cancelAutofillSession`, `clearCredential`, `showManualEntry`), `android/a1-shell/a1-shell/tests/jvm/com/pockpass/android/CredentialScreenTest.kt` |
| phone chain for session `f38f87a4e67f` | `~/.config/opencode/evidence/20261205T154359Z-r18-device-capture.log` |

<!-- citations:begin
extension/content/fill.js	fillLoginForm
extension/content/fill.js	censusSummary
extension/content/fill.js	isVisible
extension/content/fill.js	describeField
extension/content/fill.js	classify
extension/content/fill.js	autocompleteToken
extension/content/fill.js	hasOwnLabel
extension/content/fill.js	TYPE_TOKENS
extension/content/fill.js	CENSUS_ROW_CAP
extension/content/fill.js	USERNAME_TYPES
extension/content/fill.js	EVIDENCE_RANK
extension/content/fill.js	censusSummary
extension/content/fill.js	USERNAME_TYPES
extension/content/fill.js	EVIDENCE_RANK
extension/content/fill.js	acceptedCandidates
extension/content/fill.js	no_password_field
extension/content/fill.js	ambiguous_password_fields
extension/content/fill.js	no_username_field
extension/content/fill.js	fields
extension/content/fill.js	passwordLanded
extension/content/fill.js	probePageStructure
extension/content/fill.js	safeRootInputs
extension/content/fill.js	inputsInsideForm
extension/content/fill.js	shadowPasswordInputs
extension/content/fill.js	origin_changed
extension/content/fill.js	origin_shape
extension/background/service-worker.js	fillCredential
extension/background/service-worker.js	reportFill
extension/background/service-worker.js	approveFill
extension/background/service-worker.js	denyFill
extension/background/service-worker.js	autoFill
extension/background/service-worker.js	origin_unreadable
extension/background/service-worker.js	censusSummary
extension/background/service-worker.js	POPUP_PAGE_URL
extension/background/service-worker.js	revealDenials
extension/background/service-worker.js	pair:reveal
extension/background/pairing-state.js	FILL_OFFER_WINDOW_MS
extension/background/pairing-state.js	EXT_ROW_F_ACK_MS
extension/background/pairing-state.js	fillAttempted
extension/background/pairing-state.js	fillReason
extension/background/pairing-state.js	fillCensus
extension/background/pairing-state.js	approve
extension/background/pairing-state.js	fillSucceeded
extension/background/pairing-state.js	revealUsername
extension/background/pairing-state.js	close
extension/background/pairing-state.js	previewUsername
extension/background/pairing-state.js	usernamePreview
extension/background/pairing-state.js	hasPassword
extension/background/pairing-state.js	closeInfo
extension/background/pairing-state.js	AUTO_FALLBACK_REASONS
extension/background/pairing-state.js	attemptWrite
extension/background/pairing-state.js	fillFallback
extension/background/pairing-state.js	fill_fallback
extension/background/config.js	autoFill
extension/background/config.js	safeLogFields
extension/background/config.js	SAFE_LOG_FIELDS
extension/popup/popup.js	CLOSE_DETAIL
extension/popup/popup.js	FALLBACK_LINE
extension/popup/popup.js	fillFallback
extension/popup/popup.js	CENSUS_RULE
extension/popup/popup.js	renderCensus
extension/popup/popup.js	censusWhy
extension/popup/popup.html	censusRows
extension/popup/popup.html	censusSummary
extension/popup/popup.html	approve
extension/popup/popup.html	deny
extension/test/fill-census.test.mjs	suiteRules
extension/test/fill-census.test.mjs	suiteValuesFree
extension/test/fill-census.test.mjs	suiteBounds
extension/test/fill-census.test.mjs	suiteOnlyThePairedFrame
extension/test/fill-census.test.mjs	suiteStructureProbe
extension/test/fill-census.test.mjs	FakeFrame
extension/test/fill-census.test.mjs	FakeHost
extension/test/fill-census.test.mjs	census_candidate
extension/test/fill-census.test.mjs	FREE_FORM
extension/test/fill-census.test.mjs	FILL_CENSUS_GATE
extension/test/fill-outcome.test.mjs	suiteCensusReachesTheView
extension/test/fill-outcome.test.mjs	suiteNoCensusInvented
extension/test/fill-outcome.test.mjs	offeredPairing
extension/test/fill-outcome.test.mjs	CLOSE_CODE_RETRY
extension/test/fill-outcome.test.mjs	FILL_OUTCOME_GATE
extension/test/fill.test.mjs	installPage
extension/test/fill.test.mjs	suitePartialFill
extension/test/fill.test.mjs	FakeInput
relay/config.go	maxSessionTTLSeconds
relay/config.go	ttlAllowed
android/a1-shell/src/com/pockpass/android/Approval.kt	CODE_EXPIRED
android/a1-shell/src/com/pockpass/android/PairingSequence.kt	CODE_REUSED_QR
android/a1-shell/src/com/pockpass/android/MainActivity.kt	pairing_send
android/a1-shell/src/com/pockpass/android/MainActivity.kt	cancelAutofillSession
android/a1-shell/src/com/pockpass/android/MainActivity.kt	applyCredentialFieldMode
android/a1-shell/src/com/pockpass/android/MainActivity.kt	newCredentialField
android/a1-shell/src/com/pockpass/android/MainActivity.kt	clearCredential
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	CredentialScreen
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	FieldSpec
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	cancelEvents
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	row
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	fields
android/a1-shell/src/com/pockpass/android/CredentialScreen.kt	Mode
android/a1-shell/a1-shell/tests/jvm/com/pockpass/android/CredentialScreenTest.kt	CredentialScreenTest
docs/PROTOCOL.md	10.4
docs/PROTOCOL.md	5.4.4
docs/PROTOCOL.md	6.3
citations:end -->
