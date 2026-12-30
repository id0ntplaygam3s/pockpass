/**
 * The popup (PROTOCOL.md 6.4, 6.5, 6.7, 9.2).
 *
 * It is a view, not a decision-maker: every action here is a message to the service worker, and the
 * state it shows is the worker's own snapshot. It never holds a credential, a token, or a key, and it
 * prints no more about the released credential than the worker chose to expose in `usernamePreview`
 * (9.2: the username is shown, the password never is).
 *
 * Two pieces of information the popup has to get right on its own:
 *   - which tab it is describing, because pairing is per-tab (§6.1),
 *   - whether this extension is the one it thinks it is, checked from `chrome.runtime.id` against the
 *     id the manifest key derives to (§6.2b). A popup loaded from any other id is showing a different
 *     extension's protocol.
 */

import { canonicaliseOrigin } from '../protocol/origin.js';
import { EXPECTED_EXTENSION_ID, extensionIdFromKeyBase64 } from '../protocol/ext-id.js';
import { describeTokenLength } from '../protocol/relay-settings.js';
// The offer window is imported, not restated: a popup that hardcodes 45 is a copy of the setting, and a copy is
// what drifts (see the header of options/options.js, which learned this the hard way). The TTL bounds
// (FINDINGS L15) travel the same road.
import { FILL_OFFER_SECONDS_DEFAULT, SESSION_TTL_SECONDS_MAX, SESSION_TTL_SECONDS_MIN } from '../background/config.js';

const PHASE = {
  INIT: 'init',
  CONNECTING: 'connecting',
  AUTHENTICATING: 'authenticating',
  AWAITING_PEER: 'awaiting_peer',
  VERIFYING: 'verifying',
  OFFERING_FILL: 'offering_fill',
  FILLING: 'filling',
  ACKING: 'acking',
  CLOSED: 'closed',
};

const SECTIONS = ['permission', 'idle', 'pairing', 'offer', 'closed'].map((id) => document.getElementById(id));

/**
 * Why a fill refused, in words the user can act on. These are the labels fill.js and the service worker
 * produce; each one has a different fix, and without them all four say the same "fill_failed".
 */
const CLOSE_DETAIL = {
  origin_unreadable: 'The page could not be read, so nothing was written — reload the tab and try again.',
  origin_shape: 'This page is not a normal http(s) page (a file, an extension page, or about:), and Pockpass will not fill those.',
  origin_changed: 'The page moved to a different site while the credential was in flight, so it was not written anywhere.',
  frame_origin_mismatch: 'The write reached a frame from a different origin than the page you paired with, so nothing was written there.',
  no_password_field: 'No password field was found on this page — open the page that actually asks for a password.',
  ambiguous_password_fields: 'This page has more than one password field, so Pockpass did not guess which one to fill.',
  ambiguous_username_fields: 'This page has more than one username field, so Pockpass did not guess which one to fill. Press the badge on the field you meant, then press the button for the half you want.',
  no_username_field: 'No username field was found on this page, so the username had nowhere to go.',
  fill_error: 'A field was found but writing to it failed — reload the page and try again.',
  write_failed: 'A field was found but the value did not stick — the page cleared it or rebuilt the form. Press a half button to try that half, or reload the page and try again.',
  fill_threw: 'The fill step itself did not run. See the extension service worker console for the error.',
  target_shape: 'The field chosen on the page does not fit the half being written, so nothing was written. Press a badge for the half this button fills, or press the button that matches the field you marked.',
  target_changed: 'The page no longer has the field that was chosen, so nothing was written — the form was rebuilt, or it moved. Press the page\u2019s own button to bring the field back, mark the fields again, and choose again.',
  partial_fill_username_only: 'The account was written. This pairing is used up: press the page\u2019s own Next, start a new pairing on the same page, and fill the password half there.',
  partial_fill_password_only: 'The password was written into the page\u2019s own password field. The account half was not written, because this page had no username field \u2014 the page already carries it. Nothing was submitted: press the page\u2019s own Sign in.',
};

/**
 * Round 1.14, completed by 1.15: the automatic fill wrote half a credential because the page refused the whole
 * of it. Nobody pressed a button on that path, so this line is the only place they learn which half is missing
 * and why. Only the two absent-half refusals can ever reach here — `AUTO_FALLBACK_HALVES` in
 * background/pairing-state.js is the map the worker is allowed to work around, and every other refusal closes
 * with its own line above.
 */
const FALLBACK_LINE = {
  no_password_field: 'Autofill asked for both halves first, and this page had no password field yet, so the account was written on its own.',
  no_username_field: 'Autofill asked for both halves first, and this page had no username field \u2014 a staged login\u2019s second page carries the account itself \u2014 so the password was written on its own.',
};

const el = (id) => document.getElementById(id);
/**
 * Which strip step the section a `show()` call just picked corresponds to (run 14).
 *
 * `permission` shares the step with `idle` on purpose: the strip answers "where is the pairing", and a
 * permission ask is a pairing that has not started. The strip is derived from the same call that decides
 * which section is visible, so the two cannot disagree, and nothing here reads a phase from anywhere but
 * the worker's snapshot.
 */
const PHASE_STRIP = { permission: 'idle', idle: 'idle', pairing: 'pairing', offer: 'offer', closed: 'closed' };
const show = (section) => {
  for (const node of SECTIONS) node.hidden = node.id !== section;
  document.body.dataset.phase = PHASE_STRIP[section] ?? 'idle';
};

/**
 * Run 14: the countdown as a bar, next to the countdown as a sentence.
 *
 * Both halves read the same two numbers: the instant the phase ends, taken from the worker's snapshot, and
 * the window that instant was set from. `windowMs <= 0` or a missing deadline hides the bar rather than
 * drawing a full one, because a bar at 100% for a phase whose deadline is unknown is a claim about time
 * this page does not have.
 */
function renderTimer(wrapId, barId, expiresAtMs, windowMs, noteId, note) {
  const wrap = el(wrapId);
  const bar = el(barId);
  if (!wrap || !bar) return;
  const known = typeof expiresAtMs === 'number' && typeof windowMs === 'number' && windowMs > 0;
  wrap.hidden = !known;
  if (!known) return;
  const leftMs = Math.max(0, expiresAtMs - Date.now());
  const secondsLeft = Math.max(0, Math.round(leftMs / 1000));
  bar.style.setProperty('--remaining', `${Math.min(100, Math.max(0, Math.round((leftMs / windowMs) * 100)))}%`);
  wrap.classList.toggle('low', secondsLeft <= 10);
  wrap.classList.toggle('spent', secondsLeft === 0);
  if (noteId) el(noteId).textContent = note(secondsLeft);
}

/**
 * The two controls the offer section owns (docs/proposals/fill-coverage-and-manual-fill.md 3, 7).
 *
 * `PASSWORD_MASK` is a fixed ten bullets on purpose: it says "a password is coming" without reporting its
 * length, which is itself a fact about a real password. The value behind it is never read into this page -
 * `snapshot()` carries `hasPassword` and `usernamePreview`, and *Reveal* is the only request that can bring
 * the username here, for `REVEAL_SECONDS` seconds (§2.2 rule 4, §9.2).
 */
const PASSWORD_MASK = '\u2022'.repeat(10);
const REVEAL_SECONDS = 10;

/**
 * The field the person chose, said the way a person counts fields (round 1.17).
 *
 * The state stores a 0-based position because that is what a list is; a badge's own label is 1-based
 * (`content/fill.js` `placeBadges`), so this is the one place allowed to convert, and it converts the same way
 * the page does. It names a position and nothing else: no selector, no field name, no value.
 */
const targetLabel = (choice) => `${choice.kind === 'password' ? 'Password field' : 'Account field'} ${choice.ordinal + 1}`;

/** One half of the mark, said as a count of fields: "1 password field", "2 account fields", "no account field". */
const targetCount = (targets, kind) => {
  const total = targets[kind];
  const noun = kind === 'password' ? 'password field' : 'account field';
  if (!Number.isInteger(total) || total === 0) return `no ${noun}`;
  return `${total} ${noun}${total === 1 ? '' : 's'}`;
};

/**
 * What the autofill checkbox means, in the sentence the user can act on while the QR is still open.
 *
 * The window is named from the setting (`fillOfferSeconds`), not from a literal: the popup promising "45 s"
 * beside an offer that closes in 10 s is the kind of sentence this file has already had to correct once.
 * The second half of each sentence is the coupling the user has to know: the window is this extension's
 * patience, and the relay bounds the same window with its own row-F copy (ACK_TIMEOUT_SECONDS, 10 s by
 * default, PROTOCOL.md 5.3.1). Run 16: the worker reads that copy from the relay's /health when the
 * pairing starts and cuts the offer to what the relay reports. Run 18: the sentence also says what happens
 * when that read learns nothing - the relay's own deadline still ends the pairing early - because the
 * owner's round-3 report caught a popup promising 45 s into a pairing the relay closed at 10 s.
 */
const AUTOFILL_NOTE = {
  on: (seconds) => `On: the page is written the moment the credential arrives. Fill the fields on the page before you press Send on the phone - the extension waits ${seconds} s after the phone sends (5.3.1 row F), and typing does not fit inside that. Your relay bounds the same window with its own copy (ACK_TIMEOUT_SECONDS, 10 s by default): the offer is cut to match what the relay reports, so raise that on the relay for the full ${seconds} s. When the extension cannot read that value, the relay's own deadline still ends the pairing early.`,
  off: (seconds) => `Off: Pockpass waits for you to press Fill the form, and that offer stays open for ${seconds} s after the credential arrives. Use it on a page that only shows the password field after a click: get that field on screen, then press. Your relay bounds the same window with its own copy (ACK_TIMEOUT_SECONDS, 10 s by default): the offer is cut to match what the relay reports, so raise that on the relay for the full ${seconds} s. When the extension cannot read that value, the relay's own deadline still ends the pairing early.`,
};

/**
 * The sentence under the offer-window setting. `seconds` is the value the user has on file, so the note always
 * describes the pairing they are about to start.
 */
const OFFER_WINDOW_NOTE = (seconds) => `An unclaimed credential stays fillable for ${seconds} s after the phone sends it (5.3.1 row F, 5-120 s), or for as long as the pairing or the relay's ack window has left, whichever is shorter. Your relay bounds this window with its own copy (ACK_TIMEOUT_SECONDS, 10 s by default): the countdown is cut to match what the relay reports, so raise that on the relay for the full ${seconds} s. When the extension cannot read that value, the relay's own deadline still ends the pairing early.`;

/**
 * Run 18: the sentence for a pairing whose relay window could not be read. The run-16 clamp cuts the offer
 * to the relay's row-F copy when /health reports it; when the read learns nothing - a relay older than that
 * field, or one that did not answer - nothing is cut, and the countdown would otherwise promise a window
 * the relay's own default (10 s) ends early. This is the caveat pairing-state.js has always pointed at:
 * "an unreachable health check clamps nothing and the UI's caveat stands". Shown in the offer state
 * (render), never invented for a pairing whose window the worker did learn.
 */
const RELAY_WINDOW_UNKNOWN_NOTE = 'The relay\'s own ack window could not be read when this pairing started, so the offer was not cut to match it: the relay may still end the pairing at its own deadline (10 s by default), before this countdown ends. Raise ACK_TIMEOUT_SECONDS on the relay for the full window.';

/** What the clipboard setting currently means, shown under the checkbox. */
const COPY_SETTING_NOTE = {
  on: 'On: an open offer shows a Copy password button, and pressing it puts the password in your clipboard. Nothing is copied by itself.',
  off: 'Off: no copy button appears anywhere. This is the shipped default.',
};

/**
 * What *Copy password* means, shown when it is used. The value itself is never printed here, in any form.
 */
const COPY_NOTE = {
  copied: 'Copied. The password is now in your clipboard, which is outside Pockpass: other applications can read it, some clipboards sync between devices, and this extension cannot take it back. Nothing was written into the page, and nothing about the value was logged. Clear it when you are done, or press Clear clipboard.',
  failed: 'The clipboard refused the write, so nothing was copied and nothing was written into the page.',
  refused: 'Pockpass refused the copy: the setting is off, or this offer no longer holds a password.',
  cleared: 'Clipboard cleared.',
  clearFailed: 'The clipboard refused to clear. Clear it yourself before you forget it is there.',
};

/**
 * The sentence a surviving refusal gets next to the buttons that still work (round 1.16). The reason line
 * above it is `CLOSE_DETAIL`, which is the same wording the closed section uses.
 */
const OFFER_SURVIVED = 'Nothing was written, and the offer is still open: the credential is held by this pairing for the time shown above, and it is destroyed when the offer closes. Fill the half you can fill, or press Do not fill.';

/**
 * What each `fill.js` rule means, for the census block. The rule ids are kept verbatim next to the plain
 * words because they are the same strings the service-worker log prints, and a user reporting a refusal
 * can quote one.
 */
const CENSUS_RULE = {
  invisible: 'the field was not on screen (hidden, zero-sized, read-only, or not rendered yet)',
  not_input: 'the field is not an <input> element',
  type_excluded: 'the field type is one Pockpass never writes to (password, hidden, submit, button)',
  autocomplete_names_password: 'the page says the field is a password field',
  secret_name: 'its name reads like a secret (password, pin, otp, token, secret)',
  no_identifier_keyword: 'nothing about the field said who it is for: no name, id, placeholder, aria-label or <label> read as an identifier, and its type does not name what it holds',
};

/**
 * The field census from the fill attempt (docs/proposals/fill-coverage-and-manual-fill.md 6): one line per
 * field the page offered, with the rule that accepted or rejected it. Every value in it is a shape fact
 * the page's own attribute names and booleans — never an attribute value, never page text — which is why
 * it is safe to print here and in the log.
 */
const renderCensus = (census, filled) => {
  const block = el('census');
  const rows = census && Array.isArray(census.rows) ? census.rows : [];
  const structure = census && census.structure && typeof census.structure === 'object' ? census.structure : null;
  if (rows.length === 0 && !reachesBeyondDocument(structure)) {
    block.hidden = true;
    el('censusRows').textContent = '';
    el('censusStructure').textContent = '';
    el('censusWhy').textContent = '';
    return;
  }
  el('censusSummary').textContent =
    `The page offered ${census.totalInputs} field(s): ${census.visiblePasswordFields} live password field(s) of ${census.totalPasswordFields}, `
    + `and ${census.acceptedCandidates} acceptable username candidate(s).`
    + (census.truncated ? ' The list below is capped at 40 fields.' : '');
  el('censusRows').textContent = rows
    .map((row) => `${row.accepted ? 'used' : 'skip'} input[type=${row.type}] autocomplete=${row.autocomplete}`
      + ` named=${row.named} labelled=${row.labelled} visible=${row.visible}`
      + (row.rejectedBy ? ` rule=${row.rejectedBy}` : ''))
    .join('\n');
  el('censusStructure').textContent = structureLine(structure);
  const counts = new Map();
  for (const row of rows) {
    if (row.rejectedBy === null) continue;
    counts.set(row.rejectedBy, (counts.get(row.rejectedBy) ?? 0) + 1);
  }
  const top = Array.from(counts.entries()).sort((a, b) => b[1] - a[1])[0];
  el('censusWhy').textContent = whyLine(top, census, structure, filled === true);
  block.hidden = false;
};

/** Counts that say the fields may live somewhere the fill is not allowed to reach. */
const reachesBeyondDocument = (structure) => structure !== null
  && (structure.frames > 0 || structure.openShadowRoots > 0);

/** The structure line: numbers, in a fixed order, with the words that make each one readable. */
const structureLine = (structure) => {
  if (structure === null) return '';
  const n = (key) => (typeof structure[key] === 'number' ? structure[key] : 0);
  return `Page structure: ${n('forms')} form(s), ${n('inputsInsideForm')} field(s) inside a form, `
    + `${n('frames')} frame(s) (${n('framesSameOrigin')} same-site, ${n('framesCrossOrigin')} other-site, ${n('framesOpaque')} unreadable), `
    + `${n('openShadowRoots')} open component(s) holding ${n('shadowInputs')} field(s), ${n('shadowPasswordInputs')} of them password field(s).`;
};

/**
 * Where the fields are, in the sentence that says what can be done about it. The readings this is written
 * for are the ones the phone produced on gog.com and login.yahoo.com: "0 live password fields" on a page the
 * owner can see a password field on. A page that filled successfully is not told it has frames in it -
 * frames are normal, and a sentence about reach only matters when something was out of reach.
 */
const whyLine = (top, census, structure, filled) => {
  const reached = structure !== null;
  const noLivePassword = census !== null && census.visiblePasswordFields === 0;
  if (!filled && reached && structure.framesSameOrigin > 0 && noLivePassword) {
    return 'This page puts part of itself in a frame from the same site. Pockpass fills the page it paired with, not a frame inside it (6.3, 10.3), so a login form built there is out of reach for now.';
  }
  if (!filled && reached && structure.framesCrossOrigin > 0 && noLivePassword) {
    return 'The login form is inside a frame from another site. Pockpass will not write into a third-party frame, and no setting changes that.';
  }
  if (!filled && reached && structure.shadowPasswordInputs > 0 && noLivePassword) {
    return `This page builds its login fields inside ${structure.openShadowRoots} component(s). Pockpass counted ${structure.shadowPasswordInputs} password field(s) there, and the script it runs on the page cannot write into a component.`;
  }
  if (top === null) return 'Every field the page offered was usable.';
  return `Most fields were skipped because ${CENSUS_RULE[top[0]] ?? top[0]}.`;
};

const say = (text) => {
  el('pairingStatus').textContent = text;
};

const fail = (text) => {
  const node = el('error');
  node.hidden = false;
  node.textContent = text;
};

const send = (message) =>
  new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(response ?? { ok: false, error: 'no_response' });
    });
  });

let tab = null;
let pageOrigin = null;
let permissionGranted = false;
let snapshot = null;
let qrSvg = null;
let qrText = null;
let revealedUsername = null;
let revealTimer = null;
/**
 * Read from `config:get` and never decided by this page: the offer window the countdown counts down, and
 * whether the *Copy password* control exists at all. The copy setting is off unless the user accepted the
 * warning on the Relay Settings page, and this popup shows the control only when the worker says it is on.
 */
let offerWindowSeconds = FILL_OFFER_SECONDS_DEFAULT;
let copySettingOn = false;
/**
 * The pairing window the QR was started with, read from `config:get` (run 14).
 *
 * The snapshot carries the instant a pairing ends (`expiryUnix`) and not how long it was set to last, and
 * this page is not allowed to keep its own account of a pairing. So the bar's denominator is the saved
 * setting this popup read, and the sentence beside it says exactly that: the fraction is measured against
 * the window your settings save, which is the window *Start pairing* handed to the worker.
 */
let pairingWindowSeconds = null;

/** §6.2b: the running extension id must be the one the pinned manifest key derives to. */
async function checkIdentity() {
  const runtimeId = chrome.runtime.id;
  const { id: derived } = await extensionIdFromKeyBase64(chrome.runtime.getManifest().key);
  if (runtimeId !== EXPECTED_EXTENSION_ID || derived !== EXPECTED_EXTENSION_ID) {
    fail(
      `This copy of Pockpass is not the build this protocol is pinned to (running id ${runtimeId}, ` +
        `pinned id ${EXPECTED_EXTENSION_ID}). Pairing is disabled.`,
    );
    for (const node of SECTIONS) node.hidden = true;
    return false;
  }
  return true;
}

async function readActiveTab() {
  let active = null;
  let url = null;

  // Try chrome.tabs.query first (works with activeTab permission for the triggering tab).
  // On some Chrome versions / https pages, activeTab does not populate tab.url, so we fall
  // back to a one-shot content script that reads window.location.href (scripting permission
  // is already declared in the manifest).
  try {
    const [queryResult] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (queryResult && typeof queryResult.url === 'string') {
      active = queryResult;
      url = queryResult.url;
    }
  } catch {
    // tabs.query can throw if the extension lacks the tabs permission entirely.
  }

  // Fallback: inject a one-shot content script to read the page URL.
  if (!url) {
    try {
      const results = await chrome.scripting.executeScript({
        target: { active: true, currentWindow: true },
        func: () => window.location.href,
      });
      if (results && results[0] && typeof results[0].result === 'string') {
        url = results[0].result;
        // Re-query the tab metadata now that we have a URL to work with.
        const [requery] = await chrome.tabs.query({ active: true, currentWindow: true });
        active = requery || { id: null };
      }
    } catch {
      // scripting.executeScript can fail if the tab is a special page (chrome://, etc.).
    }
  }

  if (!url || typeof url !== 'string') {
    fail('Pockpass cannot read the address of this tab, so it will not start a pairing.');
    return null;
  }
  let canonical;
  try {
    canonical = canonicaliseOrigin(url, { allowHttp: true });
  } catch {
    // A page whose URL is not a pairable origin (a file:// page, an internal Chrome page). §7.3 rule 4.
    fail('This page is not an origin Pockpass can pair for.');
    return null;
  }
  tab = active;
  pageOrigin = canonical;
  el('origin').textContent = canonical;
  el('offerOrigin').textContent = canonical;
  return active;
}

async function checkPermission() {
  // The same match pattern the worker asks for (§6.4): the origin plus `/*`.
  const pattern = `${pageOrigin}/*`;
  permissionGranted = await new Promise((resolve) => chrome.permissions.contains({ origins: [pattern] }, (granted) => resolve(Boolean(granted))));
  el('permission').hidden = permissionGranted;
  el('permissionText').textContent = `Pockpass needs permission for ${pageOrigin} before it can reach the relay for this site.`;
  el('idle').hidden = !permissionGranted;
  if (!permissionGranted) show('permission');
}

/** The QR is drawn as inline SVG so it stays crisp at any zoom; 4.8 asks for 4 modules of quiet zone. */
function renderQr(svg) {
  const holder = el('qr');
  holder.textContent = '';
  if (!svg) return;
  const parsed = new DOMParser().parseFromString(svg, 'image/svg+xml');
  if (parsed.querySelector('parsererror')) {
    fail('The pairing code did not render.');
    return;
  }
  holder.appendChild(document.importNode(parsed.documentElement, true));
}

const STATUS_TEXT = {
  [PHASE.CONNECTING]: 'reaching the relay…',
  [PHASE.AUTHENTICATING]: 'authenticating the session…',
  [PHASE.AWAITING_PEER]: 'waiting for the phone. Scan the code and approve there.',
  [PHASE.VERIFYING]: 'the phone approved. Opening the credential…',
  [PHASE.FILLING]: 'filling the form…',
  [PHASE.ACKING]: 'sending the acknowledgement…',
};

/** The masked credential line, and the only place a revealed username is ever written to the page. */
const renderCredential = (snap) => {
  el('credUser').textContent = revealedUsername ?? snap.usernamePreview ?? '(no username)';
  el('credPass').textContent = snap.hasPassword ? `${PASSWORD_MASK} never shown` : 'none offered';
  el('reveal').textContent = revealedUsername === null ? 'Reveal the username' : 'Hide it again';
  el('revealNote').textContent = revealedUsername === null
    ? ''
    : `Shown for ${REVEAL_SECONDS} s, then hidden again. The password is never shown, in any form.`;
};

/** Drops the revealed value and its timer. Called whenever the pairing moves out of the offer. */
const maskAgain = () => {
  if (revealTimer !== null) {
    clearTimeout(revealTimer);
    revealTimer = null;
  }
  revealedUsername = null;
};

function render() {
  if (!snapshot || snapshot.phase === PHASE.INIT) {
    maskAgain();
    show('idle');
    return;
  }
  const phase = snapshot.phase;
  if (phase !== PHASE.OFFERING_FILL) maskAgain();
  if (phase === PHASE.OFFERING_FILL && snapshot.credentialReady) {
    el('offerUser').textContent = snapshot.usernamePreview ?? '(no username)';
    // The countdown names the window it is counting down from, and says so when the window it was given is
    // shorter than the one the user set: §5.3.1 rule 3 cuts a phase deadline to the session's own remaining
    // lifetime, and run 16 cuts it to the relay's own row-F ack window as well (the snapshot names the
    // relay's copy, so the two cuts can be told apart). A popup that promised 45 s on a 20 s pairing would
    // be describing a pairing it is not in.
    const secondsLeft = snapshot.fillOfferExpiresAtMs === null || snapshot.fillOfferExpiresAtMs === undefined
      ? null
      : Math.max(0, Math.round((snapshot.fillOfferExpiresAtMs - Date.now()) / 1000));
    const windowSeconds = typeof snapshot.fillOfferMs === 'number' ? Math.round(snapshot.fillOfferMs / 1000) : offerWindowSeconds;
    const relayCut = typeof snapshot.relayAckMs === 'number'
      && windowSeconds < offerWindowSeconds
      && windowSeconds * 1000 <= snapshot.relayAckMs;
    renderTimer('offerTimer', 'offerTimerBar', snapshot.fillOfferExpiresAtMs, windowSeconds * 1000);
    // Run 18: the owner's round-3 report - an offer that "claims 40-45 s" ended at the relay's own 10 s,
    // because the /health read learned nothing and no line said so. The third line is the caveat
    // pairing-state.js always pointed at: unknown window, named as unknown, while the countdown runs.
    el('fillState').textContent = secondsLeft === null ? '' : [
      `This offer closes in ${secondsLeft} s of the ${windowSeconds} s window you set. Nothing is written until you choose.`,
      windowSeconds < offerWindowSeconds
        ? (relayCut
          ? 'The window was cut to the relay\'s own ack deadline: raise ACK_TIMEOUT_SECONDS on the relay for a longer offer.'
          : 'The window was cut to what this pairing has left (5.3.1 rule 3).')
        : '',
      typeof snapshot.relayAckMs !== 'number' ? RELAY_WINDOW_UNKNOWN_NOTE : '',
    ].filter((line) => line.length > 0).join(' ');
    // A refusal that kept the offer open has to be explained here, where the buttons still work. The wording is
    // the same sentence the closed section uses for the same label, so a refusal reads the same either way.
    const refusal = typeof snapshot.fillReason === 'string' && snapshot.fillReason.length > 0 ? snapshot.fillReason : null;
    const refusalNode = el('offerRefusal');
    refusalNode.hidden = refusal === null;
    refusalNode.textContent = refusal === null ? '' : [
      CLOSE_DETAIL[refusal] ?? `The page refused the write (${refusal}).`,
      OFFER_SURVIVED,
      typeof snapshot.offerRefusals === 'number' && snapshot.offerRefusals > 1 ? `This is refusal ${snapshot.offerRefusals} on this pairing.` : '',
    ].filter((line) => line.length > 0).join(' ');
    // The copy control only exists when the setting is on and the offer actually holds a password half.
    el('copyPassword').hidden = copySettingOn !== true || snapshot.hasPassword !== true;
    // *Clear clipboard* is offered whenever the privilege is on, not only after a copy this popup made: the
    // popup page is created and destroyed each time it is opened, so a page that remembered "I copied" would
    // hide the way out of a clipboard it filled an hour ago. The value it clears may not even be ours.
    el('clearClipboard').hidden = copySettingOn !== true;
    el('copyNote').hidden = el('copyNote').textContent.length === 0;
    // (c) What this pairing could write on the page, and what the person has picked (round 1.17). Counts and a
    // position only, straight from the worker's snapshot: the popup draws no badge itself, chooses no field, and
    // adds nothing the page did not report.
    const targets = snapshot.targets;
    const targetsNode = el('offerTargets');
    targetsNode.hidden = targets === null || targets === undefined;
    targetsNode.textContent = targets === null || targets === undefined ? '' : [
      targets.placed === 0
        ? 'Pockpass found no field on this page that it could write. A staged login shows its next field only after you press the page\u2019s own button, so fill this half, press that button, then start a new pairing here.'
        : `Marked on the page: ${targetCount(targets, 'password')} and ${targetCount(targets, 'username')}. Press a badge on the page to choose which field to write.`,
      snapshot.targetChoice === null || snapshot.targetChoice === undefined
        ? 'Nothing chosen yet: pressing Fill the form or a half button writes what the page\u2019s own shape decides, as before.'
        : `Chosen: ${targetLabel(snapshot.targetChoice)}. Only the button for that half uses it, and nothing is written until you press one.`,
    ].join(' ');
    el('remark').hidden = false;
    // The note under *Mark the fields* is the sentence a person needs at the moment they would press it: after a
    // `target_changed` refusal, and otherwise as an explanation of what the button does. A note the handler has
    // just written is left alone, because that note is the answer to the press they just made.
    if (snapshot.fillReason === 'target_changed') {
      el('remarkNote').textContent = 'The page changed under the last choice. Mark the fields again, then choose against the page as it is now.';
    } else if (el('remarkNote').textContent.length === 0) {
      el('remarkNote').textContent = 'Mark the fields: read the page again and put a mark on every field this pairing could write. A fresh mark clears a choice made against the old one.';
    }
    renderCredential(snapshot);
    show('offer');
    return;
  }
  if (phase === PHASE.CLOSED) {
    const info = snapshot.closeInfo ?? {};
    const detail = CLOSE_DETAIL[info.detail] ?? null;
    // A fallback happened on the automatic path only, and it is the one case where the pairing closed
    // "delivered" while the person watched a half-filled page. When the fallback was itself refused nothing
    // was written, so its sentence would be a lie: the page's own reason above is the whole story there.
    const fallback = info.reason === 'credential_delivered' ? (FALLBACK_LINE[snapshot.fillFallback] ?? '') : '';
    el('closedText').textContent = [
      `Pairing closed (${info.label ?? info.reason ?? 'no reason recorded'}${info.code !== undefined ? `, close code ${info.code}` : ''}).`,
      detail ?? '',
      fallback,
      'Show a new QR to try again.',
    ].filter((line) => line.length > 0).join(' ');
    // A refusal is only actionable if it says what the page offered. The census is the fill attempt's own
    // report, so it is shown with the reason and with nothing else about the credential.
    renderCensus(snapshot.fillCensus, info.reason === 'credential_delivered');
    show('closed');
    return;
  }
  renderQr(qrSvg);
  // The text version of the code, selectable: the phone app's paste box takes exactly this string, and a
  // code that cannot be photographed (dim screen, locked laptop) still pairs.
  el('qrText').value = qrText ?? '';
  el('qrText').hidden = qrText === null;
  el('qrTextLabel').hidden = qrText === null;
  // Run 14: the same countdown the status line states, drawn as a bar. `expiryUnix` is the worker's own
  // deadline for this pairing (§5.3), and it is the only time fact in the snapshot; the denominator is the
  // saved pairing window, named in the note so the fraction is not left to be guessed at.
  renderTimer(
    'pairingTimer',
    'pairingTimerBar',
    typeof snapshot.expiryUnix === 'number' ? snapshot.expiryUnix * 1000 : null,
    typeof pairingWindowSeconds === 'number' ? pairingWindowSeconds * 1000 : null,
    'pairingTimerNote',
    (secondsLeft) => `This code stops being accepted in ${secondsLeft} s, measured against the ${pairingWindowSeconds ?? 'saved'} s pairing window your settings save.`,
  );
  if (STATUS_TEXT[phase]) say(STATUS_TEXT[phase]);
  else if (snapshot.peerJoined) say('the phone is attached.');
  show('pairing');
}

async function poll() {
  const response = await send({ type: 'pair:status' });
  if (response.ok) {
    snapshot = response.snapshot;
    qrSvg = response.qrSvg ?? null;
    qrText = response.qrText ?? null;
    render();
  }
}

/**
 * Is an offer still sitting open after a write the page refused? (round 1.16)
 *
 * This is the difference between "the pairing is over" and "the page said no to that write": for a refusal a
 * person can resolve the offer is re-armed, so the offer section carries the explanation next to the buttons
 * that still work, and the standalone error line would be describing a pairing that has not ended.
 */
function offerStillOpen() {
  return snapshot !== null && snapshot.phase === PHASE.OFFERING_FILL && snapshot.credentialReady === true;
}

async function loadConfig() {
  const response = await send({ type: 'config:get' });
  if (!response.ok) {
    fail('Could not read the relay settings.');
    // Disable the start button — popup refuses to create a QR while unconfigured
    el('start').disabled = true;
    el('start').textContent = 'Configure relay first';
    return;
  }
  const config = response.config;
  el('relayUrl').value = config.relayUrl;
  el('ttl').value = String(config.sessionTtlSeconds);
  pairingWindowSeconds = Number.isInteger(config.sessionTtlSeconds) ? config.sessionTtlSeconds : null;
  // `secure` is null when no relay is saved; the checkbox then shows the shipped default (a TLS relay),
  // which is also what a save with the box unchecked would refuse to weaken for a non-loopback host.
  el('secure').checked = config.secure !== false;
  // The offer window and the clipboard opt-in are read here and never decided here: the popup counts its
  // countdown down from `fillOfferSeconds`, and *Copy password* exists only if the setting is on. Changing
  // either is done on the Relay Settings page, where the copy warning lives.
  offerWindowSeconds = Number.isInteger(config.fillOfferSeconds) ? config.fillOfferSeconds : FILL_OFFER_SECONDS_DEFAULT;
  copySettingOn = config.copyPasswordToClipboard === true;
  el('offerSeconds').value = String(offerWindowSeconds);
  el('offerWindowValue').textContent = `currently ${offerWindowSeconds} s`;
  el('offerSecondsNote').textContent = OFFER_WINDOW_NOTE(offerWindowSeconds);
  el('copyPasswordSetting').checked = copySettingOn;
  el('copyConfirm').hidden = copySettingOn === true; // the confirm button only exists for a change not yet confirmed
  el('copyWarning').hidden = copySettingOn === true;
  el('copySettingNote').textContent = COPY_SETTING_NOTE[copySettingOn ? 'on' : 'off'];
  // The autofill checkbox shows the saved setting, and the note explains it in terms the user can act on
  // before the QR is even scanned. `autoFill` defaults to on (`config.js`), so an unset config reads as on.
  el('autoFill').checked = config.autoFill !== false;
  el('autoFillNote').textContent = AUTOFILL_NOTE[el('autoFill').checked ? 'on' : 'off'](offerWindowSeconds);
  // The value is never shown; the placeholder only says how long the token on file is, in the words
  // `describeTokenLength` provides (the same wording the Relay Settings page uses).
  el('extToken').placeholder = config.tokenProvisioned ? `${describeTokenLength(config.tokenLength)} - type to replace` : 'required to pair';
  if (config.configured !== true) {
    // Amendment F: no relay on file, no QR. The worker refuses the pairing for the same reason
    // (`relay_not_configured`); saying it here means the user is not shown a failed pairing instead of
    // the setting they have not made. Relay Settings is the page that names the endpoint.
    el('start').disabled = true;
    el('start').textContent = 'Configure relay first';
    // Run 16 wording pass: the same fact - whether a relay is saved - was written three ways on this one
    // line ("No relay on file.", "Relay on file:", "Saved:"). It is now one vocabulary, the options
    // page's own ("Saved relay"), because these are the sentences a first-run person reads while deciding
    // what to do next.
    el('settingsState').textContent = 'No relay saved. Open Relay Settings and save a relay URL before pairing.';
  } else {
    el('start').disabled = false;
    el('settingsState').textContent = `Saved relay: ${config.relayUrl}${config.secure ? ' (TLS)' : ' (development loopback)'} - ${describeTokenLength(config.tokenLength)}`;
  }
}

el('start').addEventListener('click', async () => {
  if (!tab) return;
  const response = await send({ type: 'pair:start', tabId: tab.id, tabUrl: tab.url, config: {} });
  if (!response.ok) {
    const why = [response.error, response.reason].filter((v) => typeof v === 'string' && v.length > 0).join(': ');
    fail(why.length > 0 ? `Pairing did not start (${why}).` : 'Pairing did not start.');
    return;
  }
  // The worker answers with the QR and the session; the state it is in comes from its snapshot.
  qrSvg = response.qrSvg ?? null;
  await poll();
});

el('cancel').addEventListener('click', async () => {
  await send({ type: 'pair:cancel' });
  await poll();
});

el('again').addEventListener('click', async () => {
  // Cancel the old pairing so the worker fully releases the session before we start fresh.
  await send({ type: 'pair:cancel' });
  snapshot = null;
  qrSvg = null;
  render();
});

el('approve').addEventListener('click', async () => {
  const response = await send({ type: 'pair:approve' });
  maskAgain();
  await poll();
  // A refusal that kept the offer open is explained in the offer section, beside the buttons that still work:
  // this line would say the pairing is over, which for that case is not true (round 1.16).
  if (!response.ok) fail(`The fill did not happen (${response.error ?? 'rejected'}). Nothing was acknowledged.`);
  else if (response.filled !== true && !offerStillOpen()) fail('No single login form was found on this page, so nothing was written and nothing was acknowledged.');
});

// The staged-login button: write the account half and stop. The phone reads this as fill_refused, because
// §7.2 has two status bytes and the honest one for "the password is not on that page yet" is the failure
// byte; the popup says what actually happened instead, because the pairing closed as used either way.
el('approveUser').addEventListener('click', async () => {
  const response = await send({ type: 'pair:approve', mode: 'username' });
  if (!response.ok) fail(`The username was not written (${response.error ?? 'rejected'}). Nothing was acknowledged.`);
  else if (response.filled === true) fail('The password half was written too, which is not what this button asked for. Check the field census below.');
  await poll();
});

// The other half of the staged login: the page that carries the account in hidden fields or in its URL and
// shows only a password box. Here the secret is the half that lands, so the phone reads 0x00 and the popup
// says which half was left out. `fill.js` still refuses this write when the page has more than one live
// password field, so this button can never make the shell guess which box a password belongs to.
el('approvePassword').addEventListener('click', async () => {
  const response = await send({ type: 'pair:approve', mode: 'password' });
  await poll();
  // `ambiguous_password_fields` on this button is the refusal the offer survives, and the offer section says so
  // beside the buttons; this line is for the refusals that did end the pairing.
  if (!response.ok) fail(`The password was not written (${response.error ?? 'rejected'}). Nothing was acknowledged.`);
  else if (response.filled !== true && !offerStillOpen()) fail('No single password field was found on this page, so nothing was written and nothing was acknowledged.');
});

el('deny').addEventListener('click', async () => {
  await send({ type: 'pair:deny' });
  maskAgain();
  await poll();
});

// *Mark the fields* (round 1.17): a request for a fresh read of the paired page. This page has no way to reach a
// tab — no `chrome.scripting` path and no tab reference beyond the id it asks to pair — so the button can only
// ask the worker to run the pass again, and the worker answers with counts. A fresh mark replaces the counts a
// previous choice was measured against, which is why the chosen field goes back to "nothing chosen" after a press.
el('remark').addEventListener('click', async () => {
  const response = await send({ type: 'pair:annotate' });
  if (response.ok !== true) {
    el('remarkNote').textContent = `Not marked (${response.error ?? 'unknown'}): the page can only be read while an offer is open.`;
    return;
  }
  const placed = response.targets && Number.isInteger(response.targets.placed) ? response.targets.placed : 0;
  el('remarkNote').textContent = placed === 0
    ? 'This page has no field this pairing could write yet. Fill the half it does have, press the page\u2019s own button, then mark the fields again.'
    : `Marked ${placed} field${placed === 1 ? '' : 's'} on the page. Press one of them to choose it, then press the button for that half.`;
  await poll();
});

// *Reveal* asks the worker for the whole username and re-masks it on a timer. The value never comes from
// `snapshot()`: it is a one-shot answer to this page, and it is gone when the timer runs, when the offer
// closes, or when the pairing ends.
el('reveal').addEventListener('click', async () => {
  if (revealedUsername !== null) {
    maskAgain();
    render();
    return;
  }
  const response = await send({ type: 'pair:reveal' });
  if (!response.ok) {
    el('revealNote').textContent = response.error === 'reveal_refused'
      ? 'This pairing will not show the username here.'
      : 'Nothing to show: no pairing is open.';
    return;
  }
  if (typeof response.username !== 'string' || response.username.length === 0) {
    el('revealNote').textContent = 'Nothing to show: this pairing no longer holds a username.';
    return;
  }
  revealedUsername = response.username;
  revealTimer = setTimeout(() => {
    maskAgain();
    render();
  }, REVEAL_SECONDS * 1000);
  render();
});

// The autofill checkbox writes the live setting, and the worker hands it to the pairing that is already
// open (`service-worker.js`, config:set): the point of the control is to change the answer between scanning
// the QR and the phone sending.
el('autoFill').addEventListener('change', async () => {
  const wanted = el('autoFill').checked;
  const response = await send({ type: 'config:set', config: { autoFill: wanted } });
  if (!response.ok || response.config === undefined) {
    el('autoFill').checked = !wanted;
    el('autoFillNote').textContent = 'The setting did not save; autofill is still as it was.';
    return;
  }
  const saved = response.config.autoFill !== false;
  el('autoFill').checked = saved;
  el('autoFillNote').textContent = AUTOFILL_NOTE[saved ? 'on' : 'off'](offerWindowSeconds);
});

/**
 * The offer window (5.3.1 row F). The worker clamps and validates on save, so the popup reads the value back
 * from the response instead of believing the field: a field that says 400 and a pairing that runs 120 s are
 * the same kind of lie this file has already had to fix once.
 */
el('offerSeconds').addEventListener('change', async () => {
  const wanted = Number.parseInt(el('offerSeconds').value, 10);
  const response = await send({ type: 'config:set', config: { fillOfferSeconds: wanted } });
  if (!response.ok || response.config === undefined) {
    el('offerSeconds').value = String(offerWindowSeconds);
    el('offerSecondsNote').textContent = `Not saved (${response.reason ?? 'out of range'}): the window stays ${offerWindowSeconds} s.`;
    return;
  }
  offerWindowSeconds = Number.isInteger(response.config.fillOfferSeconds)
    ? response.config.fillOfferSeconds
    : FILL_OFFER_SECONDS_DEFAULT;
  el('offerSeconds').value = String(offerWindowSeconds);
  el('offerWindowValue').textContent = `currently ${offerWindowSeconds} s`;
  el('offerSecondsNote').textContent = OFFER_WINDOW_NOTE(offerWindowSeconds);
  // The autofill note names the window too, so it is re-worded whenever the window changes.
  el('autoFillNote').textContent = AUTOFILL_NOTE[el('autoFill').checked ? 'on' : 'off'](offerWindowSeconds);
});

/**
 * The clipboard opt-in. Checking the box does not save it: the warning appears and the save waits for
 * *Confirm*. Unchecking saves immediately, because turning a privilege off never needs a second thought.
 */
el('copyPasswordSetting').addEventListener('change', async () => {
  const wanted = el('copyPasswordSetting').checked;
  if (!wanted) {
    const response = await send({ type: 'config:set', config: { copyPasswordToClipboard: false } });
    copySettingOn = response.ok === true && response.config?.copyPasswordToClipboard === true;
    el('copyPasswordSetting').checked = copySettingOn;
    el('copySettingNote').textContent = COPY_SETTING_NOTE[copySettingOn ? 'on' : 'off'];
    el('copyConfirm').hidden = true;
    el('copyWarning').hidden = true;
    el('copyPassword').hidden = true;
    return;
  }
  el('copyWarning').hidden = false;
  el('copyConfirm').hidden = false;
  el('copySettingNote').textContent = 'Not saved yet: read the warning above and press Confirm, or uncheck the box.';
});

el('copyConfirm').addEventListener('click', async () => {
  const response = await send({ type: 'config:set', config: { copyPasswordToClipboard: true } });
  copySettingOn = response.ok === true && response.config?.copyPasswordToClipboard === true;
  el('copyPasswordSetting').checked = copySettingOn;
  el('copyConfirm').hidden = true;
  el('copyWarning').hidden = true;
  el('copySettingNote').textContent = copySettingOn
    ? COPY_SETTING_NOTE.on
    : 'Not saved: the setting refused the change, so copying stays off.';
  render();
});

/**
 * *Copy password* / *Clear clipboard*. The clipboard write happens here, in the click handler, because MV3
 * grants `navigator.clipboard.writeText` in a user gesture with no permission at all — the copy lives in the
 * page the person pressed, not in the worker (which would need `clipboardWrite` plus an offscreen document for
 * the same outcome). The worker only answers with the value, gated on the setting and an open offer.
 */
el('copyPassword').addEventListener('click', async () => {
  const response = await send({ type: 'pair:copyPassword' });
  const note = el('copyNote');
  if (!response.ok || typeof response.password !== 'string' || response.password.length === 0) {
    note.textContent = COPY_NOTE.refused;
    note.hidden = false;
    return;
  }
  try {
    await navigator.clipboard.writeText(response.password);
    note.textContent = COPY_NOTE.copied;
  } catch {
    note.textContent = COPY_NOTE.failed;
  }
  note.hidden = false;
  el('clearClipboard').hidden = copySettingOn !== true;
});

/**
 * Best-effort cleanup of whatever is sitting in the clipboard. Overwriting with an empty string is the only
 * clipboard write a page can make without a permission, and it is honest about its limits: another application
 * may have already read the value, and this cannot undo that. It is offered whenever the copy setting is on,
 * because this page is destroyed when it closes and cannot remember a copy it made earlier.
 */
el('clearClipboard').addEventListener('click', async () => {
  const note = el('copyNote');
  try {
    await navigator.clipboard.writeText('');
    note.textContent = COPY_NOTE.cleared;
  } catch {
    note.textContent = COPY_NOTE.clearFailed;
  }
  note.hidden = false;
});

el('grant').addEventListener('click', async () => {
  const response = await send({ type: 'permission:request', originCanonical: pageOrigin });
  if (!response.ok || !response.granted) {
    fail('No permission, no relay for this site. Pockpass does not pair without it (§6.4).');
    return;
  }
  await checkPermission();
});

// Run 15 §7: the obvious path to the options page. chrome.runtime.openOptionsPage() opens the page the
// manifest already declares (options/options.html); it is the same page chrome://extensions → Extension
// options reaches, so there is one settings surface, not two. Opening it in a new tab is the browser's own
// behaviour for an options page and closes this popup, which is fine: nothing in here is mid-edit that a
// tab switch would lose.
el('openSettings').addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

el('save').addEventListener('click', async () => {
  // FINDINGS L15: the TTL field's HTML min/max stops a spinner, not a paste, and `Number('')` is 0 -
  // which the worker refuses with a reason that does not name the field. The bounds are the worker's
  // own constants (imported above, the same rule the offer-window import follows), and the refusal is
  // the options page's own sentence, so both settings surfaces answer the same way.
  const ttl = Number.parseInt(el('ttl').value, 10);
  if (!Number.isInteger(ttl) || ttl < SESSION_TTL_SECONDS_MIN || ttl > SESSION_TTL_SECONDS_MAX) {
    el('settingsState').textContent = `Not saved: session TTL must be ${SESSION_TTL_SECONDS_MIN}-${SESSION_TTL_SECONDS_MAX} seconds.`;
    return;
  }
  const response = await send({
    type: 'config:set',
    // The checkbox is the explicit choice PROTOCOL.md 6.6 requires before an http relay is accepted at
    // all, so it travels as the setting the worker validates (`allowInsecureLoopback`), not as the
    // derived `secure` flag the worker computes from the URL. Sending `secure` here would be ignored by
    // normalizeConfig, which reads the explicit choice and derives `secure` from the validated URL; the
    // checkbox would then look like a control while changing nothing.
    config: {
      relayUrl: el('relayUrl').value.trim(),
      sessionTtlSeconds: ttl,
      allowInsecureLoopback: !el('secure').checked,
      // 6.5: the token is provisioned by the user, and the popup can never read the saved value back
      // (`publicConfig` does not carry it), so an empty field means "keep the saved one" rather than
      // "clear it". Clearing a token is done by starting the relay without one.
      ...(el('extToken').value.trim() ? { extToken: el('extToken').value.trim() } : {}),
    },
  });
  const state = el('settingsState');
  if (response.ok) {
    const saved = response.config;
    const aborted = response.abortedActivePairing === true ? ' (the pairing in progress was aborted: it belonged to the previous relay)' : '';
    state.textContent = `Saved relay: ${saved.relayUrl} - ${describeTokenLength(saved.tokenLength)}${aborted}`;
    el('relayUrl').value = saved.relayUrl;
    el('ttl').value = String(saved.sessionTtlSeconds);
    pairingWindowSeconds = Number.isInteger(saved.sessionTtlSeconds) ? saved.sessionTtlSeconds : null;
    el('secure').checked = saved.secure !== false;
    el('extToken').value = '';
    // Run 14: a save made here changes the fact another control was disabled for. `loadConfig` disables
    // *Start pairing* and renames it to "Configure relay first" while no relay is on file, and nothing
    // re-read that fact afterwards — so a first-run popup kept the refusal on screen beside a relay this
    // very panel had just saved, and pairing stayed unreachable until the popup was reopened. The answer
    // is the worker's own (`configured` comes back on the save), not a guess made from the field values.
    if (saved.configured === true) {
      el('start').disabled = false;
      el('start').textContent = 'Start pairing';
    }
    // The same staleness, one control over: the token field's placeholder is this page's answer to "is a
    // token already on file?", and a save through this panel is the act that changes that answer. The handler
    // never re-read it, so a first-run popup showed `required to pair` directly above its own line saying
    // "Saved: … - token on file, 38 characters". Both readings are the worker's answer to the save; the
    // token's value is not among them (§11.4), only whether one exists and how long it is.
    el('extToken').placeholder = saved.tokenProvisioned === true
      ? `${describeTokenLength(saved.tokenLength)} - type to replace`
      : 'required to pair';
  } else {
    state.textContent = `Not saved: ${response.reason ?? response.error ?? 'rejected'}`;
  }
});

if (await checkIdentity()) {
  if (await readActiveTab()) {
    await checkPermission();
    await loadConfig();
    await poll();
    // A live port carries the worker's own pushes, so a phone approving while the popup is open updates
    // it without waiting for the next poll.
    const port = chrome.runtime.connect({ name: 'pockpass-status' });
    port.onMessage.addListener((message) => {
      if (!message || (message.kind !== 'pockpass_snapshot' && message.kind !== 'pockpass_event')) return;
      const snap = message.snapshot ?? snapshot;
      if (snap) {
        snapshot = snap;
        render();
      }
    });
    setInterval(() => {
      poll();
    }, 1000);
  }
}
