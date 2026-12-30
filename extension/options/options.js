/**
 * Relay Settings page (PROTOCOL.md 6.5, 6.6).
 *
 * This page is the place a user names the relay. It is not a second validator: the rules live in
 * `protocol/relay-settings.js` and `background/config.js`, and this page reaches them through the
 * service worker (`config:get`, `config:set`), so what the page will accept and what the worker will
 * pair with are the same decision made once (§6.6). An earlier copy of the rules here drifted: it
 * rejected an `https://` relay the protocol accepts and accepted `http://10.0.2.2` a browser on the PC
 * cannot reach.
 *
 * The token is written here and read back only as a length. The value is never repopulated, never
 * rendered, and never echoed by the worker (11.4), so a screenshot of this page shows that a token is
 * on file without showing the token.
 *
 * Run 16 (owner field feedback): the saved relay is listed as an entry with a delete action, and the
 * cleartext warning under the relay field follows the URL in that field. Both are rendered from the
 * worker's answers - `config:get` on load, `config:set` after a save, `config:delete` after a delete -
 * never from what the page can guess out of its own fields.
 */

import { describeTokenLength, normalizeRelaySetting, RelaySettingError } from '../protocol/relay-settings.js';
// The offer window's bounds are imported, not retyped: an options page that hardcodes 5..120 is a second copy
// of the rule, and `background/config.js` is the place the rule is decided (`FILL_OFFER_SECONDS_*`). A drift
// here would show a field that accepts a value the worker then refuses.
import { FILL_OFFER_SECONDS_DEFAULT, FILL_OFFER_SECONDS_MAX, FILL_OFFER_SECONDS_MIN, SESSION_TTL_SECONDS_MAX, SESSION_TTL_SECONDS_MIN } from '../background/config.js';

const el = (id) => document.getElementById(id);

const send = (message) => new Promise((resolve) => chrome.runtime.sendMessage(message, (response) => resolve(response)));

/**
 * Live check of what has been typed, using the production validator.
 *
 * The development checkbox is passed through because that checkbox is the §6.6 explicit choice: without
 * it, a loopback `http://` relay is refused here exactly as the worker would refuse it.
 */
function checkTypedRelay() {
  const allowInsecureLoopback = el('devLoopback').checked === true;
  try {
    return { ok: true, normalized: normalizeRelaySetting(el('relayUrl').value, { allowInsecureLoopback }) };
  } catch (error) {
    if (error instanceof RelaySettingError) return { ok: false, error: error.message };
    return { ok: false, error: 'relay_url_rejected' };
  }
}

// The validator's own wording is shown: every message names a rule, and none of them repeats the value
// the user typed. The one exception is the worker's `config_rejected`, which is deliberately vague
// because it is produced from a config the page did not type; if that ever appears here it means the
// page and the worker disagreed, and the page says so rather than inventing a nicer message.
const reasonText = (reason) => (reason === 'config_rejected' ? 'the worker refused this setting (config_rejected)' : reason);

const setStatus = (id, text, kind) => {
  const node = el(id);
  node.className = `status ${kind ?? ''}`.trim();
  node.textContent = text;
};

// ── The saved-relay entry ──────────────────────────────────────────────
// Run 16: the saved relay is listed the way the owner's target design shows it - one entry with its
// URL, its transport, what is on file for it, and a delete action. There is exactly one relay; the
// entry is list-shaped so a second one would drop in without a redesign. The entry is rendered only
// from the worker's answer, never from the field's text: the field can hold a URL that was never
// saved, and the entry has to say what is stored.

function renderSavedRelay(config) {
  disarmDelete();
  if (config === null || config.configured !== true) {
    el('savedRelayEntry').hidden = true;
    el('deleteRelay').hidden = true;
    el('noRelaySaved').hidden = false;
    return;
  }
  el('noRelaySaved').hidden = true;
  el('savedRelayEntry').hidden = false;
  el('deleteRelay').hidden = false;
  el('savedRelayUrl').textContent = config.relayUrl;
  const transport = el('savedRelayTransport');
  transport.textContent = config.secure === true ? 'TLS' : 'cleartext';
  transport.className = `tag ${config.secure === true ? 'tls' : 'cleartext'}`;
  el('savedRelayFacts').textContent = describeTokenLength(config.tokenLength);
}

// ── Delete the saved relay ─────────────────────────────────────────────
// Two presses, like the clipboard opt-in: the first arms and states what goes (the endpoint and its
// token; the session settings are not part of the entry), the second sends `config:delete`, which the
// worker answers after aborting any pairing that was built on this relay. Nothing is deleted by the
// page itself: the storage write is the worker's (`clearRelaySetting` in config.js), the same rule as
// every other setting on this page.

let deleteArmed = false;

function disarmDelete() {
  deleteArmed = false;
  el('deleteRelay').textContent = 'Delete saved relay';
  el('deleteRelay').classList.remove('armed');
  el('deleteState').hidden = true;
}

el('deleteRelay').addEventListener('click', async () => {
  if (!deleteArmed) {
    deleteArmed = true;
    el('deleteRelay').textContent = 'Press again to confirm';
    el('deleteRelay').classList.add('armed');
    el('deleteState').hidden = false;
    setStatus('deleteState', 'This removes the saved relay and its token from storage and aborts any pairing in progress. Session settings are kept.', 'warn');
    return;
  }
  const response = await send({ type: 'config:delete' });
  if (!response || response.ok !== true) {
    el('deleteState').hidden = false;
    setStatus('deleteState', 'Not deleted: the worker did not confirm the delete.', 'err');
    return;
  }
  disarmDelete();
  el('relayUrl').value = '';
  renderSavedRelay(response.config);
  refreshValidation();
  // The entry is gone, so the armed status is gone with it; what stays is the confirmation of what
  // was deleted, beside the empty state that says what happens now.
  el('deleteState').hidden = false;
  setStatus('deleteState', 'Deleted: the saved relay and its token are gone from storage.');
});

// ── Load the saved setting through the worker ─────────────────────────
// Reading through the worker means this page and a pairing see one value: the worker normalizes what it
// reads out of `chrome.storage.local`, so a value edited in another area or by an older build cannot
// show up here as a valid setting and then fail at pairing time.

async function loadSetting() {
  const response = await send({ type: 'config:get' });
  if (!response || response.ok !== true) {
    setStatus('saveStatus', 'Could not read the saved settings.', 'err');
    return null;
  }
  const config = response.config;
  el('relayUrl').value = config.relayUrl ?? '';
  el('ttl').value = config.sessionTtlSeconds;
  el('offerSeconds').min = String(FILL_OFFER_SECONDS_MIN);
  el('offerSeconds').max = String(FILL_OFFER_SECONDS_MAX);
  el('offerSeconds').value = Number.isInteger(config.fillOfferSeconds) ? config.fillOfferSeconds : FILL_OFFER_SECONDS_DEFAULT;
  el('devLoopback').checked = config.allowInsecureLoopback === true;
  el('verboseLogging').checked = config.verboseLogging === true;
  // The clipboard checkbox is disabled and driven by the button below it: the checkbox is the state, the
  // button is the change, and the change is refused until the warning has been acknowledged. Reading the
  // stored value through the worker (not from storage directly) is the same rule as the relay field above.
  applyCopyState(config.copyPasswordToClipboard === true);
  copySettingOn = config.copyPasswordToClipboard === true;
  // The token field is never populated, and the only thing said about it is how long the value on file
  // is. The wording comes from `describeTokenLength`, the same function the popup uses.
  el('extToken').value = '';
  el('extToken').placeholder = config.tokenProvisioned ? `${describeTokenLength(config.tokenLength)} - type to replace` : 'required to pair';
  renderSavedRelay(config);
  return config;
}

// ── Clipboard opt-in ───────────────────────────────────────────────────
// The one setting here that moves a credential value outside Pockpass, so it is the one setting here that
// cannot be changed by a single click: `copyPasswordToClipboard` is a disabled checkbox (the state), the button
// is the change, and turning it on is refused until `copyAck` is ticked. Turning it off is always immediate.
// The saved value goes through `config:set`, i.e. through the same `saveConfig` a pairing reads (config.js).

const COPY_STATE = {
  on: 'Password copying is ON: an open offer in the popup shows a Copy password button. Nothing is copied unless you press it.',
  off: 'Password copying is OFF (the shipped default): no copy button appears anywhere.',
  refused: 'Not changed: the warning has to be acknowledged first. Ticking "I have read the warning" is what makes the button work.',
  failed: 'Not changed: the worker refused the setting, so password copying is off.',
};

/** Reflects the stored (or just-saved) value in the checkbox, the button and the status line. */
function applyCopyState(on) {
  el('copyPasswordToClipboard').checked = on === true;
  el('copyToggle').textContent = on === true ? 'Turn password copying off' : 'Turn password copying on';
  el('copyState').textContent = COPY_STATE[on === true ? 'on' : 'off'];
}

/** What this page currently believes the clipboard setting is, so a save cannot quietly flip it. */
let copySettingOn = false;

el('copyToggle').addEventListener('click', async () => {
  const wanted = el('copyPasswordToClipboard').checked !== true; // the button flips the checkbox
  if (wanted && el('copyAck').checked !== true) {
    setStatus('copyState', COPY_STATE.refused, 'err');
    return;
  }
  const response = await send({ type: 'config:set', config: { copyPasswordToClipboard: wanted } });
  if (!response || response.ok !== true) {
    setStatus('copyState', COPY_STATE.failed, 'err');
    return;
  }
  copySettingOn = response.config.copyPasswordToClipboard === true;
  applyCopyState(copySettingOn);
  // Acknowledging is a one-time act per enable: after the change lands, the tick is cleared so the next
  // enable has to read the warning again.
  if (copySettingOn) el('copyAck').checked = false;
});

// ── Test connection ───────────────────────────────────────────────────
// The probe goes to the canonical URL the validator produced, not to the text in the field: a typed
// `wss://host:port` is probed as `https://host:port/health`, because that is the endpoint a pairing
// would actually use (§5.2). `/health` is unauthenticated on the relay, so this checks reachability and
// nothing else, and it says so.

el('testConnection').addEventListener('click', async () => {
  const check = checkTypedRelay();
  if (check.ok === false) {
    setStatus('testStatus', `Invalid relay: ${reasonText(check.error)}`, 'err');
    return;
  }
  setStatus('testStatus', 'Testing reachability of /health ...');
  try {
    const probeUrl = new URL('/health', check.normalized.canonicalUrl).toString();
    const response = await fetch(probeUrl, { signal: AbortSignal.timeout(5000) });
    if (response.ok) {
      const body = await response.json().catch(() => ({}));
      const version = typeof body.version === 'string' ? body.version : 'unknown';
      setStatus('testStatus', `Reached ${check.normalized.host}:${check.normalized.port || '(default port)'} — relay version ${version}`, 'ok');
    } else {
      setStatus('testStatus', `Reached the host, but /health answered HTTP ${response.status}`, 'err');
    }
  } catch (error) {
    setStatus('testStatus', `Could not reach ${check.normalized.host}:${check.normalized.port || '(default port)'}: ${error.name}`, 'err');
  }
});

// ── Save ──────────────────────────────────────────────────────────────
// A blank token field means "keep the one on file", and the worker holds that value: this page never
// reads it back, so keeping it is done by omitting the field rather than by copying a secret around.

el('save').addEventListener('click', async () => {
  const allowInsecureLoopback = el('devLoopback').checked === true;
  const typed = checkTypedRelay();
  if (typed.ok === false) {
    setStatus('saveStatus', `Not saved: ${reasonText(typed.error)}`, 'err');
    return;
  }

  const ttl = Number.parseInt(el('ttl').value, 10);
  // The bounds are the worker's own constants, imported: hardcoding 1/120 here is a copy of the rule,
  // and a copy is what drifts - the offer-window check three lines below already imports its bounds
  // (FINDINGS L15, same class as the popup fix).
  if (!Number.isInteger(ttl) || ttl < SESSION_TTL_SECONDS_MIN || ttl > SESSION_TTL_SECONDS_MAX) {
    setStatus('saveStatus', `Not saved: session TTL must be ${SESSION_TTL_SECONDS_MIN}-${SESSION_TTL_SECONDS_MAX} seconds.`, 'err');
    return;
  }

  // Checked here with the imported bounds so a wrong window is a message on the page rather than a rejected
  // save from the worker. The worker validates the same range independently; this page is not its substitute.
  const offerSeconds = Number.parseInt(el('offerSeconds').value, 10);
  if (!Number.isInteger(offerSeconds) || offerSeconds < FILL_OFFER_SECONDS_MIN || offerSeconds > FILL_OFFER_SECONDS_MAX) {
    setStatus('saveStatus', `Not saved: the fill offer window must be ${FILL_OFFER_SECONDS_MIN}-${FILL_OFFER_SECONDS_MAX} seconds.`, 'err');
    return;
  }

  const token = el('extToken').value;
  const config = {
    relayUrl: typed.normalized.relayUrl,
    sessionTtlSeconds: ttl,
    allowInsecureLoopback,
    verboseLogging: el('verboseLogging').checked === true,
    // The offer window and the clipboard opt-in are saved from the controls above them, not from a default:
    // omitting a key here would leave whatever was stored, and this page would show one value while saving
    // another. The clipboard checkbox only changes through the confirm-gated button.
    fillOfferSeconds: offerSeconds,
    copyPasswordToClipboard: el('copyPasswordToClipboard').checked === true,
  };
  if (token.length > 0) config.extToken = token;

  const response = await send({ type: 'config:set', config });
  if (!response || response.ok !== true) {
    setStatus('saveStatus', `Not saved: ${reasonText(response && response.error)}`, 'err');
    return;
  }

  el('extToken').value = '';
  const saved = response.config;
  copySettingOn = saved.copyPasswordToClipboard === true;
  applyCopyState(copySettingOn);
  el('offerSeconds').value = String(saved.fillOfferSeconds);
  el('extToken').placeholder = saved.tokenProvisioned ? `${describeTokenLength(saved.tokenLength)} - type to replace` : 'required to pair';
  // Run 16: the listed entry follows the save, from the worker's answer and not from the field: the
  // field can still hold the spelling the person typed (`wss://...`) while the entry shows what was
  // stored (`https://...`), and that difference is the point of rendering it from `saved`.
  renderSavedRelay(saved);
  refreshValidation();

  // The relay host permission is requested at runtime, from this click, because a host the user names
  // after install cannot be a host permission the manifest pre-granted (§6.2a). Without it the worker's
  // `hasHostPermission` check will refuse a pairing for a page on that host.
  let permissionNote = '';
  try {
    const origin = `${new URL(saved.relayUrl).protocol}//${new URL(saved.relayUrl).host}/*`;
    const granted = await new Promise((resolve) => chrome.permissions.request({ origins: [origin] }, (result) => resolve(result === true)));
    permissionNote = granted ? '; relay host permission granted' : '; relay host permission was denied, pairing will be refused until it is granted';
  } catch {
    permissionNote = '; the relay host permission could not be requested from this page';
  }

  const abortedNote = response.abortedActivePairing === true ? '; the pairing in progress was aborted (it belonged to the previous relay)' : '';
  setStatus('saveStatus', `Saved: ${saved.relayUrl}, ${describeTokenLength(saved.tokenLength)}${abortedNote}${permissionNote}`, 'ok');
});

// ── Live validation display ───────────────────────────────────────────

// The check answers what was typed. On a first run nothing has been typed, and the page used to answer anyway:
// `relay_url_required: no relay URL typed` in red, with a red border around a field nobody had touched yet, over
// the top of a settings page whose real state is "nothing saved". `loadSetting` has already written that state in
// words a person can act on, so an untouched field leaves that sentence standing and the border neutral. A field
// with something in it is always checked, and always says what is wrong with it.
const relayFieldTouched = () => el('relayUrl').value.trim().length > 0;

const refreshValidation = () => {
  const field = el('relayUrl');
  if (!relayFieldTouched()) {
    field.classList.remove('invalid');
    el('cleartextWarning').hidden = true;
    return;
  }
  const check = checkTypedRelay();
  field.classList.toggle('invalid', check.ok !== true);
  // Run 16: the cleartext warning follows the URL in the field, not the saved relay. A URL that is
  // valid and not TLS means the credential would travel in the clear, and the page says so before it
  // is saved. A URL that was refused (plaintext on a real host, a path, ...) already carries its own
  // reason in the line above, so there is no cleartext warning to add on top of it.
  el('cleartextWarning').hidden = !(check.ok === true && check.normalized.secure === false);
  setStatus(
    'relayState',
    check.ok === true ? `Valid relay setting: ${check.normalized.relayUrl}` : reasonText(check.error),
    check.ok === true ? 'ok' : 'err',
  );
};

el('relayUrl').addEventListener('input', refreshValidation);
el('devLoopback').addEventListener('change', refreshValidation);

loadSetting().then((config) => {
  if (config !== null) refreshValidation();
});
