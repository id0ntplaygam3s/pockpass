/**
 * The MV3 background service worker (PROTOCOL.md 8.1, 8.2, 8.3, 8.5, 8.6).
 *
 * It owns the one WebSocket per session, the one ephemeral keypair per session, and the one opened
 * credential per session. Nothing here survives a worker restart on purpose: the state is module
 * scope, memory-only, and a restart therefore means a dead pairing, which the UI reports as "show a
 * new QR" rather than trying to resume (§8.6).
 *
 * The flow a user sees:
 *   1. open the popup on a login page,
 *   2. grant the site's host permission if it is not already granted (§6.4 optional permission),
 *   3. the worker creates the relay session, generates the recipient keypair, and renders the QR,
 *   4. the phone scans it, the user approves there, the credential arrives encrypted,
 *   5. the worker opens it, re-checks the tab origin, fills the form, sends the ack, wipes everything.
 *
 * Every secret passes through exactly one variable: `active.token`, `active.keyPair`,
 * `active.pairing.state.credential`. None of them are persisted, and none of them reach `chrome.storage`
 * or a log (§6.2, §11.4).
 */

// Version marker — the harness checks this to verify which code Chrome loaded.
// Bump this string whenever the service-worker.js file changes.
const SERVICE_WORKER_VERSION = 'v7-allframes-target';
self.__pockpassVersion = SERVICE_WORKER_VERSION;

import { assertExtensionId } from '../protocol/ext-id.js';
import { canonicaliseOrigin, OriginError } from '../protocol/origin.js';
import { encodePairingQrText } from '../protocol/qr.js';
import { renderQrMatrix, qrSvgString } from '../protocol/qr-render.js';
import { generateRecipientKeyPair } from '../protocol/hpke.js';
import { newSessionId } from '../protocol/bytes.js';
import { CLOSE_CODE_NORMAL } from '../protocol/wire.js';
import { createRelaySession, fetchRelayAckSeconds } from '../protocol/relay-client.js';
import { relaySettingChanged } from '../protocol/relay-settings.js';
import { fillLoginForm, removeLoginBadges, censusSummary, BADGE_ATTR } from '../content/fill.js';
import { createPairing, PHASE, TARGET_KINDS } from './pairing-state.js';
import { loadConfig, saveConfig, clearRelaySetting, loggerForConfig, safeLogFields, ConfigError } from './config.js';

assertExtensionId(chrome.runtime.id);

/**
 * The worker starts silent and adopts the stored setting at its first config read (`startPairing`,
 * `config:get`, `config:set` and `config:delete` each rebuild it), because the setting that decides
 * this lives in
 * `chrome.storage.local` and reading it is asynchronous. Before 2026-12-05 this was `createLogger(false)`
 * and the stored `verboseLogging` value was never consulted, so no worker line could ever print
 * (extension/test/logging.test.mjs).
 */
let log = loggerForConfig(null);

/**
 * The single active pairing. Module scope, memory-only: exactly one WebSocket and one keypair per
 * extension instance (§8.1), and no resumption across a worker restart (§8.6).
 */
let active = null;
const timers = new Map();
const popupPorts = new Set();

/**
 * The popup page's own URL, resolved from the manifest (`popup/popup.html`). It is what `pair:reveal`
 * answers to and nothing else: that handler returns a credential value, and every other page of this
 * extension - the probe page included, which reaches the same handlers through `self.pockpassWorker` - is
 * refused (§2.2 rule 4 shows the username to the *user*, not to every view the extension has).
 */
const POPUP_PAGE_URL = chrome.runtime.getURL('popup/popup.html');

/**
 * The fill modes this shell knows (`docs/proposals/fill-coverage-and-manual-fill.md` 5, options A and C):
 * which half of the credential one write may touch, chosen by a button in the popup. A value outside this
 * set is never a mode - the worker answers `mode_rejected` rather than guessing which button was pressed,
 * and the page side falls back to the full fill, gate intact (`content/fill.js`).
 */
const FILL_MODES = new Set(['username', 'password']);

const schedule = (kind, delayMs) => {
  unschedule(kind);
  timers.set(kind, setTimeout(() => {
    timers.delete(kind);
    if (active) void active.pairing.onTimer(kind);
  }, delayMs));
};

const unschedule = (kind) => {
  const handle = timers.get(kind);
  if (handle !== undefined) clearTimeout(handle);
  timers.delete(kind);
};

const clearAllTimers = () => {
  for (const handle of timers.values()) clearTimeout(handle);
  timers.clear();
};

/** Push a state change to whichever popup is open (§8.2 long-lived port). */
const broadcast = (event) => {
  const snapshot = active ? active.pairing.snapshot() : null;
  const message = { kind: 'pockpass_event', event: event.kind, phase: snapshot ? snapshot.phase : null, snapshot };
  for (const port of Array.from(popupPorts)) {
    try {
      port.postMessage(message);
    } catch {
      popupPorts.delete(port);
    }
  }
};

/**
 * Host permission gate (PROTOCOL.md 6.4): the extension holds no host permission until the user grants
 * one for the site they are pairing with. `requestPermission` must run in a user gesture, which is why
 * the popup calls it from a button and this worker only checks the answer.
 */
async function hasHostPermission(originCanonical) {
  const pattern = `${new URL(originCanonical).protocol}//${new URL(originCanonical).host}/*`;
  return new Promise((resolve) => chrome.permissions.contains({ origins: [pattern] }, (granted) => resolve(Boolean(granted))));
}

export async function requestHostPermission(originCanonical) {
  const pattern = `${new URL(originCanonical).protocol}//${new URL(originCanonical).host}/*`;
  return new Promise((resolve) => chrome.permissions.request({ origins: [pattern] }, (granted) => resolve(Boolean(granted))));
}

/**
 * Start a pairing for a tab.
 *
 * The origin is canonicalised here and nowhere else, so the string that goes into `POST /session`, the
 * string in the QR, the string hashed into the HPKE `info`, and the string compared at fill time are
 * the same value (§7.4, §4.3, §6.3).
 *
 * The tabUrl is provided by the popup (which queried chrome.tabs.query with activeTab).
 * chrome.scripting.executeScript accepts a tabId directly — no chrome.tabs.get needed.
 */
async function startPairing(tabId, configOverrides = {}, tabUrl = null) {
  if (active) {
    // §8.1: exactly one WebSocket per session. A new pairing replaces the old one. The replaced pairing is
    // recorded as 1001 (going away), which is what the popup shows; on the wire the socket closes 1000 and
    // the relay answers the other peer with its own 1001 (§5.4.5, and `closeSocket` below).
    terminateActive('replaced_by_new_pairing', 1001);
  }
  if (tabUrl === null) return { ok: false, error: 'tab_url_missing' };

  let originCanonical;
  try {
    originCanonical = canonicaliseOrigin(tabUrl, { allowHttp: true });
  } catch (error) {
    const reason = error instanceof OriginError ? error.message.split(':')[0] : 'origin_rejected';
    return { ok: false, error: 'origin_rejected', reason };
  }
  const scheme = new URL(originCanonical).protocol;
  if (scheme !== 'https:' && scheme !== 'http:') return { ok: false, error: 'origin_scheme_unsupported' };

  const config = await loadConfig(chrome.storage, configOverrides);
  // The diagnostic switch is read with the rest of the config, so a pairing started after the setting was
  // saved can be followed in the service worker's console (PROTOCOL.md 11.3 asks for logs that name a
  // failure; none of them could print while the logger was built from a constant).
  log = loggerForConfig(config);
  // Amendment F: no relay, no pairing. The reason is reported as a distinct error so the popup can point
  // at the setting the user has not made instead of reporting a network failure.
  if (!config.configured) return { ok: false, error: 'relay_not_configured' };
  if (scheme === 'http:' && !config.allowInsecureLoopback) {
    return { ok: false, error: 'insecure_relay_requires_explicit_choice' };
  }
  if (!(await hasHostPermission(originCanonical))) return { ok: false, error: 'host_permission_required', originCanonical };

  // Section 6.5 provisions the session token: the same value the relay is configured with and the
  // value the phone re-types. A token invented here (the `newExtToken()` this function used before
  // the 2026-12-01 relay interop probe) is a value no phone and no relay can ever present, so the
  // pairing cannot succeed: the relay answers 401 token_rejected at POST /session and
  // auth_token_rejected on the WebSocket handshake (relay/server.go, 5.3 row A).
  if (!config.extToken) return { ok: false, error: 'token_not_provisioned' };
  const token = config.extToken;
  // Run 16: one unauthenticated GET to the relay's /health before the session, so the offer this pairing
  // arms can be clamped to the relay's own row-F ack window. A failed or malformed read is null: the
  // pairing proceeds and the popup keeps its existing caveat about the relay's copy of the deadline.
  const relayAckSeconds = await fetchRelayAckSeconds({
    fetchImpl: (url, init) => fetch(url, init),
    relayUrl: config.relayUrl,
  });
  let session;
  try {
    session = await createRelaySession({
      fetchImpl: (url, init) => fetch(url, init),
      relayUrl: config.relayUrl,
      origin: originCanonical,
      sessionId: newSessionId(), // 5.2: generated by the client, echoed by the relay
      extToken: token,
      ttlSeconds: config.sessionTtlSeconds,
    });
  } catch (error) {
    log.warn('relay_session_failed', safeLogFields({ reason: error instanceof Error ? 'relay_error' : 'unknown' }));
    return { ok: false, error: 'relay_session_failed' };
  }

  const keyPair = await generateRecipientKeyPair();
  const payloadText = encodePairingQrText({
    sessionIdHex: session.sessionId,
    publicKeyHex: keyPair.publicKeyHex,
    origin: originCanonical,
    expiryUnix: session.expiresAt,
  });
  const qrRender = renderQrMatrix(payloadText);
  const qrSvg = qrSvgString(qrRender, { scale: 5 });

  const pairing = createPairing({
    sessionUuid: session.sessionId,
    relayUrl: config.wsBaseUrl,
    token,
    expiryUnix: session.expiresAt,
    originCanonical,
    originDisplay: originCanonical,
    tabId,
    keyPair,
    // The offer window the user set (5.3.1 row F, 5..120 s). Read through a getter so a `config:set`
    // change to `active.fillOfferSeconds` takes effect on the offer this pairing arms next, exactly like
    // `active.autoFill`. No frame carries it: the relay's own copy of the row-F deadline ends the pairing
    // first, which is why `relayAckMs` below clamps the offer to what the relay will actually honour.
    get fillOfferSeconds() {
      return active.fillOfferSeconds;
    },
    // The relay's row-F ack window as its /health reported it at pairing start (null when unknown): the
    // offer is the minimum of the configured window, the session lifetime and this.
    relayAckMs: relayAckSeconds === null ? null : relayAckSeconds * 1000,
    assertIdentity: () => assertExtensionId(chrome.runtime.id),
    sink: {
      connect: ({ url }) => {
        const socket = new WebSocket(url);
        socket.binaryType = 'arraybuffer';
        active.socket = socket;
        socket.addEventListener('open', () => pairing.onOpen());
        socket.addEventListener('message', (event) => {
          if (typeof event.data === 'string') pairing.onText(event.data);
          else pairing.onBinary(new Uint8Array(event.data));
        });
        socket.addEventListener('close', (event) => pairing.onClose(event.code, event.reason));
        socket.addEventListener('error', () => pairing.onClose(1006, 'socket_error'));
      },
      sendText: (text) => {
        if (active && active.socket && active.socket.readyState === WebSocket.OPEN) active.socket.send(text);
      },
      sendBinary: (bytes) => {
        if (active && active.socket && active.socket.readyState === WebSocket.OPEN) active.socket.send(bytes);
      },
      closeSocket: (code) => {
        if (!active || !active.socket || active.socket.readyState > WebSocket.CLOSING) return;
        // WHATWG WebSocket.close() lets a client send 1000 or 3000-4999 only. 1001 and 1013 are codes the
        // relay chooses for the peer it leaves behind (PROTOCOL.md 5.4.5 rules 4-5), so this worker cannot
        // put them on the wire: Chrome throws on 1001, and passing it straight through meant a cancelled
        // pairing never closed its socket and the relay kept the session until its lifetime expired. The
        // semantic code stays in state.closeInfo for the popup; the socket gets the one code a client may
        // send, and the clamp is logged rather than swallowed.
        const sendable = code === CLOSE_CODE_NORMAL || (code >= 3000 && code <= 4999) ? code : CLOSE_CODE_NORMAL;
        if (sendable !== code) log.warn('close_code_clamped', safeLogFields({ code: sendable, reason: 'client_close_code' }));
        try {
          active.socket.close(sendable);
        } catch {
          /* already closing */
        }
      },
      schedule,
      unschedule,
      emit: (event) => {
        log.info(event.kind, safeLogFields(event));
        broadcast(event);
      },
      fillRequest: async () => {
        // The credential is filled as soon as it has been verified: the approval that gates the release
        // is the phone's biometric approval (PROTOCOL.md 6.1, 10.6), which happened before the phone
        // sent anything. `autoFill` is a user setting, and when it is off the offer waits for a click
        // in the popup and is discarded when the offer window closes. `auto: true` marks this as the
        // worker's own approval, which is what makes the username-half fallback in pairing-state.js
        // available; a press of *Fill the form* goes through approveFill and never asks for a fallback.
        //
        // Round 1.17: the badges are drawn before anything else happens on this path, and awaited, so a mark is
        // on the page before the automatic write runs. Two reasons it goes first: the moment a person needs a
        // badge is the moment an automatic write has just refused, and the drawing has to already be there for
        // that refusal to be resolvable; and a drawing that lands *after* the pairing closed would be a mark
        // with nothing behind it, which `annotateTargets` has to clean up rather than a race this worker let
        // happen. A page that refuses to be marked still gets its fill: the pass reports counts and never throws
        // into the write path.
        await pairing.annotateTargets();
        if (active && active.autoFill) void pairing.approve({ auto: true }).then(() => reportFill(pairing.state.fillSucceeded, pairing.state.fillReason, pairing.state.fillCensus));
      },
      fillCredential: async ({ tabId: fillTabId, originCanonical: pairedOrigin, credential, partial, target }) => {
        const mode = typeof partial === 'string' && FILL_MODES.has(partial) ? partial : null;
        // Round 1.17: the field a person named by pressing a badge, if they named one. Checked here only for
        // shape — a kind this shell knows, a whole-number position, a whole-number count — because the substance
        // of the choice is a fact about the page, and the only thing in this shell that can read the page is the
        // injected function that makes the write. A malformed target is dropped rather than guessed at: with no
        // target the page's own gates apply, which is what every fill did before 1.17.
        const targetShape = target !== null && target !== undefined
          && TARGET_KINDS.includes(target.kind)
          && Number.isInteger(target.ordinal) && target.ordinal >= 0
          && Number.isInteger(target.expectedFieldCount) && target.expectedFieldCount >= 1
          ? { targetKind: target.kind, targetOrdinal: target.ordinal, expectedFieldCount: target.expectedFieldCount }
          : {};
        // §6.3: read the live tab origin at fill time (TOCTOU protection) using
        // chrome.scripting.executeScript — no "tabs" permission needed because we
        // already have host permissions for this origin and scripting is granted.
        let liveOrigin;
        try {
          const originResult = await chrome.scripting.executeScript({
            target: { tabId: fillTabId },
            func: () => document.location.origin,
          });
          liveOrigin = originResult?.[0]?.result ?? null;
        } catch {
          return { filled: false, fieldCount: 0, reason: 'origin_unreadable' };
        }
        if (!liveOrigin || liveOrigin !== pairedOrigin) {
          return { filled: false, fieldCount: 0, reason: 'origin_changed' };
        }
        // §6.3: the origin is checked again at the moment of the write, not only when it was paired.
        // `mode` is the popup's choice, never the page's: a staged login is filled one half at a time, and
        // anything other than the two modes this shell knows asks for both halves (content/fill.js).
        const fields = mode === 'username' ? ['username'] : mode === 'password' ? ['password'] : undefined;
        const writeArgs = [{ username: credential.username, password: credential.password, originCanonical: pairedOrigin, fields, ...targetShape }];
        // Round 22 (autofill reliability): an untargeted write fans out to every frame of the tab, because a
        // login form can live in a frame the top document never sees - same-origin, or, since owner decision
        // D-SAME-SITE-FRAMES (2026-12-11), a first-party auth subdomain frame of the paired site (gog.com's
        // sign-in modal). Two things do not fan out,
        // and both are facts about identity rather than coverage:
        //   - A targeted write. A chosen field is a fact about the frame its badge was drawn in, and the badge
        //     wire format ({kind, ordinal}) carries no frame identity. Fanning out with a target could reach a
        //     same-origin child frame with identical candidate counts and fill a different field at the same
        //     ordinal than the one the person chose, so the targeted write goes to the main frame only — the
        //     frame the drawing was made in.
        //   - The wholesale-throw retry below. A fan-out that fails as a whole (a frame detached mid-injection,
        //     a tab that moved) is retried against the main frame alone; a second throw propagates to
        //     `attemptWrite`, which records `fill_threw`. `fillLoginForm` never throws on its own — its whole
        //     body is guarded — so a per-frame problem comes back as that frame's own outcome object, not as a
        //     rejection of the whole call.
        let injection;
        if (targetShape.targetKind !== undefined) {
          injection = await chrome.scripting.executeScript({
            target: { tabId: fillTabId },
            func: fillLoginForm,
            args: writeArgs,
          });
        } else {
          try {
            // Run 26 (2026-12-12): the frame fan-out flag belongs on the injection TARGET
            // (`chrome.scripting.InjectionTarget`), not on the injection object. The scripting schema
            // validates the top-level object and rejects an unknown property there, so a call carrying
            // the flag one level up threw "Unexpected property" on every page, every time - and the
            // silent retry below swallowed it, which is how the gog.com sign-in modal (a cross-origin
            // auth frame inside the paired page) went unfilled through every build that shipped this
            // fan-out. Reproduced against the live site before the fix; the shape is now pinned by
            // fill-outcome suite (k) and exercised against a real browser by test/fanout-browser.test.mjs.
            injection = await chrome.scripting.executeScript({
              target: { tabId: fillTabId, allFrames: true },
              func: fillLoginForm,
              args: writeArgs,
            });
          } catch (error) {
            // The retry is no longer silent: a fan-out that fails as a whole leaves a trace in the
            // verbose-gated log before the write degrades to the main frame alone. The label is fixed
            // and carries no page data (`safeLogFields`): the error text itself stays out of the log,
            // because Chrome's messages can name the tab's URL and this sink only ever sees page state.
            log.warn('fill_fanout_threw', safeLogFields({ reason: 'main_frame_retry' }));
            injection = await chrome.scripting.executeScript({
              target: { tabId: fillTabId },
              func: fillLoginForm,
              args: writeArgs,
            });
          }
        }
        // Aggregation across frames. Chrome documents that in an allFrames result the main frame is first and
        // child frames come back in no particular order, so `outcomes[0]` is the main frame's outcome and the
        // only reason that can name a close: a child frame that is not the paired origin gets
        // `frame_origin_mismatch` from content/fill.js's frame gate and stays advisory — it never overwrites
        // the main frame's reason, because the main frame is the frame the origin check at the top of this
        // sink already measured.
        const outcomes = (Array.isArray(injection) ? injection : [])
          .map((entry) => (entry && typeof entry.result === 'object' && entry.result !== null ? entry.result : null));
        const top = outcomes[0] ?? null;
        const landed = outcomes.filter((outcome) => outcome !== null && outcome.filled === true);
        const fieldCountOf = (outcome) => (outcome !== null && typeof outcome.fieldCount === 'number' ? outcome.fieldCount : 0);
        const fieldCount = outcomes.reduce((sum, outcome) => sum + fieldCountOf(outcome), 0);
        if (landed.length > 0) {
          // At least one frame filled a field: the credential landed somewhere a person can see. The census
          // describes the first frame that filled, falling back to the main frame's, because it is the record
          // of what the page actually held at write time. It is values-free by construction (content/fill.js,
          // and extension/test/fill-census.test.mjs proves it), which is what makes it safe to hand to a UI
          // and to the log.
          return {
            filled: true,
            fieldCount,
            passwordLanded: landed.some((outcome) => outcome.passwordLanded === true),
            reason: null,
            census: landed[0].census ?? top?.census ?? null,
          };
        }
        // Nothing landed anywhere. The reason is the main frame's own — a child frame's refusal is advisory —
        // and a missing main-frame result is an unnamed refusal, which closes honestly rather than inventing a
        // label. `passwordLanded` is false on every refusal: a write that did not land reports no half landed.
        return {
          filled: false,
          fieldCount,
          passwordLanded: false,
          reason: top !== null && typeof top.reason === 'string' ? top.reason : null,
          census: top?.census ?? null,
        };
      },
      /**
       * The round 1.17 badge pass: mark, on the paired tab, the fields this pairing would be willing to write.
       *
       * It is one injection, and it carries no credential. The values are two empty strings — a badge pass has no
       * reason to hold a password, and `content/fill.js` answers it with counts — so nothing written to a page,
       * read from a page, or left on a page is a value this shell was given. `hasUsername` / `hasPassword` are the
       * only facts about the credential that reach the page, and they are booleans: a pairing holding no password
       * half draws no `P` badge, because a badge is a promise about a write it could actually perform.
       *
       * §6.3 is answered from inside the injection: `fillLoginForm` re-reads `document.location.origin` against
       * the paired origin before it draws anything, so a tab that navigated gets no badges and this returns
       * `origin_changed`. That is why this path does not make the separate origin-read `fillCredential` makes:
       * the read and the drawing happen in the same pass over the same document, and a second round trip would
       * measure a page that had time to change between the two.
       *
       * It stays main-frame-only (round 22), where the write path fans out: the badge wire format is
       * {kind, ordinal} with no frame identity, and `selectTarget` validates a press against one count set per
       * pairing, so badges drawn in two frames could not be resolved against a single choice. Badges exist
       * only where targeting can resolve them — and the targeted write that follows a press is injected into
       * the main frame only too (see `fillCredential`).
       */
      annotateTargets: async ({ tabId: fillTabId, originCanonical: pairedOrigin, hasUsername, hasPassword }) => {
        const injection = await chrome.scripting.executeScript({
          target: { tabId: fillTabId },
          func: fillLoginForm,
          args: [{
            username: '',
            password: '',
            originCanonical: pairedOrigin,
            annotate: true,
            hasUsername: hasUsername === true,
            hasPassword: hasPassword === true,
          }],
        });
        const outcome = injection && injection[0] && injection[0].result ? injection[0].result : null;
        if (outcome === null) return { placed: 0, password: 0, username: 0, reason: 'annotate_unreadable' };
        const badges = outcome.badges && typeof outcome.badges === 'object' ? outcome.badges : {};
        const count = (value) => (Number.isInteger(value) && value >= 0 ? value : 0);
        return {
          placed: count(badges.placed),
          password: count(badges.password),
          username: count(badges.username),
          reason: typeof outcome.reason === 'string' ? outcome.reason : null,
        };
      },
      /**
       * Take the badges off the paired tab (round 1.17). Called from `pairing-state.js`'s `close()`, which is the
       * one place every ending of a pairing passes through: an expired window, a relay that ended the session, a
       * phone that disconnected, a *Do not fill* press.
       *
       * No origin read here, deliberately, and unlike a write: a badge only exists where this pairing drew it, a
       * tab that navigated has already lost it, and the removal pass deletes nodes by the presence of this
       * extension's own attribute without reading its value (content/fill.js `removeLoginBadges`). The cost of a
       * check would be a second injection on a path whose whole job is cleaning up.
       *
       * Like the drawing, this stays main-frame-only (round 22): it takes off the badges `annotateTargets`
       * drew in the main frame, and a pass into other frames would be cleanup for marks that were never made
       * there.
       */
      clearTargets: async ({ tabId: fillTabId }) => {
        const injection = await chrome.scripting.executeScript({
          target: { tabId: fillTabId },
          func: removeLoginBadges,
          args: [BADGE_ATTR],
        });
        const report = injection && injection[0] && injection[0].result ? injection[0].result : null;
        const removed = report && Number.isInteger(report.removed) && report.removed >= 0 ? report.removed : 0;
        if (removed > 0) log.info('targets_cleared', safeLogFields({ action: 'targets_cleared', fieldCount: removed }));
        return { removed };
      },
    },
  });

  active = { pairing, token, keyPair, socket: null, tabId, originCanonical, payloadText, qrSvg, qrRender, expiresAt: session.expiresAt, autoFill: config.autoFill !== false, fillOfferSeconds: config.fillOfferSeconds, revealDenials: 0, config };
  pairing.start();
  log.info('pairing_started', safeLogFields({ code: 'ok' }));
  return {
    ok: true,
    sessionId: session.sessionId,
    originCanonical,
    expiresAt: session.expiresAt,
    qrPayloadChars: payloadText.length,
    qrPayloadText: payloadText,
    qrVersion: qrRender.version,
    qrSvg,
    autoFill: active.autoFill,
  };
}

const reportFill = (delivered, reason, census) => {
  // The reason is logged with the outcome: "not_filled" alone has never told anyone which of five
  // different page problems happened. `partial_fill_*` labels are not page problems: they say the write did
  // what it was told, and name which half that was — `username_only` left the secret in the phone,
  // `password_only` delivered it and left the account alone on the page.
  const status = delivered ? 'filled' : (typeof reason === 'string' && reason.startsWith('partial_fill_') ? 'partial' : 'not_filled');
  log.info('fill_outcome', safeLogFields({ status, reason: reason ?? null }));
  // The census is the same kind of object as the reason: shape facts about the page, never a value from
  // it. `censusSummary` renders it to one string built from counts and rule names, which is what the
  // whitelisted logger can carry.
  const summary = censusSummary(census);
  if (summary !== null) log.info('fill_census', safeLogFields({ status: 'census', reason: summary }));
};

function terminateActive(reason, code) {
  if (!active) return;
  clearAllTimers();
  const pairing = active.pairing;
  pairing.close(reason, code);
  active = null;
}

async function approveFill(mode = null) {
  if (!active) return { ok: false, error: 'no_active_pairing' };
  if (active.pairing.state.phase !== PHASE.OFFERING_FILL) return { ok: false, error: 'no_credential_offered' };
  // `mode` is 'username', 'password' or null, and it comes from a button in the popup. A staged login is
  // filled half at a time, and the second half takes a second pairing: the credential is spent by the write
  // it performed, so nothing here keeps it alive to fill a page later (option B, 5).
  // A mode this shell does not know is refused instead of defaulting to a full fill: someone pressed a
  // button that asked for one half, and writing both is not a conservative fallback, it is the surprise.
  if (mode !== null && (typeof mode !== 'string' || !FILL_MODES.has(mode))) return { ok: false, error: 'mode_rejected' };
  const delivered = await active.pairing.approve({ partial: mode });
  reportFill(active.pairing.state.fillSucceeded, active.pairing.state.fillReason, active.pairing.state.fillCensus);
  // `reason` is one of fill.js's own labels (no_password_field, ambiguous_password_fields,
  // origin_changed, origin_unreadable, no_username_field), or the partial-fill label: a label about the
  // page or the mode, never a value from either.
  return {
    ok: true,
    filled: active.pairing.state.fillSucceeded,
    reason: active.pairing.state.fillReason ?? null,
    detail: active.pairing.state.closeInfo?.detail ?? null,
  };
}

async function denyFill() {
  if (!active) return { ok: false, error: 'no_active_pairing' };
  if (active.pairing.state.phase !== PHASE.OFFERING_FILL) return { ok: false, error: 'no_credential_offered' };
  await active.pairing.deny();
  return { ok: true };
}

const status = () => (active ? { ok: true, snapshot: active.pairing.snapshot(), qrSvg: active.qrSvg, qrText: active.payloadText, originCanonical: active.originCanonical } : { ok: true, snapshot: null });

/** Diagnostic: return the loaded service worker version so the harness can verify which code is running. */
const getWorkerVersion = () => SERVICE_WORKER_VERSION;

/** The messages a page in this extension may send. Anything else is ignored, not interpreted. */
const REQUEST_HANDLERS = {
  'pair:start': (message) => startPairing(message.tabId, message.config ?? {}, message.tabUrl ?? null),
  'pair:abort': () => {
    if (active) {
      terminateActive('aborted_by_options_save', 1001);
    }
    return { ok: true };
  },
  'pair:approve': (message) => approveFill(message.mode ?? null),
  'pair:deny': () => denyFill(),
  'pair:cancel': () => {
    terminateActive('cancelled_by_user', 1001);
    return { ok: true };
  },
  // The popup's *Reveal* (§2.2 rule 4 shows the user the filled username). The answer is a credential
  // value, so it is addressed: the popup page only, once per pairing, and nothing about it is logged.
  'pair:reveal': (message, sender) => {
    if (active === null) return { ok: false, error: 'no_pairing' };
    if (sender === undefined || sender.url !== POPUP_PAGE_URL || active.revealDenials >= 1) {
      active.revealDenials += 1;
      return { ok: false, error: 'reveal_refused' };
    }
    try {
      const username = active.pairing.revealUsername();
      return { ok: true, username: typeof username === 'string' && username.length > 0 ? username : null };
    } catch {
      active.revealDenials += 1;
      return { ok: false, error: 'reveal_refused' };
    }
  },
  /**
   * The popup's *Copy password* (§5.5 option, owner's request 2026-12-05): hand the password half of the open
   * offer to the popup page so it can write it to the clipboard inside the click that asked for it.
   *
   * This is the one path in the shell that gives a credential value to something outside it, and what is outside
   * it is the browser's and the operating system's clipboard: any other application can read that buffer, some
   * clipboards are synced between devices, and Pockpass cannot take the value back. That is the whole risk of
   * the feature and it is stated on the options page before the setting can be switched on.
   *
   * What gates it:
   *   - the setting, re-read at the moment of the request, so switching it off takes effect immediately and a
   *     pairing started while it was on does not keep the privilege;
   *   - the popup page only, the same addressing *Reveal* uses (§6.2b: a web page cannot ask for it);
   *   - an open offer on the paired tab, with the password half actually in hand — after `close()` there is no
   *     credential to copy, and nothing here holds one to copy later (option B, 5);
   *   - no logging of the value, its length or its origin: the log line carries a fixed action label, and
   *     `safeLogFields` has no key a password could travel through.
   *
   * The write itself is the popup's, in a user-gesture handler: MV3's `navigator.clipboard.writeText` needs no
   * permission there, so this adds none to the manifest (a service-worker-side copy would need `clipboardWrite`
   * plus an offscreen document, which is more permission for the same outcome).
   */
  'pair:copyPassword': async (message, sender) => {
    if (active === null) return { ok: false, error: 'no_pairing' };
    if (sender === undefined || sender.url !== POPUP_PAGE_URL) return { ok: false, error: 'copy_refused' };
    const config = await loadConfig(chrome.storage);
    if (config.copyPasswordToClipboard !== true) return { ok: false, error: 'copy_disabled' };
    const pairing = active.pairing;
    if (pairing.state.phase !== PHASE.OFFERING_FILL || pairing.state.credential === null) {
      return { ok: false, error: 'no_credential_offered' };
    }
    const password = pairing.state.credential.password;
    if (typeof password !== 'string' || password.length === 0) return { ok: false, error: 'no_password_in_offer' };
    log.info('copy_password', safeLogFields({ action: 'copy_password' }));
    return { ok: true, password };
  },
  'pair:status': () => status(),
  /**
   * Re-run the badge pass on the paired tab (round 1.17), from the popup's own button.
   *
   * The reason a person would want it: on a staged login the fields that matter do not exist until the page's own
   * *Next* builds them, so the drawing an offer made when the credential arrived can be a drawing over a form the
   * page has since replaced. The popup's *Mark the fields again* asks for a fresh read of the same open offer; it
   * writes nothing, acks nothing, and cannot start a fill. A redraw also invalidates a field chosen against the
   * counts it replaces (`pairing-state.js` `annotateTargets`).
   */
  'pair:annotate': (message, sender) => {
    if (active === null) return { ok: false, error: 'no_pairing' };
    if (sender === undefined || sender.url !== POPUP_PAGE_URL) return { ok: false, error: 'annotate_refused' };
    return active.pairing.annotateTargets();
  },
  /**
   * A badge the person pressed on the paired page (round 1.17): kind and position, and the message that turns a
   * click into a field a later fill may write into.
   *
   * Three things make this the narrow end of a wide door, and all three are about the same question — who chose
   * the destination of a credential:
   *   - the manifest registers no `content_scripts`, so no script a page ships can reach `chrome.runtime.sendMessage`.
   *     The only code of this extension that runs on a paired page is a function this worker injected, in the
   *     isolated world, and it is the only thing that can send this message at all.
   *   - `sender.tab.id` has to be the paired tab and `sender.url`'s origin the paired origin (§6.3): a badge on a
   *     tab this pairing is not on names nothing this pairing may write.
   *   - the page-side listener already dropped every click with `isTrusted !== true`, so a script that found the
   *     badge node and dispatched a click on it never reaches this handler.
   *
   * What arrives is validated against this pairing's own counts in `selectTarget`, and nothing here accepts a
   * selector, a field name, a value, or a count from the page.
   */
  'pockpass:badge-select': (message, sender) => {
    if (active === null) return { ok: false, error: 'no_pairing' };
    const senderTab = sender !== undefined && sender.tab !== undefined && Number.isInteger(sender.tab.id) ? sender.tab.id : null;
    if (senderTab === null || senderTab !== active.tabId) return { ok: false, error: 'badge_unpaired' };
    let senderOrigin = null;
    try {
      senderOrigin = new URL(sender.url).origin;
    } catch {
      senderOrigin = null;
    }
    if (senderOrigin !== active.originCanonical) return { ok: false, error: 'badge_unpaired' };
    const result = active.pairing.selectTarget({ kind: message.kind, ordinal: message.ordinal });
    if (result.ok !== true) log.warn('badge_refused', safeLogFields({ action: 'badge_refused', reason: result.error }));
    return result;
  },
  'permission:request': (message) => requestHostPermission(message.originCanonical).then((granted) => ({ ok: true, granted })),
  'config:get': () => loadConfig(chrome.storage).then((config) => {
    log = loggerForConfig(config);
    return { ok: true, config: publicConfig(config) };
  }),
  'config:set': async (message) => {
    // The previous value has to be read before the save, because "did the relay change?" is a question
    // about the pairing that is running now, and after the save the old value no longer exists.
    const previous = await loadConfig(chrome.storage);
    const config = await saveConfig(chrome.storage, message.config ?? {});
    log = loggerForConfig(config);
    let abortedActivePairing = false;
    if (active && relaySettingChanged(previous.relayUrl, config.relayUrl)) {
      // Amendment F: saving a different relay aborts the pairing that was built on the old one. Its
      // session id, its socket and the QR the phone is scanning all belong to the endpoint the user has
      // just replaced, so letting it continue would leave a live session on a relay the user has left.
      terminateActive('relay_setting_changed', 1001);
      abortedActivePairing = true;
    }
    // The autofill checkbox is meant to be changed *during* a pairing - on a page that shows a password
    // field only after a click, "fill it when I say so" is the setting that has to change between now and
    // the credential arriving. The running pairing therefore takes the saved value, so it does not have to
    // be cancelled and started again. Two things this deliberately does not do: it cannot fill anything on
    // its own (an offer that is already waiting still waits for the button), and it is skipped when the
    // save aborted the pairing, because that pairing no longer exists.
    if (active && !abortedActivePairing) {
      active.autoFill = config.autoFill !== false;
      // Same reasoning as the autofill checkbox: the offer window is a setting a person may want to lengthen
      // while the QR is still open. It reaches the offer armed next, not one already counting down.
      active.fillOfferSeconds = config.fillOfferSeconds;
    }
    return { ok: true, config: publicConfig(config), abortedActivePairing };
  },
  'config:delete': async () => {
    // Deleting the saved relay is a relay change by definition: a pairing in flight was built on the
    // relay that is being deleted - its session id, its socket and the QR the phone is scanning all
    // belong to it - so it is aborted the way saving a different relay aborts it (Amendment F), before
    // anything is written. The delete itself is `clearRelaySetting` in config.js: the relay entry (the
    // URL and its token) goes, the install- and session-level settings stay.
    if (active) terminateActive('relay_deleted', 1001);
    const config = await clearRelaySetting(chrome.storage);
    log = loggerForConfig(config);
    return { ok: true, config: publicConfig(config) };
  },
};

/** What the popup is allowed to read back: no token, no key, no origin beyond the display string. */
const publicConfig = (config) => ({
  relayUrl: config.relayUrl,
  configured: config.configured === true,
  secure: config.secure,
  sessionTtlSeconds: config.sessionTtlSeconds,
  allowInsecureLoopback: config.allowInsecureLoopback,
  autoFill: config.autoFill !== false,
  // The diagnostic switch is a setting the options page owns and reads back; it is a boolean, and it is the
  // only way a reader can tell whether the console copy of a refusal is available (logging.test.mjs).
  verboseLogging: config.verboseLogging === true,
  // The offer window the next pairing will use, and whether this install has opted in to putting the password
  // on the clipboard. Both are read back so the UI can say what it is about to do instead of guessing.
  fillOfferSeconds: config.fillOfferSeconds,
  copyPasswordToClipboard: config.copyPasswordToClipboard === true,
  // The token itself never leaves the worker (6.5, 11.4). The popup only learns whether one is set and
  // how long it is, which is what it needs to explain a `token_not_provisioned` pairing failure. The
  // value, any prefix of it and any encoding of it stay here: §11.4 forbids a path from a credential to
  // a display, and a "masked" tail is still part of the credential.
  tokenProvisioned: typeof config.extToken === 'string' && config.extToken.length > 0,
  tokenLength: typeof config.extToken === 'string' ? config.extToken.length : 0,
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') return false;
  const handler = REQUEST_HANDLERS[message.type];
  if (!handler) return false;
  // The caller must be a page of this extension, not a web page or another extension (§6.2b).
  if (sender.id !== undefined && sender.id !== chrome.runtime.id) return false;
  Promise.resolve()
    .then(() => handler(message, sender))
    .then((result) => sendResponse(result ?? { ok: false, error: 'no_result' }))
    .catch((error) => {
      // A rejected config says which rule it broke, but the message can echo the relay URL, so the
      // worker answers with a fixed reason instead: §11.4 keeps anything the user typed out of the
      // response path the popup renders.
      const reason = error instanceof ConfigError ? 'config_rejected' : 'handler_failed';
      sendResponse({ ok: false, error: reason });
    });
  return true; // asynchronous response
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'pockpass-status') return;
  popupPorts.add(port);
  port.onDisconnect.addListener(() => popupPorts.delete(port));
  const current = status();
  try {
    port.postMessage({ kind: 'pockpass_snapshot', snapshot: current.snapshot });
  } catch {
    popupPorts.delete(port);
  }
});

chrome.runtime.onInstalled.addListener(() => {
  log.info('installed', safeLogFields({ status: 'ok' }));
});

chrome.runtime.onStartup.addListener(() => {
  // Nothing to resume: a previous pairing died with the previous worker (§8.6).
  log.info('startup', safeLogFields({ status: 'ok' }));
});

/**
 * Exposed for the probe page (extension/probe/probe.html), which runs the same request handlers without
 * a popup click. It is not a public API: only pages of this extension can reach it.
 */
self.pockpassWorker = { startPairing, approveFill, denyFill, status, getWorkerVersion, REQUEST_HANDLERS };
