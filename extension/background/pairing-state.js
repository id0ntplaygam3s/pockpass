/**
 * The pairing state machine of PROTOCOL.md 5.2, 5.3, 5.3.1 and 8.1, written with no Chrome API in it.
 *
 * Everything the extension does after the QR is displayed lives here: the auth frame, the §5.3.1
 * phase deadlines, the frame caps, the HPKE open, the fill request, the ack, the close and the wipe.
 * Separating it from the WebSocket is what makes the whole flow drivable from a test with a fake
 * clock and a scripted transport, which is how the ordering hazard measured in
 * docs/receipts/task9-96-relay-review-probes.log (the relay forwards a phone credential to an
 * extension connection that has not yet been told its own auth succeeded) became a test case rather
 * than a production surprise.
 *
 * The class never touches a socket, a tab or a timer by itself: it calls the `sink` it was given, and
 * the sink is the only place a real WebSocket, `chrome.scripting` or `setTimeout` appears.
 *
 * Invariants owned by this file:
 *   - the ephemeral keypair lives only in `state.keyPair` and is dropped by `close()` (§8.5); nothing
 *     here ever serialises it, so there is no byte string to log or persist,
 *   - the opened credential lives only in `state.credential`, is never handed to the sink as text, and
 *     is blanked on `close()` (§10.3),
 *   - `auth_result` and `peer_joined` are not assumed to arrive in any order (§5.4.1 does not order
 *     them and the relay does not),
 *   - one credential, one fill, one ack per pairing (§5.4.4, §10.1). "One fill" counts the writes that landed
 *     a field: a page that refused wrote nothing and does not spend the credential, so a refusal a person can
 *     resolve leaves the same offer open (`OFFER_SURVIVING_REFUSALS`), and no pairing ever acks twice,
 *   - the origin that was paired is re-checked at fill time by the sink, because a tab can navigate
 *     between the credential arriving and the fill happening (§6.3).
 */

import {
  AUTH_STATUS_OK,
  CLOSE_CODE_NORMAL,
  PEER_KEEPALIVE_MIN_GAP_MS,
  PEER_ROLE_PHONE,
  RELAY_KEEPALIVE_WRITE_INTERVAL_MS,
  buildAuthFrame,
  buildKeepaliveFrame,
  describeCloseCode,
  parseInboundTextFrame,
} from '../protocol/wire.js';
import { CREDENTIAL_FRAME_BYTES, parseCredentialFrame } from '../protocol/frames.js';
import { parseCredential } from '../protocol/credential.js';
import { buildInfo, expiryHexFromUnix } from '../protocol/info.js';
import { createRecipientContext, exportAckKey, openCredential } from '../protocol/hpke.js';
import { ACK_STATUS_FAILURE, ACK_STATUS_SUCCESS, sealAck } from '../protocol/ack.js';
import { FILL_OFFER_SECONDS_MAX, FILL_OFFER_SECONDS_MIN } from './config.js';

/** Deadlines the extension mirrors locally. Rows C and E have no deadline, by design (§5.3.1). */
export const EXT_ROW_A_AUTH_MS = 3_000; // row A: upgrade to authenticated
export const EXT_ROW_F_ACK_MS = 10_000; // row F: credential forwarded to ack
/**
 * How long an unclaimed credential stays fillable, when no window was configured. This is row F's spec default
 * and the floor of the range, not the shipped default: `background/config.js` owns the setting
 * (`FILL_OFFER_SECONDS_DEFAULT`, 45 s) and the 5..120 s range, and passes the value in as `fillOfferSeconds`.
 *
 * The two numbers are deliberately separate. `EXT_ROW_F_ACK_MS` is the deadline this file mirrors from the
 * protocol; the offer window is how long a person is given to read the popup and press a button, and it is a
 * user setting on the same 5..120 s row F range. Neither one is a wire value: no frame carries either, and a
 * relay left at its own 10 s row F default still ends the session at 10 s (5.3.1 rule 5 — the pairing acts on
 * the frames it receives, not on how long it hoped to wait).
 */
export const FILL_OFFER_WINDOW_MS = EXT_ROW_F_ACK_MS;

/**
 * Refusals that leave a person something to do, so the offer stays open instead of spending the pairing.
 *
 * `ambiguous_password_fields` means the credential's secret half has more than one possible destination on the
 * page. Nothing may guess between them, so the automatic write refuses — and until round 1.16 that refusal also
 * closed the pairing (1013), which left nobody holding a button they could press once they had chosen. Keeping
 * the offer open is the honest version of the same refusal: the credential is still held by the same open
 * pairing, still bounded by the same window, and still blanked by `close()`.
 *
 * The refusals left out are the ones with no target to choose: `no_form`, `multiple_forms`, `no_password_field`
 * and `no_username_field` (a half the page does not have — the auto path already works around those two, and
 * the popup's two half buttons are the human version), the origin refusals (which page?) and `fill_threw`
 * (the write step did not run). Those close with the page's own reason, as before.
 *
 * `target_changed` (round 1.17) joins the list for the same reason as `ambiguous_password_fields`, and it is
 * the *only* targeted refusal that does: the person chose a field, the page moved under the choice, nothing was
 * written, and the thing to do next is to look at the page again and choose again. Every other targeted refusal
 * closes the pairing:
 *   `target_shape` is a request that contradicts itself (a position with no kind, or a kind the half being
 *       written forbids). No window is going to make a confused request coherent.
 *   `target_unavailable` / `target_range` / `target_stale` are refusals this file makes before a write is
 *       attempted, and they never reach `approve`, so they are not in this list: `selectTarget` answers them to
 *       the caller and leaves the offer exactly as it was.
 *
 * The autofill-reliability round adds the two page-side refusals whose own wording names something a person can
 * do about them: `ambiguous_username_fields` — the identifier half has more than one accepted candidate that the
 * form-context tiebreak could not separate, and a badge on the redrawn drawing names one — and `write_failed` —
 * a field was there and the write did not stick, so pressing the half that does land is the next step. Both are
 * measured in `extension/test/fill-outcome.test.mjs` (`suiteOfferSurvivesRefusal`) against the same four things
 * the original case is: the credential is still held, no ack has gone out, the window has been re-armed, and a
 * later write can still land and spend the pairing exactly once. Neither joins `AUTO_FALLBACK_HALVES` below: a
 * fallback writes half a credential past a refusal, which is exactly the guess these two refusals exist to
 * prevent. A child frame's `frame_origin_mismatch` never reaches this list at all — the worker's aggregation in
 * `service-worker.js` keeps it advisory, so only the main frame's own reason can name a close.
 */
export const OFFER_SURVIVING_REFUSALS = Object.freeze(['ambiguous_password_fields', 'target_changed', 'ambiguous_username_fields', 'write_failed']);

/**
 * The two things a badge can name, and the only two a credential half can be written into (round 1.17).
 * `content/fill.js` accepts the same two words, and nothing else is a legal `targetKind`: an `otp` badge would
 * be a promise to write a third half this credential does not have.
 */
export const TARGET_KINDS = Object.freeze(['password', 'username']);

/**
 * Which half a full auto-approved fill may fall back to when the page refused the whole of it (round 1.14,
 * completed by round 1.15). The keys are the only refusals the worker may work around, and the values are the
 * write it is allowed to try instead. The map exists so the choice is auditable rather than an inline
 * condition: every other label `fill.js` produces is, by decision, left to close the pairing with the page's
 * own reason. The decision and its guardrails are §5 and §7 item 6 of
 * docs/proposals/fill-coverage-and-manual-fill.md.
 *
 * Both members name an absent half, and nothing else:
 *   `no_password_field` — the identifier half is on the page, the secret half is not built yet. A staged
 *       login (yahoo, google, microsoft, x) shows the username field first and builds the password field after
 *       its own Next, so this is the shape of stage 1.
 *   `no_username_field` — the secret half is on the page and the identifier half is not: stage 2 of the same
 *       login, where the page carries the account in hidden fields or in its URL and shows only a password
 *       box. Measured on `https://login.yahoo.com` on 2026-12-05: 11 fields, 1 live password field, 0 username
 *       candidates. Before 1.15 that shape was unfillable by any path — no button reached `fields: ['password']`
 *       and the fallback reached only the username half — so a staged login could never finish.
 *
 * Neither member is a judgement about a site. They are counts the census already reports, so a site that
 * changes shape moves between the members or out of both, and no hostname appears anywhere in this file.
 * `ambiguous_password_fields` stays out of the map on purpose: it means the *secret* half has more than one
 * possible destination, and `fill.js` refuses that before any fallback is considered (see
 * `ambiguous_password_fields` in `content/fill.js` — >1 live password field never reaches a write). The
 * origin refusals and `fill_threw` stay out for the same reason as before: writing half a credential into a
 * page whose identity is unknown is the surprise, not the conservative choice.
 */
export const AUTO_FALLBACK_HALVES = Object.freeze({
  no_password_field: 'username',
  no_username_field: 'password',
});
export const AUTO_FALLBACK_REASONS = Object.freeze(Object.keys(AUTO_FALLBACK_HALVES));

export const PHASE = Object.freeze({
  INIT: 'init',
  CONNECTING: 'connecting',
  AUTHENTICATING: 'authenticating',
  AWAITING_PEER: 'awaiting_peer',
  VERIFYING: 'verifying',
  OFFERING_FILL: 'offering_fill',
  FILLING: 'filling',
  ACKING: 'acking',
  CLOSED: 'closed',
});

export class PairingError extends Error {}

const fail = (reason) => {
  throw new PairingError(reason);
};

/**
 * @param {object} config
 *   sessionUuid (32 hex), relayUrl (wss URL without query), token, expiryUnix, originCanonical,
 *   originDisplay, tabId, keyPair (protocol/hpke.js), nowMs, assertIdentity, sink,
 *   fillOfferSeconds (optional integer 5..120, the offer window of 5.3.1 row F; absent means row F's spec
 *   default, and `background/config.js` is what validates and defaults the setting a pairing actually runs with),
 *   relayAckMs (optional number, the relay's own row-F ack window as its `/health` reported it at pairing
 *   start; when present the offer is clamped to it, so the countdown the popup draws is the deadline that
 *   will actually end the pairing and not only the configured window)
 * @param {object} config.sink
 *   connect({url}), sendText(text), sendBinary(bytes), closeSocket(code, reason),
 *   schedule(kind, delayMs), unschedule(kind), emit(event), fillCredential({tabId, originCanonical,
 *   credential, target}) -> {filled, fieldCount},
 *   annotateTargets({tabId, originCanonical, hasUsername, hasPassword}) -> {placed, password, username, reason},
 *   clearTargets({tabId}) -> {removed}
 *   The last two are the round 1.17 on-page drawing: a read of the paired page that marks the fields this
 *   pairing could write, and the removal of that marking. Neither writes a field and neither reports a value.
 */
export function createPairing(config) {
  const required = ['sessionUuid', 'relayUrl', 'token', 'expiryUnix', 'originCanonical', 'keyPair', 'sink'];
  for (const key of required) if (config[key] === undefined) fail(`pairing config is missing ${key}`);

  const now = typeof config.nowMs === 'function' ? config.nowMs : () => Date.now();
  const sink = config.sink;
  /**
   * This pairing's offer window, in milliseconds, read when an offer is armed rather than fixed at creation.
   *
   * The range is owned by `background/config.js` (`fillOfferSeconds` is validated when the options page saves
   * it), and the value arrives here as a plain number on the config object this pairing holds. Re-clamping it
   * here is defence in depth rather than a second validator with its own opinion: an integer outside the range,
   * or a value that never passed through `saveConfig` at all, is pulled back into the range instead of arming a
   * timer of its own length. The hard cap is the session's own lifetime, which `armCapped` applies to every
   * phase deadline (§5.3.1 rule 3).
   *
   * It is a function, not a constant, because the setting is changeable while a pairing is open (the same way
   * `autoFill` is, `service-worker.js` `config:set`): a window changed mid-pairing applies to the offer armed
   * next, and a window already armed keeps the length it was armed with — a countdown that silently changed
   * length under the person reading it is worse than one that says what it is.
   */
  const fillOfferMs = () => {
    const seconds = Number.isInteger(config.fillOfferSeconds)
      ? Math.min(FILL_OFFER_SECONDS_MAX, Math.max(FILL_OFFER_SECONDS_MIN, config.fillOfferSeconds))
      : FILL_OFFER_WINDOW_MS / 1000;
    return seconds * 1000;
  };
  /**
   * The relay's own row-F ack window when the worker learned it from `/health`, `Infinity` otherwise. The
   * clamp exists because the configured window never reaches the wire: a relay left at its own default ends
   * the pairing on its deadline no matter what the popup promises (5.3.1 rule 5). Reading the relay's value
   * makes the promise true; an unreachable health check clamps nothing and the UI's caveat stands.
   */
  const relayAckMs = () =>
    typeof config.relayAckMs === 'number' && config.relayAckMs > 0 ? config.relayAckMs : Infinity;
  const state = {
    phase: PHASE.INIT,
    sessionUuid: config.sessionUuid,
    relayUrl: config.relayUrl,
    originCanonical: config.originCanonical,
    originDisplay: config.originDisplay ?? config.originCanonical,
    tabId: config.tabId ?? null,
    expiryUnix: config.expiryUnix,
    expiryHex: expiryHexFromUnix(config.expiryUnix),
    keyPair: config.keyPair,
    recipientContext: null,
    ackKeyBytes: null,
    credential: null,
    authResultStatus: null,
    peerJoined: false,
    inboundE2eFrames: 0,
    outboundE2eFrames: 0,
    fillAttempted: false,
    /**
     * Writes that actually landed fields on the page. This is what spends the credential: `approve` refuses a
     * second write once it is above zero, so one credential still buys exactly one fill and exactly one ack
     * (§5.4.4, §10.1). A write the page refused touched nothing, so it does not appear here and does not spend
     * anything — which is the difference between "the pairing was used" and "the page said no" (round 1.16).
     */
    writesLanded: 0,
    /** How many times this pairing's write was refused for a reason a person can resolve (popup wording). */
    offerRefusals: 0,
    fillSucceeded: false,
    /** Why the fill failed, when it did: a label about the page, never a value read from it. */
    fillReason: null,
    // The census that explains `fillReason`: counts and per-field shape facts, no attribute values and no
    // page text (content/fill.js). Local to this browser, like the reason itself.
    fillCensus: null,
    /**
     * Set when the worker's own auto-approved full fill was refused because the half it wanted is not on the
     * page, and the username half was written instead: the label of the refusal it worked around, and nothing
     * else (round 1.14). null on every other path, including a *Fill the form* press and a *Fill username
     * only* press, because on those paths nobody worked anything around.
     */
    fillFallback: null,
    /**
     * The on-page drawing this pairing made (round 1.17): how many fields the badge pass found it could write,
     * per half. Counts only, exactly like the census, because the counts are what a chosen position is checked
     * against: a badge is a position in a list, so the list it was counted from has to be recorded.
     * null until a badge pass has actually run on the paired tab.
     */
    targets: null,
    /**
     * Which field the person chose, as `{ kind, ordinal, expectedFieldCount }`. `expectedFieldCount` is the
     * count *this pairing recorded*, never a number the page supplied: the message a badge sends names the badge
     * (kind and position) and nothing else, so the expectation can only come from the pass that drew it.
     * null means "no choice was made", which is every fill before 1.17 and every fill after a page moved.
     */
    targetChoice: null,
    ackSent: false,
    ackStatus: null,
    fillOfferExpiresAtMs: null,
    /** The window `fillOfferExpiresAtMs` was measured from, so the popup can say how long the offer is. */
    fillOfferMs: null,
    lastPeerKeepaliveSentAtMs: 0,
    lastRelayKeepaliveSeenAtMs: 0,
    closeInfo: null,
    terminated: false,
    eventCount: 0,
  };

  const emit = (event) => {
    // Events carry labels and lengths only: never the token, never a credential, never a key.
    state.eventCount += 1;
    if (typeof sink.emit === 'function') sink.emit(event);
  };

  const remainingLifetimeMs = () => Math.max(0, state.expiryUnix * 1000 - now());

  const arm = (kind, delayMs) => {
    if (typeof sink.schedule !== 'function') return;
    sink.schedule(kind, delayMs);
    emit({ kind: `arm_${kind}` });
  };

  const cancel = (kind) => {
    if (typeof sink.unschedule === 'function') sink.unschedule(kind);
  };

  /** §5.3.1 rule 3: no phase deadline is armed past the session's own expiry. */
  const armCapped = (kind, deadlineMs) => {
    const lifetime = remainingLifetimeMs();
    if (lifetime <= 0) {
      close('session_expired', 1013);
      return false;
    }
    arm(kind, Math.min(deadlineMs, lifetime));
    return true;
  };

  /**
   * Open (or re-open) the fill offer: the countdown the popup draws and the row F timer that closes the pairing
   * if nobody acts are armed from the same number, capped by the session's remaining lifetime.
   *
   * Re-arming is what makes a refusal survivable. It does not extend the session: the lifetime timer armed at
   * `start()` still fires when the QR's own expiry says it does, and a window that would run past it is cut to
   * what is left. So a person who is refused twice gets more time to choose, never more pairing.
   */
  const armOffer = () => {
    const lifetime = remainingLifetimeMs();
    // Nothing is offered on a pairing that has already run out: `armCapped` closes it and says so.
    if (lifetime <= 0) return armCapped('row_f', fillOfferMs());
    const window = Math.min(fillOfferMs(), lifetime, relayAckMs());
    state.fillOfferExpiresAtMs = now() + window;
    state.fillOfferMs = window;
    return armCapped('row_f', window);
  };

  const checkIdentity = () => {
    if (typeof config.assertIdentity === 'function') config.assertIdentity();
  };

  const start = () => {
    checkIdentity();
    if (state.phase !== PHASE.INIT) fail('pairing already started');
    state.phase = PHASE.CONNECTING;
    emit({ kind: 'connecting', originDisplay: state.originDisplay });
    if (!armCapped('row_a', EXT_ROW_A_AUTH_MS)) return;
    armCapped('lifetime', remainingLifetimeMs());
    arm('keepalive', RELAY_KEEPALIVE_WRITE_INTERVAL_MS);
    sink.connect({ url: connectUrl(config.relayUrl, state.sessionUuid) });
  };

  const onOpen = () => {
    if (state.terminated) return;
    checkIdentity();
    state.phase = PHASE.AUTHENTICATING;
    emit({ kind: 'socket_open' });
    sink.sendText(buildAuthFrame(config.token));
    emit({ kind: 'auth_sent' });
  };

  /**
   * A text frame arrived. It is untrusted input: it is parsed, shape-checked, and then reduced to a
   * phase transition. Relay-only types received from a peer, and unknown types, are ignored rather
   * than acted on (§5.4.1, §5.4.2).
   */
  const onText = (text) => {
    if (state.terminated) return;
    let frame;
    try {
      frame = parseInboundTextFrame(text);
    } catch {
      emit({ kind: 'text_frame_rejected' });
      return;
    }
    switch (frame.type) {
      case 'auth_result':
        if (frame.source !== 'relay') {
          emit({ kind: 'relay_only_frame_from_peer', type: frame.type });
          break;
        }
        state.authResultStatus = frame.status;
        cancel('row_a');
        if (frame.status !== AUTH_STATUS_OK) {
          emit({ kind: 'auth_failed' });
          close('token_rejected', 1008);
          break;
        }
        if (state.phase === PHASE.CONNECTING || state.phase === PHASE.AUTHENTICATING) state.phase = PHASE.AWAITING_PEER;
        emit({ kind: 'auth_ok' });
        break;
      case 'peer_joined':
        if (frame.source !== 'relay') {
          emit({ kind: 'relay_only_frame_from_peer', type: frame.type });
          break;
        }
        if (frame.role !== PEER_ROLE_PHONE) {
          emit({ kind: 'peer_joined_other_role' });
          break;
        }
        state.peerJoined = true;
        emit({ kind: 'peer_joined' });
        break;
      case 'relay_error': {
        const code = frame.code ?? 'unspecified';
        emit({ kind: 'relay_error' });
        close(`relay_error_${code}`, relayErrorCloseCode(code));
        break;
      }
      case 'relay_keepalive':
        state.lastRelayKeepaliveSeenAtMs = now();
        emit({ kind: 'relay_keepalive' });
        break;
      case 'keepalive':
        emit({ kind: 'peer_keepalive' });
        break;
      case 'error':
        emit({ kind: 'peer_error' });
        break;
      default:
        emit({ kind: 'unknown_frame_type' });
        break;
    }
  };

  /**
   * A binary frame arrived: the credential of §5.4.3, the only inbound binary frame the extension
   * accepts. It is opened with the session's `info`, so a credential sealed for a different origin,
   * session or expiry does not authenticate at all (§4.3, §6.3), and the 512-byte table is then
   * validated field by field (§7.1).
   */
  const onBinary = async (bytes) => {
    if (state.terminated) return;
    checkIdentity();
    state.inboundE2eFrames += 1;
    if (state.inboundE2eFrames > 1) {
      emit({ kind: 'second_credential_frame_rejected' });
      close('second_credential_frame', 1008);
      return;
    }
    let frame;
    try {
      frame = parseCredentialFrame(bytes);
    } catch {
      emit({ kind: 'credential_frame_shape_rejected', actualBytes: bytes instanceof Uint8Array ? bytes.byteLength : 0 });
      close('credential_frame_shape', 1008);
      return;
    }
    state.phase = PHASE.VERIFYING;
    emit({ kind: 'credential_frame_received', bytes: CREDENTIAL_FRAME_BYTES });
    try {
      const infoBytes = await buildInfo({
        sessionIdHex: state.sessionUuid,
        origin: state.originCanonical,
        expiryHex: state.expiryHex,
      });
      state.recipientContext = await createRecipientContext({
        suite: state.keyPair.suite,
        keyPair: state.keyPair.keyPair,
        encBytes: frame.enc,
        infoBytes,
      });
      const plaintext = await openCredential(state.recipientContext, frame.ciphertextWithTag);
      state.credential = parseCredential(plaintext);
      state.ackKeyBytes = await exportAckKey(state.recipientContext);
    } catch {
      // One fixed outcome for every cryptographic or schema failure: the distinction between "wrong
      // key", "wrong origin" and "malformed table" is not information the relay or a peer should get.
      emit({ kind: 'credential_open_failed' });
      close('credential_open_failed', 1008);
      return;
    }
    state.phase = PHASE.OFFERING_FILL;
    // The offer window the user configured (row F range, default 45 s), capped by what the session has left.
    if (!armOffer()) return;
    emit({
      kind: 'credential_ready',
      credentialType: state.credential.type,
      usernameBytes: state.credential.username.length,
      hasPassword: state.credential.password.length > 0,
      originDisplay: state.originDisplay,
      tabId: state.tabId,
    });
    if (typeof sink.fillRequest === 'function') sink.fillRequest({ tabId: state.tabId, originDisplay: state.originDisplay });
  };

  /**
   * Draw the on-page badges (round 1.17): ask the paired tab which fields this pairing would be willing to
   * write, and record the counts. Nothing is written, nothing is acked, and nothing about the page comes back
   * except three numbers.
   *
   * It runs when an offer opens, and again when a refusal re-opens one, because the drawing is only useful if
   * it matches the page the person is looking at: on a staged login the second half of the form does not exist
   * until the page's own *Next* builds it, and a badge drawn before that is a mark on a field that is gone.
   *
   * A drawing needs a credential to be meaningful — a badge is a promise about a write this pairing could
   * actually perform — so it runs only on an open offer that holds one, and only for the halves it holds
   * (`hasUsername` / `hasPassword` go out to the page, never the values).
   */
  const annotateTargets = async () => {
    if (state.terminated) return { ok: false, error: 'pairing_closed' };
    if (state.phase !== PHASE.OFFERING_FILL || state.credential === null) return { ok: false, error: 'no_credential_offered' };
    if (typeof sink.annotateTargets !== 'function') return { ok: false, error: 'no_annotator' };
    let report;
    try {
      report = await sink.annotateTargets({
        tabId: state.tabId,
        originCanonical: state.originCanonical,
        hasUsername: state.credential.username.length > 0,
        hasPassword: state.credential.password.length > 0,
      });
    } catch {
      return { ok: false, error: 'annotate_failed' };
    }
    const placed = report && Number.isInteger(report.placed) ? report.placed : 0;
    const password = report && Number.isInteger(report.password) ? report.password : 0;
    const username = report && Number.isInteger(report.username) ? report.username : 0;
    // The pairing may have closed while the injection was in flight (a timer, a relay close, a phone that
    // disconnected). `close()` already asked for the drawing to be taken off, so a pass that lands after it has
    // to remove what it just drew rather than leave a mark on a page with no pairing behind it.
    if (state.terminated) {
      if (typeof sink.clearTargets === 'function') {
        try {
          await sink.clearTargets({ tabId: state.tabId });
        } catch {
          /* the tab is gone, and it took the drawing with it */
        }
      }
      return { ok: false, error: 'pairing_closed' };
    }
    state.targets = { password, username, placed };
    // A fresh drawing invalidates a choice made against the old one: the counts are what the choice is checked
    // against, and a re-draw has just changed them.
    state.targetChoice = null;
    emit({ kind: 'targets_annotated', fieldCount: placed, reason: report && typeof report.reason === 'string' ? report.reason : null });
    return { ok: true, targets: state.targets };
  };

  /**
   * Record the field a person chose by pressing a badge (round 1.17).
   *
   * The caller is the worker's `pair:badge-select` handler, which has already checked that the message came from
   * the paired tab. What is checked here is whether the choice means anything for *this* pairing:
   *   - an offer that is open and holds a credential;
   *   - a drawing that ran (no drawing, no positions to name);
   *   - a kind this shell knows, and one whose half the credential actually holds;
   *   - a position inside the list that drawing counted.
   *
   * A choice outside those bounds is answered with a label and changes nothing, so a page that guesses at
   * positions never moves a credential closer to a field. The staleness that only the page can answer — "is
   * this still the same list?" — is checked at the moment of the write in `content/fill.js`, which is the only
   * place that can read the page.
   */
  const selectTarget = ({ kind, ordinal } = {}) => {
    if (state.terminated) return { ok: false, error: 'pairing_closed' };
    if (state.phase !== PHASE.OFFERING_FILL || state.credential === null) return { ok: false, error: 'no_credential_offered' };
    if (state.targets === null) return { ok: false, error: 'target_stale' };
    if (!TARGET_KINDS.includes(kind)) return { ok: false, error: 'target_shape' };
    const holdsHalf = kind === 'password' ? state.credential.password.length > 0 : state.credential.username.length > 0;
    if (!holdsHalf) return { ok: false, error: 'target_unavailable' };
    const total = state.targets[kind];
    if (!Number.isInteger(ordinal) || ordinal < 0 || ordinal >= total) return { ok: false, error: 'target_range' };
    // The expectation travels with the choice, and it is this pairing's own count: the badge message carries no
    // count, so a page cannot lower it to make its own position look current.
    state.targetChoice = { kind, ordinal, expectedFieldCount: total };
    emit({ kind: 'target_selected', action: `${kind}:${ordinal}`, fieldCount: total });
    return { ok: true, kind, ordinal, total };
  };

  /**
   * One write of the credential into the paired tab, and what the page answered.
   *
   * Kept separate from `approve` because round 1.14 needs to run it twice on one pairing (see the fallback
   * below), and the two halves of that decision must be the same code path: the same origin binding (6.3),
   * the same credential object, the same labels. It measures and records only — it never emits, never acks
   * and never closes, so the caller stays the single place where an outcome becomes an event, an ack byte
   * and a close code.
   *
   * @param {null|'username'|'password'} partial which half this write may touch; null means both halves or
   *   nothing, which is what every fill was before staged logins existed.
   * @param {null|{kind, ordinal, expectedFieldCount}} target which field a person named for the half they named,
   *   or null for "let the page's own shape decide". The counts travel to `content/fill.js`, which re-reads the
   *   page and refuses if the list the choice was made against is no longer there.
   */
  const attemptWrite = async (partial, target = null) => {
    const outcome = { filled: false, passwordLanded: false, fieldCount: 0, reason: null, census: null };
    try {
      const result = await sink.fillCredential({
        tabId: state.tabId,
        originCanonical: state.originCanonical,
        credential: state.credential,
        // null, 'username' or 'password': which half of the credential this write may touch. The worker
        // turns it into the `fields` option `fill.js` understands; nothing on the page can choose it.
        partial,
        // null or { kind, ordinal, expectedFieldCount }: which field a person picked by pressing a badge, and
        // how many candidates there were when they picked it. Like the mode, it is a choice made outside the
        // page; `fill.js` checks it against the page at the moment of the write.
        target: target === null || target === undefined ? null : { kind: target.kind, ordinal: target.ordinal, expectedFieldCount: target.expectedFieldCount },
      });
      outcome.filled = Boolean(result && result.filled);
      // A sink that predates the mode, or a page-side failure, reports no half: fall back to the fill flag,
      // which is exactly what the ack meant before partial fill existed.
      outcome.passwordLanded = result && typeof result.passwordLanded === 'boolean' ? result.passwordLanded : outcome.filled;
      outcome.fieldCount = result && typeof result.fieldCount === 'number' ? result.fieldCount : 0;
      // The reason the fill failed is the only part of this the user can act on. A page with no password
      // field, a page whose origin moved, and a page with two password fields all produce the same
      // "fill_failed" today, and all three have different fixes.
      outcome.reason = result && typeof result.reason === 'string' && result.reason.length > 0 ? result.reason : null;
      outcome.census = result && result.census && typeof result.census === 'object' && Array.isArray(result.census.rows) ? result.census : null;
    } catch {
      outcome.filled = false;
      outcome.passwordLanded = false;
      // The label is the record: nothing downstream needs to know that the sink threw rather than
      // returned, because both mean "the page was not written".
      outcome.reason = 'fill_threw';
    }
    // A partial write that did what it was asked to do is not a page refusal, so it gets its own label
    // rather than being reported as one of fill.js's page problems. The label names the half that was written
    // on both sides: `partial_fill_username_only` when the secret half was left out, and
    // `partial_fill_password_only` when the identifier half was — the latter is a *success* (the secret
    // landed, so the ack is 0x00) and still needs a label, because a page that had no username field is a fact
    // the person should see rather than a detail the shell keeps to itself.
    if (partial !== null && outcome.filled) outcome.reason = `partial_fill_${partial}_only`;
    return outcome;
  };

  /**
   * Fill the paired tab and answer with the ack. `sink.fillCredential` is where the live-origin
   * re-check and the actual DOM write happen; the ack status records whether a field really changed.
   *
   * `options.partial` is the staged-login mode the owner approved on 2026-12-05 ('username' or 'password'):
   * the write covers one half of the credential, which is the only way to fill a page whose password field
   * does not exist until the page's own *Next* builds it. It changes no frame, no deadline and no invariant:
   * one credential still buys exactly one fill and exactly one ack, and `close()` still blanks the credential
   * afterwards (§10.3). What it does change is the ack's meaning, per §7.2's two bytes: the status reports
   * whether **the secret half landed**, so a username-only write is read by the phone as 0x01 — the login is
   * not complete, and completing it takes a second pairing rather than a credential held past this one.
   *
   * `options.auto` is the same round's other half: the worker marking its own approval, which is the only
   * path allowed a second `attemptWrite` (see the fallback below). It cannot be reached from a button.
   */
  const approve = async (options = {}) => {
    checkIdentity();
    if (state.phase !== PHASE.OFFERING_FILL || state.credential === null) fail('no credential is waiting to be filled');
    // What spends the credential is a write that landed a field, not a write that was tried. A page that
    // refused wrote nothing, so refusing again is not a second use of the credential (round 1.16).
    if (state.writesLanded > 0) fail('this credential has already been used');
    const partial = options.partial === 'username' || options.partial === 'password' ? options.partial : null;
    // `auto: true` is the worker saying "this is the automatic path, not a button I was pressed". It is the
    // only thing that makes the half-write fallback below available, and the popup path never passes it.
    const automatic = options.auto === true && partial === null;
    // Round 1.17: use the field the person chose, but only when the button they pressed is one it can describe.
    // A *Fill password only* press and a chosen username badge disagree about where the credential goes, and
    // the press is the later and more specific instruction: the choice is dropped, the page's own gates apply,
    // and the write is what it was before 1.17. Keeping a contradicted choice would put a credential in a field
    // nobody named for this half.
    let target = state.targetChoice;
    if (target !== null && partial !== null && target.kind !== partial) {
      state.targetChoice = null;
      target = null;
    }
    state.fillAttempted = true;
    state.phase = PHASE.FILLING;
    emit({ kind: 'fill_started', action: target === null ? null : `target_${target.kind}` });
    let attempt = await attemptWrite(partial, target);
    // Round 1.14: the auto-approved full write refused because the half it wanted is not on the page. Round
    // 1.15 makes that symmetric, because the owner's yahoo reading showed the other half of the same login
    // shape: stage 1 has a username field and no password field, stage 2 has a password field and no username
    // field, and a fallback that only ever reaches for the username half leaves stage 2 unfilled by every path
    // the shell has. A staged login is now written one half at a time on both stages.
    //
    // The guardrails are the page-shape gates in `content/fill.js`, which run before any of this: the secret
    // half is written only into exactly one live password field (`ambiguous_password_fields` refuses two), the
    // identifier half only into a field the evidence ladder accepts, and the origin is re-read at the moment
    // of the write. A fallback inherits all three, because it is the same `attemptWrite` with a `fields`
    // option and no other lever.
    //
    // `ambiguous_password_fields` (don't know where the secret goes), the origin refusals (don't know which
    // page) and `fill_threw` are deliberately absent. The fallback is the worker's own second attempt and the
    // popup path never reaches it: a person who pressed *Fill the form* gets both halves or neither, and the
    // popup's two half buttons are the control for that person.
    if (automatic && !attempt.filled && AUTO_FALLBACK_REASONS.includes(attempt.reason)) {
      const refused = attempt.reason;
      const half = AUTO_FALLBACK_HALVES[refused];
      state.fillFallback = refused;
      emit({ kind: 'fill_fallback', reason: refused, action: `${half}_only` });
      // The retry is a narrower write than the one the page refused, so it keeps the chosen field only when the
      // choice is about the half the retry actually writes: a chosen account field cannot be carried into a
      // password-only write, and a write the page never refused is not the same write.
      attempt = await attemptWrite(half, target !== null && target.kind === half ? target : null);
    }
    const { filled, passwordLanded, fieldCount, reason: fillReason, census: fillCensus } = attempt;
    emit({ kind: passwordLanded ? 'fill_succeeded' : 'fill_failed', fieldCount, reason: fillReason });
    state.fillSucceeded = passwordLanded;
    // The reason is the label a human reads for this outcome: fill.js's page refusal when the page refused, or
    // the `partial_fill_*` label `attemptWrite` put on a write that touched one half. A delivered full fill has
    // neither and records null. Before 1.15 this line threw the label away whenever the secret landed, which is
    // why only a username-only write was ever describable: a password-only write delivered 0x00 and then
    // reported nothing about the half it left out.
    const partialLabel = typeof fillReason === 'string' && fillReason.startsWith('partial_fill_');
    state.fillReason = passwordLanded ? (partialLabel ? fillReason : null) : fillReason;
    state.fillCensus = fillCensus;
    if (filled) state.writesLanded += 1;
    // Round 1.16: a refusal a person can resolve does not spend the pairing.
    //
    // `ambiguous_password_fields` is the case: the secret half has more than one possible destination, nothing
    // may guess, and until now the refusal also closed the pairing with 1013 — so the person who was told
    // "more than one password field" had no window left in which to choose one. Keeping the offer open keeps
    // exactly what was already true (the credential is held by this open pairing, bounded by the same window,
    // blanked by `close()`) and adds only time to decide.
    //
    // What it does not do: it does not ack. §5.4.4 gives a session two binary E2E frames, one credential and
    // one ack, and the relay ends the session once both have been exchanged — an ack here would end the pairing
    // at the relay and there would be nothing to choose with. The failure ack still goes out when the window
    // finally closes (`row_f` in `onTimer`, unchanged), so the phone is never left waiting in silence, and the
    // frame budget is still one ack.
    if (!filled && !state.ackSent && OFFER_SURVIVING_REFUSALS.includes(fillReason)) {
      state.offerRefusals += 1;
      state.fillAttempted = false; // nothing landed: the credential is still unused, still fillable, still local
      state.phase = PHASE.OFFERING_FILL;
      // A false from `armOffer` means the session lifetime is gone and `close()` already ran inside `armCapped`.
      const reopened = armOffer();
      if (reopened) {
        emit({ kind: 'fill_offer_reopened', reason: fillReason });
        // A person who was refused is about to look at the page and choose again, so the badges have to be the
        // ones that match the page as it is now, not as it was when the credential arrived. `annotateTargets`
        // redraws from a fresh read and drops a choice made against the old counts.
        if (fillReason === 'target_changed') state.targetChoice = null;
        await annotateTargets();
      }
      return false; // nothing was written, so the answer to "did the fill happen" is false
    }
    await sendAck(passwordLanded ? ACK_STATUS_SUCCESS : ACK_STATUS_FAILURE);
    // The pairing is consumed by the write it performed, whichever half that was: 1000 and
    // `credential_delivered` when a field changed hands, 1013 and `fill_failed` when the page refused.
    // A partial write is a delivered pairing with a failure ack, deliberately: the session did what it was
    // told, and the phone is told separately that the login is not complete. A fallback that was itself
    // refused reports the write attempted last, so the popup names the reason the page actually gave.
    close(
      filled ? 'credential_delivered' : 'fill_failed',
      filled ? CLOSE_CODE_NORMAL : 1013,
      filled ? state.fillReason : fillReason,
    );
    return passwordLanded;
  };

  /**
   * The whole username, for the popup's *Reveal* (§2.2 rule 4: "the extension displays the filled username
   * and waits for the user to submit").
   *
   * This is the only path in the shell that returns a credential value, and it is deliberately narrow:
   * `snapshot()` keeps the `previewUsername` form, so the path that broadcasts the pairing state to every
   * open view stays narrower than the state; `service-worker.js` answers this call for the popup page alone;
   * it neither logs nor emits; and it spends nothing - the credential is still unused, still fillable, and
   * still blanked by `close()`. After a close there is no credential, so there is nothing to return.
   */
  const revealUsername = () => {
    checkIdentity();
    if (state.credential === null) return null;
    return state.credential.username;
  };

  /** The user (or the policy) refused: the phone is told with a failure ack, then the session ends. */
  const deny = async () => {
    checkIdentity();
    if (state.phase !== PHASE.OFFERING_FILL) fail('nothing to deny');
    state.fillAttempted = true;
    emit({ kind: 'fill_denied' });
    await sendAck(ACK_STATUS_FAILURE);
    close('denied', CLOSE_CODE_NORMAL);
  };

  const sendAck = async (status) => {
    if (state.ackSent) return;
    if (!state.ackKeyBytes) {
      emit({ kind: 'ack_skipped' });
      return;
    }
    state.ackSent = true;
    state.ackStatus = status;
    state.outboundE2eFrames += 1;
    state.phase = PHASE.ACKING;
    try {
      const ack = await sealAck({ sessionIdHex: state.sessionUuid, status, ackKeyBytes: state.ackKeyBytes });
      sink.sendBinary(ack.frame);
      emit({ kind: 'ack_sent', status });
    } catch {
      emit({ kind: 'ack_failed' });
    }
  };

  /**
   * Timer entry point. `kind` is a label armed earlier, mirroring the relay's rows so the extension
   * never leaves a pairing open past the point where the relay would have closed it (§5.3.1 rule 5:
   * act on the event, not on a wall-clock assumption).
   */
  const onTimer = async (kind) => {
    if (state.terminated) return;
    switch (kind) {
      case 'keepalive': {
        // §8.4 fallback: only when the relay's own 20 s writes have not been seen, and never faster
        // than the relay's 1-per-5 s peer frame rate limit (§5.3).
        const gapOk = now() - state.lastPeerKeepaliveSentAtMs >= PEER_KEEPALIVE_MIN_GAP_MS;
        const relayIsQuiet = now() - state.lastRelayKeepaliveSeenAtMs >= RELAY_KEEPALIVE_WRITE_INTERVAL_MS;
        if (gapOk && relayIsQuiet && !state.ackSent) {
          state.lastPeerKeepaliveSentAtMs = now();
          sink.sendText(buildKeepaliveFrame());
          emit({ kind: 'keepalive_sent' });
        }
        if (typeof sink.schedule === 'function') sink.schedule('keepalive', RELAY_KEEPALIVE_WRITE_INTERVAL_MS);
        return;
      }
      case 'row_a':
        emit({ kind: 'deadline_row_a' });
        close('auth_timeout', 1008);
        return;
      case 'row_f':
        emit({ kind: 'deadline_row_f' });
        await sendAck(ACK_STATUS_FAILURE);
        close('ack_timeout', 1013);
        return;
      case 'lifetime':
        emit({ kind: 'deadline_lifetime' });
        close('session_expired', 1013);
        return;
      default:
        emit({ kind: 'unknown_timer' });
        return;
    }
  };

  const onClose = (code, reasonText) => {
    if (state.terminated) return;
    const described = describeCloseCode(code);
    emit({ kind: 'socket_closed', code });
    close(reasonText || described.action, code);
  };

  /**
   * End the pairing and destroy the secret material: the keypair handle, the recipient context, the
   * exporter key and both credential fields are dropped, and the byte arrays are zeroed first. The
   * key was never persisted, so dropping the reference is the wipe (§8.5, §10.3).
   */
  const close = (reason, code, detail) => {
    if (state.terminated) return state.closeInfo;
    state.terminated = true;
    state.phase = PHASE.CLOSED;
    // `detail` is a local label for the popup, never a wire field: the reason a fill failed belongs to
    // this browser's page, and the relay has no business hearing about it.
    state.closeInfo = detail ? { reason, code, detail } : { reason, code };
    for (const kind of ['row_a', 'row_f', 'lifetime', 'keepalive']) cancel(kind);
    // The offer is over, so the countdown is over with it. Leaving the numbers behind would let a view draw a
    // window for a pairing that no longer has one.
    state.fillOfferExpiresAtMs = null;
    state.fillOfferMs = null;
    // The drawing on the page belongs to this pairing: a badge is a promise about a write this pairing could
    // perform, and this pairing is over. Removal is asked for on every close path, including the ones nobody
    // pressed a button on (a window that expired, a relay that ended the session, a phone that disconnected),
    // because a mark with nothing behind it is a page carrying a stale instruction. It is deliberately *not*
    // origin-checked the way a write is: a badge only ever exists on a page this pairing drew it on, a tab that
    // navigated has already lost it, and the pass removes nodes by the presence of our own attribute and never
    // reads its value (content/fill.js `removeLoginBadges`). So this call names the tab and nothing else — a
    // caller does not hand a fact to a function documented to ignore it, and suite `target-controls` in
    // `extension/test/fill-outcome.test.mjs` compares the names this call uses with the names the sink binds.
    state.targets = null;
    state.targetChoice = null;
    if (typeof sink.clearTargets === 'function') {
      try {
        Promise.resolve(sink.clearTargets({ tabId: state.tabId })).catch(() => {});
      } catch {
        /* a tab that is gone took its own drawing with it */
      }
    }
    if (state.credential) {
      state.credential.username = '';
      state.credential.password = '';
      state.credential = null;
    }
    if (state.ackKeyBytes) {
      state.ackKeyBytes.fill(0);
      state.ackKeyBytes = null;
    }
    state.recipientContext = null;
    state.keyPair = null;
    emit({ kind: 'closed', reason, code });
    if (typeof sink.closeSocket === 'function') sink.closeSocket(code, reason);
    return state.closeInfo;
  };

  /** What the popup may know. Deliberately narrower than the internal state. */
  const snapshot = () => ({
    phase: state.phase,
    // The refusal the open offer is sitting on, when there is one: a label about the page, no value read from
    // it. Before 1.16 the popup could only read a refusal out of `closeInfo`, which by definition meant the
    // pairing was already over; an offer that survives a refusal has to be able to explain itself.
    fillReason: state.fillReason,
    offerRefusals: state.offerRefusals,
    fillOfferMs: state.fillOfferMs,
    // Run 16: the relay's own row-F ack window as the worker's /health read learned it at pairing start
    // (null when unknown), so the popup can tell a window the relay cut short from one the session cut short.
    relayAckMs: typeof config.relayAckMs === 'number' ? config.relayAckMs : null,
    sessionUuid: state.sessionUuid,
    originDisplay: state.originDisplay,
    tabId: state.tabId,
    expiryUnix: state.expiryUnix,
    authResultStatus: state.authResultStatus,
    peerJoined: state.peerJoined,
    credentialReady: state.credential !== null && state.phase === PHASE.OFFERING_FILL,
    credentialType: state.credential ? state.credential.type : null,
    usernamePreview: state.credential ? previewUsername(state.credential.username) : null,
    hasPassword: state.credential ? state.credential.password.length > 0 : false,
    fillOfferExpiresAtMs: state.fillOfferExpiresAtMs,
    fillSucceeded: state.fillSucceeded,
    fillCensus: state.fillCensus,
    fillFallback: state.fillFallback,
    // Round 1.17: what the person can pick on the page, and what they have picked. Counts and a position only:
    // no selector, no attribute value, no text, and no value from the field a badge sits on.
    targets: state.targets,
    targetChoice: state.targetChoice,
    ackSent: state.ackSent,
    ackStatus: state.ackStatus,
    closeInfo: state.closeInfo,
    eventCount: state.eventCount,
  });

  return { start, onOpen, onText, onBinary, onTimer, onClose, approve, deny, revealUsername, close, snapshot, annotateTargets, selectTarget, state };
}

/**
 * The WebSocket URL for a session: section 5.3 names the endpoint `/connect`, so the configured base
 * URL gets that path appended (a base that already ends in `/connect` is used as it is, which is what
 * a relay behind a path prefix needs). Before this, the query was put on the bare base and the relay
 * answered 404 not_found for every pairing (docs/receipts/relay-2026-12-01-interop-probe.log).
 */
export function connectUrl(relayBaseUrl, sessionUuid) {
  const url = new URL(relayBaseUrl);
  const path = url.pathname.replace(/\/+$/, '');
  url.pathname = path.endsWith('/connect') ? path : `${path}/connect`;
  url.search = '';
  url.searchParams.set('session_id', sessionUuid);
  url.searchParams.set('role', 'extension');
  return url.toString();
}

/** `relay_error` codes map to the close code §5.3.1 pairs with the row that produced them. */
function relayErrorCloseCode(code) {
  switch (code) {
    case 'session_expired':
    case 'no_extension_attached':
    case 'phone_send_timeout':
    case 'extension_ack_timeout':
      return 1013;
    default:
      return 1008;
  }
}

/** Identifies the account in the UI without reproducing the whole username. */
function previewUsername(username) {
  if (username.length <= 3) return '\u2022'.repeat(username.length);
  const at = username.indexOf('@');
  if (at > 1) return `${username.slice(0, 2)}\u2022${username.slice(at)}`;
  return `${username.slice(0, 2)}\u2022`;
}
