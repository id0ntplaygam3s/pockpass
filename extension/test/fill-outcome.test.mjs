#!/usr/bin/env node
/**
 * Fill-outcome gate for `extension/background/pairing-state.js` (PROTOCOL.md 6.3, 10.1, 10.4).
 *
 * `fill_failed` is the outcome this shell kept producing on a real phone, and for three rounds nothing
 * in the product said which of six different page problems caused it. The reason exists — `content/fill.js`
 * computes one for every refusal — but `approve()` used to throw it away, and the popup showed only the
 * close reason. This gate is the reason surviving:
 *
 * 1. A fill that wrote fields closes the pairing as delivered, with the normal close code and a success
 *    ack, and records no refusal reason at all (a made-up reason on a success is its own bug).
 * 2. A fill that refused closes with 1013, sends a failure ack, and carries the reason `fill.js` named —
 *    measured for each of the reasons fill.js can produce, because "ambiguous_password_fields" and
 *    "no_password_field" have different fixes and the user has to be able to tell them apart.
 * 3. A sink that throws is recorded as its own reason rather than being mistaken for a page problem.
 * 4. A refusal with no named reason stays unnamed: nothing here invents an explanation.
 * 5. The reason is a local label. It never reaches the wire: the socket close carries (code, reason)
 *    only, the ack is the fixed 59-byte frame of §8.1, and the opened credential is blanked by `close()`
 *    whichever way the fill went (§10.3).
 * 6. The popup's *Reveal* is a bounded path to the username: it exists only while a credential is in hand,
 *    it is not the broadcast path (`snapshot()` keeps the narrowed preview), and it sends nothing.
 * 7. The two popup controls are wired where they have to be: the running pairing reads a just-saved
 *    `autoFill`, and the reveal answer is addressed to the popup page alone and logs nothing.
 * 8. A partial fill, and the ack it earns: a write the popup asked for one half of earns `0x01` when the
 *    secret half was not part of it, closes the pairing as used, blanks the credential the same way, and
 *    never lets the same credential be written twice in either mode.
 * 9. Round 1.16: a refusal a person can resolve does not spend the pairing. `ambiguous_password_fields` leaves
 *    the offer open (no ack yet, the window re-armed, the credential still in hand) so the popup's half buttons
 *    can be pressed after the refusal, and the window still ends with one failure ack and 1013. Every other
 *    refusal keeps closing at once, because for those there is nothing to choose.
 * 10. Round 1.16's offer window: the length is a user setting on the relay's own 5..120 s row F range, it is
 *    stored and read back, it reaches the pairing that arms the window, and it is capped by the pairing's own
 *    remaining lifetime (§5.3.1 rule 3). The relay's `EXT_ROW_F_ACK_MS` mirror is untouched by it.
 * 11. Round 1.16's clipboard opt-in: it is off unless the user turned it on, the worker answer is addressed to
 *    the popup page alone, requires an open offer holding a password, and has no path to a log line.
 *
 * The harness counts what ran: each suite returns the number of assertions it claims, and the loop compares
 * that claim with the assertions the counters actually recorded. Five suites here were claiming a number that
 * no longer matched their own bodies (a claim of 9 for 11 assertions, 8 for 12), which is exactly the drift a
 * green total hides.
 *
 * The state machine is driven for real: a recipient keypair is generated, a credential is sealed against
 * it the way the phone seals one (§4.5-4.6), and the pairing is fed the frames a relay would forward. The
 * only stand-in is the sink, which is what the module documents as its own seam.
 *
 * Print-only, and the field values are generated when this file runs (B15): only lengths are reported,
 * and no credential-shaped literal is committed.
 *
 * Run: node extension/test/fill-outcome.test.mjs
 */

import nodeAssert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { ACK_FRAME_BYTES, ACK_STATUS_FAILURE, ACK_STATUS_SUCCESS, openAck } from '../protocol/ack.js';
import { buildCredential } from '../protocol/credential.js';
import { buildCredentialFrame } from '../protocol/frames.js';
import {
  createSenderContext,
  deriveEphemeralKeyPair,
  generateRecipientKeyPair,
  sealCredential,
} from '../protocol/hpke.js';
import { buildInfo, expiryHexFromUnix } from '../protocol/info.js';
import { CLOSE_CODE_NORMAL, CLOSE_CODE_RETRY } from '../protocol/wire.js';
import { AUTO_FALLBACK_HALVES, OFFER_SURVIVING_REFUSALS, TARGET_KINDS, createPairing, EXT_ROW_F_ACK_MS, PHASE } from '../background/pairing-state.js';
import {
  FILL_OFFER_SECONDS_DEFAULT,
  FILL_OFFER_SECONDS_MAX,
  FILL_OFFER_SECONDS_MIN,
  SAFE_LOG_FIELDS,
  STORAGE_KEY,
  loadConfig,
  normalizeConfig,
  saveConfig,
} from '../background/config.js';

const measured = { count: 0 };
const assert = (condition, message) => {
  measured.count += 1;
  nodeAssert.ok(condition, message);
};
const assertEqual = (actual, expected, message) => {
  measured.count += 1;
  nodeAssert.strictEqual(actual, expected, message);
};

const SESSION_UUID = randomBytes(16).toString('hex');
const ORIGIN = 'https://login.example.com';
const TOKEN = randomBytes(24).toString('base64url');
// Generated per run (B15), as fill.test.mjs does: the values must be real field values for the credential
// table to validate, and only their lengths are ever printed.
const USERNAME = `outcome-user-${randomBytes(6).toString('hex')}`;
const PASSWORD = `outcome-pass-${randomBytes(12).toString('hex')}`;
// For the settings half of the offer-window suite: the relay the config validator is asked about, and the
// in-memory stand-in for `chrome.storage.local` (the same shape logging.test.mjs uses).
const RELAY = 'https://relay.example.com';

const fakeStorage = (initial = {}) => {
  const data = { ...initial };
  return {
    local: {
      async get(keys) {
        const out = {};
        for (const key of keys) if (key in data) out[key] = data[key];
        return out;
      },
      async set(obj) {
        Object.assign(data, obj);
      },
    },
    _data: data,
  };
};

/**
 * Drive one pairing to the point where a credential is offered, with a sink whose fill outcome is the
 * thing under test.
 *
 * `options.fillOfferSeconds` is passed to the pairing exactly as `service-worker.js` passes it, so a suite can
 * measure the offer window a pairing actually arms rather than the constant this file hopes for.
 */
async function offeredPairing(fillOutcome, options = {}) {
  const expiryUnix = Math.floor(Date.now() / 1000) + 60;
  const infoBytes = await buildInfo({
    sessionIdHex: SESSION_UUID,
    origin: ORIGIN,
    expiryHex: expiryHexFromUnix(expiryUnix),
  });

  // The extension's half: a recipient keypair, handed to the state machine the way service-worker.js does.
  const keyPair = await generateRecipientKeyPair();

  // The phone's half: seal a credential for that public key with an ephemeral key, as §4.5 prescribes.
  const ephemeral = await deriveEphemeralKeyPair(keyPair.suite, randomBytes(32).toString('hex'));
  const senderContext = await createSenderContext({
    suite: keyPair.suite,
    recipientPublicKey: keyPair.publicKey,
    infoBytes,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  const sealed = await sealCredential(senderContext.sender, buildCredential(options.credential ?? { username: USERNAME, password: PASSWORD }));
  const credentialFrame = buildCredentialFrame({
    encBytes: senderContext.encapsulation,
    ciphertextWithTag: sealed,
  });

  const textFrames = [];
  const binaryFrames = [];
  const socketCloses = [];
  const fillCalls = [];
  const annotateCalls = [];
  const clearCalls = [];
  const emittedEvents = [];
  /** What `arm`/`armCapped` asked for, per kind, in call order: a re-armed window is visible here. */
  const scheduled = {};
  const sink = {
    connect: () => {},
    sendText: (text) => { textFrames.push(text); },
    sendBinary: (bytes) => { binaryFrames.push(bytes); },
    closeSocket: (...args) => { socketCloses.push(args); },
    schedule: (kind, delayMs) => { (scheduled[kind] ??= []).push(delayMs); },
    unschedule: () => {},
    fillRequest: () => {},
    // The events the pairing emits are what the popup and the console see, so a run that changes what the
    // person is told has to be checkable here.
    emit: (event) => { emittedEvents.push(event); },
    // An array of outcomes is consumed in call order: a run that refuses a full write and then accepts a
    // half-write needs to answer its two fill calls differently.
    fillCredential: async (request) => {
      fillCalls.push({
        tabId: request.tabId,
        originCanonical: request.originCanonical,
        partial: request.partial ?? null,
        target: request.target ?? null,
      });
      const outcome = Array.isArray(fillOutcome)
        ? fillOutcome[Math.min(fillCalls.length - 1, fillOutcome.length - 1)]
        : fillOutcome;
      if (outcome instanceof Error) throw outcome;
      return outcome;
    },
    // The round 1.17 drawing. The counts the harness reports are what the pairing records, and what a chosen
    // position is later checked against, so a suite can move the page by changing what the next pass finds.
    annotateTargets: async (request) => {
      annotateCalls.push({
        tabId: request.tabId,
        originCanonical: request.originCanonical,
        hasUsername: request.hasUsername,
        hasPassword: request.hasPassword,
      });
      // The race the pairing has to survive: the page is still being injected when the pairing ends (a window
      // expired, a relay closed, a phone that dropped). The pass lands after `close()` has already asked for the
      // drawing to be taken off.
      if (options.closeDuringAnnotate === true) pairing.close('phone_disconnected', CLOSE_CODE_NORMAL);
      const report = typeof options.annotateReport === 'function' ? options.annotateReport(annotateCalls.length) : options.annotateReport;
      if (report instanceof Error) throw report;
      return report ?? { placed: 2, password: 1, username: 1 };
    },
    clearTargets: async (request) => {
      clearCalls.push({ tabId: request.tabId, originCanonical: request.originCanonical });
      return { removed: 2 };
    },
  };

  const pairing = createPairing({
    sessionUuid: SESSION_UUID,
    relayUrl: 'wss://relay.invalid:8443',
    token: TOKEN,
    expiryUnix,
    originCanonical: ORIGIN,
    originDisplay: 'login.example.com',
    tabId: 7,
    keyPair,
    sink,
    nowMs: () => Date.now(),
    ...(options.fillOfferSeconds === undefined ? {} : { fillOfferSeconds: options.fillOfferSeconds }),
    ...(options.relayAckMs === undefined ? {} : { relayAckMs: options.relayAckMs }),
  });
  pairing.start();
  pairing.onOpen();
  pairing.onText(JSON.stringify({ type: 'auth_result', status: 'ok' }));
  pairing.onText(JSON.stringify({ type: 'peer_joined', role: 'phone' }));
  // `offerCredential: false` stops the drive one frame short, which is how a suite reaches a pairing that is
  // connected and waiting but holds nothing: the badge pass has to refuse on that pairing rather than draw a
  // promise it cannot keep.
  if (options.offerCredential !== false) await pairing.onBinary(credentialFrame);

  // A copy of the ack key, taken before close() zeroes it (§10.3), so the test can open the ack the way
  // the phone would and read the status off the wire rather than off the state object.
  const ackKeyBytes = pairing.state.ackKeyBytes ? Uint8Array.from(pairing.state.ackKeyBytes) : null;

  return { pairing, textFrames, binaryFrames, socketCloses, sink, fillCalls, annotateCalls, clearCalls, emittedEvents, scheduled, ackKeyBytes };
}

// --- suites -------------------------------------------------------------------------------------

/** Case 1: the fill wrote both fields. */
async function suiteDelivered() {
  const outcome = { filled: true, fieldCount: 2, passwordLanded: true, reason: null };
  const run = await offeredPairing(outcome);
  assertEqual(run.pairing.state.phase, PHASE.OFFERING_FILL, 'a sealed credential reaches the offering phase');
  const filled = await run.pairing.approve();
  assertEqual(filled, true, 'approve reports the fill that happened');
  assertEqual(run.pairing.state.fillSucceeded, true, 'the snapshot records a successful fill');
  assertEqual(run.pairing.state.fillReason, null, 'a fill that succeeded records no refusal reason');
  assertEqual(run.pairing.state.closeInfo.reason, 'credential_delivered', 'the close reason names delivery');
  assertEqual(run.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'delivery closes with 1000');
  assertEqual(run.pairing.state.closeInfo.detail, undefined, 'delivery carries no refusal detail');
  assertEqual(run.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'the ack the phone reads is a success');
  assertEqual(run.binaryFrames.length, 1, 'exactly one binary frame leaves the extension: the ack (§5.4.4)');
  assertEqual(run.binaryFrames[0].byteLength, ACK_FRAME_BYTES, 'the ack frame is the fixed 59 bytes of §8.1');
  const opened = await openAck({ frameBytes: run.binaryFrames[0], ackKeyBytes: run.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(opened.status, ACK_STATUS_SUCCESS, 'the ack the phone can open says success');
  return 11;
}

/** Case 2: every refusal `fill.js` can name reaches the popup as itself. */
async function suiteRefusalReasons() {
  // These are fill.js's own labels (extension/content/fill.js) plus the origin checks in service-worker.js.
  //
  // `ambiguous_password_fields` is measured separately in `suiteOfferSurvivesRefusal` (round 1.16): it is the
  // one refusal that leaves the offer open, so it no longer closes here. It stays in this file's coverage, just
  // not in this list, because the reason it names is still the thing a person has to be able to read.
  //
  // The autofill-reliability round adds two labels to that same keep-open treatment — `ambiguous_username_fields`
  // and `write_failed`, both measured in `suiteOfferSurvivesRefusal` — and `frame_origin_mismatch`, which the
  // worker aggregates away (service-worker.js `fillCredential`) before it can name a close at all. None of the
  // three joins this list: a refusal that leaves the offer open does not close with 1013, and a child-frame
  // mismatch never reaches the pairing as a reason.
  const reasons = [
    'no_password_field',
    'no_username_field',
    'origin_changed',
    'origin_unreadable',
    'origin_shape',
    'fill_error',
  ];
  for (const reason of reasons) {
    const run = await offeredPairing({ filled: false, fieldCount: 0, reason });
    const filled = await run.pairing.approve();
    assertEqual(filled, false, `${reason}: approve reports that nothing was written`);
    assertEqual(run.pairing.state.fillReason, reason, `${reason}: the reason the page gave is kept`);
    assertEqual(run.pairing.state.closeInfo.reason, 'fill_failed', `${reason}: the close reason is fill_failed`);
    assertEqual(run.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, `${reason}: a refused fill closes with 1013`);
    assertEqual(run.pairing.state.closeInfo.detail, reason, `${reason}: the popup sees which refusal happened`);
    assertEqual(run.pairing.state.ackStatus, ACK_STATUS_FAILURE, `${reason}: the phone is told the fill failed`);
    const opened = await openAck({ frameBytes: run.binaryFrames[0], ackKeyBytes: run.ackKeyBytes, sessionIdHex: SESSION_UUID });
    assertEqual(opened.status, ACK_STATUS_FAILURE, `${reason}: the ack bytes the phone can open say failure`);
  }
  return 42;
}

/** Case 3: the fill step itself threw — a different failure from any page refusal. */
async function suiteSinkThrew() {
  const run = await offeredPairing(new Error('the page vanished mid-write'));
  const filled = await run.pairing.approve();
  assertEqual(filled, false, 'a throwing sink is not a successful fill');
  assertEqual(run.pairing.state.fillReason, 'fill_threw', 'a thrown fill is recorded as itself, not as a page problem');
  assertEqual(run.pairing.state.closeInfo.detail, 'fill_threw', 'the popup can say the fill step did not run');
  assertEqual(run.pairing.state.ackStatus, ACK_STATUS_FAILURE, 'the phone still gets a failure ack');
  return 4;
}

/** Case 4: no reason invented when the sink named none. */
async function suiteUnnamedRefusal() {
  const run = await offeredPairing({ filled: false, fieldCount: 0 });
  await run.pairing.approve();
  assertEqual(run.pairing.state.fillReason, null, 'a refusal with no reason stays without one');
  assertEqual(run.pairing.state.closeInfo.detail, undefined, 'no detail is manufactured for the popup');
  assertEqual(run.pairing.state.closeInfo.reason, 'fill_failed', 'the close reason is still the honest one');
  return 3;
}

/** Case 5: the reason is local. The wire carries codes, not page facts. */
async function suiteReasonStaysLocal() {
  // `origin_changed` is used here rather than `ambiguous_password_fields` because this suite has to inspect a
  // socket close, and a surviving refusal (round 1.16) deliberately produces no close at all. Both halves of
  // the rule are measured: the close that happens carries no page label, and the refusal that survives puts
  // nothing on the wire whatsoever.
  const run = await offeredPairing({ filled: false, fieldCount: 0, reason: 'origin_changed' });
  await run.pairing.approve();
  assertEqual(run.socketCloses.length, 1, 'the pairing closes its socket once');
  const closeArgs = run.socketCloses[0];
  assertEqual(closeArgs.length, 2, 'the socket close is asked for with (code, reason) and nothing else');
  assertEqual(closeArgs[0], CLOSE_CODE_RETRY, 'the wire close code is 1013');
  assertEqual(closeArgs[1], 'fill_failed', 'the wire close reason is the protocol label, not the page label');
  assert(
    !JSON.stringify(closeArgs).includes('origin_changed'),
    'the page-level reason is never handed to the relay',
  );
  assertEqual(run.pairing.state.credential, null, 'the opened credential is blanked by close() (§10.3)');
  assert(run.pairing.state.ackKeyBytes === null, 'the ack key is zeroed and dropped');
  assert(run.pairing.state.keyPair === null, 'the ephemeral keypair is dropped');
  const text = run.textFrames.join('\n');
  assert(!text.includes(USERNAME), 'no username appears in any text frame sent');

  // The surviving refusal: nothing is sent, so nothing can leak. Its coverage is the absence of a frame.
  const surviving = await offeredPairing({ filled: false, fieldCount: 0, reason: 'ambiguous_password_fields' });
  await surviving.pairing.approve();
  assertEqual(surviving.socketCloses.length, 0, 'a surviving refusal closes nothing');
  assertEqual(surviving.binaryFrames.length, 0, 'and it puts no frame on the wire');
  assert(!surviving.textFrames.join('\n').includes('ambiguous_password_fields'), 'the label is not sent either');
  return 12;
}

/**
 * Case 6: the census reaches the view, and only the view.
 *
 * `fill.js` now reports which of its rules rejected a field; this suite is the path that report takes to
 * the popup, and the two things that must hold on that path: the census survives `close()` (the popup shows
 * it in the closed state, which is where a refusal is read), and it carries no part of the credential it
 * failed to place, neither in the snapshot nor on the wire.
 */
async function suiteCensusReachesTheView() {
  const census = {
    totalInputs: 3,
    totalPasswordFields: 1,
    visiblePasswordFields: 1,
    acceptedCandidates: 0,
    truncated: false,
    rows: [
      { type: 'text', autocomplete: 'off', named: true, labelled: false, explicit: false, visible: true, accepted: false, rejectedBy: 'no_identifier_keyword' },
      { type: 'email', autocomplete: 'absent', named: false, labelled: true, explicit: false, visible: false, accepted: false, rejectedBy: 'invisible' },
      { type: 'password', autocomplete: 'password-like', named: true, labelled: false, explicit: false, visible: true, accepted: false, rejectedBy: 'type_excluded' },
    ],
  };
  const run = await offeredPairing({ filled: false, fieldCount: 0, reason: 'no_username_field', census });
  const filled = await run.pairing.approve();
  assertEqual(filled, false, 'the fill refused');
  const snapshot = run.pairing.snapshot();
  assert(snapshot.fillCensus !== null, 'the census is still there after close(), because that is when the popup reads it');
  assertEqual(snapshot.fillCensus.totalInputs, 3, 'with its counts intact');
  assertEqual(snapshot.fillCensus.rows.length, 3, 'and one row per field the page offered');
  assertEqual(snapshot.fillCensus.rows[0].rejectedBy, 'no_identifier_keyword', 'row by row, including the rule that fired');
  assertEqual(snapshot.closeInfo.detail, 'no_username_field', 'next to the reason the popup already shows');
  const censusText = JSON.stringify(snapshot.fillCensus);
  assert(!censusText.includes(USERNAME), 'the census does not contain the username it could not place');
  assert(!censusText.includes(PASSWORD), 'or the password it did not place');
  assert(!censusText.includes(TOKEN), 'or the session token');
  const wire = run.textFrames.join('\n');
  for (const rule of new Set(census.rows.map((row) => row.rejectedBy).filter((rule) => rule !== null))) {
    assert(!wire.includes(rule), `no rule id from the census reaches the relay (${rule})`);
  }
  return 12;
}

/** Case 7: a fill that reports no census leaves none. Nothing here invents an explanation. */
async function suiteNoCensusInvented() {
  const run = await offeredPairing({ filled: false, fieldCount: 0, reason: 'no_password_field' });
  await run.pairing.approve();
  assertEqual(run.pairing.snapshot().fillCensus, null, 'a census-less fill outcome produces a census-less snapshot');
  return 1;
}

/**
 * Case 8: the popup's *Reveal* (§2.2 rule 4: "the extension displays the filled username and waits for the
 * user to submit").
 *
 * The offer section shows the account two ways: the narrowed `usernamePreview` `snapshot()` has always
 * carried, and - only when the user presses the button - the whole username. The value-bearing call is the
 * new exposure, so its three bounds are what this suite measures: it exists only while the pairing holds a
 * credential, it is not the broadcast path, and it never reaches the wire.
 */
async function suiteRevealPath() {
  const run = await offeredPairing({ filled: false, fieldCount: 0, reason: 'no_password_field' });

  // Frames the pairing had already produced to get this far (the auth frame of 5.4.2 and the acks), so the
  // measurement below is "what the reveal itself added", not "what the session ever sent".
  const beforeText = run.textFrames.length;
  const beforeBinary = run.binaryFrames.length;

  const revealed = run.pairing.revealUsername();
  assertEqual(typeof revealed, 'string', 'reveal answers with the username the pairing holds');
  assertEqual(revealed, USERNAME, 'reveal is the whole username, not a second preview of it');

  // The path that broadcasts the pairing state to every open view stays narrower than the state (§9.2).
  const snapshot = run.pairing.snapshot();
  assert(snapshot.usernamePreview !== USERNAME, 'snapshot keeps the narrowed preview once Reveal exists');
  for (const [key, value] of Object.entries(snapshot)) {
    if (typeof value === 'string' && value.length > 0) {
      assert(!value.includes(USERNAME), `snapshot.${key} may not carry the username Reveal is asked for`);
    }
  }

  // Asking is not a protocol event: nothing is sent, and no state changed.
  assertEqual(run.textFrames.length, beforeText, 'reveal sends no text frame');
  assertEqual(run.binaryFrames.length, beforeBinary, 'reveal sends no binary frame');
  assertEqual(run.socketCloses.length, 0, 'and closes nothing');
  assertEqual(run.pairing.state.fillAttempted, false, 'reveal does not spend the credential');
  assertEqual(run.pairing.state.phase, PHASE.OFFERING_FILL, 'and does not move the pairing out of the offer');

  // Once close() has blanked the credential there is nothing to reveal (§10.3).
  await run.pairing.approve();
  assertEqual(run.pairing.snapshot().usernamePreview, null, 'the preview is gone with the credential');
  assertEqual(run.pairing.revealUsername(), null, 'and so is the reveal path');
  return 15;
}

/**
 * Case 9: the two popup controls are wired in the worker, not only in the view.
 *
 * `autoFill` has been a live setting since before this round and nothing exposed it; *Reveal* is the one
 * handler in the shell that answers with a credential value. The popup's own rendering is not gated here
 * (there is no DOM harness in this repository, and `browser.test.mjs` is the gate that would own it);
 * what is gated is the two decisions the worker has to keep making: the running pairing reads the autofill
 * setting the user just saved, and the reveal answer is addressed to the popup page alone and logs nothing.
 */
const WORKER_LINES = readFileSync(fileURLToPath(new URL('../background/service-worker.js', import.meta.url)), 'utf8')
  .split('\n');

async function suiteWorkerControls() {
  const first = (predicate, label) => {
    const index = WORKER_LINES.findIndex(predicate);
    assert(index >= 0, `${label} is missing from service-worker.js`);
    return index;
  };

  // The autofill checkbox is meant to be changed while a pairing is open - that is the point of it on a
  // two-step page - so the running pairing has to be updated, not just the stored setting.
  const autofillWrite = first((line) => line.includes('active.autoFill ='), 'the live autofill write');
  assert(WORKER_LINES[autofillWrite].includes('config.autoFill !== false'),
    'it takes the normalized setting, the same value a new pairing would take');

  // Reveal: handler + the page it is answered for + nothing logged.
  const revealHandler = first((line) => line.includes("'pair:reveal'"), "the 'pair:reveal' handler");
  const block = WORKER_LINES.slice(revealHandler, revealHandler + 8).join('\n');
  assert(block.includes('POPUP_PAGE_URL'), 'reveal is answered for the popup page alone');
  assert(block.includes('revealUsername('), 'reveal is the pairing-state call, not a copy of the state');
  assert(!/\blog\./.test(block), 'the reveal path logs nothing (§11.4: the credential never reaches the console)');

  // Partial fill: the popup's button has to reach the page-side write, and a mode this shell does not know
  // has to be answered rather than quietly becoming a full fill (which is the wider reach, not the safe one).
  const approveHandler = first((line) => line.includes("'pair:approve'"), "the 'pair:approve' handler");
  assert(WORKER_LINES[approveHandler].includes('approveFill(message.mode ?? null)'), 'the approve handler forwards the popup mode unchanged');
  const modeGate = first((line) => line.includes('FILL_MODES.has(mode)'), 'the fill-mode check');
  assert(WORKER_LINES[modeGate].includes('mode_rejected'), 'an unrecognised mode is refused, not defaulted to a full fill');
  const fieldsPass = first((line) => line.includes('fields, ...targetShape'), 'the fields option in the injected payload');
  assert(WORKER_LINES.slice(fieldsPass - 8, fieldsPass).join('\n').includes("mode === 'username'"),
    'the mode reaches fill.js as the `fields` option, derived from the set and not from the page');
  return 12;
}

// --- driver -------------------------------------------------------------------------------------

/**
 * Case 10: a partial fill, and the ack it earns.
 *
 * The staged-login decision the owner made on 2026-12-05 is option A + C: `login.yahoo.com` offers a
 * username field and no password field until its own *Next* builds one, so a pairing may be told to write
 * one half. §7.2 defines the ack as confirmation of *successful credential decryption*, and the protocol
 * offers exactly two status bytes, so a partial fill has to map onto them honestly rather than ask for a
 * third. The mapping this shell uses: the ack reports whether **the secret half landed**.
 *
 * That keeps the phone's reading meaningful — `fill_refused` means "your password is not on that page yet"
 * — and it is why a staged login takes a second pairing instead of a longer-lived credential: the pairing
 * is consumed by the one write it performed, and `close()` blanks the credential either way (§10.3).
 * The close reason and the ack status are deliberately different here, and that difference is the honest
 * description of a partial fill: the extension did what it was told and finished the session
 * (`credential_delivered`, 1000), and the phone is told the secret did not land (0x01).
 */
async function suitePartialFillOutcome() {
  // (a) username-only fill: the pairing is used up, and the ack says the password is not on the page.
  const userRun = await offeredPairing({ filled: true, fieldCount: 1, passwordLanded: false, reason: null });
  const wrote = await userRun.pairing.approve({ partial: 'username' });
  assertEqual(wrote, false, 'a partial fill is not a delivered credential, and approve says so');
  assertEqual(userRun.pairing.state.fillSucceeded, false, 'the state records that the secret did not land');
  assertEqual(userRun.fillCalls.length, 1, 'one write was attempted');
  assertEqual(userRun.fillCalls[0].partial, 'username', 'and the sink was told which half it may write');
  assertEqual(userRun.fillCalls[0].originCanonical, ORIGIN, 'the write is still bound to the paired origin (6.3)');
  assertEqual(userRun.pairing.state.fillReason, 'partial_fill_username_only', 'the refusal-shaped reason names the mode, not a page problem');
  assertEqual(userRun.pairing.state.closeInfo.reason, 'credential_delivered', 'the pairing still closed as used, because the credential was spent on it');
  assertEqual(userRun.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and with the normal close code, not the retry code a refused page earns');
  assertEqual(userRun.pairing.state.closeInfo.detail, 'partial_fill_username_only', 'the popup can say which half was written');
  assertEqual(userRun.binaryFrames.length, 1, 'still exactly one binary frame: one credential, one fill, one ack (5.4.4)');
  assertEqual(userRun.pairing.state.ackStatus, ACK_STATUS_FAILURE, 'the ack byte is a failure, because the password did not land');
  const openedUser = await openAck({ frameBytes: userRun.binaryFrames[0], ackKeyBytes: userRun.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(openedUser.status, ACK_STATUS_FAILURE, 'the phone reads 0x01: its password is not on that page yet');
  assertEqual(userRun.pairing.snapshot().usernamePreview, null, 'a partial fill wiped the credential like any other (10.3)');
  assertEqual(userRun.pairing.state.credential, null, 'nothing is left held after the partial write');

  // (b) the same guard as a normal fill: one credential cannot be spent twice, partial or not.
  let twiceRefused = false;
  try {
    await userRun.pairing.approve({ partial: 'password' });
  } catch {
    twiceRefused = true;
  }
  assert(twiceRefused, 'a used credential cannot be filled again, in partial mode either');
  assertEqual(userRun.binaryFrames.length, 1, 'and that produced no second ack');

  // (c) password-only fill: the secret landed, so the ack is the success it always was — and the write still
  // carries a label, because a page with no username field is something the person should be told (1.15).
  const passRun = await offeredPairing({ filled: true, fieldCount: 1, passwordLanded: true, reason: null });
  const delivered = await passRun.pairing.approve({ partial: 'password' });
  assertEqual(delivered, true, 'a fill that wrote the secret half is a delivered credential');
  assertEqual(passRun.pairing.state.fillSucceeded, true, 'the state agrees');
  assertEqual(passRun.pairing.state.fillReason, 'partial_fill_password_only', 'and the reason names the half that was left out');
  assertEqual(passRun.pairing.state.closeInfo.detail, 'partial_fill_password_only', 'so the popup says so too');
  assertEqual(passRun.pairing.state.closeInfo.reason, 'credential_delivered', 'and closes as delivered');
  assertEqual(passRun.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'with the normal close code');
  assertEqual(passRun.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'the ack byte is a success');
  const openedPass = await openAck({ frameBytes: passRun.binaryFrames[0], ackKeyBytes: passRun.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(openedPass.status, ACK_STATUS_SUCCESS, 'the phone reads 0x00 (7.2): its password is on the page now');

  // (d) a sink that does not report the half at all behaves as it did before this mode existed.
  const legacy = await offeredPairing({ filled: true, fieldCount: 2, reason: null });
  const legacyFilled = await legacy.pairing.approve();
  assertEqual(legacyFilled, true, 'a fill outcome without the new field still means what it used to');
  assertEqual(legacy.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'and the ack is unchanged');
  assertEqual(legacy.fillCalls[0].partial, null, 'a normal approve asked for both halves');

  // (e) the mode is a local label and never reaches the wire.
  const text = userRun.textFrames.join('\n');
  const binary = Buffer.concat(userRun.binaryFrames).toString('latin1');
  assert(!text.includes('partial'), 'no frame mentions the mode');
  assert(!binary.includes('partial'), 'not even the ack frame');
  assert(!text.includes(USERNAME) && !binary.includes(USERNAME), 'and no frame carries the username the partial fill wrote');
  return 30;
}

/**
 * Case 11: the auto-approved full fill the page refused, and the half it can write instead.
 *
 * On the owner's yahoo reading (round 1.12, autoFill ON) the worker auto-approved a full fill, the page had
 * no password field yet, so the all-or-nothing gate refused it and the pairing closed 1013 — before
 * *Fill username only*, the control that exists for exactly this page, could be pressed. With autoFill off a
 * person can reach that control; on the auto path nobody can, because the refusal ends the pairing.
 *
 * The repair the owner approved on 2026-12-05 is narrow: when the worker's own full fill is refused because
 * **the half it wanted to write is not on the page**, try the half that is, once. It reuses the staged-login
 * machinery exactly as it is — one `partial` write, the 0x01 ack that says the secret did not land,
 * `credential_delivered`/1000 with the `partial_fill_username_only` detail — so no frame, byte, deadline or
 * close code changes, and the credential is still spent by the one write that changed anything.
 *
 * What is deliberately not included:
 * - an ambiguous page (`ambiguous_password_fields`) or a moved/unreadable origin: those refusals are about
 *   not knowing where the secret goes or which page it is on, and writing half of it there is the surprise,
 *   not the conservative choice;
 * - a fill a person asked for. `Fill the form` means both halves, and a deliberate press that fails closes
 *   the pairing with the page's own reason, exactly as before.
 *
 * Round 1.15 added the mirror of the case above — `no_username_field` falls back to the secret half — because
 * the owner's stage-2 yahoo reading showed the same login from the other side, and the case (c) list above was
 * a prediction about a page shape nobody had measured yet. See case (g).
 */
async function suiteAutoFallback() {
  const refusal = { filled: false, fieldCount: 0, reason: 'no_password_field' };
  const halfWrite = { filled: true, fieldCount: 1, passwordLanded: false, reason: null };
  const fallbackEvent = (run) => run.emittedEvents.find((event) => event.kind === 'fill_fallback');

  // (a) the yahoo shape: no password field yet, so the username half is written and the ack says so.
  const run = await offeredPairing([refusal, halfWrite]);
  const wrote = await run.pairing.approve({ auto: true });
  assertEqual(wrote, false, 'a username-only fill is not a delivered secret, and approve says so');
  assertEqual(run.fillCalls.length, 2, 'the full write was refused, and the half the page has was then offered');
  assertEqual(run.fillCalls[0].partial, null, 'the first write asked for both halves, as an auto-approved fill does');
  assertEqual(run.fillCalls[1].partial, 'username', 'the retry asked for the username half only');
  assertEqual(run.fillCalls[1].originCanonical, ORIGIN, 'the retry is still bound to the paired origin (6.3)');
  assertEqual(run.pairing.state.fillReason, 'partial_fill_username_only', 'the outcome names the mode that wrote, not the first refusal');
  assertEqual(run.pairing.state.closeInfo.reason, 'credential_delivered', 'a write that did what it was told delivered the pairing');
  assertEqual(run.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and closed with 1000, not the retry code a refused page earns');
  assertEqual(run.pairing.state.closeInfo.detail, 'partial_fill_username_only', 'the popup can say which half landed');
  assertEqual(run.binaryFrames.length, 1, 'still exactly one binary frame: one credential, one write that changed anything, one ack (5.4.4)');
  assertEqual(run.pairing.state.ackStatus, ACK_STATUS_FAILURE, 'the ack byte reports that the password did not land');
  const opened = await openAck({ frameBytes: run.binaryFrames[0], ackKeyBytes: run.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(opened.status, ACK_STATUS_FAILURE, 'the phone reads 0x01, the same reading an explicit Fill username only gives');
  assertEqual(run.pairing.state.credential, null, 'the close blanked the credential like any other (10.3)');
  const event = fallbackEvent(run);
  assert(Boolean(event), 'the retry is emitted, so the popup and the console can say a fallback happened');
  assertEqual(event.reason, 'no_password_field', 'the event names the refusal it worked around');
  assertEqual(event.action, 'username_only', 'and what it wrote instead');
  assertEqual(run.pairing.state.fillFallback, 'no_password_field', 'the pairing records that a fallback was the thing that happened');
  const view = run.pairing.snapshot();
  assertEqual(view.fillFallback, 'no_password_field', 'and the popup reads it, which is where the person learns the password was never on the page');
  assert(!JSON.stringify(view).includes(USERNAME), 'the snapshot still carries no credential value');
  assert(!JSON.stringify(view).includes(PASSWORD), 'in either half');

  // (b) the guardrail: every other refusal stands exactly as it did, with nothing else written. Note what is
  // no longer in this list: `no_username_field` gained a fallback in round 1.15 (case (g)), because it names an
  // absent half exactly as `no_password_field` does.
  //
  // `ambiguous_password_fields` is measured apart from the rest, because round 1.16 changed what a refusal
  // *means* for it: the fallback still refuses to guess between two live password fields, and the pairing no
  // longer closes either — the offer stays open so a person can name the field. The guard being tested is that
  // no automatic retry happens; what happens instead is measured in `suiteOfferSurvivesRefusal`.
  const ambiguousGuard = await offeredPairing({ filled: false, fieldCount: 0, reason: 'ambiguous_password_fields' });
  await ambiguousGuard.pairing.approve({ auto: true });
  assertEqual(ambiguousGuard.fillCalls.length, 1, 'ambiguous_password_fields: the refusal stands, and nothing else is written');
  assert(!fallbackEvent(ambiguousGuard), 'ambiguous_password_fields: no fallback was attempted');
  assertEqual(ambiguousGuard.pairing.state.fillFallback, null, 'ambiguous_password_fields: nothing about a fallback reaches the view');
  assertEqual(ambiguousGuard.pairing.state.phase, PHASE.OFFERING_FILL, 'ambiguous_password_fields: the offer stays open instead of closing');
  assertEqual(ambiguousGuard.binaryFrames.length, 0, 'ambiguous_password_fields: and no ack was spent on it');

  for (const reason of ['origin_changed', 'origin_unreadable', 'origin_shape', 'fill_error']) {
    const guarded = await offeredPairing({ filled: false, fieldCount: 0, reason });
    await guarded.pairing.approve({ auto: true });
    assertEqual(guarded.fillCalls.length, 1, `${reason}: the refusal stands, and nothing else is written`);
    assertEqual(guarded.pairing.state.closeInfo.reason, 'fill_failed', `${reason}: still fill_failed`);
    assertEqual(guarded.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, `${reason}: still 1013`);
    assertEqual(guarded.pairing.state.closeInfo.detail, reason, `${reason}: the popup still sees the page's own reason`);
    assert(!fallbackEvent(guarded), `${reason}: no fallback was attempted`);
    assertEqual(guarded.pairing.state.fillFallback, null, `${reason}: and nothing about a fallback reaches the view`);
  }

  // (c) a fill a person asked for is not the auto path.
  const manual = await offeredPairing(refusal);
  await manual.pairing.approve();
  assertEqual(manual.fillCalls.length, 1, 'Fill the form writes both halves or nothing');
  assertEqual(manual.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, 'and a refusal of a deliberate fill still closes 1013');
  assert(!fallbackEvent(manual), 'the fallback belongs to the auto-approved fill, never to a pressed button');
  assertEqual(manual.pairing.state.fillFallback, null, 'and nothing about a fallback is recorded for a pressed button');

  // (d) a fallback that is itself refused reports the write that was actually attempted last.
  const both = await offeredPairing([refusal, { filled: false, fieldCount: 0, reason: 'no_username_field' }]);
  await both.pairing.approve({ auto: true });
  assertEqual(both.fillCalls.length, 2, 'the half-write was attempted');
  assertEqual(both.pairing.state.fillReason, 'no_username_field', 'and its own refusal is what the popup is told');
  assertEqual(both.pairing.state.closeInfo.reason, 'fill_failed', 'nothing was delivered, so the close says so');
  assertEqual(both.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, 'with the retry code');
  assertEqual(both.pairing.state.ackStatus, ACK_STATUS_FAILURE, 'and the phone is told the secret did not land');
  assertEqual(both.binaryFrames.length, 1, 'a failed fallback still produced exactly one ack');
  assertEqual(both.pairing.state.fillFallback, 'no_password_field', 'the attempt is recorded, for the console');
  const refusedFallbackAck = await openAck({ frameBytes: both.binaryFrames[0], ackKeyBytes: both.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(refusedFallbackAck.status, ACK_STATUS_FAILURE, 'and the phone reads the same 0x01 it reads for any other refusal');

  // (e) the success path is untouched by the new branch.
  const clean = await offeredPairing({ filled: true, fieldCount: 2, passwordLanded: true, reason: null });
  const delivered = await clean.pairing.approve({ auto: true });
  assertEqual(delivered, true, 'a full fill that worked is a delivered credential');
  assertEqual(clean.fillCalls.length, 1, 'and it is not retried');
  assert(!fallbackEvent(clean), 'with no fallback event');
  assertEqual(clean.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'the success ack is the same byte as before');
  assertEqual(clean.pairing.state.fillFallback, null, 'and a fill that worked records no fallback');

  // (f) the two call sites are distinguishable in the source, because the difference is the whole decision.
  const autoLine = WORKER_LINES.findIndex((line) => line.includes('active.autoFill') && line.includes('pairing.approve('));
  assert(autoLine >= 0 && WORKER_LINES[autoLine].includes('auto: true'), 'the worker marks its own approval as automatic');
  const approveBody = WORKER_LINES.slice(WORKER_LINES.findIndex((line) => line.includes('async function approveFill(')), WORKER_LINES.findIndex((line) => line.includes('async function approveFill(')) + 22).join('\n');
  assert(approveBody.includes('approve({ partial: mode })'), 'the popup path passes the mode, and nothing else');
  assert(!approveBody.includes('auto:'), 'the popup path never asks for a fallback');

  // (g) the stage-2 shape, measured on the owner's yahoo reading on 2026-12-05: after the page's own *Next*
  // the same tab offered 11 fields, 1 live password field and 0 acceptable username candidates — the page
  // carries the account in hidden fields or in its URL. 1.14 refused that shape (close 1013,
  // `no_username_field`) and no control in the popup could reach the password half either, so a staged login
  // could start and never finish. 1.15 writes the half the page has, and the ack is the success byte because
  // the secret is what landed.
  const stage2Refusal = { filled: false, fieldCount: 0, reason: 'no_username_field' };
  const secretWrite = { filled: true, fieldCount: 1, passwordLanded: true, reason: null };
  const stage2 = await offeredPairing([stage2Refusal, secretWrite]);
  const landed = await stage2.pairing.approve({ auto: true });
  assertEqual(landed, true, 'a password-only fallback is a delivered secret, and approve says so');
  assertEqual(stage2.fillCalls.length, 2, 'the full write was refused, then the half the page has was offered');
  assertEqual(stage2.fillCalls[0].partial, null, 'the first write asked for both halves, as an auto-approved fill does');
  assertEqual(stage2.fillCalls[1].partial, 'password', 'the retry asked for the secret half only');
  assertEqual(stage2.fillCalls[1].originCanonical, ORIGIN, 'the retry is still bound to the paired origin (6.3)');
  assertEqual(stage2.pairing.state.fillReason, 'partial_fill_password_only', 'the outcome names the half it wrote');
  assertEqual(stage2.pairing.state.closeInfo.reason, 'credential_delivered', 'a write that did what it was told delivered the pairing');
  assertEqual(stage2.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and closed with 1000');
  assertEqual(stage2.pairing.state.closeInfo.detail, 'partial_fill_password_only', 'so the popup says the account half was left out');
  assertEqual(stage2.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'the ack byte reports that the secret landed');
  const stage2Ack = await openAck({ frameBytes: stage2.binaryFrames[0], ackKeyBytes: stage2.ackKeyBytes, sessionIdHex: SESSION_UUID });
  assertEqual(stage2Ack.status, ACK_STATUS_SUCCESS, 'the phone reads 0x00, not the 0x01 a username-only write earns');
  assertEqual(stage2.binaryFrames.length, 1, 'still exactly one binary frame (5.4.4)');
  assertEqual(stage2.pairing.state.credential, null, 'and the close blanked the credential like any other (10.3)');
  const stage2Event = fallbackEvent(stage2);
  assert(Boolean(stage2Event), 'the retry is emitted');
  assertEqual(stage2Event.reason, 'no_username_field', 'it names the refusal it worked around');
  assertEqual(stage2Event.action, 'password_only', 'and what it wrote instead');
  assertEqual(stage2.pairing.snapshot().fillFallback, 'no_username_field', 'the view carries it, which is where the fallback line comes from');
  assert(!JSON.stringify(stage2.pairing.snapshot()).includes(USERNAME), 'and the view still carries no credential value');

  // (h) the same shape with neither half present: a page with no password field and no username candidate. The
  // first refusal falls back to the username half, that half is refused too, and the pairing closes with the
  // reason the page actually gave last. Nothing is written, and the phone still gets exactly one failure ack.
  const neither = await offeredPairing([{ filled: false, fieldCount: 0, reason: 'no_password_field' }, stage2Refusal]);
  await neither.pairing.approve({ auto: true });
  assertEqual(neither.fillCalls.length, 2, 'both halves were attempted, in order');
  assertEqual(neither.pairing.state.fillReason, 'no_username_field', 'and the last refusal is what the popup is told');
  assertEqual(neither.pairing.state.closeInfo.reason, 'fill_failed', 'nothing was delivered');
  assertEqual(neither.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, 'with the retry code');
  assertEqual(neither.pairing.state.ackStatus, ACK_STATUS_FAILURE, 'and the phone is told the secret did not land');
  assertEqual(neither.binaryFrames.length, 1, 'exactly one ack');

  // (i) the fallback is reached only through a refusal: a page that accepted the full write is never retried
  // in a narrower mode, so the fallback cannot become a way to write one half on a page that wanted both.
  const fullOk = await offeredPairing({ filled: true, fieldCount: 2, passwordLanded: true, reason: null });
  await fullOk.pairing.approve({ auto: true });
  assertEqual(fullOk.fillCalls.length, 1, 'a full fill that worked is not retried');
  assert(fullOk.fillCalls.every((call) => call.partial === null), 'and no write in it asked for a single half');
  assert(!fallbackEvent(fullOk), 'with no fallback event');

  return 96;
}

/**
 * Case 9 (round 1.16): a refusal a person can resolve leaves the offer open.
 *
 * `ambiguous_password_fields` is the case the owner's staged logins actually produce — a page with two live
 * password fields — and until now the refusal also closed the pairing with 1013, so the person reading
 * "more than one password field" had no window left in which to pick one. This suite measures the four things
 * that have to be true for the offer to survive honestly: the credential is still held, no ack has gone out,
 * the window has been re-armed, and a later write can still land and spend the pairing exactly once.
 *
 * The autofill-reliability round adds the two page-side refusals that joined `OFFER_SURVIVING_REFUSALS`:
 * `ambiguous_username_fields` (the identifier half has more than one accepted candidate the tiebreak could not
 * separate) and `write_failed` (a field was there and the write did not stick). Both are measured against the
 * same four things, and each is resolved the way its own wording tells the person to: the username ambiguity
 * by naming a badge on the redrawn drawing, the failed write by pressing the half that does land.
 */
async function suiteOfferSurvivesRefusal() {
  const ambiguous = { filled: false, fieldCount: 0, reason: 'ambiguous_password_fields' };
  const run = await offeredPairing(ambiguous, { fillOfferSeconds: 45 });
  const before = run.pairing.state.credential;
  assert(before !== null && typeof before.password === 'string', 'the offer holds a credential before the refusal');

  const first = await run.pairing.approve({ partial: 'password' });
  assertEqual(first, false, 'the ambiguous write did not happen');
  assertEqual(run.pairing.state.phase, PHASE.OFFERING_FILL, 'and the offer is still open afterwards');
  assertEqual(run.pairing.state.fillReason, 'ambiguous_password_fields', 'with the page reason readable from the open state, not only from a close');
  assertEqual(run.pairing.state.closeInfo, null, 'nothing has closed, so there is no close to report');
  assertEqual(run.pairing.state.ackSent, false, 'no ack has been sent: the pairing has not been spent (§5.4.4)');
  assertEqual(run.binaryFrames.length, 0, 'no binary frame left the extension');
  assertEqual(run.socketCloses.length, 0, 'and no socket close was asked for');
  assertEqual(run.pairing.state.writesLanded, 0, 'nothing landed, so the credential is not spent');
  assertEqual(run.pairing.state.offerRefusals, 1, 'the refusal is counted, which is what the popup wording reads');
  assertEqual(run.pairing.state.fillAttempted, false, 'and an attempted-but-refused write is not recorded as an attempt');
  assertEqual(run.pairing.state.credential, before, 'the very same credential is still in hand');
  assertEqual(run.fillCalls.length, 1, 'the page was asked once');
  const reopened = run.emittedEvents.filter((event) => event.kind === 'fill_offer_reopened');
  assertEqual(reopened.length, 1, 'the reopening is emitted, so the popup can say it happened');
  assertEqual(reopened[0].reason, 'ambiguous_password_fields', 'and it names the refusal it is reopening after');

  // The window: armed once when the credential arrived, again after the refusal, from the configured length.
  const windows = run.scheduled.row_f ?? [];
  assertEqual(windows.length, 2, 'the row F timer was armed for the offer and re-armed after the refusal');
  assertEqual(windows[1], 45_000, 'the re-armed window is the 45 s the user configured');
  assertEqual(run.pairing.state.fillOfferMs, 45_000, 'and the pairing reports the window it armed, which is what the countdown reads');
  assert(run.pairing.state.fillOfferExpiresAtMs > Date.now() + 40_000, 'the countdown start is in the future');

  // The view the popup renders.
  const view = run.pairing.snapshot();
  assertEqual(view.fillReason, 'ambiguous_password_fields', 'the snapshot carries the refusal, which is new: before 1.16 a refusal was only readable from a close');
  assertEqual(view.offerRefusals, 1, 'and how many times it happened');
  assertEqual(view.fillOfferMs, 45_000, 'and the length of the window the popup counts down');
  assert(!JSON.stringify(view).includes(USERNAME) && !JSON.stringify(view).includes(PASSWORD), 'none of it names a value');

  // Resolve it: the person chooses the half, the write lands, and only now is the pairing spent.
  const secretWrite = { filled: true, fieldCount: 1, passwordLanded: true, reason: null };
  run.sink.fillCredential = async (request) => {
    run.fillCalls.push({ tabId: request.tabId, originCanonical: request.originCanonical, partial: request.partial ?? null });
    return secretWrite;
  };
  const landed = await run.pairing.approve({ partial: 'password' });
  assertEqual(landed, true, 'a targeted write after the refusal fills, which is the whole point of keeping the offer open');
  assertEqual(run.pairing.state.writesLanded, 1, 'that write is what spends the credential');
  assertEqual(run.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and it closes the pairing as delivered');
  assertEqual(run.pairing.state.ackStatus, ACK_STATUS_SUCCESS, 'with the success byte, because the secret landed');
  assertEqual(run.binaryFrames.length, 1, 'still exactly one ack for the whole pairing (§5.4.4)');
  assertEqual(run.pairing.state.credential, null, 'and close() blanked the credential (10.3)');
  assertEqual(run.pairing.state.fillOfferExpiresAtMs, null, 'with no offer left to count down');
  assertEqual(run.pairing.state.terminated, true, 'and the pairing is finished: one credential, one fill, one ack');
  assertEqual(run.fillCalls.length, 2, 'the page was asked twice in total: the refusal, then the chosen half');

  // The same four things for `ambiguous_username_fields`: the identifier half has more than one accepted
  // candidate and the form-context tiebreak could not separate them, so the automatic write refuses rather
  // than guess which one the account belongs to. The fixture carries the engine's own count field; the shell
  // needs nothing but the label to keep the offer open, and forwards the count nowhere.
  {
    const tied = { filled: false, fieldCount: 0, reason: 'ambiguous_username_fields', ambiguousUsernameFields: 2 };
    const amb = await offeredPairing(tied, { fillOfferSeconds: 45 });
    const beforeAmb = amb.pairing.state.credential;
    assert(beforeAmb !== null && typeof beforeAmb.username === 'string', 'the offer holds a credential before the username ambiguity');
    const firstAmb = await amb.pairing.approve();
    assertEqual(firstAmb, false, 'the ambiguous username write did not happen');
    assertEqual(amb.pairing.state.phase, PHASE.OFFERING_FILL, 'and the offer is still open afterwards');
    assertEqual(amb.pairing.state.fillReason, 'ambiguous_username_fields', 'with the page reason readable from the open state');
    assertEqual(amb.pairing.state.closeInfo, null, 'nothing has closed, so there is no close to report');
    assertEqual(amb.pairing.state.ackSent, false, 'no ack has been sent: the pairing has not been spent');
    assertEqual(amb.binaryFrames.length, 0, 'no binary frame left the extension');
    assertEqual(amb.socketCloses.length, 0, 'and no socket close was asked for');
    assertEqual(amb.pairing.state.writesLanded, 0, 'nothing landed, so the credential is not spent');
    assertEqual(amb.pairing.state.offerRefusals, 1, 'the refusal is counted, which is what the popup wording reads');
    assertEqual(amb.pairing.state.fillAttempted, false, 'and an attempted-but-refused write is not recorded as an attempt');
    assertEqual(amb.pairing.state.credential, beforeAmb, 'the very same credential is still in hand');
    assertEqual(amb.fillCalls.length, 1, 'the page was asked once');
    const reopenedAmb = amb.emittedEvents.filter((event) => event.kind === 'fill_offer_reopened');
    assertEqual(reopenedAmb.length, 1, 'the reopening is emitted, so the popup can say it happened');
    assertEqual(reopenedAmb[0].reason, 'ambiguous_username_fields', 'and it names the refusal it is reopening after');
    const windowsAmb = amb.scheduled.row_f ?? [];
    assertEqual(windowsAmb.length, 2, 'the row F timer was armed for the offer and re-armed after the refusal');
    assertEqual(windowsAmb[1], 45_000, 'the re-armed window is the 45 s the user configured');
    const viewAmb = amb.pairing.snapshot();
    assertEqual(viewAmb.fillReason, 'ambiguous_username_fields', 'the snapshot carries the refusal');
    assertEqual(viewAmb.offerRefusals, 1, 'and how many times it happened');
    assert(!JSON.stringify(viewAmb).includes(USERNAME) && !JSON.stringify(viewAmb).includes(PASSWORD), 'none of it names a value');

    // Resolve it the way the refusal asks for: the reopening redrew the badges, and a fresh choice against
    // that drawing is what makes the write checkable. The chosen field has to travel into the write.
    const chosen = amb.pairing.selectTarget({ kind: 'username', ordinal: 0 });
    assertEqual(chosen.ok, true, 'the redrawn drawing accepts the username choice');
    const usernameWrite = { filled: true, fieldCount: 1, passwordLanded: true, reason: null };
    amb.sink.fillCredential = async (request) => {
      amb.fillCalls.push({ tabId: request.tabId, originCanonical: request.originCanonical, partial: request.partial ?? null, target: request.target ?? null });
      return usernameWrite;
    };
    const landedAmb = await amb.pairing.approve();
    assertEqual(landedAmb, true, 'the chosen username write lands, which is the whole point of keeping the offer open');
    assertEqual(amb.fillCalls[1].target.kind, 'username', 'the write carried the chosen field');
    assertEqual(amb.fillCalls[1].partial, null, 'and it was a full write, not a half button');
    assertEqual(amb.pairing.state.writesLanded, 1, 'that write is what spends the credential');
    assertEqual(amb.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and it closes the pairing as delivered');
    assertEqual(amb.binaryFrames.length, 1, 'still exactly one ack for the whole pairing (§5.4.4)');
    assertEqual(amb.pairing.state.credential, null, 'and close() blanked the credential (10.3)');
    assertEqual(amb.pairing.state.terminated, true, 'one credential, one fill, one ack');
  }

  // And the same four things for `write_failed`: the field was there, the write did not stick — the page
  // cleared it or the field detached mid-write. The fixture carries the engine's shape: a half can already
  // have landed (`fieldCount: 1`) while the refusal still spends nothing, because what spends the credential
  // is a write that landed, not a write that was tried.
  {
    const failed = { filled: false, fieldCount: 1, passwordLanded: false, reason: 'write_failed' };
    const wf = await offeredPairing(failed, { fillOfferSeconds: 45 });
    const beforeWf = wf.pairing.state.credential;
    assert(beforeWf !== null && typeof beforeWf.password === 'string', 'the offer holds a credential before the failed write');
    const firstWf = await wf.pairing.approve();
    assertEqual(firstWf, false, 'the failed write did not happen');
    assertEqual(wf.fillCalls[0].partial, null, 'and it asked for both halves: the refusal is a page refusal, not a half button');
    assertEqual(wf.pairing.state.phase, PHASE.OFFERING_FILL, 'and the offer is still open afterwards');
    assertEqual(wf.pairing.state.fillReason, 'write_failed', 'with the page reason readable from the open state');
    assertEqual(wf.pairing.state.closeInfo, null, 'nothing has closed, so there is no close to report');
    assertEqual(wf.pairing.state.ackSent, false, 'no ack has been sent: the pairing has not been spent');
    assertEqual(wf.binaryFrames.length, 0, 'no binary frame left the extension');
    assertEqual(wf.pairing.state.writesLanded, 0, 'a half that landed before the failure does not spend the credential');
    assertEqual(wf.pairing.state.offerRefusals, 1, 'the refusal is counted, which is what the popup wording reads');
    assertEqual(wf.pairing.state.credential, beforeWf, 'the very same credential is still in hand');
    const reopenedWf = wf.emittedEvents.filter((event) => event.kind === 'fill_offer_reopened');
    assertEqual(reopenedWf.length, 1, 'the reopening is emitted, so the popup can say it happened');
    assertEqual(reopenedWf[0].reason, 'write_failed', 'and it names the refusal it is reopening after');
    const windowsWf = wf.scheduled.row_f ?? [];
    assertEqual(windowsWf.length, 2, 'the row F timer was armed for the offer and re-armed after the refusal');
    assertEqual(windowsWf[1], 45_000, 'the re-armed window is the 45 s the user configured');
    const viewWf = wf.pairing.snapshot();
    assertEqual(viewWf.fillReason, 'write_failed', 'the snapshot carries the refusal');
    assert(!JSON.stringify(viewWf).includes(USERNAME) && !JSON.stringify(viewWf).includes(PASSWORD), 'none of it names a value');

    // Resolve it: the person presses the half the page does have, and the write lands.
    const retryWrite = { filled: true, fieldCount: 1, passwordLanded: true, reason: null };
    wf.sink.fillCredential = async (request) => {
      wf.fillCalls.push({ tabId: request.tabId, originCanonical: request.originCanonical, partial: request.partial ?? null });
      return retryWrite;
    };
    const landedWf = await wf.pairing.approve({ partial: 'password' });
    assertEqual(landedWf, true, 'the retry after the failure lands, which is the whole point of keeping the offer open');
    assertEqual(wf.fillCalls[1].partial, 'password', 'the retry wrote the half that landed');
    assertEqual(wf.pairing.state.writesLanded, 1, 'that write is what spends the credential');
    assertEqual(wf.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'and it closes the pairing as delivered');
    assertEqual(wf.binaryFrames.length, 1, 'still exactly one ack for the whole pairing (§5.4.4)');
    assertEqual(wf.pairing.state.credential, null, 'and close() blanked the credential (10.3)');
    assertEqual(wf.pairing.state.terminated, true, 'one credential, one fill, one ack');
  }
  return 85;
}

/**
 * Case 10 (round 1.16): the offer window is a user setting on the relay's own row F range.
 *
 * The numbers that matter here are not the length itself but where it comes from and what bounds it: the
 * setting is validated and stored by `config.js`, read back by the UI, handed to the pairing that arms the
 * window, and capped by the pairing's own remaining lifetime (§5.3.1 rule 3). `EXT_ROW_F_ACK_MS` — the 10 s
 * deadline this shell mirrors from the protocol — stays what the protocol says.
 */
async function suiteOfferWindow() {
  assertEqual(FILL_OFFER_SECONDS_DEFAULT, 45, 'the shipped default is 45 s, the top of the row F range');
  assertEqual(FILL_OFFER_SECONDS_MIN, 5, 'the floor matches 5.3.1 rule 6');
  assertEqual(FILL_OFFER_SECONDS_MAX, 120, 'and the ceiling');
  assertEqual(EXT_ROW_F_ACK_MS, 10_000, 'the mirrored row F deadline is unchanged by the setting');

  // The setting round-trips through storage: a value that is accepted but not written is a setting that lies.
  const storage = fakeStorage();
  const saved = await saveConfig(storage, { relayUrl: RELAY, extToken: TOKEN, fillOfferSeconds: 30, copyPasswordToClipboard: true });
  assertEqual(saved.fillOfferSeconds, 30, 'saveConfig accepts an in-range window');
  assertEqual(storage._data[STORAGE_KEY].fillOfferSeconds, 30, 'and writes it to chrome.storage.local');
  assertEqual(storage._data[STORAGE_KEY].copyPasswordToClipboard, true, 'the clipboard opt-in is stored the same way');
  const loaded = await loadConfig(storage);
  assertEqual(loaded.fillOfferSeconds, 30, 'a load reads it back');
  assertEqual(loaded.copyPasswordToClipboard, true, 'and reads the opt-in back');

  assertEqual(normalizeConfig({ relayUrl: RELAY, extToken: TOKEN }).fillOfferSeconds, FILL_OFFER_SECONDS_DEFAULT, 'a config that never set it gets the default');
  for (const edge of [FILL_OFFER_SECONDS_MIN, FILL_OFFER_SECONDS_MAX]) {
    assertEqual(normalizeConfig({ relayUrl: RELAY, extToken: TOKEN, fillOfferSeconds: edge }).fillOfferSeconds, edge, `${edge} s is inside the range`);
  }
  for (const bad of [4, 121, 0, -1, 7.5, '45', true, {}]) {
    let refused = false;
    try {
      normalizeConfig({ relayUrl: RELAY, extToken: TOKEN, fillOfferSeconds: bad });
    } catch {
      refused = true;
    }
    assert(refused, `${JSON.stringify(bad)} is refused rather than coerced, so a setting cannot say 45 and behave as something else`);
  }

  const patched = await saveConfig(fakeStorage({ [STORAGE_KEY]: { relayUrl: RELAY, extToken: TOKEN, fillOfferSeconds: 30 } }), { sessionTtlSeconds: 90 });
  assertEqual(patched.fillOfferSeconds, 30, 'a patch that does not mention the window keeps the stored one');

  // The window reaches the timer a pairing actually arms.
  const measuredWindows = [];
  for (const seconds of [5, 45, 120]) {
    const run = await offeredPairing({ filled: false, fieldCount: 0, reason: 'origin_changed' }, { fillOfferSeconds: seconds });
    const armed = (run.scheduled.row_f ?? [])[0];
    // The session is built with 60 s of lifetime in the harness, so a 120 s request is capped, not ignored.
    assert(typeof armed === 'number' && armed > 0, `${seconds} s: a window is armed`);
    assert(armed <= seconds * 1000, `${seconds} s: the armed window is no longer than the setting`);
    assert(armed <= 60_000, `${seconds} s: and never past the pairing's own remaining lifetime (5.3.1 rule 3)`);
    if (seconds <= 45) assertEqual(armed, seconds * 1000, `${seconds} s: within the session lifetime the setting is used exactly`);
    else measuredWindows.push(armed);
  }
  assert(measuredWindows[0] < 120_000, 'a 120 s window on a 60 s pairing is cut to the pairing, not honoured past it');

  // Run 16: the relay's own row-F window, which the worker reads from /health at pairing start, cuts the
  // offer to the deadline that will actually end the pairing. Without it, a relay left at its own default
  // closed pairings inside an offer the popup had already promised.
  const relayShort = await offeredPairing({ filled: false, fieldCount: 0, reason: 'origin_changed' }, { fillOfferSeconds: 45, relayAckMs: 10_000 });
  assertEqual((relayShort.scheduled.row_f ?? [])[0], 10_000, 'a relay ack window shorter than the setting cuts the offer to it');
  assertEqual(relayShort.pairing.state.fillOfferMs, 10_000, 'and the countdown reads the clamped window, so the popup never promises what the relay will not honour');
  const relayLong = await offeredPairing({ filled: false, fieldCount: 0, reason: 'origin_changed' }, { fillOfferSeconds: 10, relayAckMs: 45_000 });
  assertEqual((relayLong.scheduled.row_f ?? [])[0], 10_000, 'a relay window longer than the setting leaves the setting alone');
  const relayUnknown = await offeredPairing({ filled: false, fieldCount: 0, reason: 'origin_changed' }, { fillOfferSeconds: 10, relayAckMs: null });
  assertEqual((relayUnknown.scheduled.row_f ?? [])[0], 10_000, 'a health read that learned nothing clamps nothing');
  const relaySnapshot = relayShort.pairing.snapshot();
  assertEqual(relaySnapshot.relayAckMs, 10_000, 'the snapshot carries the relay window, so the popup can tell the two cuts apart');

  // The cap lives in one place. `armOffer` cuts the window to what the pairing has left and arms both the
  // countdown and the timer from that single number; a second cap somewhere else is two chances for the popup
  // to count down one length while the pairing closes on another.
  const PAIRING_SRC = readFileSync(fileURLToPath(new URL('../background/pairing-state.js', import.meta.url)), 'utf8');
  const armOfferAt = PAIRING_SRC.indexOf('const armOffer = () =>');
  const armOfferBody = PAIRING_SRC.slice(armOfferAt, armOfferAt + 900);
  assert(armOfferAt >= 0, 'pairing-state.js arms the offer in one function');
  assert(armOfferBody.includes('Math.min(fillOfferMs(), lifetime, relayAckMs())') && armOfferBody.includes("armCapped('row_f'"),
    'the window is capped where it is armed, by the function that caps every phase deadline (5.3.1 rule 3) and by the relay\'s own row-F window');
  assert(armOfferBody.includes('state.fillOfferExpiresAtMs = now() + window') && armOfferBody.includes('state.fillOfferMs = window'),
    'the countdown the popup draws and the timer that closes the pairing come from the same number');
  assertEqual((PAIRING_SRC.match(/Math\.min\(fillOfferMs\(\)/g) ?? []).length, 1, 'and the cap is written once in the file, not twice');

  // The wiring a browser would use: the worker hands the config value to the pairing, and both UI pages read
  // it back rather than restating it.
  const WORKER = readFileSync(fileURLToPath(new URL('../background/service-worker.js', import.meta.url)), 'utf8');
  assert(/fillOfferSeconds: config\.fillOfferSeconds/.test(WORKER), 'publicConfig reports the window back to the pages');
  assert(/get fillOfferSeconds\(\)/.test(WORKER), 'the pairing reads it live, so a save during a pairing reaches the next offer');
  assert(/active\.fillOfferSeconds = config\.fillOfferSeconds/.test(WORKER), 'config:set updates the running pairing');
  assert(/fetchRelayAckSeconds/.test(WORKER) && /relayAckMs: relayAckSeconds === null \? null : relayAckSeconds \* 1000/.test(WORKER),
    'the worker reads the relay\'s own row-F window from /health before the session and hands it to the pairing as the clamp');
  // These two pins match the import lists loosely - names may be added beside the pinned ones (L15 put
  // the TTL bounds into both pages' imports) - but each constant and the module path are still exact,
  // so a rename on either side fails here.
  const popupJs = readFileSync(fileURLToPath(new URL('../popup/popup.js', import.meta.url)), 'utf8');
  assert(/config\.fillOfferSeconds/.test(popupJs), 'the popup reads the window from the worker instead of hardcoding it');
  assert(/import \{[^}]*\bFILL_OFFER_SECONDS_DEFAULT\b[^}]*\} from '\.\.\/background\/config\.js'/.test(popupJs), 'and its fallback is the same default the worker uses');
  const optionsJs = readFileSync(fileURLToPath(new URL('../options/options.js', import.meta.url)), 'utf8');
  assert(/fillOfferSeconds: offerSeconds/.test(optionsJs), 'the options page saves what its field says');
  assert(/import \{[^}]*\bFILL_OFFER_SECONDS_DEFAULT\b[^}]*\bFILL_OFFER_SECONDS_MAX\b[^}]*\bFILL_OFFER_SECONDS_MIN\b[^}]*\} from '\.\.\/background\/config\.js'/.test(optionsJs), 'and checks it against the bounds it imported, not a copy of them');
  const optionsHtml = readFileSync(fileURLToPath(new URL('../options/options.html', import.meta.url)), 'utf8');
  assert(/id="offerSeconds"/.test(optionsHtml), 'the window is editable on the options page');
  assert(/ACK_TIMEOUT_SECONDS/.test(optionsHtml), 'and the page says the relay has its own copy of this deadline');

  // Run 18: the owner's round-3 field report. Untick "Fill the page as soon as the credential arrives" and
  // the popup promises the full configured window - "claims we have 40-45 seconds" - but the pairing ends
  // at the relay's own 10 s. That is exactly the shape of a /health read that learned nothing (a relay
  // older than run 16's ack_timeout_seconds field, or a read that failed): relayAckMs() clamps nothing,
  // the countdown counts from the setting, and no line says the relay may end it sooner. pairing-state.js
  // has always held that an unreachable health read "clamps nothing and the UI's caveat stands"; the popup
  // has to stand that caveat, in the offer state and in the notes that make the promise.
  assertEqual(relayUnknown.pairing.snapshot().relayAckMs, null, 'an unknown relay window reaches the popup as null, so the popup can tell "unknown" from "cut"');
  const unknownNoteAt = popupJs.indexOf('const RELAY_WINDOW_UNKNOWN_NOTE');
  assert(unknownNoteAt >= 0, 'the popup names the unknown-window caveat instead of staying silent about it');
  const unknownNote = popupJs.slice(unknownNoteAt, popupJs.indexOf(';', unknownNoteAt));
  assert(/10 s by default/.test(unknownNote) && /ACK_TIMEOUT_SECONDS/.test(unknownNote),
    'the caveat names the relay\'s own default deadline and the setting that raises it, so the sentence is actionable');
  const fillStateAt = popupJs.indexOf("el('fillState').textContent");
  const fillStateBlock = popupJs.slice(fillStateAt, fillStateAt + 1400);
  assert(/typeof snapshot\.relayAckMs !== 'number'/.test(fillStateBlock),
    'the offer state adds the caveat whenever the snapshot\'s relay window is not a number - null and undefined both');
  assert(fillStateBlock.includes('RELAY_WINDOW_UNKNOWN_NOTE'),
    'and it adds it from the named caveat, the one the pairing-state comment promises the UI stands');
  assert(/cannot read/.test(popupJs.slice(popupJs.indexOf('const AUTOFILL_NOTE'), popupJs.indexOf('const OFFER_WINDOW_NOTE'))),
    'the autofill note no longer promises an unconditional cut: it says what happens when the relay\'s window cannot be read');
  assert(/cannot read/.test(popupJs.slice(popupJs.indexOf('const OFFER_WINDOW_NOTE'), popupJs.indexOf('const COPY_SETTING_NOTE'))),
    'and the offer-window note says the same');
  return 59;
}

/**
 * Case 11 (round 1.16): the clipboard opt-in, measured in the two ways it can be wrong.
 *
 * Half of this suite calls the config layer for real — a copy setting that defaults on, or that a page can set
 * without a confirmation, is a password leaving the product by accident. The other half reads the shipped
 * source, the same method `logging.test.mjs` uses for the worker's wiring: the gates live inside a
 * `chrome.runtime` message handler that this harness cannot invoke (it needs a real popup sender and a real
 * credential), so what is checkable here is that the gates exist, in an order that refuses before it reads, and
 * that no path from the value leads to a log line or to a new manifest permission.
 */
async function suiteClipboard() {
  // The shipped source, read as text: the parts under test here are message-handler gates that need a real
  // popup sender and a real sealed credential to exercise, so the honest measurement is the shape of the code.
  const CONFIG_SRC = readFileSync(fileURLToPath(new URL('../background/config.js', import.meta.url)), 'utf8');
  const WORKER = WORKER_LINES.join('\n');
  const POPUP = readFileSync(fileURLToPath(new URL('../popup/popup.js', import.meta.url)), 'utf8');
  const OPTIONS = readFileSync(fileURLToPath(new URL('../options/options.js', import.meta.url)), 'utf8');

  // (a) the setting is opt-in and never coerced.
  assertEqual(normalizeConfig({ relayUrl: RELAY, extToken: TOKEN }).copyPasswordToClipboard, false, 'copying is off in a config that never mentioned it');
  assert(/copyPasswordToClipboard: raw\.copyPasswordToClipboard === true/.test(CONFIG_SRC), 'and it is read as `=== true`, the shape that cannot be satisfied by a truthy value');
  assertEqual(normalizeConfig({ relayUrl: RELAY, extToken: TOKEN, copyPasswordToClipboard: true }).copyPasswordToClipboard, true, 'only a literal true turns it on');
  for (const notOn of ['true', 1, 'yes', {}, [], 'on']) {
    assertEqual(
      normalizeConfig({ relayUrl: RELAY, extToken: TOKEN, copyPasswordToClipboard: notOn }).copyPasswordToClipboard,
      false,
      `${JSON.stringify(notOn)} does not turn it on: a privilege is not granted by a truthy value`,
    );
  }

  // (b) it persists. `saveConfig` returns the normalized object whether or not the key is written, so a
  // setting missing from the written key list looks accepted and behaves as unset on the next pairing.
  const store = fakeStorage();
  await saveConfig(store, { relayUrl: RELAY, extToken: TOKEN, copyPasswordToClipboard: true, fillOfferSeconds: 45 });
  assertEqual(store._data[STORAGE_KEY].copyPasswordToClipboard, true, 'a saved opt-in is in chrome.storage.local');
  const kept = await saveConfig(store, { sessionTtlSeconds: 90 });
  assertEqual(kept.copyPasswordToClipboard, true, 'a later save that never mentions it keeps it');
  const writtenKeys = CONFIG_SRC.slice(CONFIG_SRC.indexOf('await storage.local.set('));
  assert(/copyPasswordToClipboard: normalized\.copyPasswordToClipboard/.test(writtenKeys), 'the written key list names it');
  assert(/fillOfferSeconds: normalized\.fillOfferSeconds/.test(writtenKeys), 'and names the offer window too');

  // (c) the worker handler refuses before it reads, and its refusal is addressed.
  const handlerStart = WORKER_LINES.findIndex((line) => line.includes("'pair:copyPassword':"));
  assert(handlerStart >= 0, 'the worker has a copy handler');
  const handler = WORKER_LINES.slice(handlerStart, handlerStart + 20).join('\n');
  const cuts = [
    ["if (active === null) return { ok: false, error: 'no_pairing' }", 'no pairing'],
    ["sender.url !== POPUP_PAGE_URL", 'a caller that is not the popup page'],
    ["config.copyPasswordToClipboard !== true", 'the setting being off'],
    ["PHASE.OFFERING_FILL", 'an offer that is not open'],
    ["pairing.state.credential === null", 'no credential in hand'],
    ["no_password_in_offer", 'an offer holding no password'],
  ];
  let previous = -1;
  for (const [needle, what] of cuts) {
    const at = handler.indexOf(needle);
    assert(at >= 0, `the handler refuses ${what}`);
    assert(at > previous, `the ${what} check runs after the one before it: every gate runs before the password is read`);
    previous = at;
  }
  const returnLine = handler.slice(handler.indexOf('const password ='));
  assert(/return \{ ok: true, password \}/.test(returnLine), 'only the last line hands anything back');
  const logCalls = handler.match(/log\.(?:info|warn)\([^)]*\)/g) ?? [];
  assertEqual(logCalls.length, 1, 'the handler logs exactly one line, before it answers');
  assert(!logCalls[0].includes('credential') && !logCalls[0].includes('password.length') && !logCalls[0].includes('origin'),
    'and that line carries no variable, no length and no origin: the only password-shaped text in it is the fixed label');
  assert(handler.includes("log.info('copy_password', safeLogFields({ action: 'copy_password' }))"), 'it is a fixed action label through the field whitelist');
  assert(!SAFE_LOG_FIELDS.includes('password') && !SAFE_LOG_FIELDS.includes('credential'), 'and safeLogFields has no key a password could travel through');
  assert(!SAFE_LOG_FIELDS.includes('token'), 'nor one a relay token could travel through');

  // (d) no new permission, and the write happens only in the page the person clicked.
  const manifest = JSON.parse(readFileSync(fileURLToPath(new URL('../manifest.json', import.meta.url)), 'utf8'));
  assert(!JSON.stringify(manifest.permissions).includes('clipboard'), 'the manifest gains no clipboard permission');
  assert(
    WORKER.split('\n').every((line) => !line.includes('navigator.clipboard') || /^\s*(\/\/|\*)/.test(line)),
    'the service worker mentions the clipboard in prose only: no clipboard call in its code (that would need clipboardWrite plus an offscreen document)',
  );
  const popupClipboardLines = POPUP.split('\n').filter((line) => line.includes('navigator.clipboard.writeText'));
  assertEqual(
    popupClipboardLines.filter((line) => !/^\s*(\/\/|\*)/.test(line)).length,
    2,
    'the popup writes the clipboard in exactly two places: the copy, and the clear',
  );
  assertEqual(popupClipboardLines.length, 3, 'the popup file mentions the clipboard API three times in all');
  assert(popupClipboardLines.some((line) => /^\s*(\/\/|\*)/.test(line)), 'and the third mention is in a comment, not a third write');
  assert(!/^\s*let copiedPassword/m.test(POPUP), 'and the popup holds no module-level copy of the value');

  // (e) a checkbox tick alone cannot enable it, on either page.
  const copyChangeStart = POPUP.indexOf("el('copyPasswordSetting').addEventListener('change'");
  const copyChangeBlock = POPUP.slice(copyChangeStart, POPUP.indexOf("el('copyConfirm').addEventListener", copyChangeStart));
  assert(copyChangeBlock.includes('copyPasswordToClipboard: false'), 'the popup can save the setting off on its own');
  assert(!copyChangeBlock.includes('copyPasswordToClipboard: true'), 'but checking the box does not save it on');
  assert(copyChangeBlock.includes("el('copyConfirm').hidden = false"), 'it only reveals the Confirm button');
  const confirmBlock = POPUP.slice(POPUP.indexOf("el('copyConfirm').addEventListener"), POPUP.indexOf("el('copyConfirm').addEventListener") + 500);
  assert(confirmBlock.includes('config: { copyPasswordToClipboard: true }'), 'and Confirm is the only thing that sends it');
  const toggleStart = OPTIONS.indexOf("el('copyToggle').addEventListener");
  const toggleBlock = OPTIONS.slice(toggleStart, toggleStart + 1300);
  assert(/if \(wanted && el\('copyAck'\)\.checked !== true\)/.test(toggleBlock), 'the options page refuses an unacknowledged enable');
  assert(toggleBlock.indexOf("setStatus('copyState', COPY_STATE.refused") < toggleBlock.indexOf("type: 'config:set'"), 'the refusal returns before any save');
  assert(/if \(copySettingOn\) el\('copyAck'\)\.checked = false/.test(toggleBlock), 'and the tick is cleared after an enable, so the next one has to be read again');
  assert(toggleBlock.includes("el('copyPasswordToClipboard').checked !== true"), 'the checkbox itself is read-only: the button is what flips it');

  // (f) the copy control only exists while there is something to copy.
  const copyButtonLine = POPUP.split('\n').find((line) => line.includes("el('copyPassword').hidden ="));
  assert(typeof copyButtonLine === 'string' && copyButtonLine.includes('copySettingOn') && copyButtonLine.includes('hasPassword'),
    'the popup hides *Copy password* unless the setting is on and the offer holds a password');
  return 47;
}

/**
 * Round 1.17, the drawing and the choice (`pairing-state.js`).
 *
 * A badge is a promise about a write this pairing could perform, so the state machine — not the page — decides
 * what may be promised and what may be chosen. What this suite measures is that the page is only ever *asked*
 * for counts, that a choice is checked against this pairing's own counts, and that a drawing never outlives the
 * pairing that drew it.
 */
async function suiteTargetsDrawn() {
  const ok = { filled: true, fieldCount: 2, passwordLanded: true, reason: null };

  // (a) A pairing that holds nothing marks nothing, and it never reaches the page.
  const waiting = await offeredPairing(ok, { offerCredential: false });
  const refused = await waiting.pairing.annotateTargets();
  assertEqual(refused.ok, false, 'a pairing with no credential cannot mark the page');
  assertEqual(refused.error, 'no_credential_offered', 'and it says so with a label, not by drawing an empty set');
  assertEqual(waiting.annotateCalls.length, 0, 'no injection ran: the page was never touched');
  assertEqual(waiting.pairing.snapshot().targets, null, 'and nothing is recorded as marked');

  // (b) An open offer asks the page for counts, and the only facts sent are which halves exist.
  const run = await offeredPairing(ok, { fillOfferSeconds: 45 });
  const drawn = await run.pairing.annotateTargets();
  assertEqual(drawn.ok, true, 'an offer holding a credential can be drawn');
  assertEqual(run.annotateCalls.length, 1, 'one pass over the paired tab');
  assertEqual(run.annotateCalls[0].tabId, 7, 'on the tab this pairing is on');
  assertEqual(run.annotateCalls[0].originCanonical, ORIGIN, 'bound to the paired origin (6.3)');
  assertEqual(run.annotateCalls[0].hasUsername, true, 'the page is told an account half exists');
  assertEqual(run.annotateCalls[0].hasPassword, true, 'and that a password half exists');
  assert(!JSON.stringify(run.annotateCalls[0]).includes(PASSWORD), 'the drawing request carries no password');
  assert(!JSON.stringify(run.annotateCalls[0]).includes(USERNAME), 'and no username either');
  const recorded = run.pairing.snapshot().targets;
  assertEqual(recorded.password, 1, 'the password count the page reported is what the pairing records');
  assertEqual(recorded.username, 1, 'and so is the account count');
  const annotatedEvent = run.emittedEvents.find((event) => event.kind === 'targets_annotated');
  assert(annotatedEvent !== undefined, 'the view layer is told a drawing happened');
  assertEqual(annotatedEvent.fieldCount, 2, 'as a count of fields');
  assert(!('password' in annotatedEvent) && !('username' in annotatedEvent), 'and never as a value or a field name');

  // (c) A choice is a position in this pairing's own list. The page names a badge; it does not name the bar the
  // badge is measured against.
  const chosen = run.pairing.selectTarget({ kind: 'password', ordinal: 0, expectedFieldCount: 99 });
  assertEqual(chosen.ok, true, 'the first password badge is a legal choice');
  assertEqual(run.pairing.state.targetChoice.kind, 'password', 'the choice records the kind');
  assertEqual(run.pairing.state.targetChoice.ordinal, 0, 'and the position');
  assertEqual(run.pairing.state.targetChoice.expectedFieldCount, 1, 'with this pairing\'s own count, not the 99 the page supplied');
  const range = run.pairing.selectTarget({ kind: 'password', ordinal: 3 });
  assertEqual(range.error, 'target_range', 'a position outside the drawn list names nothing');
  assertEqual(run.pairing.state.targetChoice.ordinal, 0, 'and a refused choice leaves the accepted one alone');
  assertEqual(run.pairing.selectTarget({ kind: 'otp', ordinal: 0 }).error, 'target_shape', 'a kind this shell does not know is refused');
  assertEqual(run.pairing.selectTarget({ kind: 'password', ordinal: '0' }).error, 'target_range', 'a position that is not a whole number is refused');
  assertEqual(TARGET_KINDS.length, 2, 'the kinds are exactly the two halves a credential has');
  assert(!TARGET_KINDS.includes('otp'), 'so an otp badge is not a thing this shell can promise');

  // (d) A half the credential does not hold cannot be promised.
  const pwOnly = await offeredPairing(ok, { credential: { username: '', password: PASSWORD } });
  await pwOnly.pairing.annotateTargets();
  assertEqual(pwOnly.annotateCalls[0].hasUsername, false, 'a credential with no account half tells the page so');
  assertEqual(pwOnly.pairing.selectTarget({ kind: 'username', ordinal: 0 }).error, 'target_unavailable', 'and its badge is refused: there is no account to write');

  // (e) A choice before any drawing is a position in a list nobody counted.
  const early = await offeredPairing(ok);
  assertEqual(early.pairing.selectTarget({ kind: 'password', ordinal: 0 }).error, 'target_stale', 'choosing before a drawing is refused');
  assertEqual(early.pairing.state.targetChoice, null, 'and nothing is recorded as chosen');

  // (f) A fresh drawing invalidates a choice made against the counts it replaces.
  await run.pairing.annotateTargets();
  assertEqual(run.pairing.state.targetChoice, null, 'a redraw drops a choice made against the previous counts');
  assertEqual(run.annotateCalls.length, 2, 'and the redraw is a second read of the page, not a replay of the first');

  // (g) A drawing never outlives the pairing.
  const ended = await offeredPairing(ok, { closeDuringAnnotate: true });
  const late = await ended.pairing.annotateTargets();
  assertEqual(late.ok, false, 'a drawing that finishes after the pairing ended is refused');
  assertEqual(late.error, 'pairing_closed', 'with the reason a view can show');
  assertEqual(ended.pairing.snapshot().targets, null, 'and it records nothing on a closed pairing');
  assert(ended.clearCalls.length >= 2, 'both the close and the late pass asked for the marks to come off');
  const closed = await offeredPairing(ok);
  closed.pairing.close('user_denied', CLOSE_CODE_NORMAL);
  assertEqual(closed.clearCalls.length, 1, 'closing asks for the drawing to be taken off the page');
  assertEqual(closed.clearCalls[0].tabId, 7, 'on the tab it was drawn on');
  assertEqual(closed.pairing.snapshot().targets, null, 'and the pairing keeps no counts after close');
  assertEqual(closed.pairing.snapshot().targetChoice, null, 'and keeps no choice');
  assertEqual((await closed.pairing.annotateTargets()).error, 'pairing_closed', 'a closed pairing marks nothing at all');
  return 42;
}

/**
 * Round 1.17, the chosen field reaching the write.
 *
 * A choice only matters if it arrives at the one place that can honour it — the injected write — and if the
 * refusal that means "the page moved under your choice" behaves like the ambiguous-password refusal it is the
 * page-side twin of: nothing was written, so the offer stands and the person can choose again.
 */
async function suiteTargetedWrite() {
  const filledOutcome = { filled: true, fieldCount: 1, passwordLanded: true, reason: null };

  // (a) The chosen field reaches the write, with the count it was chosen against.
  const run = await offeredPairing(filledOutcome, { fillOfferSeconds: 45 });
  await run.pairing.annotateTargets();
  run.pairing.selectTarget({ kind: 'password', ordinal: 0 });
  assertEqual(await run.pairing.approve({ partial: 'password' }), true, 'the write into the chosen field happened');
  assertEqual(run.fillCalls[0].partial, 'password', 'with the half the button named');
  assertEqual(run.fillCalls[0].target.kind, 'password', 'into the kind the person pressed');
  assertEqual(run.fillCalls[0].target.ordinal, 0, 'at the position they pressed');
  assertEqual(run.fillCalls[0].target.expectedFieldCount, 1, 'and the count that choice was made against');

  // (b) A press and a choice that disagree about the half: the press is the later, more specific instruction.
  const clash = await offeredPairing(filledOutcome, { fillOfferSeconds: 45 });
  await clash.pairing.annotateTargets();
  clash.pairing.selectTarget({ kind: 'username', ordinal: 0 });
  await clash.pairing.approve({ partial: 'password' });
  assertEqual(clash.fillCalls[0].target, null, '*Fill password only* does not write into a chosen account field');
  assertEqual(clash.pairing.state.targetChoice, null, 'and the contradicted choice is dropped rather than kept for later');

  // (c) The automatic path keeps its fallback, and the fallback does not inherit a target it cannot describe.
  const auto = await offeredPairing([
    { filled: false, fieldCount: 0, reason: 'no_username_field' },
    { filled: true, fieldCount: 1, passwordLanded: true, reason: null },
  ], { fillOfferSeconds: 45 });
  await auto.pairing.annotateTargets();
  auto.pairing.selectTarget({ kind: 'password', ordinal: 0 });
  assertEqual(await auto.pairing.approve({ auto: true }), true, 'the auto fill still fell back to the half the page has');
  assertEqual(auto.fillCalls[0].target.kind, 'password', 'the first write carried the chosen field');
  assertEqual(auto.fillCalls[1].partial, 'password', 'the fallback wrote the password half');
  assertEqual(auto.fillCalls[1].target.kind, 'password', 'and kept the chosen field for that half, because they agree');

  // (d) `target_changed`: the page moved under the choice. Nothing was written, so the offer stands (1.17,
  // §12k rule 1 applied to a choice), the stale choice is dropped, and the page is drawn again.
  const moved = [
    { filled: false, fieldCount: 0, reason: 'target_changed' },
    { filled: true, fieldCount: 1, passwordLanded: true, reason: null },
  ];
  const stale = await offeredPairing(moved, { fillOfferSeconds: 45 });
  await stale.pairing.annotateTargets();
  stale.pairing.selectTarget({ kind: 'password', ordinal: 0 });
  assertEqual(await stale.pairing.approve({ partial: 'password' }), false, 'the refused write reports nothing landed');
  assertEqual(stale.pairing.state.phase, PHASE.OFFERING_FILL, 'and the offer is still open afterwards');
  assertEqual(stale.pairing.state.fillReason, 'target_changed', 'with the page reason readable from the open state');
  assertEqual(stale.binaryFrames.length, 0, 'no ack has gone out (§5.4.4: one pairing, one ack)');
  assertEqual(stale.pairing.state.targetChoice, null, 'the choice the page invalidated is dropped');
  assertEqual(stale.annotateCalls.length, 2, 'and the page is drawn again so the next choice matches the page as it is now');
  assertEqual(stale.pairing.state.targets.password, 1, 'against fresh counts');
  assertEqual(await stale.pairing.approve({ partial: 'password' }), true, 'a second attempt can still write');
  assertEqual(stale.fillCalls.length, 2, 'two writes were attempted on this pairing');
  assertEqual(stale.fillCalls[1].target, null, 'the retry is not made against the position the page invalidated');
  assertEqual(stale.binaryFrames.length, 1, 'and still exactly one ack leaves the extension');
  assertEqual(stale.pairing.state.closeInfo.code, CLOSE_CODE_NORMAL, 'the pairing closes as delivered');

  // (e) The other targeted refusals are not resolvable by waiting, so they close as every other refusal does.
  for (const reason of ['target_shape', 'fill_error']) {
    const closed = await offeredPairing({ filled: false, fieldCount: 0, reason });
    assertEqual(await closed.pairing.approve({ partial: 'password' }), false, `${reason}: nothing was written`);
    assertEqual(closed.pairing.state.phase, PHASE.CLOSED, `${reason}: the pairing closes rather than waiting again`);
    assertEqual(closed.pairing.state.closeInfo.code, CLOSE_CODE_RETRY, `${reason}: a refused fill closes with 1013`);
    assertEqual(closed.pairing.state.closeInfo.detail, reason, `${reason}: the popup sees which refusal it was`);
  }

  // (f) The list is the whole decision: a label is on it only if a person can do something about it.
  assert(OFFER_SURVIVING_REFUSALS.includes('target_changed'), 'target_changed is on the surviving list');
  assert(OFFER_SURVIVING_REFUSALS.includes('ambiguous_password_fields'), 'alongside the refusal it is the page-side twin of');
  assert(!OFFER_SURVIVING_REFUSALS.includes('target_shape'), 'target_shape is not: no window makes a contradicted request coherent');
  assert(!OFFER_SURVIVING_REFUSALS.includes('target_range'), 'and a position this pairing already refused never reached the write');
  // The autofill-reliability round adds the two page-side refusals that name something a person can act on:
  // a username ambiguity is resolved by choosing a badge, a failed write by pressing the half that lands.
  assert(OFFER_SURVIVING_REFUSALS.includes('ambiguous_username_fields'), 'the identifier half has its own twin: more than one accepted candidate, none separable by form context, and a badge names one');
  assert(OFFER_SURVIVING_REFUSALS.includes('write_failed'), 'a write that did not stick stays open too: the field was there, so pressing the half that does land is something a person can do');
  // Neither joins the automatic fallback: a fallback writes half a credential past a refusal, which is exactly
  // the guess these two refusals exist to prevent.
  assert(!Object.hasOwn(AUTO_FALLBACK_HALVES, 'ambiguous_username_fields'), 'an ambiguous identifier field is not a permission to retry automatically with the other half');
  assert(!Object.hasOwn(AUTO_FALLBACK_HALVES, 'write_failed'), 'a half that landed before a failed write is not a permission to try again automatically');
  // And the child-frame label is not on it either: the worker's aggregation keeps a child frame's
  // `frame_origin_mismatch` advisory, so the label never reaches this list as a close reason.
  assert(!OFFER_SURVIVING_REFUSALS.includes('frame_origin_mismatch'), 'frame_origin_mismatch is aggregated away by the worker and never names a close from this list');
  return 40;
}

/**
 * Round 1.17, the controls the worker and the popup have to keep (source-level).
 *
 * There is no DOM harness in this repository and `browser.test.mjs` is the gate that would own a real page, so
 * what is measured here is the wiring a real page would depend on: which page may ask for a drawing, which page
 * may report a press, what a page is allowed to say in that report, and what the view shows a person about the
 * field they chose.
 */
async function suiteTargetControls() {
  const WORKER = WORKER_LINES.join('\n');
  const POPUP = readFileSync(fileURLToPath(new URL('../popup/popup.js', import.meta.url)), 'utf8');
  const POPUP_HTML = readFileSync(fileURLToPath(new URL('../popup/popup.html', import.meta.url)), 'utf8');
  const first = (lines, predicate, label) => {
    const index = lines.findIndex(predicate);
    assert(index >= 0, `${label} is missing`);
    return index;
  };
  const popupLines = POPUP.split('\n');

  // (a) The badge attribute is the one `content/fill.js` draws with: a worker that invented its own string would
  // draw badges the removal pass could not find.
  const fillImport = first(WORKER_LINES, (line) => line.includes("from '../content/fill.js'"), 'the fill.js import');
  assert(WORKER_LINES[fillImport].includes('removeLoginBadges') && WORKER_LINES[fillImport].includes('BADGE_ATTR'),
    'the worker imports the removal pass and the attribute name, not a copy of either');
  assert(!WORKER.includes("'data-pockpass-badge'"), 'and it never restates the attribute: one drawer, one remover');

  // (b) The drawing carries no credential. `annotateTargets` injects the same function the write uses, asked for
  // counts, with empty values: a page that is only being marked is never handed a password.
  const annotateSink = first(WORKER_LINES, (line) => line.includes('annotateTargets: async'), 'the annotateTargets sink');
  const annotateBlock = WORKER_LINES.slice(annotateSink, annotateSink + 30).join('\n');
  assert(annotateBlock.includes('func: fillLoginForm'), 'the drawing is the same injected function, so one ladder classifies both');
  assert(annotateBlock.includes('annotate: true'), 'asked to draw');
  assert(/username: '',/.test(annotateBlock) && /password: '',/.test(annotateBlock), 'with empty values in the payload');
  assert(!annotateBlock.includes('credential.username') && !annotateBlock.includes('credential.password'),
    'and no read of the held credential on the drawing path');
  assert(annotateBlock.includes('hasUsername:') && annotateBlock.includes('hasPassword:'),
    'the page is told which halves exist, which is what decides which badges appear');

  // (c) Removal is a separate injection, and it is the presence of the attribute that is matched, not a value.
  const clearSink = first(WORKER_LINES, (line) => line.includes('clearTargets: async'), 'the clearTargets sink');
  const clearBlock = WORKER_LINES.slice(clearSink, clearSink + 12).join('\n');
  assert(clearBlock.includes('func: removeLoginBadges') && clearBlock.includes('args: [BADGE_ATTR]'),
    'the removal pass runs the exported remover with the exported attribute');

  // (d) On the automatic path the drawing happens before the automatic write, so the mark is on the page at the
  // moment an automatic refusal happens (that is when a person needs it).
  const fillRequest = first(WORKER_LINES, (line) => line.includes('fillRequest: async'), 'the fillRequest sink');
  const requestBlock = WORKER_LINES.slice(fillRequest, fillRequest + 20).join('\n');
  const annotateAt = requestBlock.indexOf('pairing.annotateTargets()');
  const approveAt = requestBlock.indexOf('pairing.approve({ auto: true })');
  assert(annotateAt >= 0 && approveAt >= 0, 'the auto path both draws and approves');
  assert(annotateAt < approveAt, 'the drawing is awaited before the automatic fill runs');

  // (e) A press reaches the shell only from the paired tab, and it says only which badge.
  const badgeHandler = first(WORKER_LINES, (line) => line.includes("'pockpass:badge-select'"), "the 'pockpass:badge-select' handler");
  const badgeBlock = WORKER_LINES.slice(badgeHandler, badgeHandler + 16).join('\n');
  assert(badgeBlock.includes('sender.tab.id'), 'the press is checked against a tab id');
  assert(badgeBlock.includes('senderTab !== active.tabId'), 'which has to be the paired tab');
  assert(badgeBlock.includes('new URL(sender.url).origin') && badgeBlock.includes('active.originCanonical'),
    'and against the paired origin (6.3)');
  assert(badgeBlock.includes('selectTarget({ kind: message.kind, ordinal: message.ordinal })'),
    'and it is handed exactly the two facts the badge carries');
  assert(!badgeBlock.includes('expectedFieldCount'), 'the page supplies no count: the bar is the pairing\'s own');
  assert(!badgeBlock.includes('message.value') && !badgeBlock.includes('message.selector'),
    'and no value and no selector is read from the page');

  // (f) Only the popup may ask for a drawing, and only the popup's buttons choose the half a write may touch.
  const annotateHandler = first(WORKER_LINES, (line) => line.includes("'pair:annotate'"), "the 'pair:annotate' handler");
  const annotateGateBlock = WORKER_LINES.slice(annotateHandler, annotateHandler + 6).join('\n');
  assert(annotateGateBlock.includes('POPUP_PAGE_URL'), 'a page cannot ask for its own badges: only the popup page can');
  const approveHandler = first(WORKER_LINES, (line) => line.includes("'pair:approve'"), "the 'pair:approve' handler");
  assert(!WORKER_LINES[approveHandler].includes('message.target'), 'the approve message carries no target either');
  const approvePopup = popupLines.findIndex((line) => line.includes("type: 'pair:approve'"));
  assert(approvePopup >= 0, 'the popup sends the approve message');
  const approvePopupBlock = popupLines.slice(Math.max(0, approvePopup - 6), approvePopup + 3).join('\n');
  assert(!approvePopupBlock.includes('targetKind') && !approvePopupBlock.includes('targetOrdinal'),
    'and the popup never names a field: a field is named by a press on the page or not at all');

  // (g) Badge activity is loggable only as counts and labels.
  const badgeLog = first(WORKER_LINES, (line) => line.includes("log.warn('badge_refused'"), 'the badge refusal log line');
  const loggedFields = [...WORKER_LINES[badgeLog].matchAll(/([A-Za-z]+):/g)].map((m) => m[1]);
  assert(loggedFields.every((key) => SAFE_LOG_FIELDS.includes(key)), 'its fields are all on the §11.4 whitelist');

  // (h) The view explains every label a refusal can close with, and explains them as things a person can act
  // on. The three the autofill-reliability round adds are a safety net: `ambiguous_username_fields` and
  // `write_failed` keep the offer open (measured above) and `frame_origin_mismatch` is aggregated away by the
  // worker, so none of the three normally reaches a close — but a missing entry would degrade to a generic line,
  // and the wording each one names is the point of the whole label set.
  for (const label of ['target_changed', 'target_shape', 'ambiguous_username_fields', 'write_failed', 'frame_origin_mismatch']) {
    assert(new RegExp(`^  ${label}: `, 'm').test(POPUP), `CLOSE_DETAIL explains ${label}`);
  }
  assert(POPUP.includes('target_changed: \'') && /target_changed: '[^']*again/.test(POPUP),
    'the moved-page refusal tells the person to look at the page and choose again');

  // (i) The popup shows what was marked and what was chosen, and the only way it can change either is a request.
  const targetsLine = first(popupLines, (line) => line.includes("el('offerTargets')"), 'the popup line about the marked fields');
  const targetsRead = popupLines.slice(targetsLine - 2, targetsLine + 14).join('\n');
  assert(targetsRead.includes('snapshot.targets'), 'it is rendered from the worker\'s snapshot, not from anything the popup invents');
  const targetLines = popupLines.slice(targetsLine, targetsLine + 14).join('\n');
  assert(!targetLines.includes('snapshot.usernamePreview') && !targetLines.includes('snapshot.hasPassword'),
    'the targets line mixes in no credential fact: it is about fields, not about the credential');
  const remarkHandler = first(popupLines, (line) => line.includes("el('remark').addEventListener"), 'the *Mark the fields* handler');
  assert(popupLines.slice(remarkHandler, remarkHandler + 6).join('\n').includes("type: 'pair:annotate'"),
    'and *Mark the fields* is a request to the worker, not a page-side script');
  for (const id of ['offerTargets', 'remark', 'remarkNote']) {
    assert(POPUP_HTML.includes(`id="${id}"`), `popup.html carries #${id}`);
  }

  // (j) The two halves of the sink contract have to agree about *names*, and this is the only place in this
  // repository that can check it. `pairing-state.js` calls a sink with an object; `service-worker.js`
  // destructures it. A key the caller passes and the sink never binds is not a syntax error, not a lint failure
  // and not visible to any harness here, because no gate in this repository runs a real Chrome page: it is a
  // ReferenceError the first time a real tab runs the write. Round 1.17 hit exactly this — `fillCredential`
  // read `target` while its parameter list did not name it — which is why the names are compared here instead of
  // trusted.
  const PAIRING = readFileSync(fileURLToPath(new URL('../background/pairing-state.js', import.meta.url)), 'utf8').split('\n');
  const callKeys = (sinkName) => {
    const at = PAIRING.findIndex((line) => line.includes(`sink.${sinkName}({`));
    assert(at >= 0, `pairing-state.js calls sink.${sinkName}`);
    const text = PAIRING.slice(at).join('\n').replace(/\/\/[^\n]*/g, '');
    const start = text.indexOf('{');
    let depth = 0;
    let end = -1;
    for (let i = start; i < text.length; i += 1) {
      if (text[i] === '{') depth += 1;
      else if (text[i] === '}') { depth -= 1; if (depth === 0) { end = i; break; } }
    }
    assert(end > start, `the sink.${sinkName} call is a readable object literal`);
    const literal = text.slice(start + 1, end);
    const keys = [];
    let nested = 0;
    for (let i = 0; i < literal.length; i += 1) {
      const ch = literal[i];
      if (ch === '{' || ch === '(' || ch === '[') nested += 1;
      else if (ch === '}' || ch === ')' || ch === ']') nested -= 1;
      else if (nested === 0 && /[A-Za-z_]/.test(ch)) {
        const match = /^([A-Za-z][A-Za-z0-9]*):/.exec(literal.slice(i));
        if (match !== null) {
          keys.push(match[1]);
          i += match[1].length;
        }
      }
    }
    assert(keys.length > 0, `the sink.${sinkName} call names the keys it passes`);
    return keys;
  };
  for (const sinkName of ['fillCredential', 'annotateTargets', 'clearTargets']) {
    const signature = WORKER_LINES.find((line) => line.includes(`${sinkName}: async ({`));
    assert(signature !== undefined, `service-worker.js defines the ${sinkName} sink with a destructured argument`);
    for (const key of callKeys(sinkName)) {
      assert(new RegExp(`\\b${key}(?::|[,} ])`).test(signature), `${sinkName} binds ${key}: pairing-state passes it, and a name used in a body but never destructured is a page-path crash no gate here can reach`);
    }
  }

  // (k) The autofill-reliability wiring: the untargeted write fans out to every frame of the tab, the targeted
  // write and the drawing do not, and the aggregation reads the main frame's outcome first — results[0] is the
  // one position Chrome guarantees about allFrames results, and child frames come back in no particular order.
  const fillSink = first(WORKER_LINES, (line) => line.includes('fillCredential: async ({'), 'the fillCredential sink');
  const fillBlock = WORKER_LINES.slice(fillSink, annotateSink).join('\n');
  // Run 26: the pin is the SHAPE, not the word. `allFrames` is a property of the injection target, and
  // the scripting schema rejects it anywhere else - the worker shipped the flag on the injection object
  // through run 25, every fan-out threw, the silent retry degraded it to the main frame, and the string
  // this suite used to check was satisfied by the broken shape the whole time. Pin the target literal,
  // the count, and the retry's trace together.
  assert(fillBlock.includes('target: { tabId: fillTabId, allFrames: true }'), 'the untargeted write is injected into every frame, and the fan-out flag sits on the injection target where the scripting schema accepts it: one level up, Chrome rejects the whole call and the fill degrades to the main frame');
  assert((fillBlock.match(/allFrames: true/g) ?? []).length === 1, 'and exactly one fan-out exists: the wholesale-throw retry and the targeted write stay main-frame');
  assert(fillBlock.includes("'fill_fanout_threw'"), 'the wholesale-throw retry leaves a trace: the silent degrade is what let an every-call schema rejection ship through three runs');
  assert(fillBlock.includes('targetShape.targetKind !== undefined'), 'a chosen field diverts the write to the main frame: the badge was drawn in one frame, and a fan-out with a target could fill a same-ordinal field in a different frame than the one chosen');
  assert(fillBlock.includes('outcomes[0]'), 'the aggregation reads the main frame outcome first, because that is the position Chrome guarantees');
  assert(!annotateBlock.includes('allFrames'), 'the drawing stays main-frame-only: the badge wire format is {kind, ordinal} with no frame identity, so badges in two frames could not be resolved');
  assert(!clearBlock.includes('allFrames'), 'and the removal pass stays with the drawing it takes off');
  return 72;
}

const suites = [
  ['delivered', suiteDelivered],
  ['refusal-reasons', suiteRefusalReasons],
  ['sink-threw', suiteSinkThrew],
  ['unnamed-refusal', suiteUnnamedRefusal],
  ['reason-stays-local', suiteReasonStaysLocal],
  ['census-reaches-the-view', suiteCensusReachesTheView],
  ['no-census-invented', suiteNoCensusInvented],
  ['reveal-path', suiteRevealPath],
  ['worker-controls', suiteWorkerControls],
  ['partial-fill-outcome', suitePartialFillOutcome],
  ['auto-fill-fallback', suiteAutoFallback],
  ['offer-survives-refusal', suiteOfferSurvivesRefusal],
  ['offer-window', suiteOfferWindow],
  ['clipboard', suiteClipboard],
  ['targets-drawn', suiteTargetsDrawn],
  ['targeted-write', suiteTargetedWrite],
  ['target-controls', suiteTargetControls],
];

const results = [];
for (const [name, fn] of suites) {
  const before = measured.count;
  try {
    const claimed = await fn();
    // A suite's stated count is checked against the assertions it actually ran: a suite that quietly loses a
    // check keeps printing PASS, and a harness that lets a claim drift reports a total nobody can tie back to
    // its parts. The measured delta is the number printed.
    const ran = measured.count - before;
    if (claimed !== null && claimed !== ran) {
      throw new Error(`states ${claimed} checks and measured ${ran}: a suite's count must be the count it ran`);
    }
    results.push({ name, ok: true, checks: ran });
    console.log(`ok   ${name}: ${ran} checks`);
  } catch (error) {
    results.push({ name, ok: false, error });
    console.log(`FAIL ${name}: ${error && error.message ? error.message : error}`);
  }
}

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${measured.count}`);
if (failed.length > 0) {
  for (const f of failed) {
    console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  }
  console.log('FILL_OUTCOME_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('FILL_OUTCOME_GATE=PASS');
}
