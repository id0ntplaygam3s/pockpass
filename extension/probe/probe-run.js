/**
 * The Pockpass extension self test (PROTOCOL.md 12.3), DOM-free so it runs in the extension's own
 * execution contexts.
 *
 * `runProbe` is the body of the probe; `probe/probe.js` (the diagnostics page) and
 * `extension/scripts/browser-harness.mjs` (which drives the module service worker over CDP) both call
 * it, so the same assertions decide PASS whether they run in an extension page or in the worker.
 *
 * What this proves that a Node gate cannot: that the shipped modules import the way Chrome resolves
 * them, that the vendored HPKE tree has no Node-only path available inside an extension, that the
 * manifest key still names the running extension id, and that the QR the extension draws is the QR a
 * scanner reads back.
 *
 * Throw-away material only: a keypair derived here, a session id made up here, a credential invented
 * here, and a domain that does not exist. No socket is opened, no storage is written, and no credential
 * value is ever printed: the password is reported by length.
 */

import { ACK_FRAME_BYTES, ACK_STATUS_SUCCESS, openAck, sealAck } from '../protocol/ack.js';
import { CREDENTIAL_BYTES, buildCredential, parseCredential } from '../protocol/credential.js';
import { EXPECTED_EXTENSION_ID, EXPECTED_MANIFEST_KEY_BASE64, EXPECTED_MANIFEST_KEY_SHA256, extensionIdFromKeyBase64 } from '../protocol/ext-id.js';
import { CREDENTIAL_FRAME_BYTES, HPKE_ENC_BYTES, buildCredentialFrame, parseCredentialFrame } from '../protocol/frames.js';
import { createRecipientContext, createSenderContext, deriveEphemeralKeyPair, exportAckKey, generateRecipientKeyPair, openCredential, sealCredential } from '../protocol/hpke.js';
import { buildInfo } from '../protocol/info.js';
import { canonicaliseOrigin } from '../protocol/origin.js';
import { decodePairingQrText, encodePairingQrText } from '../protocol/qr.js';
import { QR_MAX_TEXT_CHARS, QR_QUIET_ZONE_MODULES, qrSvgString, renderQrMatrix } from '../protocol/qr-render.js';

export function createProbeLog() {
  const log = [];
  const state = { done: false, checks: 0, failed: 0 };
  const record = (ok, label, detail) => {
    state.checks += 1;
    if (!ok) state.failed += 1;
    log.push(`${ok ? 'ok  ' : 'FAIL'} ${label}${detail ? ` (${detail})` : ''}`);
  };
  const equal = (actual, expected, label) =>
    record(actual === expected, label, actual === expected ? String(actual) : `got ${String(actual)}, want ${String(expected)}`);
  const refuses = (fn, label) => {
    try {
      fn();
      record(false, label, 'no refusal');
    } catch (error) {
      record(true, label, error.constructor.name);
    }
  };
  return { log, state, record, equal, refuses };
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const randomHex = (n) => toHex(crypto.getRandomValues(new Uint8Array(n)));

/**
 * Runs every probe assertion.
 *
 * `qrScan(render)` is optional and only a page can supply it: drawing to a canvas and reading the
 * pixels back needs DOM and a scanner. Without it the QR half of the probe still runs (the payload,
 * the matrix, the SVG the popup renders, and the read-back through the codec), and the one
 * pixels-only check is reported as `skip` without counting towards the total, so a worker run and a
 * page run never disagree about what was measured.
 */
export async function runProbe({ qrScan = null } = {}) {
  const { log, state, record, equal, refuses } = createProbeLog();
  const skip = (label, detail) => {
    log.push(`skip ${label}${detail ? ` (${detail})` : ''}`);
  };

  const manifest = chrome.runtime.getManifest();

  // 1. Identity (§6.2b): the running id, the id the repository pins, and the id this key derives to.
  const derived = await extensionIdFromKeyBase64(manifest.key);
  // The pinned key run through the same rule, so the fingerprint asserted below is checked against
  // bytes in this tree rather than against a number nobody can re-measure.
  const pinned = await extensionIdFromKeyBase64(EXPECTED_MANIFEST_KEY_BASE64);
  equal(chrome.runtime.id, EXPECTED_EXTENSION_ID, 'chrome.runtime.id equals the pinned id');
  equal(derived.id, EXPECTED_EXTENSION_ID, 'the manifest key derives to the pinned id');
  equal(derived.digestHex, EXPECTED_MANIFEST_KEY_SHA256, 'the manifest key hashes to the fingerprint the repository records');
  equal(pinned.digestHex, EXPECTED_MANIFEST_KEY_SHA256, 'the recorded fingerprint hashes from the pinned manifest key it names');
  equal(derived.digestHex, pinned.digestHex, 'the running manifest key hashes the same as the pinned key, not just the same id');
  equal(derived.derBytes, 294, 'the manifest key is the 294-byte SPKI DER it claims to be');
  equal(manifest.key, EXPECTED_MANIFEST_KEY_BASE64, 'the running manifest carries the pinned key, not a Chrome-issued one');
  equal(manifest.manifest_version, 3, 'manifest_version is 3');
  record(manifest.permissions.indexOf('tabs') === -1, 'no tabs permission (§6.2)');
  record(manifest.permissions.indexOf('cookies') === -1, 'no cookies permission');
  // Run 15: complete the D-HOST ruling (OWNER_DECISIONS.md, 2026-12-05). The commit that carried it
  // (521affc) brought protocol.test.mjs, relay-settings.test.mjs and build-test-extension.mjs to the
  // invariant Amendment F actually states - the shipped manifest names no relay host - but left this
  // probe on the 2026-12-01 shape (host_permissions []), which can never pass against the shipped
  // manifest, so both browser routes of the harness were red on this one line. What follows is the same
  // invariant the other gates state: the install-time grant is exactly one TLS-wide wildcard and names
  // no host, no port, no plaintext scheme and no WebSocket scheme; the two loopback hosts stay an
  // optional runtime ask (§6.4).
  const grantedHosts = manifest.host_permissions ?? [];
  const optionalHosts = manifest.optional_host_permissions ?? [];
  record(
    grantedHosts.length === 1 && grantedHosts[0] === 'https://*/*',
    'the install-time grant is exactly one TLS-wide wildcard: no relay host, no port, no plaintext (§6.4)',
  );
  record(
    grantedHosts.every(
      (pattern) => !/^wss?:/.test(pattern) && !/\d/.test(pattern) && !pattern.startsWith('http://'),
    ),
    'no host permission dresses up a WebSocket scheme, a port, or plaintext HTTP (§6.4)',
  );
  record(
    optionalHosts.length === 2 &&
      optionalHosts.indexOf('http://127.0.0.1/*') !== -1 &&
      optionalHosts.indexOf('http://localhost/*') !== -1,
    'host access beyond the wildcard is the two loopback asks, optional and runtime (§6.4)',
  );
  record(manifest.background.type === 'module', 'the service worker is a module worker (§8.1)');
  record(manifest.content_security_policy.extension_pages.indexOf("'self'") !== -1, 'extension pages are CSP-locked (§8.7)');

  // 2. The shipped modules import here: the packaging question a Node gate cannot answer.
  equal(CREDENTIAL_BYTES, 512, 'protocol/credential.js loaded');
  equal(CREDENTIAL_FRAME_BYTES, 560, 'protocol/frames.js loaded');
  equal(ACK_FRAME_BYTES, 59, 'protocol/ack.js loaded');
  equal(HPKE_ENC_BYTES, 32, 'protocol/hpke.js loaded through the vendored @hpke pair');
  if (typeof document !== 'undefined') {
    record(typeof self.jsQR === 'function', 'the vendored scanner loaded as a classic script');
  }

  // A vendored fallback branch reaches for a Node module. Inside an extension it must fail: that is the
  // evidence that the shipped extension never has a Node-only path available to it.
  let nodeImportWorked = false;
  try {
    await import('crypto');
    nodeImportWorked = true;
  } catch {
    nodeImportWorked = false;
  }
  record(nodeImportWorked === false, 'a bare Node builtin import is refused inside the extension (§8.7)');

  // 3. Origin rules, including against the context this probe actually stands in.
  equal(canonicaliseOrigin('https://Example.COM:443/Log/In#x'), 'https://example.com', 'a login URL canonicalises to its origin (§7.1)');
  equal(canonicaliseOrigin('http://127.0.0.1:8080', { allowHttp: true }), 'http://127.0.0.1:8080', 'a loopback origin keeps its port when http is allowed (§7.2)');
  refuses(() => canonicaliseOrigin('http://example.com'), 'an http origin is refused unless the caller asked for it (§6.6)');
  refuses(() => canonicaliseOrigin(self.location.origin), 'this chrome-extension:// context is not a pairable origin (§7.3)');
  refuses(() => canonicaliseOrigin('https://user@example.com'), 'a userinfo origin is refused (§7.3)');
  refuses(() => canonicaliseOrigin('example.com/log-in'), 'a host without a scheme is refused (§7.1)');

  // 4. HPKE end to end with freshly generated keys.
  const sessionIdHex = randomHex(16);
  const origin = 'https://probe.invalid';
  const expiryUnix = Math.floor(Date.now() / 1000) + 60;
  const expiryHex = expiryUnix.toString(16).padStart(8, '0');
  const info = await buildInfo({ sessionIdHex, origin, expiryHex });
  equal(info.byteLength, 32, 'info is the 32-byte SHA-256 of the 4.3 material');

  const recipient = await generateRecipientKeyPair();
  equal(recipient.publicKey.byteLength, 32, 'a generated recipient public key is 32 bytes');
  const ephemeral = await deriveEphemeralKeyPair(recipient.suite, randomHex(32));
  // Generated for this run instead of written into the source (B15): the probe used to publish a
  // 23-character credential-shaped literal that the committed-secrets gate could only ever read as a
  // finding. A value that exists only in memory cannot be committed, so the gate has nothing to
  // re-report, and the probe still measures exactly what it measured before: the round trip is
  // compared by length.
  const password = `probe-password-${randomHex(12)}`;
  const credential = buildCredential({ username: 'probe-user', password });
  equal(credential.byteLength, CREDENTIAL_BYTES, 'the credential table is 512 bytes');

  const sender = await createSenderContext({
    suite: recipient.suite,
    recipientPublicKey: recipient.publicKey,
    infoBytes: info,
    ephemeralKeyPair: ephemeral.keyPair,
  });
  equal(sender.encapsulation.byteLength, HPKE_ENC_BYTES, 'the encapsulation is 32 bytes');
  const sealed = await sealCredential(sender.sender, credential);
  equal(sealed.byteLength, CREDENTIAL_BYTES + 16, 'seal returns ciphertext plus tag');
  const frame = buildCredentialFrame({ encBytes: sender.encapsulation, ciphertextWithTag: sealed });
  equal(frame.byteLength, CREDENTIAL_FRAME_BYTES, 'the credential frame is enc || ciphertext || tag');
  const parsedFrame = parseCredentialFrame(frame);
  equal(parsedFrame.ciphertextWithTag.byteLength, CREDENTIAL_BYTES + 16, 'the frame carries the table plus the tag');

  const context = await createRecipientContext({
    suite: recipient.suite,
    keyPair: recipient.keyPair,
    encBytes: sender.encapsulation,
    infoBytes: info,
  });
  const opened = await openCredential(context, parsedFrame.ciphertextWithTag);
  record(toHex(opened) === toHex(credential), 'the opened table equals the sealed table, byte for byte', `${opened.byteLength} bytes, contents not printed`);
  const parsed = parseCredential(opened);
  equal(parsed.username, 'probe-user', 'the username round trips');
  equal(parsed.password.length, password.length, 'the password round trips (length reported, value not printed)');

  // The same frame under a different `info` must fail: that is the origin binding doing its job.
  const wrongInfo = await buildInfo({ sessionIdHex, origin: 'https://other.invalid', expiryHex });
  const wrongContext = await createRecipientContext({
    suite: recipient.suite,
    keyPair: recipient.keyPair,
    encBytes: sender.encapsulation,
    infoBytes: wrongInfo,
  });
  let openedUnderWrongOrigin = false;
  try {
    await openCredential(wrongContext, parsedFrame.ciphertextWithTag);
    openedUnderWrongOrigin = true;
  } catch {
    openedUnderWrongOrigin = false;
  }
  record(openedUnderWrongOrigin === false, 'a credential sealed for one origin does not open under another (§4.3)');

  // 5. The ack the extension sends back (4.7), on a second recipient context: the shipped code opens
  // each credential on its own context, and a second context on the same keys exports the same key.
  const ackContext = await createRecipientContext({
    suite: recipient.suite,
    keyPair: recipient.keyPair,
    encBytes: sender.encapsulation,
    infoBytes: info,
  });
  const ackKey = await exportAckKey(ackContext);
  equal(ackKey.byteLength, 32, 'the exporter yields a 32-byte ack key (4.7)');
  const ackSeal = await sealAck({ sessionIdHex, status: ACK_STATUS_SUCCESS, ackKeyBytes: ackKey });
  equal(ackSeal.frame.byteLength, ACK_FRAME_BYTES, 'the ack frame is nonce || ciphertext || tag');
  const openedAck = await openAck({ frameBytes: ackSeal.frame, ackKeyBytes: ackKey, sessionIdHex });
  equal(openedAck.status, ACK_STATUS_SUCCESS, 'the ack opens with status 0 (success)');
  equal(openedAck.errorCode, 0, 'the ack error code is 0 (5.4.5)');
  equal(openedAck.sessionPrefixHex, sessionIdHex.slice(0, 8), 'the ack carries the session prefix it was built from');
  let openedUnderOtherKey = false;
  try {
    await openAck({ frameBytes: ackSeal.frame, ackKeyBytes: crypto.getRandomValues(new Uint8Array(32)), sessionIdHex });
    openedUnderOtherKey = true;
  } catch {
    openedUnderOtherKey = false;
  }
  record(openedUnderOtherKey === false, 'an ack does not open under a different exporter key (4.7)');
  let openedWrongSession = false;
  try {
    await openAck({ frameBytes: ackSeal.frame, ackKeyBytes: ackKey, sessionIdHex: randomHex(16) });
    openedWrongSession = true;
  } catch {
    openedWrongSession = false;
  }
  record(openedWrongSession === false, 'an ack for another session is refused (4.7)');

  // 6. The QR the extension would draw, read back by a scanner when this context has one.
  const payloadText = encodePairingQrText({ sessionIdHex, publicKeyHex: recipient.publicKeyHex, origin, expiryUnix });
  const render = renderQrMatrix(payloadText);
  record(render.version >= 6 && render.version <= 15, 'the matrix version sits inside the 4.8 size table', `version ${render.version}`);
  equal(render.quietZone, QR_QUIET_ZONE_MODULES, 'the render carries the 4-module quiet zone (§4.8)');
  equal(render.payloadChars, payloadText.length, 'the render reports the payload length it was given');
  const svg = qrSvgString(render, { scale: 2 });
  record(svg.startsWith('<svg') && svg.includes('<rect'), 'the popup renders the code as an SVG string', `${svg.length} characters`);
  let scanned = null;
  if (qrScan) {
    scanned = await qrScan(render);
    record(scanned !== null && scanned === payloadText, 'the drawn code decodes back to the exact payload text', scanned === null ? 'no result' : `${scanned.length} characters`);
  } else {
    skip('the drawn code decodes back to the exact payload text', 'needs a canvas and a scanner, so this context cannot measure it');
  }
  const decoded = decodePairingQrText(scanned || payloadText);
  equal(decoded.sessionIdHex, sessionIdHex, 'the session id survives payload, QR, scan, payload');
  equal(decoded.publicKeyHex, recipient.publicKeyHex, 'the recipient public key survives the same trip');
  equal(decoded.origin, origin, 'the origin survives the same trip');
  equal(decoded.expiryUnix, expiryUnix, 'the expiry survives the same trip');

  // 7. Refusals the shipped code must not paper over.
  refuses(() => renderQrMatrix('not base64url at all!'), 'the renderer refuses text the codec could not have produced');
  refuses(() => renderQrMatrix('A'.repeat(QR_MAX_TEXT_CHARS + 1)), 'the renderer refuses past the 4.8 size limit');
  refuses(() => encodePairingQrText({ sessionIdHex, publicKeyHex: recipient.publicKeyHex, origin: 'https://example.com/path', expiryUnix }), 'the payload builder refuses a non-origin');
  refuses(() => encodePairingQrText({ sessionIdHex: randomHex(15), publicKeyHex: recipient.publicKeyHex, origin, expiryUnix }), 'the payload builder refuses a short session id');

  state.done = true;
  return { lines: log, checks: state.checks, failed: state.failed, done: true };
}
