/**
 * Protocol gate for the extension (PROTOCOL.md 12.3).
 *
 * No test framework and no dependency that is not already vendored: the evidence is the printed
 * per-suite counts plus the process exit code, which is the shape the CI jobs and the receipts already
 * use. Run it with:
 *
 *   node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON extension/test/protocol.test.mjs
 *
 * What it pins, in order:
 *   origins     the whole 188-case docs/vectors/origins.json corpus, value and rejection side,
 *   bytes       the strict hex/base64url parsers the wire depends on,
 *   info        the documented `info_raw` and `info` of docs/vectors/vectors.json,
 *   credential  the 512-byte table of 7.1, built, parsed, and mis-built on purpose,
 *   qr          the 4.8 payload bytes, its base64url text, and the expiry window,
 *   frames      the 560-byte credential frame and its negative shapes,
 *   wire        text-frame parsing, relay-only versus peer frames, and the close-code table,
 *   ack         the 31-byte ack plaintext of 4.7 and its AEAD wrapper,
 *   ext-id      the manifest key really producing the pinned extension id,
 *   qr-render   the matrix the QR library actually produces for the documented payload,
 *   qr-rejects  the four named QR refusals: foreign relay address, malformed, expired, non-canonical
 *   manifest    the permission set the extension actually asks for, and the absence of "tabs".
 */

import nodeAssert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicaliseOrigin, OriginError } from '../protocol/origin.js';
import { base64UrlDecode, base64UrlEncode, constantTimeEqual, fromHex, toHex, utf8 } from '../protocol/bytes.js';
import { ACK_AAD, EXPORTER_CONTEXT, PROTOCOL_VERSION_LABEL, assertInfoOrigin, buildInfo, buildInfoRaw, expiryHexFromUnix, unixFromExpiryHex } from '../protocol/info.js';
import { CREDENTIAL_BYTES, CREDENTIAL_FIELD_MAX_BYTES, buildCredential, parseCredential } from '../protocol/credential.js';
import { QR_MAX_ORIGIN_BYTES, QR_MIN_PAYLOAD_BYTES, buildPairingPayload, checkExpiryWindow, decodePairingQrText, encodePairingQrText, parsePairingPayload, qrSizeFor } from '../protocol/qr.js';
import { CREDENTIAL_FRAME_BYTES, HPKE_ENC_BYTES, buildCredentialFrame, parseCredentialFrame } from '../protocol/frames.js';
import { ACK_PLAINTEXT_BYTES, ACK_STATUS_FAILURE, ACK_STATUS_SUCCESS, buildAckPlaintext, openAck, parseAckPlaintext, sealAck } from '../protocol/ack.js';
import { EXPECTED_EXTENSION_ID, EXPECTED_MANIFEST_KEY_BASE64, extensionIdFromKeyBase64 } from '../protocol/ext-id.js';
import { QR_MAX_ALLOWED_VERSION, QR_MAX_TEXT_CHARS, QR_QUIET_ZONE_MODULES, qrMatrixText, renderQrMatrix } from '../protocol/qr-render.js';
import { buildAuthFrame, buildKeepaliveFrame, describeCloseCode, parseInboundTextFrame, PEER_FRAME_TYPES, RELAY_MAX_TEXT_FRAME_BYTES, RELAY_ONLY_FRAME_TYPES } from '../protocol/wire.js';
import { RelayError, createRelaySession, fetchRelayAckSeconds } from '../protocol/relay-client.js';
import { connectUrl } from '../background/pairing-state.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(fs.readFileSync(path.join(here, '..', '..', 'docs', 'vectors', 'vectors.json'), 'utf8'));
const originsCorpus = JSON.parse(fs.readFileSync(path.join(here, '..', '..', 'docs', 'vectors', 'origins.json'), 'utf8'));
const manifest = JSON.parse(fs.readFileSync(path.join(here, '..', 'manifest.json'), 'utf8'));

const results = [];
let checksRun = 0;

// Every check in this file goes through the `assert` wrapper below or through one of the two
// rejection helpers, and each of them increments `measured`. The printed number is a measurement
// of the assertions actually executed, not a tally that had to be kept in step with the code.
let measured = 0;
const bump = () => { measured += 1; };
const assert = {
  AssertionError: nodeAssert.AssertionError,
  ok: (...args) => { nodeAssert.ok(...args); bump(); },
  equal: (...args) => { nodeAssert.equal(...args); bump(); },
  strictEqual: (...args) => { nodeAssert.strictEqual(...args); bump(); },
  notStrictEqual: (...args) => { nodeAssert.notStrictEqual(...args); bump(); },
  deepStrictEqual: (...args) => { nodeAssert.deepStrictEqual(...args); bump(); },
  match: (...args) => { nodeAssert.match(...args); bump(); },
  throws: (...args) => { nodeAssert.throws(...args); bump(); },
  rejects: async (...args) => { await nodeAssert.rejects(...args); bump(); },
};

async function suite(name, fn) {
  measured = 0;
  try {
    await fn();
    checksRun += measured;
    results.push({ name, checks: measured, ok: true });
    console.log(`ok   ${name}: ${measured} checks`);
  } catch (error) {
    checksRun += measured;
    results.push({ name, checks: measured, ok: false, error });
    console.log(`FAIL ${name}: after ${measured} checks: ${error && error.message ? error.message : String(error)}`);
  }
}

const throwsWith = (fn, label) => {
  let threw = false;
  let value;
  try {
    value = fn();
  } catch (error) {
    threw = true;
    if (!(error instanceof TypeError) && !(error instanceof RangeError) && !error.constructor.name.endsWith('Error')) {
      throw new assert.AssertionError({ message: `${label}: threw ${error.constructor.name}, not a protocol error` });
    }
  }
  // A rejection is not a throw: catching it needs `rejectsWith`. Left unhandled, a rejected promise
  // would end the whole run, so mixing the two up is a harness error rather than a silent pass.
  if (value instanceof Promise) {
    value.catch(() => {});
    throw new assert.AssertionError({ message: `${label}: returns a promise, so use rejectsWith` });
  }
  assert.ok(threw, `${label}: expected a rejection`);
};

/** The same for the async entry points: a rejected promise is a refusal too, and must be awaited. */
const rejectsWith = async (fn, label) => {
  let threw = false;
  try {
    await fn();
  } catch (error) {
    threw = true;
    if (!(error instanceof TypeError) && !(error instanceof RangeError) && !error.constructor.name.endsWith('Error')) {
      throw new assert.AssertionError({ message: `${label}: threw ${error.constructor.name}, not a protocol error` });
    }
  }
  assert.ok(threw, `${label}: expected a rejection`);
};

// --- origins ------------------------------------------------------------------

/**
 * The corpus records a reject reason as `rejected_by_both_stacks (WHATWG: https=<label> ...; kotlin:
 * https=<label> ...)`. This extension is neither stack, so the gate asserts the outcome (accept with
 * the exact value, or reject) and then reports which stack's reason vocabulary it reproduces. A reason
 * that matched neither stack would be a new label the documentation does not use, and it is counted
 * separately rather than averaged away.
 */
function corpusReasonLabels(reasonText) {
  const labels = { whatwg: [], kotlin: [] };
  const whatwgMatch = /WHATWG:\s*([^;]*)/.exec(reasonText ?? '');
  const kotlinMatch = /kotlin:\s*(.*)/.exec(reasonText ?? '');
  const collect = (segment, bucket) => {
    for (const match of segment.matchAll(/(?:https|http)=([a-z0-9_]+)/g)) {
      if (!bucket.includes(match[1])) bucket.push(match[1]);
    }
  };
  if (whatwgMatch) collect(whatwgMatch[1], labels.whatwg);
  if (kotlinMatch) collect(kotlinMatch[1], labels.kotlin);
  return labels;
}

async function suiteOrigins() {
  let casesRun = 0;
  let matchedWhatwg = 0;
  let matchedKotlin = 0;
  let matchedNeither = 0;
  const neither = [];
  for (const c of originsCorpus.cases) {
    let value = null;
    let reason = null;
    try {
      value = canonicaliseOrigin(c.input, { allowHttp: c.allow_http === true });
    } catch (error) {
      if (error instanceof OriginError) reason = error.message;
      else throw error;
    }
    if (c.expect_reject === true) {
      assert.ok(reason !== null, `origins: ${c.input} should have been rejected`);
      const labels = corpusReasonLabels(c.reason);
      if (labels.whatwg.includes(reason)) matchedWhatwg += 1;
      else if (labels.kotlin.includes(reason)) matchedKotlin += 1;
      else {
        matchedNeither += 1;
        neither.push(`${c.input} -> ${reason}`);
      }
      casesRun += 1;
      continue;
    }
    assert.strictEqual(value, c.expect, `origins: ${c.input} -> ${String(value)}, expected ${c.expect}`);
    casesRun += 1;
  }
  assert.strictEqual(casesRun, originsCorpus.cases.length, 'origins: not every corpus case ran');
  assert.strictEqual(matchedNeither, 0, `origins: reasons matched neither recorded stack: ${neither.join(' | ')}`);
  console.log(`     origins reject-reason labels: WHATWG ${matchedWhatwg}, kotlin ${matchedKotlin}`);
  const accepted = originsCorpus.cases.filter((c) => c.expect_reject !== true).length;
  console.log(`     origins split: ${accepted} accepted, ${originsCorpus.cases.length - accepted} rejected`);
}

// --- bytes --------------------------------------------------------------------

async function suiteBytes() {
  const roundTrip = (hex) => {
    assert.strictEqual(toHex(fromHex(hex, 'test')), hex, `hex round trip ${hex}`);
  };
  for (const hex of [vectors.inputs.session_id_hex, vectors.keys.ext_public_key_hex, vectors.credential.credential_hex, vectors.inputs.info_hex]) roundTrip(hex);

  throwsWith(() => fromHex(vectors.inputs.session_id_hex.toUpperCase(), 'test'), 'uppercase hex');
  throwsWith(() => fromHex('abc', 'test'), 'odd-length hex');
  throwsWith(() => fromHex('abg1', 'test'), 'non-hex characters');
  throwsWith(() => fromHex('', 'test'), 'empty hex');

  // base64url of the documented payload must round-trip, and the padding and foreign alphabets the
  // protocol forbids must not be accepted.
  const payloadBytes = fromHex(vectors.qr.binary_hex, 'qr binary');
  assert.strictEqual(base64UrlEncode(payloadBytes), vectors.qr.base64url, 'base64url of the documented payload');
  assert.strictEqual(toHex(base64UrlDecode(vectors.qr.base64url, 'qr text')), vectors.qr.binary_hex, 'base64url decode of the documented payload');
  throwsWith(() => base64UrlDecode(`${vectors.qr.base64url}=`, 'qr text'), 'padded base64url');
  throwsWith(() => base64UrlDecode(vectors.qr.base64url.replace(/-/g, '+'), 'qr text'), 'base64 + alphabet');
  throwsWith(() => base64UrlDecode(vectors.qr.base64url.replace(/_/g, '/'), 'qr text'), 'base64 / alphabet');
  // A base64url string of length 1 cannot encode any byte, so it is refused; lengths 2 and 3 are the
  // legal short tails (1 and 2 bytes).
  throwsWith(() => base64UrlDecode('A', 'qr text'), 'base64url length 1');
  assert.strictEqual(base64UrlDecode('AA', 'qr text').byteLength, 1, 'base64url length 2 decodes to 1 byte');
  assert.strictEqual(base64UrlDecode('AAA', 'qr text').byteLength, 2, 'base64url length 3 decodes to 2 bytes');
  throwsWith(() => base64UrlDecode('', 'qr text'), 'empty base64url');

  const a = fromHex('00112233', 'a');
  const b = fromHex('00112234', 'b');
  assert.strictEqual(constantTimeEqual(a, a), true);
  assert.strictEqual(constantTimeEqual(a, b), false);

  assert.throws(() => fromHex(vectors.inputs.session_id_hex.slice(0, 31), 'test'), /lowercase hex/);
}

// --- info ---------------------------------------------------------------------

async function suiteInfo() {
  const { session_id_hex: sessionIdHex, origin, expiry_hex: expiryHex, info_raw_hex: wantRawHex, info_hex: wantInfoHex } = vectors.inputs;
  assert.strictEqual(PROTOCOL_VERSION_LABEL, vectors.inputs.version_label, 'version label');
  assert.strictEqual(utf8(PROTOCOL_VERSION_LABEL).byteLength, 11, 'version label is 11 bytes');

  const raw = await buildInfoRaw({ sessionIdHex, origin, expiryHex });
  assert.strictEqual(toHex(raw), wantRawHex, 'info_raw bytes');
  assert.strictEqual(raw.byteLength, vectors.inputs.info_raw_length_bytes, 'info_raw length');
  const info = await buildInfo({ sessionIdHex, origin, expiryHex });
  assert.strictEqual(toHex(info), wantInfoHex, 'info digest');
  assert.strictEqual(info.byteLength, 32, 'info is 32 bytes');

  // 4.3 hashes the ASCII *string* forms, so the length prefixes count characters, not raw field bytes.
  assert.strictEqual(vectors.inputs.session_id_hex.length, 32, 'session id is hashed as 32 hex characters');
  assert.strictEqual(expiryHex.length, 8, 'expiry is hashed as 8 hex characters');
  assert.strictEqual(Number.parseInt(expiryHex, 16), vectors.inputs.expiry_unix, 'expiry hex is the unix second');
  assert.strictEqual(expiryHexFromUnix(vectors.inputs.expiry_unix), expiryHex, 'expiry hex builder');
  assert.strictEqual(unixFromExpiryHex(expiryHex), vectors.inputs.expiry_unix, 'expiry hex parser');

  // A different origin must produce a different info: that is the whole origin-binding mechanism.
  const otherOrigin = await buildInfo({ sessionIdHex, origin: 'https://other.example.com', expiryHex });
  assert.notStrictEqual(toHex(otherOrigin), wantInfoHex, 'origin must change the info');
  const otherExpiry = await buildInfo({ sessionIdHex, origin, expiryHex: expiryHexFromUnix(vectors.inputs.expiry_unix + 1) });
  assert.notStrictEqual(toHex(otherExpiry), wantInfoHex, 'expiry must change the info');

  // The origin that reaches `info` must already be canonical and bare. A path on the same page would
  // hash to a different info, so it is refused rather than quietly trimmed.
  assert.strictEqual(canonicaliseOrigin(origin, { allowHttp: false }), origin, 'the documented info origin is canonical');
  throwsWith(() => assertInfoOrigin(`${origin}/login`), 'origin carrying a path into info');
  throwsWith(() => assertInfoOrigin('https://EXAMPLE.com'), 'uppercase origin into info');
  throwsWith(() => assertInfoOrigin('https://example.com#frag'), 'origin carrying a fragment into info');
  throwsWith(() => assertInfoOrigin('https://example.com/path?q=1'), 'origin carrying a query into info');
  throwsWith(() => assertInfoOrigin('//example.com'), 'origin with no scheme into info');
  throwsWith(() => assertInfoOrigin('https://'), 'origin with no host into info');
  // A port that is part of the authority is legitimate: the local demo runs on 127.0.0.1:8080, and
  // that string is exactly what 7.4 canonicalisation produces for it.
  assert.strictEqual(canonicaliseOrigin('http://127.0.0.1:8080/login', { allowHttp: true }), 'http://127.0.0.1:8080', 'canonical origin keeps a non-default port');
  assert.strictEqual(canonicaliseOrigin('https://example.com:443/login', { allowHttp: false }), 'https://example.com', 'canonical origin drops the default port');
  assert.strictEqual(assertInfoOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080', 'the loopback demo origin is accepted into info');
  await rejectsWith(() => buildInfoRaw({ sessionIdHex: sessionIdHex.toUpperCase(), origin, expiryHex }), 'uppercase session id into info');
  // The documented expiry hex happens to contain no a-f letters, so uppercasing it would be a no-op
  // and a vacuous negative. These carry letters, which is what makes the lowercase rule testable.
  await rejectsWith(() => buildInfoRaw({ sessionIdHex, origin, expiryHex: '6774AB80' }), 'uppercase expiry hex into info');
  await rejectsWith(() => buildInfoRaw({ sessionIdHex, origin, expiryHex: '6774ab8g' }), 'non-hex expiry into info');
  await rejectsWith(() => buildInfoRaw({ sessionIdHex, origin: 'https://example.com#frag', expiryHex }), 'origin carrying a fragment into info');
  await rejectsWith(() => buildInfoRaw({ sessionIdHex, origin, expiryHex: '1234567' }), 'expiry hex of the wrong length');
  assert.strictEqual(EXPORTER_CONTEXT, 'pockpass-ack-exporter');
  assert.strictEqual(ACK_AAD, 'pockpass-ack');
}

// --- credential ---------------------------------------------------------------

async function suiteCredential() {
  const built = buildCredential({ username: vectors.credential.username, password: vectors.credential.password });
  assert.strictEqual(built.byteLength, CREDENTIAL_BYTES, 'credential is 512 bytes');
  assert.strictEqual(toHex(built), vectors.credential.credential_hex, 'credential bytes match the documented table');

  const parsed = parseCredential(built);
  assert.strictEqual(parsed.type, Number.parseInt(vectors.credential.type, 16), 'credential type');
  assert.strictEqual(parsed.username, vectors.credential.username, 'username round trip');
  assert.strictEqual(parsed.password, vectors.credential.password, 'password round trip');

  assert.strictEqual(vectors.credential.origin_stored, false, 'the credential table carries no origin field');

  const mutate = (hex, offset, byte) => {
    const bytes = fromHex(hex, 'credential');
    bytes[offset] = byte;
    return bytes;
  };
  const hexOfBuilt = vectors.credential.credential_hex;
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 0, 0x00)), 'reserved credential type 0x00');
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 0, 0x02)), 'reserved credential type 0x02');
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 1, 128)), 'username_len over 127');
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 132, 128)), 'password_len over 127');
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 20, 0xff)), 'non-zero username pad');
  throwsWith(() => parseCredential(mutate(hexOfBuilt, 300, 0x01)), 'non-zero trailing pad');
  throwsWith(() => parseCredential(built.subarray(0, 511)), 'truncated credential');
  throwsWith(() => parseCredential(new Uint8Array(513)), 'oversized credential');
  throwsWith(() => parseCredential('not bytes'), 'credential that is not bytes');

  // 127 bytes is the limit, so 128 must be refused at build time too.
  throwsWith(() => buildCredential({ username: 'u'.repeat(CREDENTIAL_FIELD_MAX_BYTES + 1), password: 'p' }), 'username over 127 bytes at build time');
  const atLimit = buildCredential({ username: 'u'.repeat(CREDENTIAL_FIELD_MAX_BYTES), password: 'p'.repeat(CREDENTIAL_FIELD_MAX_BYTES) });
  assert.strictEqual(parseCredential(atLimit).username.length, CREDENTIAL_FIELD_MAX_BYTES, 'username of exactly 127 bytes is legal');

  // Invalid UTF-8 in a field must be refused rather than replaced with U+FFFD, which would silently
  // change the credential the user is about to be logged in with.
  const badUtf8 = new Uint8Array(512);
  badUtf8[0] = 0x01;
  badUtf8[1] = 2;
  badUtf8[2] = 0xc3;
  badUtf8[3] = 0x28;
  throwsWith(() => parseCredential(badUtf8), 'invalid UTF-8 username');
}

// --- qr -----------------------------------------------------------------------

async function suiteQr() {
  const args = {
    sessionIdHex: vectors.inputs.session_id_hex,
    publicKeyHex: vectors.keys.ext_public_key_hex,
    origin: vectors.qr.origin ?? vectors.inputs.origin,
    expiryUnix: vectors.inputs.expiry_unix,
  };
  const payload = buildPairingPayload(args);
  assert.strictEqual(payload.byteLength, vectors.qr.binary_size_bytes, 'qr payload size');
  assert.strictEqual(toHex(payload), vectors.qr.binary_hex, 'qr payload bytes');
  assert.strictEqual(encodePairingQrText(args), vectors.qr.base64url, 'qr base64url text');
  assert.strictEqual(vectors.qr.base64url.length, vectors.qr.base64url_length_chars, 'qr text length recorded by the vectors');

  const decoded = decodePairingQrText(vectors.qr.base64url);
  assert.strictEqual(decoded.sessionIdHex, vectors.inputs.session_id_hex, 'qr session id');
  assert.strictEqual(decoded.publicKeyHex, vectors.keys.ext_public_key_hex, 'qr recipient public key');
  assert.strictEqual(decoded.origin, args.origin, 'qr origin');
  assert.strictEqual(decoded.expiryUnix, vectors.inputs.expiry_unix, 'qr expiry');
  assert.strictEqual(decoded.originLengthBytes, vectors.inputs.origin_length_bytes, 'qr origin length');
  assert.strictEqual(decoded.version, 0x01, 'qr payload version');

  const size = qrSizeFor(vectors.inputs.origin_length_bytes);
  assert.strictEqual(size.binaryBytes, vectors.qr.binary_size_bytes, 'qr size table binary bytes');
  assert.strictEqual(size.qrContentChars, vectors.qr.base64url_length_chars, 'qr size table character count');
  const worst = qrSizeFor(QR_MAX_ORIGIN_BYTES);
  assert.strictEqual(worst.binaryBytes, QR_MIN_PAYLOAD_BYTES + QR_MAX_ORIGIN_BYTES, 'largest legal payload');
  assert.ok(worst.qrContentChars <= QR_MAX_TEXT_CHARS, 'largest legal payload stays inside the §4.8 character bound');

  // Payload-shape negatives: the checks the phone performs before it trusts anything it scanned.
  const mutate = (hex, offset, byte) => {
    const bytes = fromHex(hex, 'qr');
    bytes[offset] = byte;
    return bytes;
  };
  throwsWith(() => parsePairingPayload(mutate(vectors.qr.binary_hex, 0, 0x02)), 'qr payload version 0x02');
  throwsWith(() => parsePairingPayload(mutate(vectors.qr.binary_hex, 49, 40)), 'qr origin_len inconsistent with the payload');
  throwsWith(() => parsePairingPayload(fromHex(vectors.qr.binary_hex, 'qr').subarray(0, 77)), 'truncated qr payload');
  throwsWith(() => parsePairingPayload(new Uint8Array(40)), 'qr payload under the minimum size');
  throwsWith(() => parsePairingPayload(new Uint8Array(79)), 'qr payload with trailing data');
  throwsWith(() => buildPairingPayload({ ...args, origin: 'https://x'.repeat(60) }), 'qr origin over 255 bytes');
  throwsWith(() => buildPairingPayload({ ...args, expiryUnix: 0x1_0000_0000 }), 'qr expiry beyond uint32');
  throwsWith(() => buildPairingPayload({ ...args, publicKeyHex: 'ab' }), 'qr public key of the wrong length');

  // The expiry window of 4.8 step 8: now-30 <= expiry <= now+120+30.
  const window = vectors.qr.expiry_window;
  const expiry = vectors.inputs.expiry_unix;
  const windowCase = (nowUnix, expectOk) => {
    const got = checkExpiryWindow({
      expiryUnix: expiry,
      nowUnix,
      maxTtlSeconds: window ? window.max_ttl_seconds : 120,
      toleranceSeconds: window ? window.clock_tolerance_seconds : 30,
    });
    assert.strictEqual(got.ok, expectOk, `qr expiry window at now=${nowUnix}: ${got.reason}`);
    return 1;
  };
  windowCase(expiry, true); // the pairing is used at the moment it was issued
  windowCase(expiry - 150, true); // expiry is exactly 120 + 30 seconds ahead of the phone
  windowCase(expiry - 151, false); // one second further: the relay could not have issued it
  windowCase(expiry + 30, true); // expiry is exactly 30 seconds in the phone's past
  windowCase(expiry + 31, false); // one second later: the session is expired
  windowCase(expiry + 200, false); // long expired
  windowCase(expiry - 200, false); // issued far in the phone's future
  if (window) {
    assert.strictEqual(window.max_ttl_seconds, 120, 'qr window ttl bound matches the vectors');
    assert.strictEqual(window.clock_tolerance_seconds, 30, 'qr clock tolerance matches the vectors');
  }
}

// --- frames -------------------------------------------------------------------

async function suiteFrames() {
  const enc = new Uint8Array(HPKE_ENC_BYTES).fill(0xab);
  const ct = new Uint8Array(CREDENTIAL_BYTES + 16).fill(0xcd);
  const frame = buildCredentialFrame({ encBytes: enc, ciphertextWithTag: ct });
  assert.strictEqual(frame.byteLength, CREDENTIAL_FRAME_BYTES, 'credential frame is 560 bytes');
  const parsed = parseCredentialFrame(frame);
  assert.strictEqual(parsed.enc.byteLength, HPKE_ENC_BYTES, 'frame encapsulation length');
  assert.strictEqual(parsed.ciphertextWithTag.byteLength, CREDENTIAL_BYTES + 16, 'frame ciphertext length');
  assert.ok(constantTimeEqual(parsed.enc, enc), 'enc survives the frame');
  assert.ok(constantTimeEqual(parsed.ciphertextWithTag, ct), 'ciphertext survives the frame');

  throwsWith(() => parseCredentialFrame(frame.subarray(0, 559)), '559-byte credential frame');
  throwsWith(() => parseCredentialFrame(new Uint8Array(561)), '561-byte credential frame');
  throwsWith(() => parseCredentialFrame(new Uint8Array(59)), 'an ack-shaped frame arriving inbound');
  throwsWith(() => parseCredentialFrame(new Uint8Array(0)), 'empty binary frame');
  throwsWith(() => parseCredentialFrame(new Uint8Array(10_001)), 'frame over the relay binary cap');
  throwsWith(() => buildCredentialFrame({ encBytes: new Uint8Array(31), ciphertextWithTag: ct }), 'enc of the wrong length');
  throwsWith(() => buildCredentialFrame({ encBytes: enc, ciphertextWithTag: new Uint8Array(500) }), 'ciphertext of the wrong length');
}

// --- wire ---------------------------------------------------------------------

async function suiteWire() {
  const auth = buildAuthFrame('0123456789abcdef0123456789abcdef');
  assert.strictEqual(JSON.parse(auth).type, 'auth');
  assert.strictEqual(JSON.parse(auth).token, '0123456789abcdef0123456789abcdef');
  throwsWith(() => buildAuthFrame(''), 'empty auth token');
  throwsWith(() => buildAuthFrame('token\nwith\nnewlines'), 'auth token with control characters');

  // Which fetch the session machinery uses is a testable fact, not an assumption: relay-client.js takes
  // it as an injectable argument, so the extension adds no fetch implementation of its own and pulls in
  // no dependency either (6.6 names the fetch API). createRelaySession is what the worker calls.
  assert.strictEqual(typeof createRelaySession, 'function', 'the POST /session machinery is exported');
  assert.strictEqual(RELAY_ONLY_FRAME_TYPES.length, 4, 'four frame types only the relay may send (5.2)');
  assert.strictEqual(PEER_FRAME_TYPES.length, 2, 'two frame types a peer may send: keepalive and error (5.4.5)');
  assert.strictEqual(parseInboundTextFrame(buildKeepaliveFrame()).type, 'keepalive', 'the keepalive frame this side sends parses as a peer keepalive');
  assert.strictEqual(parseInboundTextFrame(buildKeepaliveFrame()).source, 'peer', 'keepalive is a peer frame, not a relay frame');

  const frameCase = (text, want) => {
    const parsed = parseInboundTextFrame(text);
    for (const [key, value] of Object.entries(want)) assert.strictEqual(parsed[key], value, `${text} -> ${key}`);
    return 1;
  };
  frameCase('{"type":"auth_result","status":"ok"}', { type: 'auth_result', source: 'relay', status: 'ok' });
  frameCase('{"type":"auth_result","status":"fail"}', { type: 'auth_result', source: 'relay', status: 'fail' });
  frameCase('{"type":"peer_joined","role":"phone"}', { type: 'peer_joined', source: 'relay', role: 'phone' });
  frameCase('{"type":"relay_error","code":"session_expired","message":"session expired"}', { type: 'relay_error', source: 'relay', code: 'session_expired' });
  frameCase('{"type":"relay_keepalive"}', { type: 'relay_keepalive', source: 'relay' });
  frameCase('{"type":"keepalive"}', { type: 'keepalive', source: 'peer' });
  frameCase('{"type":"error","code":"no_match","message":"No credential found for this origin"}', { type: 'error', source: 'peer', code: 'no_match' });
  frameCase('{"type":"something_else"}', { type: 'something_else', source: 'unknown' });
  throwsWith(() => parseInboundTextFrame('{"type":"auth_result","status":"maybe"}'), 'auth_result with an undefined status');
  throwsWith(() => parseInboundTextFrame('{"type":"peer_joined","role":"tablet"}'), 'peer_joined with an undefined role');
  throwsWith(() => parseInboundTextFrame('not json'), 'text frame that is not JSON');
  throwsWith(() => parseInboundTextFrame('[1,2,3]'), 'text frame that is not an object');
  throwsWith(() => parseInboundTextFrame('{"status":"ok"}'), 'text frame with no type');
  throwsWith(() => parseInboundTextFrame('{"type":"auth_result","status":2}'), 'auth_result status that is not a string');
  throwsWith(() => parseInboundTextFrame('x'.repeat(RELAY_MAX_TEXT_FRAME_BYTES + 1)), 'text frame over the relay cap');
  throwsWith(() => parseInboundTextFrame(new Uint8Array([1, 2, 3])), 'binary frame routed to the text parser');

  // The relay's own 1024-byte text cap, probed at the boundary rather than assumed: the largest frame
  // that fits parses, and the very next byte is refused (relay/config.go maxTextFrameBytes).
  const frameWithMessage = (chars) => JSON.stringify({ type: 'relay_error', code: 'session_expired', message: 'm'.repeat(chars) });
  let messageChars = 900;
  while (utf8(frameWithMessage(messageChars)).byteLength <= RELAY_MAX_TEXT_FRAME_BYTES) messageChars += 1;
  const insideCap = frameWithMessage(messageChars - 1);
  assert.strictEqual(utf8(frameWithMessage(messageChars)).byteLength, RELAY_MAX_TEXT_FRAME_BYTES + 1, 'the boundary frame is exactly one byte over the cap');
  assert.strictEqual(parseInboundTextFrame(insideCap).unexpectedFieldCount, 0, 'a legal frame just inside the cap parses');
  throwsWith(() => parseInboundTextFrame(frameWithMessage(messageChars)), 'the same frame one byte past the cap');

  const closeCodes = [[1000, 'complete'], [1001, 'retry_new_qr'], [1008, 'error'], [1013, 'retry_new_qr'], [1006, 'error']];
  for (const [code, action] of closeCodes) {
    assert.strictEqual(describeCloseCode(code).action, action, `close code ${code}`);
  }
}

// --- ack ----------------------------------------------------------------------

async function suiteAck() {
  const sessionIdHex = vectors.inputs.session_id_hex;
  const plaintext = buildAckPlaintext(sessionIdHex, ACK_STATUS_SUCCESS);
  assert.strictEqual(plaintext.byteLength, ACK_PLAINTEXT_BYTES, 'ack plaintext is 31 bytes');
  assert.strictEqual(toHex(plaintext), vectors.ack.plaintext_hex, 'ack plaintext bytes match the documented ack');
  assert.strictEqual(vectors.ack.session_id_hex, toHex(plaintext.subarray(1, 5)), 'ack carries the first four session bytes');

  const parsedAck = parseAckPlaintext(plaintext);
  assert.strictEqual(parsedAck.status, ACK_STATUS_SUCCESS, 'ack status');
  assert.strictEqual(parsedAck.errorCode, 0, 'ack error code');
  assert.strictEqual(parsedAck.sessionPrefixHex, vectors.ack.session_id_hex, 'ack session prefix');

  const failureAck = buildAckPlaintext(sessionIdHex, ACK_STATUS_FAILURE);
  assert.strictEqual(failureAck[0], ACK_STATUS_FAILURE, 'failure ack status');
  assert.strictEqual(parseAckPlaintext(failureAck).status, ACK_STATUS_FAILURE, 'failure ack parses');

  const keyBytes = fromHex(vectors.exporter.exporter_secret_hex, 'ack key');
  const seal = await sealAck({
    sessionIdHex,
    status: ACK_STATUS_SUCCESS,
    ackKeyBytes: keyBytes,
    nonceBytes: fromHex(vectors.ack.nonce_hex ?? '1b7ebf2653e1888a31c29d07', 'nonce'),
  });
  assert.strictEqual(seal.frame.byteLength, 59, 'ack frame is 59 bytes');
  assert.strictEqual(toHex(seal.nonce), vectors.ack.nonce_hex ?? '1b7ebf2653e1888a31c29d07', 'ack nonce');
  if (vectors.ack.ciphertext_hex) {
    assert.strictEqual(toHex(seal.ciphertext), vectors.ack.ciphertext_hex, 'ack ciphertext matches the documented ack');
    assert.strictEqual(toHex(seal.tag), vectors.ack.tag_hex, 'ack tag matches the documented ack');
  }
  const opened = await openAck({ frameBytes: seal.frame, ackKeyBytes: keyBytes, sessionIdHex });
  assert.strictEqual(opened.status, ACK_STATUS_SUCCESS, 'ack round trip status');

  // The AAD is part of the binding: an ack sealed under a different AAD must not authenticate, which
  // is what stops a frame from being accepted as an ack for some other purpose.
  const wrongAad = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: seal.nonce, additionalData: utf8('pockpass-ack-but-not'), tagLength: 128 },
      await globalThis.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['encrypt']),
      plaintext,
    ),
  );
  const forged = new Uint8Array(59);
  forged.set(seal.nonce, 0);
  forged.set(wrongAad.subarray(0, wrongAad.byteLength - 16), 12);
  forged.set(wrongAad.subarray(wrongAad.byteLength - 16), 43);
  await assert.rejects(() => openAck({ frameBytes: forged, ackKeyBytes: keyBytes, sessionIdHex }), 'ack sealed under a different AAD was accepted');
  await assert.rejects(() => openAck({ frameBytes: seal.frame.subarray(0, 58), ackKeyBytes: keyBytes, sessionIdHex }), 'truncated ack frame was accepted');
  await assert.rejects(
    () => openAck({ frameBytes: seal.frame, ackKeyBytes: new Uint8Array(32), sessionIdHex }),
    'ack authenticated under the wrong exporter key',
  );
  await assert.rejects(() => openAck({ frameBytes: seal.frame, ackKeyBytes: keyBytes, sessionIdHex: '00112233445566778899aabbccddeeff' }), 'ack authenticated against a different session');

  throwsWith(() => parseAckPlaintext(new Uint8Array(30)), 'ack plaintext of the wrong length');
  throwsWith(() => parseAckPlaintext(new Uint8Array(31).fill(0x07)), 'undefined ack status');
  const badReserved = buildAckPlaintext(sessionIdHex, ACK_STATUS_SUCCESS);
  badReserved[20] = 0x01;
  throwsWith(() => parseAckPlaintext(badReserved), 'non-zero reserved ack byte');
}

// --- ext-id -------------------------------------------------------------------

async function suiteExtId() {
  assert.strictEqual(manifest.key, EXPECTED_MANIFEST_KEY_BASE64, 'manifest key equals the pinned key');
  const derived = await extensionIdFromKeyBase64(manifest.key);
  assert.strictEqual(derived.id, EXPECTED_EXTENSION_ID, `manifest key derives ${derived.id}`);
  assert.strictEqual(derived.id.length, 32, 'extension id is 32 characters');
  assert.strictEqual(derived.derBytes, 294, 'manifest key DER is a 294-byte RSA-2048 SPKI');
  assert.strictEqual(manifest.manifest_version, 3, 'manifest is MV3');
  assert.ok(Number.parseInt(manifest.minimum_chrome_version, 10) >= 116, 'minimum_chrome_version is at least 116 (§8.1)');
}

// --- qr-render ----------------------------------------------------------------

async function suiteQrRender() {
  const render = renderQrMatrix(vectors.qr.base64url);
  assert.strictEqual(render.payloadChars, vectors.qr.base64url_length_chars, 'rendered payload character count');
  // Two different byte counts, both worth pinning: the QR carries the base64url text (byte mode, one
  // byte per character), while the payload a phone recovers from it is the decoded binary.
  assert.strictEqual(render.qrDataBytes, vectors.qr.base64url_length_chars, 'the code carries one byte per payload character');
  assert.strictEqual(render.payloadBytes, fromHex(vectors.qr.binary_hex, 'qr binary').byteLength, 'the decoded payload is the size the vectors publish');
  assert.strictEqual(render.payloadBytes, vectors.qr.binary_size_bytes, 'the decoded payload matches the vectors binary size');
  assert.ok(render.version <= 15, `documented payload renders at version ${render.version}, which must be 15 or lower (§4.8)`);
  assert.strictEqual(render.errorCorrectionLevel, 'M', 'error correction level M');
  assert.strictEqual(render.totalSize, render.moduleCount + 2 * QR_QUIET_ZONE_MODULES, 'quiet zone is included in the drawn size');

  const text = qrMatrixText(render);
  const lines = text.split('\n');
  assert.strictEqual(lines.length, render.totalSize, 'matrix text row count');
  assert.ok(lines.every((line) => line.length === render.totalSize), 'matrix text is square');
  assert.ok(lines.every((line) => /^[01]+$/.test(line)), 'matrix text is only 0 and 1');
  assert.ok(lines[0].split('').every((ch) => ch === '0'), 'the quiet zone is light');

  // Every row of the 4.8 size table, rendered by the library that actually ships in the extension:
  // the document claims a minimum version per origin length, and this is the measurement of it.
  const sizeTable = [
    { originBytes: 19, chars: 98, version: 6 },
    { originBytes: 24, chars: 104, version: 6 },
    { originBytes: 34, chars: 118, version: 7 },
    { originBytes: 50, chars: 139, version: 8 },
    { originBytes: 255, chars: 412, version: 15 },
  ];
  for (const row of sizeTable) {
    const size = qrSizeFor(row.originBytes);
    assert.strictEqual(size.qrContentChars, row.chars, `size table ${row.originBytes} byte origin -> ${row.chars} characters`);
    const rendered = renderQrMatrix('A'.repeat(row.chars));
    assert.strictEqual(rendered.version, row.version, `size table ${row.chars} characters renders at version ${rendered.version}, the table says ${row.version}`);
    assert.ok(rendered.version <= QR_MAX_ALLOWED_VERSION, `version ${rendered.version} is inside the 4.8 bound`);
  }

  // The smallest legal payload renders, and an oversized one is refused rather than silently bumped
  // to a version a phone may not scan.
  const smallest = renderQrMatrix('A'.repeat(72));
  assert.ok(smallest.version >= 1 && smallest.version <= QR_MAX_ALLOWED_VERSION, `72 characters render at version ${smallest.version}`);
  throwsWith(() => renderQrMatrix('A'.repeat(QR_MAX_TEXT_CHARS + 1)), 'payload over the §4.8 character bound');
  throwsWith(() => renderQrMatrix(''), 'empty payload text');
  throwsWith(() => renderQrMatrix('https://example.com/path'), 'payload text that is not base64url is refused before a code exists');
  throwsWith(() => renderQrMatrix('A'.repeat(200), { maxVersion: 6 }), 'a payload that needs a larger version than the caller allows');
}

// --- qr-rejects ---------------------------------------------------------------

/**
 * The four QR refusals run 10 names explicitly: a QR whose text is somebody else's relay address, a
 * malformed payload, an expired one, and an origin that is not canonical. §6.2(d) says the phone
 * ignores any relay address in a QR, and this module is the parser the phone-side posture is ported
 * from, so the refusal happens here - in the alphabet and length rules - and not downstream in a dial
 * decision that would already have chosen a host.
 */
async function suiteQrRejects() {
  const args = {
    sessionIdHex: vectors.inputs.session_id_hex,
    publicKeyHex: vectors.keys.ext_public_key_hex,
    origin: vectors.qr.origin ?? vectors.inputs.origin,
    expiryUnix: vectors.inputs.expiry_unix,
  };

  // (1) Foreign relay addresses, in the shapes a scanned code could plausibly carry. Not one of them
  // survives the base64url alphabet, so there is no QR text this parser can read as "dial this host".
  const relayUrlShapes = [
    'wss://evil.example.test/connect?session_id=0123456789abcdef0123456789abcdef&role=extension',
    'https://evil.example.test/qr#0123456789abcdef',
    'ws://10.0.2.2:8080',
    'http://127.0.0.1:8080/connect',
    'pockpass://relay=evil.example.test',
  ];
  for (const shape of relayUrlShapes) {
    throwsWith(() => decodePairingQrText(shape), `qr text that is a relay address (${shape.slice(0, 30)})`);
  }
  throwsWith(
    () => decodePairingQrText(`${vectors.qr.base64url}${base64UrlEncode(utf8('wss://evil.example.test/connect'))}`),
    'valid payload with a relay address appended after it',
  );
  // The same smuggle on the bytes, where the reason is visible: the payload length must equal
  // 54 + origin_len, so extra bytes are a refusal rather than a field nobody declared.
  const withTail = new Uint8Array([
    ...fromHex(vectors.qr.binary_hex, 'qr'),
    ...utf8('wss://evil.example.test/connect'),
  ]);
  assert.throws(
    () => parsePairingPayload(withTail),
    /no trailing data is allowed/,
    'appended relay bytes are refused by the length rule',
  );

  // (2) Malformed payloads: a version nobody issued, a payload under the minimum, a payload whose
  // origin field is not decodable text, and a value that is not a byte string at all.
  throwsWith(() => parsePairingPayload(mutate(vectors.qr.binary_hex, 0, 0x00)), 'qr payload version 0x00');
  throwsWith(() => parsePairingPayload(new Uint8Array(QR_MIN_PAYLOAD_BYTES - 1)), 'qr payload under the minimum');
  throwsWith(() => parsePairingPayload('not bytes'), 'qr payload that is not a byte string');
  const badUtf8 = new Uint8Array(fromHex(vectors.qr.binary_hex, 'qr'));
  badUtf8[50] = 0xc3; // a lone UTF-8 lead byte where the origin starts
  throwsWith(() => parsePairingPayload(badUtf8), 'qr origin that is not valid UTF-8');
  throwsWith(() => base64UrlDecode(vectors.qr.base64url.slice(0, 5), 'qr text'), 'qr text of an undecodable length');

  // (3) Expired: §4.8 step 8 is the clock window, and an expired pairing is refused by name rather
  // than left for the relay's own 410 to arrive over the socket.
  const decoded = decodePairingQrText(vectors.qr.base64url);
  const expired = checkExpiryWindow({ expiryUnix: decoded.expiryUnix, nowUnix: decoded.expiryUnix + 31 });
  assert.strictEqual(expired.ok, false, 'a pairing 31 seconds past its expiry is refused');
  assert.strictEqual(expired.reason, 'expired', 'the refusal says which rule fired');
  const tooFar = checkExpiryWindow({ expiryUnix: decoded.expiryUnix, nowUnix: decoded.expiryUnix - 151 });
  assert.strictEqual(tooFar.ok, false, 'a pairing issued 151 seconds before the expiry is refused');
  assert.strictEqual(tooFar.reason, 'expiry too far in the future', 'the other side of the window has its own reason');
  const inWindow = checkExpiryWindow({ expiryUnix: decoded.expiryUnix, nowUnix: decoded.expiryUnix + 30 });
  assert.strictEqual(inWindow.ok, true, 'the tolerance side of the window still accepts');

  // (4) Non-canonical origins, through the builder that would put one on the QR. §4.8 step 7 says the
  // origin is canonical; a value that is not already canonical is refused rather than quietly rewritten.
  const nonCanonical = [
    'HTTPS://example.com/',
    'https://example.com:443/',
    'https://example.com./',
    'https://user@example.com/',
    'https://example.com/a/../',
    'https://EXAMPLE.com',
    'https://example.com#frag',
    'https://example.com?q=1',
    'not-an-origin',
    'https://münchen.example',
  ];
  for (const origin of nonCanonical) {
    throwsWith(() => buildPairingPayload({ ...args, origin }), `qr origin ${origin} is not canonical`);
  }
  // The asymmetry this suite records rather than fixes (docs/OWNER_DECISIONS.md D43): the builder's
  // gate is `assertInfoOrigin`, the shape rule, while `canonicaliseOrigin` also enforces the port
  // range. Both stacks agree on the shapes above; they differ on an out-of-range port.
  assert.throws(() => canonicaliseOrigin('https://example.com:65536'), OriginError, 'canonicaliseOrigin enforces the port range');
  throwsWith(() => canonicaliseOrigin('https://example.com:0'), OriginError, 'canonicaliseOrigin refuses port 0');
  // The two accepted builders are the finding: the QR *builder* does not enforce the port range, so the
  // refusal a person would notice comes from `canonicaliseOrigin` and from the phone's parser. Recorded
  // as a discrepancy (D43) rather than papered over by asserting the stricter behaviour.
  const wide = buildPairingPayload({ ...args, origin: 'https://example.com:65536' });
  assert.ok(wide.byteLength > QR_MIN_PAYLOAD_BYTES, 'the builder itself accepts an out-of-range port: D43 records this gap');
  const zero = buildPairingPayload({ ...args, origin: 'https://example.com:0' });
  assert.ok(zero.byteLength > QR_MIN_PAYLOAD_BYTES, 'the builder itself accepts port 0: D43 records this gap');
  // An http origin survives the builder too, because §4.8 carries the origin verbatim; the refusal is
  // the phone's posture, `Qr.parse(text, now, allowHttp=false)` in pockpass.crypto.QrPayload.
  const httpOrigin = buildPairingPayload({ ...args, origin: 'http://example.com' });
  assert.strictEqual(toHex(httpOrigin.subarray(50, 50 + 18)), toHex(utf8('http://example.com')), 'the payload carries the origin bytes unchanged');
}

// --- manifest -----------------------------------------------------------------

/**
 * The permissions the extension actually asks for, asserted as a set rather than remembered. Run 10
 * item 1 asks for a justification of every permission, and D-TABS removed `"tabs"`; the only durable
 * justification is one a gate re-checks on every run.
 */
async function suiteManifest() {
  assert.deepStrictEqual(
    manifest.permissions,
    ['activeTab', 'scripting', 'storage'],
    'the install-time permissions are exactly activeTab (fill the active tab), scripting (the live origin read) and storage (the relay setting)',
  );
  assert.ok(!manifest.permissions.includes('tabs'), 'no "tabs" permission: nothing in this extension reads a tab list (D-TABS)');
  assert.ok(!('tabs' in manifest), 'no "tabs" key anywhere in the manifest');
  // Amendment F's durable rule is that the shipped manifest names no relay host. A scheme-wide
  // wildcard names none, and it is the shape the owner chose on 2026-12-05 (`2bcbf79`): with only an
  // optional grant, Chrome never let the worker dial a relay at an address a person had typed, so no
  // pairing could start on a fresh profile. The gate therefore checks the invariant rather than the
  // old literal: the install-time grant is exactly the TLS wildcard, it names no host and no port, no
  // plaintext wildcard is pre-granted, no WebSocket scheme is dressed up as a host permission, and the
  // two loopback hosts stay a runtime ask (6.6).
  const granted = manifest.host_permissions ?? [];
  assert.deepStrictEqual(
    granted,
    ['https://*/*'],
    'the install-time grant is exactly one TLS-wide wildcard: no named relay host, no port, no plaintext scheme',
  );
  for (const pattern of granted) {
    assert.ok(
      !/^wss?:/.test(pattern),
      `host permission ${pattern} is not a Chrome match pattern: Chrome accepts http, https, * and file as a scheme only`,
    );
    assert.ok(!/\d/.test(pattern), `host permission ${pattern} names a port: an install-time grant must not pin an address`);
    assert.ok(!pattern.startsWith('http://'), `host permission ${pattern} pre-grants plaintext HTTP for every site`);
  }
  assert.deepStrictEqual(
    manifest.optional_host_permissions,
    ['http://127.0.0.1/*', 'http://localhost/*'],
    'the optional set is the two loopback hosts the development decision can name, asked for at runtime (6.6)',
  );
  assert.ok(/wss:/.test(manifest.content_security_policy.extension_pages), 'CSP connect-src allows wss, the transport a pairing uses');
  assert.ok(!/connect-src[^;]*http:\/\/10\.0\.2\.2/.test(manifest.content_security_policy.extension_pages), 'CSP does not grant the emulator route to the host as a connect source');
  assert.strictEqual(manifest.options_page, 'options/options.html', 'the options page is the one the relay setting is edited on');
  assert.ok(!('content_scripts' in manifest), 'no statically declared content script: the fill is injected on demand under activeTab');
}

// --- relay-contract ------------------------------------------------------------

/**
 * The relay is a Go parser, not a partner in this directory, so every mismatch between what this
 * extension sends and what `relay/` accepts was invisible until a real pairing was attempted
 * (docs/receipts/relay-2026-12-01-interop-probe.log: 400 invalid_request, 401 token_rejected, and a
 * 404 on the WebSocket upgrade). This suite is the interlock that keeps that class of defect from
 * coming back: it asserts the request shape against `relay/frames.go` and `relay/server.go` text, and
 * asserts the response shape the relay actually emits.
 */
async function suiteRelayContract() {
  const framesGo = fs.readFileSync(path.join(here, '..', '..', 'relay', 'frames.go'), 'utf8');
  const serverGo = fs.readFileSync(path.join(here, '..', '..', 'relay', 'server.go'), 'utf8');
  const requestShape = framesGo.match(/type createSessionRequest struct \{([^}]*)\}/);
  assert.ok(requestShape, 'relay/frames.go declares createSessionRequest');
  const relayBodyKeys = [...requestShape[1].matchAll(/json:"([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepStrictEqual(relayBodyKeys, ['session_id', 'ttl'], 'the relay body is exactly session_id and ttl (5.2)');
  assert.ok(/dec\.DisallowUnknownFields\(\)/.test(framesGo), 'the relay refuses an unknown body key, so the body must carry nothing else');
  assert.ok(/X-Ext-Token/.test(serverGo), 'the relay reads the session token from the X-Ext-Token header (6.5)');
  assert.ok(/mux\.HandleFunc\("GET \/connect"/.test(serverGo), 'the relay serves the WebSocket upgrade at /connect (5.3)');
  assert.ok(/"expires_at": sess\.expiresAt\.UTC\(\)\.Format\(time\.RFC3339\)/.test(serverGo), 'the relay emits expires_at as an RFC 3339 string (5.2)');

  const sessionId = '0123456789abcdef0123456789abcdef';
  const expiresAt = new Date((Math.floor(Date.now() / 1000) + 60) * 1000).toISOString();
  const calls = [];
  const respondWith = (body) => async (url, init) => {
    calls.push({ url, init });
    return { status: 201, json: async () => body };
  };
  const args = (fetchImpl) => ({
    fetchImpl,
    relayUrl: 'http://127.0.0.1:8080',
    origin: 'http://127.0.0.1:8099',
    sessionId,
    extToken: '0123456789abcdef0123456789abcdef',
    ttlSeconds: 60,
  });

  const session = await createRelaySession(args(respondWith({ session_id: sessionId, expires_at: expiresAt })));
  assert.strictEqual(session.sessionId, sessionId, 'the session id the extension generated is the one it returns');
  const call = calls[0];
  assert.strictEqual(call.init.method, 'POST', 'POST /session');
  assert.ok(call.url.endsWith('/session'), `the endpoint is ${call.url}`);
  assert.deepStrictEqual(Object.keys(JSON.parse(call.init.body)).sort(), ['session_id', 'ttl'], 'the body carries exactly the two keys the relay decodes');
  assert.strictEqual(JSON.parse(call.init.body).session_id, sessionId, 'the body carries the client-generated session id (5.2)');
  assert.strictEqual(call.init.headers['x-ext-token'], '0123456789abcdef0123456789abcdef', 'the token travels as the header the relay reads');
  assert.ok(!('token' in JSON.parse(call.init.body)), 'the token is not a body field: the relay would answer 400 before reading it');
  assert.ok(!('origin' in JSON.parse(call.init.body)), 'the origin is not a body field: it is the Origin header the browser sets (5.3, 6.2b)');
  assert.ok(Number.isInteger(session.expiresAt) && session.expiresAt > 0, 'the parsed expiry is a positive unix time');

  await assert.rejects(() => createRelaySession(args(respondWith({ session_id: sessionId, expires_at: 1 }))), RelayError, 'a numeric expires_at is rejected rather than assumed');
  await assert.rejects(
    () => createRelaySession(args(respondWith({ session_id: 'ffffffffffffffffffffffffffffffff', expires_at: expiresAt }))),
    RelayError,
    'a relay echoing a different session id is a failure, not a detail',
  );
  await assert.rejects(() => createRelaySession({ ...args(respondWith({ session_id: sessionId, expires_at: expiresAt })), extToken: '' }), RelayError, 'no provisioned token means no session request (6.5)');

  // Run 16: the health read the offer clamp is built on. The relay's /health carries its own row-F ack
  // window (relay/server.go), and the read accepts exactly that shape: anything else is null - "clamp
  // nothing" - and never a pairing failure.
  assert.ok(/"ack_timeout_seconds"/.test(serverGo), 'the relay health body carries its own row-F ack window');
  const healthCalls = [];
  const healthRespond = (body, ok) => async (url) => {
    healthCalls.push(url);
    return ok ? { status: 200, ok: true, json: async () => body } : { status: 503, ok: false, json: async () => ({}) };
  };
  const healthArgs = (fetchImpl) => ({ fetchImpl, relayUrl: 'http://127.0.0.1:8080' });
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({ ack_timeout_seconds: 60 }, true))), 60, 'the window /health reports is read back');
  assert.ok(healthCalls[0].endsWith('/health'), `the read goes to /health (${healthCalls[0]})`);
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({ ack_timeout_seconds: 4 }, true))), null, 'below the row-F floor clamps nothing');
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({ ack_timeout_seconds: 121 }, true))), null, 'above the row-F ceiling clamps nothing');
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({ ack_timeout_seconds: 45.5 }, true))), null, 'a fractional window is not a window');
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({}, true))), null, 'a relay without the field clamps nothing');
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(healthRespond({}, false))), null, 'a relay answering with an error clamps nothing');
  assert.strictEqual(await fetchRelayAckSeconds(healthArgs(async () => { throw new Error('down'); })), null, 'a throwing fetch clamps nothing: the clamp is never a pairing failure');

  // The WebSocket endpoint is the other half of the same class of mismatch.
  assert.strictEqual(
    connectUrl('ws://127.0.0.1:8080', sessionId),
    `ws://127.0.0.1:8080/connect?session_id=${sessionId}&role=extension`,
    'a bare relay base URL reaches the /connect endpoint',
  );
  assert.strictEqual(
    connectUrl('wss://relay.example/pockpass/', sessionId),
    `wss://relay.example/pockpass/connect?session_id=${sessionId}&role=extension`,
    'a relay behind a path prefix keeps its prefix',
  );
  assert.strictEqual(
    connectUrl('wss://relay.example/pockpass/connect', sessionId),
    `wss://relay.example/pockpass/connect?session_id=${sessionId}&role=extension`,
    'a base URL that already names /connect is not doubled',
  );
}

// --- run ----------------------------------------------------------------------

await suite('origins', suiteOrigins);
await suite('bytes', suiteBytes);
await suite('info', suiteInfo);
await suite('credential', suiteCredential);
await suite('qr', suiteQr);
await suite('frames', suiteFrames);
await suite('wire', suiteWire);
await suite('ack', suiteAck);
await suite('ext-id', suiteExtId);
await suite('qr-render', suiteQrRender);
await suite('qr-rejects', suiteQrRejects);
await suite('manifest', suiteManifest);
await suite('relay-contract', suiteRelayContract);

const failed = results.filter((r) => !r.ok);
console.log('');
console.log(`suites: ${results.length - failed.length}/${results.length} ok, checks: ${checksRun}`);
if (failed.length > 0) {
  for (const f of failed) console.log(`FAILED ${f.name}: ${f.error && f.error.stack ? f.error.stack.split('\n').slice(0, 4).join('\n') : ''}`);
  console.log('PROTOCOL_GATE=FAIL');
  process.exitCode = 1;
} else {
  console.log('PROTOCOL_GATE=PASS');
}
