/**
 * RFC 3492 punycode codec plus the shared A-label grammar of PROTOCOL.md 7.4 rule 5.
 *
 * The grammar is what lets the TypeScript (WHATWG URL) and Kotlin (java.net.URI) stacks reach the
 * same verdict on an `xn--` label without either one trusting its own parser. `java.net.IDN` was
 * measured and dropped from the JVM reference entirely (DECISIONS.md D32): `IDN.toASCII` returns an
 * ASCII label unchanged, including invalid punycode such as xn--xah292c, while the WHATWG parser
 * rejects it. Both stacks decode the label themselves and apply the same checks - here, in
 * docs/vectors/jvm/OriginCanonicalise.java, and in the Kotlin reference - so a reject is a rule both
 * sides can derive rather than an entry in a divergence list.
 *
 * checks, in order, on the lowercased label text:
 *   punycode_shape         the encoding part is [a-z0-9]+(-[a-z0-9]+)*
 *   punycode_decode        RFC 3492 decoding succeeds
 *   punycode_not_scalar    every decoded value is a Unicode scalar (<= U+10FFFF)
 *   punycode_code_point    no decoded code point falls in a range of
 *                          docs/vectors/unicode-label-classes.tsv (Cc Cf Co Cs Cn,
 *                          the separators, and the Unicode noncharacters)
 *   punycode_label_form    the decoded label is non-empty and has no leading,
 *                          trailing or doubled hyphen
 *   punycode_not_canonical NFC(decoded) re-encodes to exactly the encoding part
 *
 * The codec is a line-for-line transcription of the published RFC 3492 algorithms as
 * carried by the two reference stacks this repository compares (Node's WHATWG side
 * and the Java side), including the 31-bit "infinity" guard (here MAX_INT) that both
 * use for the index, weight and delta accumulators. The arithmetic is written so the
 * Java version in docs/vectors/jvm/OriginCanonicalise.java is identical; a bounded
 * differential fuzz (docs/vectors/fuzz-origins.mjs) checks the two against each other.
 */

const BASE = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 0x80;
const ACE_PREFIX = 'xn--';
const DELIMITER = 0x2d; // '-'
// The published algorithms cap the accumulators at 2^31 - 1 and reject anything that
// would exceed it. Same constant in both stacks, so an absurd label is rejected for
// the same arithmetic reason in both.
const MAX_INT = 0x7fffffff;

export class PunycodeError extends Error {}

const fail = (reason) => {
  throw new PunycodeError(reason);
};

// RFC 3492 calls every code point below 0x80 a basic code point.
const isBasicCodePoint = (cp) => cp < 0x80;

function adapt(delta, numPoints, firstTime) {
  delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  let k = 0;
  while (delta > ((BASE - TMIN) * TMAX) >> 1) {
    delta = Math.floor(delta / (BASE - TMIN));
    k += BASE;
  }
  return Math.floor(k + (((BASE - TMIN + 1) * delta) / (delta + SKEW)));
}

function decodeDigit(cp) {
  if (cp >= 0x30 && cp < 0x3a) return 26 + (cp - 0x30); // 0-9 -> 26-35
  if (cp >= 0x41 && cp < 0x5b) return cp - 0x41; // A-Z -> 0-25
  if (cp >= 0x61 && cp < 0x7b) return cp - 0x61; // a-z -> 0-25
  return BASE; // not a punycode digit
}

function encodeDigit(digit) {
  if (digit < 0 || digit >= BASE) fail('punycode_digit_range');
  return String.fromCharCode(digit + 22 + 75 * (digit < 26 ? 1 : 0));
}

/**
 * Decodes the encoding part of an A-label.
 * @returns {number[]} the decoded code points
 * @throws {PunycodeError} with the reason the encoding part is not valid punycode
 */
export function punycodeDecode(encoding) {
  const input = [...encoding].map((ch) => ch.codePointAt(0));
  const inputLength = encoding.length;
  let i = 0;
  let n = INITIAL_N;
  let bias = INITIAL_BIAS;
  const output = [];

  let basic = encoding.lastIndexOf('-');
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    if (!isBasicCodePoint(input[j])) fail('punycode_not_basic');
    output.push(input[j]);
  }

  for (let index = basic > 0 ? basic + 1 : 0; index < inputLength; ) {
    const oldi = i;
    let w = 1;
    for (let k = BASE; ; k += BASE) {
      if (index >= inputLength) fail('punycode_truncated');
      const digit = decodeDigit(input[index++]);
      if (digit >= BASE) fail('punycode_invalid_digit');
      if (digit > Math.floor((MAX_INT - i) / w)) fail('punycode_overflow');
      i += digit * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (digit < t) break;
      const baseMinusT = BASE - t;
      if (w > Math.floor(MAX_INT / baseMinusT)) fail('punycode_overflow');
      w *= baseMinusT;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi == 0);
    if (Math.floor(i / out) > MAX_INT - n) fail('punycode_overflow');
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }

  return output;
}

/**
 * Encodes code points into a punycode encoding part.
 * @param {number[]} codePoints
 */
export function punycodeEncode(codePoints) {
  const inputLength = codePoints.length;
  const output = [];
  let n = INITIAL_N;
  let delta = 0;
  let bias = INITIAL_BIAS;

  for (const cp of codePoints) if (isBasicCodePoint(cp)) output.push(String.fromCharCode(cp));
  const basicLength = output.length;
  let handledCPCount = basicLength;
  if (basicLength) output.push('-');

  while (handledCPCount < inputLength) {
    let m = MAX_INT;
    for (const cp of codePoints) if (cp >= n && cp < m) m = cp;
    if (m === MAX_INT) fail('punycode_no_unhandled_code_point');

    const handledCPCountPlusOne = handledCPCount + 1;
    if (m - n > Math.floor((MAX_INT - delta) / handledCPCountPlusOne)) fail('punycode_overflow');
    delta += (m - n) * handledCPCountPlusOne;
    n = m;

    for (const cp of codePoints) {
      if (cp < n && ++delta > MAX_INT) fail('punycode_overflow');
      if (cp === n) {
        let q = delta;
        for (let k = BASE; ; k += BASE) {
          const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
          if (q < t) break;
          const qMinusT = q - t;
          const baseMinusT = BASE - t;
          output.push(encodeDigit(t + (qMinusT % baseMinusT)));
          q = Math.floor(qMinusT / baseMinusT);
        }
        output.push(encodeDigit(q));
        bias = adapt(delta, handledCPCountPlusOne, handledCPCount === basicLength);
        delta = 0;
        ++handledCPCount;
      }
    }
    ++delta;
    ++n;
  }

  return output.join('');
}

/** The decoded code points as a string. Only safe once surrogates are excluded. */
export function codePointsToString(codePoints) {
  return String.fromCodePoint(...codePoints);
}

/** Loads the pinned disallowed-code-point ranges (docs/vectors/unicode-label-classes.tsv). */
export function readLabelClasses(text) {
  const ranges = [];
  for (const line of text.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const [start, end] = trimmed.split('\t');
    const a = Number.parseInt(start, 16);
    const b = Number.parseInt(end, 16);
    if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) throw new Error(`bad unicode-label-classes line: ${JSON.stringify(line)}`);
    ranges.push([a, b]);
  }
  if (ranges.length === 0) throw new Error('unicode-label-classes.tsv has no ranges');
  return ranges;
}

/** True when a code point falls in a disallowed range. Binary search, same as the Java version. */
export function codePointDisallowed(ranges, cp) {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [start, end] = ranges[mid];
    if (cp < start) hi = mid - 1;
    else if (cp > end) lo = mid + 1;
    else return true;
  }
  return false;
}

const A_LABEL_SHAPE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

/**
 * Validates one lowercased host label that begins with the ACE prefix.
 * @param {string} label full label, e.g. "xn--mnchen-3ya"
 * @param {Array<[number, number]>} ranges pinned disallowed code point ranges
 * @returns {string | null} null when the label is valid, otherwise the reject reason
 */
export function checkALabel(label, ranges) {
  const encoding = label.slice(ACE_PREFIX.length);
  if (encoding === '' || !A_LABEL_SHAPE.test(encoding)) return 'punycode_shape';

  let codePoints;
  try {
    codePoints = punycodeDecode(encoding);
  } catch (err) {
    return err instanceof PunycodeError ? err.message : 'punycode_decode';
  }

  for (const cp of codePoints) if (cp < 0 || cp > 0x10ffff) return 'punycode_not_scalar';
  for (const cp of codePoints) if (codePointDisallowed(ranges, cp)) return 'punycode_code_point';

  if (codePoints.length === 0) return 'punycode_label_form';
  if (codePoints[0] === DELIMITER || codePoints[codePoints.length - 1] === DELIMITER) return 'punycode_label_form';
  for (let j = 1; j < codePoints.length; j++) if (codePoints[j] === DELIMITER && codePoints[j - 1] === DELIMITER) return 'punycode_label_form';

  const decoded = codePointsToString(codePoints);
  let reencoded;
  try {
    reencoded = punycodeEncode([...decoded.normalize('NFC')].map((ch) => ch.codePointAt(0)));
  } catch {
    return 'punycode_not_canonical';
  }
  if (reencoded !== encoding) return 'punycode_not_canonical';
  return null;
}

/** Shared label grammar for labels that do NOT carry the ACE prefix (rules 5 and 10). */
export function checkLDHLabel(label) {
  if (label === '') return 'empty_label';
  if (!/^[a-z0-9-]+$/.test(label)) return 'invalid_label_character'; // LDH only: no '_', no other ASCII
  if (label.startsWith('-') || label.endsWith('-')) return 'bad_label';
  if (label.length >= 4 && label[2] === '-' && label[3] === '-') return 'bad_label'; // IDNA2008 2.3.1: 1-based positions 3 and 4 are indices 2 and 3
  if (label.length > 63) return 'label_too_long';
  return null;
}

export { BASE, TMIN, TMAX, SKEW, DAMP, INITIAL_BIAS, INITIAL_N, MAX_INT, ACE_PREFIX, DELIMITER };
