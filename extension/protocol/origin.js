/**
 * Origin canonicalisation (PROTOCOL.md 7.4 rules 1-10).
 *
 * This is the TypeScript side of a grammar the Kotlin side implements over the same pinned
 * code-point table, and docs/vectors/origins.json is the corpus both must answer identically:
 * 188 cases, 90 accepted and 98 rejected. extension/test/protocol.test.mjs runs that corpus
 * against this file, so a divergence is a test failure rather than a documentation argument.
 *
 * It is a deliberate port of docs/vectors/check-origins.mjs - the reference implementation -
 * including the rejections a lenient parser would silently repair, because each one is a place
 * where the WHATWG URL parser and java.net.URI were measured to disagree.
 *
 * Every non-ASCII code point in this file is written as a \\u escape so the source stays
 * printable and the character classes cannot be altered by an editor or a copy-paste.
 */

import { checkALabel, checkLDHLabel, readLabelClasses } from '../vendor/repo/punycode.mjs';
import { LABEL_CLASS_TSV } from './label-classes.js';

export class OriginError extends Error {}

const fail = (reason) => {
  throw new OriginError(reason);
};

const DIGITS = /^[0-9]+$/;
const PRINTABLE_ASCII_ONLY = /^[\u0021-\u007e]+$/;
// Whitespace and C0/C1-adjacent controls, including DEL: rule 10 rejects them on the raw input
// because WHATWG silently deletes tabs and newlines inside a URL.
// eslint-disable-next-line no-control-regex
const WHITESPACE_OR_CONTROL = /[\s\u0000-\u001f\u007f]/;
// Arabic-Indic digit separators and bidi / zero-width / BOM format marks (rule 5): IDNA stacks
// treat them inconsistently, so they are rejected before any mapping happens.
const BIDI_OR_FORMAT = /[\u0600-\u060f\u200e-\u202e\u2066-\u2069\u00ad\u200b\u200c\u200d\u2060\ufeff]/;

// Pinned table, byte-identical to docs/vectors/unicode-label-classes.tsv (rule 5).
const LABEL_CLASS_RANGES = readLabelClasses(LABEL_CLASS_TSV);

/**
 * Canonicalise `input` to `scheme://host[:port]`.
 *
 * @param {string} input an origin candidate: scheme://host[:port]; a path is tolerated and dropped
 * @param {{allowHttp?: boolean}} opts allowHttp=false is the policy of 6.6. The extension never
 *   sets it: opting in means accepting a credential over a cleartext channel.
 * @returns {string} canonical origin: ASCII, no trailing slash, default ports stripped
 */
export function canonicaliseOrigin(input, opts = {}) {
  const { allowHttp = false } = opts;

  if (typeof input !== 'string' || input.length === 0) fail('empty_input');
  if (WHITESPACE_OR_CONTROL.test(input)) fail('whitespace_or_control_character');
  if (BIDI_OR_FORMAT.test(input)) fail('bidi_or_format_character');

  let url;
  try {
    url = new URL(input); // rule 1
  } catch {
    fail('url_parse');
  }

  // Rule 10 (structural): the candidate must be scheme://authority. WHATWG reads the path as the
  // authority for "https:/example.com"; java.net.URI does not, so both stacks reject instead.
  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(input);
  if (!authorityMatch) fail('malformed_separator');
  const authorityText = authorityMatch[1];
  if (authorityText === '') fail('empty_authority');

  const hostText = (() => {
    const at = authorityText.lastIndexOf('@');
    const withoutUserinfo = at === -1 ? authorityText : authorityText.slice(at + 1);
    if (withoutUserinfo.startsWith('[')) {
      const close = withoutUserinfo.indexOf(']');
      return close === -1 ? withoutUserinfo : withoutUserinfo.slice(0, close + 1);
    }
    const colon = withoutUserinfo.lastIndexOf(':');
    return colon === -1 ? withoutUserinfo : withoutUserinfo.slice(0, colon);
  })();

  // An IPv6 literal must be followed by nothing or by ":port".
  if (authorityText.startsWith('[')) {
    const close = authorityText.indexOf(']');
    const tail = close === -1 ? '' : authorityText.slice(close + 1);
    if (tail !== '' && !tail.startsWith(':')) fail('bad_port');
  }
  // Rule 10: percent-encoding is never part of an origin.
  if (authorityText.includes('%')) fail('percent_in_authority');
  // Rule 8 on the raw text: WHATWG drops the root label of "1.2.3.4.", java.net.URI keeps it.
  if (hostText.endsWith('.')) fail('trailing_dot');
  // Rule 5: canonicalisation never maps a non-ASCII host. IDNA2008 maps code points the WHATWG
  // URL parser does not (U+00DF to "ss", U+03C2 to U+03C3), which would give the two stacks
  // different origins for the same bytes.
  if (!PRINTABLE_ASCII_ONLY.test(hostText)) fail('non_ascii_host_input');

  // Rule 2: https only, unless the caller opted into http for this credential.
  //
  // chrome-extension:// is NOT a pairable origin and is one of the frozen negative vectors of the §7.4
  // table ("chrome-extension://abc123 | Non-HTTPS scheme (rule 2)"). The origin this function parses is
  // the origin of the page asking for a credential (§7.1, §7.3): the phone shows it, and the extension
  // re-checks the tab origin against it before filling. The extension's own chrome-extension://<id>
  // string belongs to a different rule entirely - the relay compares it against the pinned ID on
  // POST /session and the WS upgrade (§5.2, §5.3) - and never goes through this function. Allowing it
  // here would make an extension page a pairable origin, which is what probe-run.js refuses.
  if (url.protocol !== 'https:' && url.protocol !== 'http:') fail('scheme');
  if (url.protocol === 'http:' && !allowHttp) fail('insecure_scheme');

  // Rule 3: no userinfo.
  if (url.username !== '' || url.password !== '') fail('userinfo');

  // Rule 10: port range. WHATWG drops 80/443 and rejects > 65535, so a kept port of 0 is the
  // only out-of-range value that survives parsing.
  if (url.port !== '' && !DIGITS.test(url.port)) fail('bad_port');
  const port = url.port === '' ? null : Number(url.port);
  if (port !== null && (port < 1 || port > 65535)) fail('port_out_of_range');

  const host = url.hostname; // lowercased and ToASCII'd by WHATWG
  if (host === '') fail('empty_host');

  let hostOut;
  if (host.startsWith('[') && host.endsWith(']')) {
    // Rule 9: IPv6 literal in brackets, canonical RFC 5952 text. IPv4-embedded forms are
    // rejected because the two stacks serialise them differently.
    const inner = host.slice(1, -1);
    if (inner.includes('%')) fail('ipv6_zone_id');
    if (hostText.includes('.')) fail('ipv6_embedded_ipv4'); // WHATWG rewrites [::1.2.3.4], java.net.URI does not
    const hexOnly = inner.replace(/:/g, '');
    if (hexOnly !== '' && !/^[0-9a-f]+$/.test(hexOnly)) fail('ipv6_not_canonical');
    hostOut = '[' + canonicalIpv6(inner) + ']';
  } else {
    if (host.endsWith('.')) fail('trailing_dot'); // rule 8
    if (host.includes('..')) fail('empty_label'); // rule 10
    for (const label of host.split('.')) {
      if (label === '') fail('empty_label');
      if (label.length > 63) fail('label_too_long'); // DNS label limit, rule 10
      // Rule 5 / rule 10: neither stack may trust its own parser for an `xn--` label. Both run
      // the shared grammar over the pinned table.
      const reason = label.startsWith('xn--') ? checkALabel(label, LABEL_CLASS_RANGES) : checkLDHLabel(label);
      if (reason) fail(reason);
    }
    hostOut = host;
  }

  return url.protocol.slice(0, -1) + '://' + hostOut + (port === null ? '' : ':' + port);
}

/** Canonical compressed IPv6 text (RFC 5952): the longest left-most zero run collapses to "::". */
function canonicalIpv6(addr) {
  let groups;
  if (addr.includes('::')) {
    if (addr.split('::').length !== 2) fail('ipv6_not_canonical');
    const [head, tail] = addr.split('::');
    const h = head === '' ? [] : head.split(':');
    const t = tail === '' ? [] : tail.split(':');
    const missing = 8 - h.length - t.length;
    if (missing < 1) fail('ipv6_not_canonical');
    groups = [...h, ...Array(missing).fill('0'), ...t];
  } else {
    if (addr.split(':').length !== 8) fail('ipv6_not_canonical');
    groups = addr.split(':');
  }
  groups = groups.map((g) => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) fail('ipv6_not_canonical');
    return g.padStart(4, '0');
  });

  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  for (let i = 0; i <= 8; i++) {
    if (i < 8 && groups[i] === '0000') {
      if (runStart === -1) runStart = i;
    } else if (runStart !== -1) {
      if (i - runStart > bestLen) {
        bestLen = i - runStart;
        bestStart = runStart;
      }
      runStart = -1;
    }
  }
  const trim = (g) => g.replace(/^0+/, '') || '0';
  if (bestLen < 2) return groups.map(trim).join(':');
  return (
    groups.slice(0, bestStart).map(trim).join(':') +
    '::' +
    groups.slice(bestStart + bestLen).map(trim).join(':')
  );
}

/** True when `candidate` is already the canonical form this module would produce. */
export function isCanonicalOrigin(candidate) {
  try {
    return canonicaliseOrigin(candidate) === candidate;
  } catch {
    return false;
  }
}
