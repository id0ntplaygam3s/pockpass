/*
 * Reference implementation of PROTOCOL.md 7.4 Origin Canonicalisation for the
 * Kotlin/Android side of the shared corpus: java.net.URI for the structural
 * parse, and the shared label grammar below for host labels. docs/vectors/
 * check-origins.mjs and docs/vectors/punycode.mjs are the same grammar over the
 * WHATWG URL parser used by the browser extension.
 *
 * The two stacks implement different IDNA and URL standards and therefore do not
 * agree on every input. The way 7.4 closes that gap is a grammar both sides run
 * themselves: java.net.IDN is deliberately NOT used to decide an `xn--` label,
 * because measured on this JDK it returns an ASCII label unchanged (including
 * invalid punycode such as xn--xah292c) and the WHATWG parser parses with
 * checkHyphens=false. Each stack decodes the label with its own transcription of
 * RFC 3492 and applies the same checks over the same pinned code point table
 * (docs/vectors/unicode-label-classes.tsv), so a reject is derived from a rule
 * rather than from an entry in a divergence list.
 *
 * docs/vectors/gen-origins.mjs runs both stacks over
 * docs/vectors/origins-candidates.json and keeps only inputs where they agree
 * byte-for-byte as positive vectors; anything else is a "must be rejected"
 * vector. docs/vectors/fuzz-origins.mjs compares the two codec transcriptions
 * against each other over seeded random punycode bodies.
 *
 * The pinned code point table must be loaded before canonicalising (see
 * loadLabelClasses); OriginCorpus.java does that from the directory of its input
 * file.
 *
 *   javac OriginCanonicalise.java OriginCorpus.java
 *   java OriginCorpus --emit candidates.tsv   -> one result per candidate
 *   java OriginCorpus --check origins-corpus.tsv
 */

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.text.Normalizer.Form;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class OriginCanonicalise {

    static final class OriginException extends Exception {
        private static final long serialVersionUID = 1L;

        OriginException(String reason) {
            super(reason);
        }
    }

    static final class PunycodeException extends Exception {
        private static final long serialVersionUID = 1L;

        PunycodeException(String reason) {
            super(reason);
        }
    }

    private OriginCanonicalise() {}

    static String canonicalise(String input, boolean allowHttp) throws OriginException {
        if (input == null || input.isEmpty()) {
            throw new OriginException("empty_input");
        }
        // Rule 10 and rule 5: reject whitespace, controls, bidi controls and
        // invisible marks before parsing. A permissive parser would silently
        // delete them and accept a malformed credential.
        for (int i = 0; i < input.length(); i++) {
            char ch = input.charAt(i);
            if (ch <= 0x20 || ch == 0x7f || Character.isWhitespace(ch)
                    || ch == 0x00AD || ch == 0x0600 || ch == 0x200B || ch == 0x200C
                    || ch == 0x200D || ch == 0x2060 || ch == 0xFEFF
                    || (ch >= 0x202A && ch <= 0x202E) || (ch >= 0x2066 && ch <= 0x2069)) {
                throw new OriginException("whitespace_bidi_or_format");
            }
        }

        URI uri;
        try {
            uri = new URI(input); // rule 1: RFC 3986 parse
        } catch (URISyntaxException e) {
            throw new OriginException("url_parse");
        }

        String scheme = uri.getScheme();
        if (scheme == null) {
            throw new OriginException("scheme");
        }
        scheme = scheme.toLowerCase(Locale.ROOT);
        if (!scheme.equals("https") && !scheme.equals("http")) {
            throw new OriginException("scheme"); // rule 2
        }
        if (scheme.equals("http") && !allowHttp) {
            throw new OriginException("insecure_scheme");
        }

        String authority = uri.getRawAuthority();
        if (authority == null || authority.isEmpty()) {
            throw new OriginException("empty_host");
        }
        if (authority.lastIndexOf('@') >= 0) {
            throw new OriginException("userinfo"); // rule 3
        }
        // Rule 10: percent-encoded characters are never part of an origin. The
        // WHATWG URL parser would percent-decode them inside a host, so both
        // stacks reject instead.
        if (authority.indexOf('%') >= 0) {
            throw new OriginException("percent_in_authority");
        }

        String hostPart;
        String portPart;
        if (authority.charAt(0) == '[') { // rule 9
            int close = authority.indexOf(']');
            if (close < 0) {
                throw new OriginException("url_parse");
            }
            hostPart = authority.substring(0, close + 1);
            String tail = authority.substring(close + 1);
            if (tail.isEmpty()) {
                portPart = "";
            } else if (tail.charAt(0) == ':') {
                portPart = tail.substring(1);
            } else {
                throw new OriginException("bad_port");
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon < 0) {
                hostPart = authority;
                portPart = "";
            } else {
                hostPart = authority.substring(0, colon);
                portPart = authority.substring(colon + 1);
            }
        }

        Integer port = parsePort(portPart); // rule 10
        String host = canonicalHost(hostPart); // rules 4, 5, 8

        if (port == null || (scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80)) {
            return scheme + "://" + host;
        }
        return scheme + "://" + host + ":" + port;
    }

    static Integer parsePort(String portPart) throws OriginException {
        if (portPart.isEmpty()) {
            return null;
        }
        for (int i = 0; i < portPart.length(); i++) {
            if (portPart.charAt(i) < '0' || portPart.charAt(i) > '9') {
                throw new OriginException("bad_port");
            }
        }
        long value;
        try {
            value = Long.parseLong(portPart);
        } catch (NumberFormatException e) {
            throw new OriginException("bad_port");
        }
        if (value < 1 || value > 65535) {
            throw new OriginException("port_out_of_range");
        }
        return (int) value;
    }

    static String canonicalHost(String hostPart) throws OriginException {
        if (hostPart.isEmpty()) {
            throw new OriginException("empty_host");
        }
        if (hostPart.charAt(0) == '[') {
            String inner = hostPart.substring(1, hostPart.length() - 1);
            if (inner.indexOf('%') >= 0) {
                throw new OriginException("ipv6_zone_id"); // rule 9
            }
            for (int i = 0; i < inner.length(); i++) {
                char ch = inner.charAt(i);
                boolean hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F') || ch == ':';
                if (!hex) {
                    throw new OriginException("ipv6_not_canonical");
                }
            }
            return canonicalIpv6(inner);
        }
        if (hostPart.endsWith(".")) {
            throw new OriginException("trailing_dot"); // rule 8
        }
        // split takes a regular expression, so the dot must be escaped
        String[] labels = hostPart.split("\\.", -1);
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < labels.length; i++) {
            if (i > 0) {
                out.append('.');
            }
            String label = labels[i];
            if (label.isEmpty()) {
                throw new OriginException("empty_label"); // rule 10
            }
            // Rule 5: canonicalisation never maps a non-ASCII host. The
            // extension reads origins from location.origin, which is already
            // ASCII and punycoded, and IDNA2008 mapping (U+00DF becomes "ss",
            // for example) is not something the WHATWG URL parser does, so
            // non-ASCII input would give the two stacks different origins for
            // the same bytes.
            if (!isAscii(label)) {
                throw new OriginException("non_ascii_host_input");
            }
            label = label.toLowerCase(Locale.ROOT);
            if (label.length() > 63) {
                throw new OriginException("label_too_long"); // DNS label limit
            }
            // Rules 5 and 10: one shared label grammar, identical in both stacks.
            // An `xn--` label is decoded and checked here rather than handed to
            // java.net.IDN, which does not reject invalid punycode on this JDK.
            String reason = label.startsWith("xn--") ? checkALabel(label) : checkLDHLabel(label);
            if (reason != null) {
                throw new OriginException(reason);
            }
            out.append(label);
        }
        return out.toString();
    }

    static String canonicalIpv6(String inner) throws OriginException {
        List<String> groups = new ArrayList<>();
        int dd = inner.indexOf("::");
        if (dd >= 0) {
            if (inner.indexOf("::", dd + 1) >= 0) {
                throw new OriginException("ipv6_not_canonical");
            }
            String head = inner.substring(0, dd);
            String tail = inner.substring(dd + 2);
            List<String> h = new ArrayList<>();
            List<String> t = new ArrayList<>();
            if (!head.isEmpty()) {
                for (String g : head.split(":")) {
                    h.add(g);
                }
            }
            if (!tail.isEmpty()) {
                for (String g : tail.split(":")) {
                    t.add(g);
                }
            }
            int missing = 8 - h.size() - t.size();
            if (missing < 1) {
                throw new OriginException("ipv6_not_canonical");
            }
            groups.addAll(h);
            for (int i = 0; i < missing; i++) {
                groups.add("0");
            }
            groups.addAll(t);
        } else {
            for (String g : inner.split(":")) {
                groups.add(g);
            }
            if (groups.size() != 8) {
                throw new OriginException("ipv6_not_canonical");
            }
        }
        String[] g = new String[8];
        for (int i = 0; i < 8; i++) {
            String grp = groups.get(i);
            if (grp.length() < 1 || grp.length() > 4) {
                throw new OriginException("ipv6_not_canonical");
            }
            g[i] = String.format("%04x", Integer.parseInt(grp, 16));
        }
        int bestStart = -1;
        int bestLen = 0;
        int runStart = -1;
        for (int i = 0; i <= 8; i++) {
            if (i < 8 && g[i].equals("0000")) {
                if (runStart < 0) {
                    runStart = i;
                }
            } else if (runStart >= 0) {
                if (i - runStart > bestLen) {
                    bestLen = i - runStart;
                    bestStart = runStart;
                }
                runStart = -1;
            }
        }
        StringBuilder sb = new StringBuilder();
        if (bestLen < 2) {
            for (int i = 0; i < 8; i++) {
                if (i > 0) {
                    sb.append(':');
                }
                sb.append(trim(g[i]));
            }
            return "[" + sb + "]";
        }
        for (int i = 0; i < bestStart; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(trim(g[i]));
        }
        String tailOut = "";
        for (int i = bestStart + bestLen; i < 8; i++) {
            tailOut += (tailOut.isEmpty() ? "" : ":") + trim(g[i]);
        }
        return "[" + sb + "::" + tailOut + "]";
    }

    // --- shared label grammar and RFC 3492 codec (7.4 rule 5) -------------------
    //
    // A line-for-line transcription of the published RFC 3492 algorithms, using the
    // same 31-bit "infinity" guard (MAX_INT) for the index, weight and delta
    // accumulators that both reference stacks use. docs/vectors/punycode.mjs is the
    // TypeScript side of the same code; docs/vectors/fuzz-origins.mjs runs the two
    // against each other over seeded random encoding parts and fails on any label
    // where the two agree on nothing else than the verdict and the reject reason.

    static final int BASE = 36;
    static final int TMIN = 1;
    static final int TMAX = 26;
    static final int SKEW = 38;
    static final int DAMP = 700;
    static final int INITIAL_BIAS = 72;
    static final int INITIAL_N = 0x80;
    static final int DELIMITER = 0x2d; // '-'
    static final long MAX_INT = 0x7fffffffL;
    static final int ACE_PREFIX_LENGTH = 4; // "xn--"

    // Pinned, committed disallowed code point ranges, read from
    // docs/vectors/unicode-label-classes.tsv. Both stacks read this table instead of
    // their own Unicode tables: the Node image used by the gate reports Unicode 17.0,
    // this JDK reports Unicode 15.0, so a category lookup would disagree on any code
    // point assigned in between.
    private static int[][] labelClasses;

    static void loadLabelClasses(Path file) throws IOException {
        List<int[]> ranges = new ArrayList<>();
        for (String line : Files.readAllLines(file, StandardCharsets.US_ASCII)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            String[] parts = trimmed.split("\t", -1);
            if (parts.length != 2) {
                throw new IOException("bad unicode-label-classes line: " + line);
            }
            int start = Integer.parseInt(parts[0], 16);
            int end = Integer.parseInt(parts[1], 16);
            if (end < start) {
                throw new IOException("bad unicode-label-classes range: " + line);
            }
            ranges.add(new int[] {start, end});
        }
        if (ranges.isEmpty()) {
            throw new IOException("unicode-label-classes file has no ranges: " + file);
        }
        labelClasses = ranges.toArray(new int[0][]);
    }

    private static int[][] labelClasses() throws OriginException {
        if (labelClasses == null) {
            // Fail loudly rather than silently skipping the code point check.
            throw new OriginException("label_classes_not_loaded");
        }
        return labelClasses;
    }

    static boolean codePointDisallowed(int[][] ranges, int cp) {
        int lo = 0;
        int hi = ranges.length - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >> 1;
            if (cp < ranges[mid][0]) {
                hi = mid - 1;
            } else if (cp > ranges[mid][1]) {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    /** Shared label grammar for labels that do NOT carry the ACE prefix (rules 5 and 10). */
    static String checkLDHLabel(String label) {
        if (label.isEmpty()) {
            return "empty_label";
        }
        for (int i = 0; i < label.length(); i++) {
            char ch = label.charAt(i);
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) {
                return "invalid_label_character"; // LDH only: no '_', no other ASCII
            }
        }
        if (label.charAt(0) == '-' || label.charAt(label.length() - 1) == '-') {
            return "bad_label";
        }
        // IDNA2008 (RFC 5891 2.3.1): no hyphens in the third AND fourth positions,
        // which are indices 2 and 3. The ACE prefix has exactly that shape, and such
        // labels are handled by checkALabel instead.
        if (label.length() >= 4 && label.charAt(2) == '-' && label.charAt(3) == '-') {
            return "bad_label";
        }
        if (label.length() > 63) {
            return "label_too_long";
        }
        return null;
    }

    /** Validates one lowercased ASCII label that begins with the ACE prefix. */
    static String checkALabel(String label) throws OriginException {
        int[][] ranges = labelClasses();
        String encoding = label.substring(ACE_PREFIX_LENGTH);
        if (encoding.isEmpty() || !encoding.matches("[a-z0-9]+(-[a-z0-9]+)*")) {
            return "punycode_shape";
        }
        int[] codePoints;
        try {
            codePoints = punycodeDecode(encoding);
        } catch (PunycodeException e) {
            return e.getMessage();
        }
        // RFC 3492 caps its accumulators at 2^31-1, which is far above the largest
        // Unicode code point, so the decoded value has to be checked against the
        // scalar range separately.
        for (int cp : codePoints) {
            if (cp < 0 || cp > 0x10ffff) {
                return "punycode_not_scalar";
            }
        }
        for (int cp : codePoints) {
            if (codePointDisallowed(ranges, cp)) {
                return "punycode_code_point";
            }
        }
        if (codePoints.length == 0) {
            return "punycode_label_form";
        }
        if (codePoints[0] == DELIMITER || codePoints[codePoints.length - 1] == DELIMITER) {
            return "punycode_label_form";
        }
        for (int j = 1; j < codePoints.length; j++) {
            if (codePoints[j] == DELIMITER && codePoints[j - 1] == DELIMITER) {
                return "punycode_label_form";
            }
        }
        String decoded = new String(codePoints, 0, codePoints.length);
        String reencoded;
        try {
            reencoded = punycodeEncode(Normalizer.normalize(decoded, Form.NFC).codePoints().toArray());
        } catch (PunycodeException | IllegalArgumentException e) {
            return "punycode_not_canonical";
        }
        return reencoded.equals(encoding) ? null : "punycode_not_canonical";
    }

    static long adapt(long delta, int numPoints, boolean firstTime) {
        delta = firstTime ? delta / DAMP : delta >> 1;
        delta += delta / numPoints;
        long k = 0;
        while (delta > ((BASE - TMIN) * TMAX) >> 1) {
            delta = delta / (BASE - TMIN);
            k += BASE;
        }
        return k + ((BASE - TMIN + 1) * delta) / (delta + SKEW);
    }

    static int decodeDigit(int cp) {
        if (cp >= 0x30 && cp < 0x3a) {
            return 26 + (cp - 0x30); // 0-9 -> 26-35
        }
        if (cp >= 0x41 && cp < 0x5b) {
            return cp - 0x41; // A-Z -> 0-25
        }
        if (cp >= 0x61 && cp < 0x7b) {
            return cp - 0x61; // a-z -> 0-25
        }
        return BASE; // not a punycode digit
    }

    static char encodeDigit(int digit) {
        if (digit < 0 || digit >= BASE) {
            throw new IllegalArgumentException("punycode_digit_range");
        }
        return (char) (digit + 22 + 75 * (digit < 26 ? 1 : 0));
    }

    /**
     * Decodes the encoding part of an A-label into code points.
     * The caller has already checked the shape, so the input is ASCII and a code
     * point is one char.
     */
    static int[] punycodeDecode(String encoding) throws PunycodeException {
        int[] input = encoding.codePoints().toArray();
        int inputLength = input.length;
        long i = 0;
        long n = INITIAL_N;
        long bias = INITIAL_BIAS;
        List<Integer> output = new ArrayList<>();

        int basic = encoding.lastIndexOf('-');
        if (basic < 0) {
            basic = 0;
        }
        for (int j = 0; j < basic; j++) {
            if (input[j] >= 0x80) {
                throw new PunycodeException("punycode_not_basic");
            }
            output.add(input[j]);
        }

        for (int index = basic > 0 ? basic + 1 : 0; index < inputLength;) {
            long oldi = i;
            long w = 1;
            for (int k = BASE;; k += BASE) {
                if (index >= inputLength) {
                    throw new PunycodeException("punycode_truncated");
                }
                int digit = decodeDigit(input[index++]);
                if (digit >= BASE) {
                    throw new PunycodeException("punycode_invalid_digit");
                }
                if (digit > (MAX_INT - i) / w) {
                    throw new PunycodeException("punycode_overflow");
                }
                i += digit * w;
                int t = (int) (k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias);
                if (digit < t) {
                    break;
                }
                int baseMinusT = BASE - t;
                if (w > MAX_INT / baseMinusT) {
                    throw new PunycodeException("punycode_overflow");
                }
                w *= baseMinusT;
            }
            int out = output.size() + 1;
            bias = adapt(i - oldi, out, oldi == 0);
            if (i / out > MAX_INT - n) {
                throw new PunycodeException("punycode_overflow");
            }
            n += i / out;
            i %= out;
            int at = (int) i;
            i++;
            output.add(at, (int) n);
        }

        int[] result = new int[output.size()];
        for (int j = 0; j < result.length; j++) {
            result[j] = output.get(j);
        }
        return result;
    }

    /** Encodes code points into a punycode encoding part. */
    static String punycodeEncode(int[] codePoints) throws PunycodeException {
        int inputLength = codePoints.length;
        StringBuilder output = new StringBuilder();
        long n = INITIAL_N;
        long delta = 0;
        long bias = INITIAL_BIAS;

        for (int cp : codePoints) {
            if (cp < 0x80) {
                output.append((char) cp);
            }
        }
        int basicLength = output.length();
        int handledCPCount = basicLength;
        if (basicLength > 0) {
            output.append('-');
        }

        while (handledCPCount < inputLength) {
            long m = MAX_INT;
            for (int cp : codePoints) {
                if (cp >= n && cp < m) {
                    m = cp;
                }
            }
            if (m == MAX_INT) {
                throw new PunycodeException("punycode_no_unhandled_code_point");
            }

            int handledCPCountPlusOne = handledCPCount + 1;
            if (m - n > (MAX_INT - delta) / handledCPCountPlusOne) {
                throw new PunycodeException("punycode_overflow");
            }
            delta += (m - n) * handledCPCountPlusOne;
            n = m;

            for (int cp : codePoints) {
                if (cp < n && ++delta > MAX_INT) {
                    throw new PunycodeException("punycode_overflow");
                }
                if (cp == n) {
                    long q = delta;
                    for (int k = BASE;; k += BASE) {
                        int t = (int) (k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias);
                        if (q < t) {
                            break;
                        }
                        long qMinusT = q - t;
                        long baseMinusT = BASE - t;
                        output.append(encodeDigit((int) (t + (qMinusT % baseMinusT))));
                        q = qMinusT / baseMinusT;
                    }
                    output.append(encodeDigit((int) q));
                    bias = adapt(delta, handledCPCountPlusOne, handledCPCount == basicLength);
                    delta = 0;
                    ++handledCPCount;
                }
            }
            ++delta;
            ++n;
        }

        return output.toString();
    }

    static boolean isAscii(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }

    static String trim(String group) {
        String out = group.replaceFirst("^0+", "");
        return out.isEmpty() ? "0" : out;
    }
}
