// PROTOCOL.md §7.4 Origin Canonicalisation, Kotlin/Android side.
//
// DRAFT (Phase 2), branch overnight/kotlin-core-draft-r2. This is the Kotlin transcription of the
// shared §7.4 grammar: docs/vectors/jvm/OriginCanonicalise.java (JVM reference), docs/vectors/
// punycode.mjs + docs/vectors/check-origins.mjs (WHATWG side). All three run the same label grammar
// over the same pinned code point table, and docs/vectors/gen-origins.mjs keeps only the inputs where
// the stacks agree byte-for-byte as positive vectors.
//
// Two things this file deliberately does NOT use, and why (DECISIONS D32/D33):
//   - java.net.IDN: measured on the pinned JDK it returns an `xn--` label unchanged, including invalid
//     punycode such as xn--xah292c, so it cannot decide an A-label. An `xn--` label is decoded here
//     with the published RFC 3492 algorithm and checked against the committed table.
//   - java.net.URI / any URL parser: §7.4 rule 1 is an RFC 3986 parse of a *fixed shape* (scheme,
//     authority, optional port). A general-purpose URL parser is allowed to be more permissive than the
//     spec (java.net.URI on Android and on a desktop JDK is not the same parser, and this core has to
//     decide one way on both), so the structural split below is written out and its rejections are the
//     §7.4 rule codes the corpus records. The corpus pins the vocabulary: docs/vectors/origins.json
//     records, for every rejected input, what each stack said, and VerifyVectors compares this file's
//     rejection code with what the corpus records for the Kotlin side.
package pockpass.crypto

import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.text.Normalizer
import java.util.Locale

/** The input is not a canonical origin. [code] names the §7.4 rule that fired. */
class OriginException(code: String) : Rejection(code)

/** The pinned disallowed code point table could not be read, so no verdict can be derived. */
class LabelTableException(reason: String) : Rejection(reason)

object Origin {

    // RFC 3492 parameters, identical to the JVM and Node transcriptions.
    private const val BASE = 36
    private const val TMIN = 1
    private const val TMAX = 26
    private const val SKEW = 38
    private const val DAMP = 700
    private const val INITIAL_BIAS = 72
    private const val INITIAL_N = 0x80
    private const val DELIMITER = 0x2d // '-'
    private const val MAX_INT = 0x7fffffffL
    private const val ACE_PREFIX_LENGTH = 4 // "xn--"
    private const val MAX_LABEL_LENGTH = 63
    private const val ACE_PREFIX = "xn--"

    // Pinned, committed disallowed code point ranges, read from
    // docs/vectors/unicode-label-classes.tsv. Neither runtime's own Unicode tables are consulted:
    // the pinned JDK reports Unicode 15.0 and the pinned Node image reports Unicode 17.0, so a
    // category lookup would disagree on any code point assigned in between (DECISIONS D33/D34).
    private var labelClasses: Array<IntArray>? = null

    /** Reads the pinned table from an InputStream. Must run before any label is canonicalised. */
    fun loadLabelClasses(input: java.io.InputStream): Int {
        val ranges = ArrayList<IntArray>()
        val reader = BufferedReader(InputStreamReader(input, StandardCharsets.US_ASCII))
        var line: String?
        while (reader.readLine().also { line = it } != null) {
            val trimmed = line!!.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue
            }
            val parts = trimmed.split("\t", limit = 2 + 1).toTypedArray()
            if (parts.size != 2) {
                throw LabelTableException("bad unicode-label-classes line: $trimmed")
            }
            val start: Int
            val end: Int
            try {
                start = parts[0].toInt(16)
                end = parts[1].toInt(16)
            } catch (e: NumberFormatException) {
                throw LabelTableException("bad unicode-label-classes hex: $trimmed")
            }
            if (end < start) {
                throw LabelTableException("bad unicode-label-classes range: $trimmed")
            }
            ranges.add(intArrayOf(start, end))
        }
        reader.close()
        if (ranges.isEmpty()) {
            throw LabelTableException("unicode-label-classes input has no ranges")
        }
        labelClasses = ranges.toTypedArray()
        return ranges.size
    }

    private fun labelClassesOrFail(): Array<IntArray> =
        labelClasses ?: throw OriginException("label_classes_not_loaded") // fail loudly, never skip

    /**
     * Returns `scheme://host[:port]` for [input], or throws [OriginException].
     *
     * @param allowHttp false in production: only `https` origins exist in the protocol. The corpus
     *                  exercises `http` inputs with this flag set so rule 2 and the default-port rule
     *                  are tested separately.
     */
    fun canonicalise(input: String, allowHttp: Boolean): String {
        if (input.isEmpty()) {
            throw OriginException("empty_input")
        }
        // Rule 10 and rule 5, applied before anything else: a permissive parser deletes whitespace and
        // format characters inside a URL, which would silently accept a malformed credential.
        for (ch in input) {
            if (ch.code <= 0x20 || ch.code == 0x7f || Character.isWhitespace(ch) ||
                ch.code == 0x00AD || ch.code == 0x0600 || ch.code == 0x200B || ch.code == 0x200C ||
                ch.code == 0x200D || ch.code == 0x2060 || ch.code == 0xFEFF ||
                (ch.code in 0x202A..0x202E) || (ch.code in 0x2066..0x2069)
            ) {
                throw OriginException("whitespace_bidi_or_format")
            }
        }

        // Rule 1: RFC 3986 scheme, then the `//` authority marker. An origin is not a URL the reader may
        // resolve; anything that does not have this shape is refused rather than interpreted.
        val colon = input.indexOf(':')
        if (colon < 0) {
            throw OriginException("scheme") // rule 2: no scheme at all, e.g. "example.com"
        }
        if (colon == 0) {
            throw OriginException("url_parse") // rule 1: an empty scheme is malformed, not "no scheme"
        }
        var scheme = input.substring(0, colon).lowercase(Locale.ROOT)
        // Rule 2: only https, and http when the caller opted in. chrome-extension:// is one of the
        // frozen negative vectors of the §7.4 table ("chrome-extension://abc123 | Non-HTTPS scheme
        // (rule 2)"), because the origin canonicalised here is the origin of the page asking for a
        // credential (§7.1, §7.3): the phone displays it and refuses a fill when it does not match the
        // tab. The extension's chrome-extension://<id> string is checked by the relay against the pinned
        // ID (§5.2, §5.3) and never reaches this function.
        if (scheme != "https" && scheme != "http") {
            throw OriginException("scheme") // rule 2
        }
        if (scheme == "http" && !allowHttp) {
            throw OriginException("insecure_scheme")
        }

        val rest = input.substring(colon + 1)
        if (!rest.startsWith("//")) {
            throw OriginException("empty_host") // rule 1: no authority component
        }
        if (rest.length == 2) {
            throw OriginException("url_parse") // rule 1: "https://" names an authority and supplies none
        }
        var authorityEnd = rest.length
        for (i in 2 until rest.length) {
            val ch = rest[i]
            if (ch == '/' || ch == '?' || ch == '#') {
                authorityEnd = i
                break
            }
        }
        val authority = rest.substring(2, authorityEnd)
        if (authority.isEmpty()) {
            throw OriginException("empty_host") // rule 1
        }
        if (authority.lastIndexOf('@') >= 0) {
            throw OriginException("userinfo") // rule 3
        }
        // Rule 10: percent-encoding is never part of an origin. WHATWG would percent-decode %2E inside a
        // host, so both stacks reject instead.
        if (authority.indexOf('%') >= 0) {
            throw OriginException("percent_in_authority")
        }

        val hostPart: String
        val portPart: String
        if (authority[0] == '[') { // rule 9: IPv6 reference
            val close = authority.indexOf(']')
            if (close < 0) {
                throw OriginException("url_parse") // unterminated IPv6 reference
            }
            hostPart = authority.substring(0, close + 1)
            val tail = authority.substring(close + 1)
            portPart = when {
                tail.isEmpty() -> ""
                tail[0] == ':' -> tail.substring(1)
                else -> throw OriginException("url_parse") // junk after the IPv6 reference
            }
        } else {
            val colonInAuthority = authority.lastIndexOf(':')
            if (colonInAuthority < 0) {
                hostPart = authority
                portPart = ""
            } else {
                hostPart = authority.substring(0, colonInAuthority)
                portPart = authority.substring(colonInAuthority + 1)
            }
        }

        val port = parsePort(portPart) // rule 10
        val host = canonicalHost(hostPart) // rules 4, 5, 8, 9, 10

        return if (port == null || (scheme == "https" && port == 443) || (scheme == "http" && port == 80)) {
            "$scheme://$host" // rule 6
        } else {
            "$scheme://$host:$port"
        }
    }

    private fun parsePort(portPart: String): Int? {
        if (portPart.isEmpty()) {
            return null
        }
        for (ch in portPart) {
            if (ch < '0' || ch > '9') {
                throw OriginException("bad_port")
            }
        }
        val value: Long = portPart.toLongOrNull() ?: throw OriginException("bad_port")
        if (value < 1 || value > 65535) {
            throw OriginException("port_out_of_range")
        }
        return value.toInt()
    }

    private fun canonicalHost(hostPart: String): String {
        if (hostPart.isEmpty()) {
            throw OriginException("empty_host")
        }
        if (hostPart[0] == '[') {
            val inner = hostPart.substring(1, hostPart.length - 1)
            if (inner.isEmpty()) {
                throw OriginException("url_parse") // "[]" is not an IPv6 reference
            }
            if (inner.indexOf('%') >= 0) {
                throw OriginException("ipv6_zone_id") // rule 9
            }
            if (inner.indexOf('.') >= 0) {
                throw OriginException("ipv6_not_canonical") // rule 9: no IPv4-embedded forms
            }
            for (ch in inner) {
                val allowed = (ch in '0'..'9') || (ch in 'a'..'f') || (ch in 'A'..'F') || ch == ':'
                if (!allowed) {
                    throw OriginException("url_parse") // rule 9: not an IPv6 address literal
                }
            }
            return canonicalIpv6(inner)
        }
        if (hostPart.endsWith(".")) {
            throw OriginException("trailing_dot") // rule 8
        }

        val out = StringBuilder()
        val labels = splitOn(hostPart, '.') // no regex: splitting must not depend on locale
        for ((index, label) in labels.withIndex()) {
            if (index > 0) {
                out.append('.')
            }
            if (label.isEmpty()) {
                throw OriginException("empty_label") // rule 10: leading or doubled label
            }
            // Rule 5: canonicalisation never maps a non-ASCII host. The extension reads origins from
            // location.origin, which is already ASCII and punycoded, and IDNA2008 mapping (U+00DF
            // becomes "ss") is not something the WHATWG URL parser does, so non-ASCII input would give
            // the two stacks different origins for the same bytes.
            if (!Bytes.isAscii(label)) {
                throw OriginException("non_ascii_host_input")
            }
            val lowered = label.lowercase(Locale.ROOT)
            if (lowered.length > MAX_LABEL_LENGTH) {
                throw OriginException("label_too_long") // DNS label limit
            }
            // Rules 5 and 10: one shared label grammar, identical in all three stacks.
            val reason = if (lowered.startsWith(ACE_PREFIX)) checkALabel(lowered) else checkLDHLabel(lowered)
            if (reason != null) {
                throw OriginException(reason)
            }
            out.append(lowered)
        }
        return out.toString()
    }

    /** Shared label grammar for labels that do NOT carry the ACE prefix (rules 5 and 10). */
    private fun checkLDHLabel(label: String): String? {
        if (label.isEmpty()) {
            return "empty_label"
        }
        for (ch in label) {
            val allowed = (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-'
            if (!allowed) {
                return "invalid_label_character" // LDH only: no '_', no other ASCII
            }
        }
        if (label[0] == '-' || label[label.length - 1] == '-') {
            return "bad_label"
        }
        // IDNA2008 (RFC 5891 2.3.1): no hyphens in the third AND fourth positions, which are indices 2
        // and 3. The ACE prefix has exactly that shape, and such labels are handled by checkALabel.
        if (label.length >= 4 && label[2] == '-' && label[3] == '-') {
            return "bad_label"
        }
        if (label.length > MAX_LABEL_LENGTH) {
            return "label_too_long"
        }
        return null
    }

    /** Validates one lowercased ASCII label that begins with the ACE prefix. */
    private fun checkALabel(label: String): String? {
        val ranges = labelClassesOrFail()
        val encoding = label.substring(ACE_PREFIX_LENGTH)
        if (encoding.isEmpty() || !encoding.matches(Regex("[a-z0-9]+(-[a-z0-9]+)*"))) {
            return "punycode_shape"
        }
        val codePoints = try {
            punycodeDecode(encoding)
        } catch (e: PunycodeException) {
            return e.code
        }
        if (codePoints.isEmpty()) {
            return "punycode_label_form"
        }
        // RFC 3492 caps its accumulators at 2^31-1, far above the largest Unicode code point, so the
        // decoded values have to be checked against the scalar range separately.
        for (cp in codePoints) {
            if (cp < 0 || cp > 0x10FFFF) {
                return "punycode_not_scalar"
            }
        }
        for (cp in codePoints) {
            if (codePointDisallowed(ranges, cp)) {
                return "punycode_code_point"
            }
        }
        if (codePoints[0] == DELIMITER || codePoints[codePoints.size - 1] == DELIMITER) {
            return "punycode_label_form"
        }
        for (j in 1 until codePoints.size) {
            if (codePoints[j] == DELIMITER && codePoints[j - 1] == DELIMITER) {
                return "punycode_label_form"
            }
        }
        val decoded = codePointsToString(codePoints)
        val reencoded = try {
            punycodeEncode(codePointsOf(Normalizer.normalize(decoded, Normalizer.Form.NFC)))
        } catch (e: PunycodeException) {
            return "punycode_not_canonical"
        } catch (e: IllegalArgumentException) {
            return "punycode_not_canonical"
        }
        return if (reencoded == encoding) null else "punycode_not_canonical"
    }

    private fun codePointsToString(codePoints: IntArray): String {
        val sb = StringBuilder()
        for (cp in codePoints) {
            sb.appendCodePoint(cp)
        }
        return sb.toString()
    }

    private fun codePointsOf(value: String): IntArray = value.codePoints().toArray()

    private fun splitOn(value: String, delimiter: Char): List<String> {
        val parts = ArrayList<String>()
        var start = 0
        while (true) {
            val index = value.indexOf(delimiter, start)
            if (index < 0) {
                parts.add(value.substring(start))
                return parts
            }
            parts.add(value.substring(start, index))
            start = index + 1
        }
    }

    /** RFC 5952 compression, which is also what the WHATWG URL parser serialises (§7.4 rule 9). */
    private fun canonicalIpv6(inner: String): String {
        val groups = ArrayList<String>()
        val dd = inner.indexOf("::")
        if (dd >= 0) {
            if (inner.indexOf("::", dd + 1) >= 0) {
                throw OriginException("url_parse") // rule 9: "::" may appear once
            }
            val head = inner.substring(0, dd)
            val tail = inner.substring(dd + 2)
            val headGroups = if (head.isEmpty()) emptyList() else splitOn(head, ':')
            val tailGroups = if (tail.isEmpty()) emptyList() else splitOn(tail, ':')
            val missing = 8 - headGroups.size - tailGroups.size
            if (missing < 1) {
                throw OriginException("url_parse") // rule 9: the compression elides at least one group
            }
            groups.addAll(headGroups)
            repeat(missing) { groups.add("0") }
            groups.addAll(tailGroups)
        } else {
            groups.addAll(splitOn(inner, ':'))
            if (groups.size != 8) {
                throw OriginException("url_parse") // rule 9: not eight groups
            }
        }

        val expanded = Array(8) { index ->
            val group = groups[index]
            if (group.length < 1 || group.length > 4) {
                throw OriginException("url_parse")
            }
            val value = try {
                group.toInt(16)
            } catch (e: NumberFormatException) {
                throw OriginException("url_parse")
            }
            "%04x".format(value)
        }

        // RFC 5952: the longest run of at least two zero groups is compressed; ties go to the leftmost.
        var bestStart = -1
        var bestLength = 0
        var runStart = -1
        for (i in 0..8) {
            if (i < 8 && expanded[i] == "0000") {
                if (runStart < 0) {
                    runStart = i
                }
            } else if (runStart >= 0) {
                if (i - runStart > bestLength) {
                    bestLength = i - runStart
                    bestStart = runStart
                }
                runStart = -1
            }
        }

        val sb = StringBuilder()
        if (bestLength < 2) {
            for (i in 0 until 8) {
                if (i > 0) {
                    sb.append(':')
                }
                sb.append(trimZeros(expanded[i]))
            }
            return "[$sb]"
        }
        for (i in 0 until bestStart) {
            if (i > 0) {
                sb.append(':')
            }
            sb.append(trimZeros(expanded[i]))
        }
        val tailOut = StringBuilder()
        for (i in bestStart + bestLength until 8) {
            if (tailOut.isNotEmpty()) {
                tailOut.append(':')
            }
            tailOut.append(trimZeros(expanded[i]))
        }
        return "[$sb::$tailOut]"
    }

    private fun trimZeros(group: String): String {
        val trimmed = group.trimStart('0')
        return if (trimmed.isEmpty()) "0" else trimmed
    }

    private fun codePointDisallowed(ranges: Array<IntArray>, codePoint: Int): Boolean {
        var lo = 0
        var hi = ranges.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            when {
                codePoint < ranges[mid][0] -> hi = mid - 1
                codePoint > ranges[mid][1] -> lo = mid + 1
                else -> return true
            }
        }
        return false
    }

    // --- RFC 3492 codec, transcribed line for line from the published algorithms ------------------
    //
    // Same 31-bit "infinity" guard (MAX_INT) for the index, weight and delta accumulators that the JVM
    // and Node transcriptions use. docs/vectors/fuzz-origins.mjs runs the Node side against the JVM
    // side over seeded random encoding parts; the Kotlin rows below are the same corpora.

    private class PunycodeException(code: String) : Rejection(code)

    private fun adapt(deltaIn: Long, numPoints: Int, firstTime: Boolean): Long {
        var delta = if (firstTime) deltaIn / DAMP else deltaIn shr 1
        delta += delta / numPoints
        var k = 0L
        while (delta > ((BASE - TMIN) * TMAX) shr 1) {
            delta = delta / (BASE - TMIN)
            k += BASE.toLong()
        }
        return k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
    }

    private fun decodeDigit(cp: Int): Int = when {
        cp >= 0x30 && cp < 0x3a -> 26 + (cp - 0x30) // 0-9 -> 26-35
        cp >= 0x41 && cp < 0x5b -> cp - 0x41 // A-Z -> 0-25
        cp >= 0x61 && cp < 0x7b -> cp - 0x61 // a-z -> 0-25
        else -> BASE // not a punycode digit
    }

    private fun encodeDigit(digit: Int): Char {
        if (digit < 0 || digit >= BASE) {
            throw IllegalArgumentException("punycode_digit_range")
        }
        return (digit + 22 + 75 * (if (digit < 26) 1 else 0)).toChar()
    }

    /**
     * Decodes the encoding part of an A-label into code points. The caller has already checked the
     * shape, so the input is ASCII and a code point is one char.
     */
    private fun punycodeDecode(encoding: String): IntArray {
        val input = encoding.codePoints().toArray()
        val inputLength = input.size
        var i = 0L
        var n = INITIAL_N.toLong()
        var bias = INITIAL_BIAS.toLong()
        val output = ArrayList<Int>()

        var basic = encoding.lastIndexOf('-')
        if (basic < 0) {
            basic = 0
        }
        for (j in 0 until basic) {
            if (input[j] >= 0x80) {
                throw PunycodeException("punycode_not_basic")
            }
            output.add(input[j])
        }

        var index = if (basic > 0) basic + 1 else 0
        while (index < inputLength) {
            val oldi = i
            var w = 1L
            var k = BASE
            while (true) {
                if (index >= inputLength) {
                    throw PunycodeException("punycode_truncated")
                }
                val digit = decodeDigit(input[index++])
                if (digit >= BASE) {
                    throw PunycodeException("punycode_invalid_digit")
                }
                if (digit > (MAX_INT - i) / w) {
                    throw PunycodeException("punycode_overflow")
                }
                i += digit * w
                val t = if (k <= bias) TMIN else if (k >= bias + TMAX) TMAX else k - bias.toInt()
                if (digit < t) {
                    break
                }
                val baseMinusT = BASE - t
                if (w > MAX_INT / baseMinusT) {
                    throw PunycodeException("punycode_overflow")
                }
                w *= baseMinusT
                k += BASE
            }
            val out = output.size + 1
            bias = adapt(i - oldi, out, oldi == 0L)
            if (i / out > MAX_INT - n) {
                throw PunycodeException("punycode_overflow")
            }
            n += i / out
            i %= out
            val at = i.toInt()
            i++
            output.add(at, n.toInt())
        }

        return output.toIntArray()
    }

    /** Encodes code points into a punycode encoding part. */
    private fun punycodeEncode(codePoints: IntArray): String {
        val inputLength = codePoints.size
        val output = StringBuilder()
        var n = INITIAL_N.toLong()
        var delta = 0L
        var bias = INITIAL_BIAS.toLong()

        for (cp in codePoints) {
            if (cp < 0x80) {
                output.append(cp.toChar())
            }
        }
        val basicLength = output.length
        var handledCPCount = basicLength
        if (basicLength > 0) {
            output.append('-')
        }

        while (handledCPCount < inputLength) {
            var m = MAX_INT
            for (cp in codePoints) {
                if (cp >= n && cp < m) {
                    m = cp.toLong()
                }
            }
            if (m == MAX_INT) {
                throw PunycodeException("punycode_no_unhandled_code_point")
            }

            val handledCPCountPlusOne = handledCPCount + 1
            if (m - n > (MAX_INT - delta) / handledCPCountPlusOne) {
                throw PunycodeException("punycode_overflow")
            }
            delta += (m - n) * handledCPCountPlusOne
            n = m

            for (cp in codePoints) {
                if (cp < n && ++delta > MAX_INT) {
                    throw PunycodeException("punycode_overflow")
                }
                if (cp.toLong() == n) {
                    var q = delta
                    var k = BASE
                    while (true) {
                        val t = if (k <= bias) TMIN else if (k >= bias + TMAX) TMAX else k - bias.toInt()
                        if (q < t) {
                            break
                        }
                        val qMinusT = q - t
                        val baseMinusT = BASE - t
                        output.append(encodeDigit((t + (qMinusT % baseMinusT)).toInt()))
                        q = qMinusT / baseMinusT
                        k += BASE
                    }
                    output.append(encodeDigit(q.toInt()))
                    bias = adapt(delta, handledCPCountPlusOne, handledCPCount == basicLength)
                    delta = 0
                    ++handledCPCount
                }
            }
            ++delta
            ++n
        }

        return output.toString()
    }

    /** True when [candidate] is already the canonical form of itself (§7.3 compares these). */
    fun isCanonical(candidate: String, allowHttp: Boolean): Boolean =
        try {
            Bytes.constantTimeEquals(canonicalise(candidate, allowHttp), candidate)
        } catch (e: OriginException) {
            false
        }

    /** The rejection code this implementation derives for [input], or null when it canonicalises. */
    fun rejectionCode(input: String, allowHttp: Boolean): String? =
        try {
            canonicalise(input, allowHttp)
            null
        } catch (e: OriginException) {
            e.code
        }
}
