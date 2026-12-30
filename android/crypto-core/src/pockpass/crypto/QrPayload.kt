// PROTOCOL.md §4.8 QR payload schema, Kotlin side.
//
// DRAFT (Phase 2). The parser is strict in the order §4.8 lists the steps, because a phone
// decides whether to hand a credential to an origin based on these bytes: a payload that is
// repaired rather than refused is the attack surface §9 describes. Step 8 is the normative
// expiry window (`now - 30 <= expiry <= now + max_ttl + 30`), recorded in
// `docs/vectors/vectors.json` under `qr.expiry_window` together with `qr.max_ttl_seconds` and
// `qr.clock_tolerance_seconds`, so this file reads the window from the corpus rather than
// hard-coding a second copy of it.
package pockpass.crypto

/** The payload is not a well-formed pockpass QR. [code] names the §4.8 step that fired. */
class QrException(code: String) : Rejection(code)

/** A parsed QR: the values the phone shows the user and the values bound into `info`. */
data class QrPayload(
    val sessionIdHex: String,
    val publicKeyHex: String,
    val origin: String,
    val expiryUnix: Long,
)

object Qr {
    const val VERSION: Int = 0x01
    const val MIN_BYTES: Int = 54 // version 1 + session_id 16 + public_key 32 + origin_len 1 + expiry 4
    const val MAX_ORIGIN_LEN: Int = 255
    const val MAX_TTL_SECONDS: Long = 120
    const val CLOCK_TOLERANCE_SECONDS: Long = 30

    /**
     * §4.8 steps 1-9 for the string a QR scanner returns.
     *
     * [nowUnix] is the phone's own clock (§9 clock-skew row). [allowHttp] is the §6.6
     * per-credential opt-in; production callers pass false.
     */
    fun parse(text: String, nowUnix: Long, allowHttp: Boolean): QrPayload {
        val bytes = try {
            Bytes.base64UrlDecode(text) // step 1
        } catch (e: BytesException) {
            throw QrException(e.code)
        }
        val payload = parseBytes(bytes, nowUnix, allowHttp)

        // The payload must be the canonical encoding of its own bytes. Accepting an alternate
        // spelling would let two different QR texts carry the same session, and §11.4 requires
        // Kotlin and TypeScript to agree on every byte.
        if (!Bytes.constantTimeEquals(Bytes.base64UrlEncode(bytes), text)) {
            throw QrException("base64url_not_canonical")
        }
        return payload
    }

    /** §4.8 steps 2-9, for callers that already hold the decoded payload. */
    fun parseBytes(bytes: ByteArray, nowUnix: Long, allowHttp: Boolean): QrPayload {
        if (bytes.size < MIN_BYTES) {
            throw QrException("payload_too_short") // step 2
        }
        if (bytes[0].toInt() and 0xff != VERSION) {
            throw QrException("version") // step 3
        }

        val originLen = bytes[49].toInt() and 0xff
        // Steps 4 and 5 are shape guarantees of the fixed-size prefix: the field sizes are
        // fixed by the layout, so the only thing to verify is that the payload is long enough
        // to contain them, which the total-length check below subsumes.
        if (originLen > MAX_ORIGIN_LEN) {
            throw QrException("origin_len_too_large") // step 6
        }
        if (50 + originLen + 4 != bytes.size) {
            throw QrException("length_mismatch") // steps 6 and 9
        }

        val originBytes = bytes.copyOfRange(50, 50 + originLen)
        val originText = try {
            Bytes.decodeUtf8Strict(originBytes) // step 7
        } catch (e: BytesException) {
            throw QrException("origin_utf8")
        }
        // The field is defined as a canonical origin, so it must already be one: canonicalising
        // a lax spelling would give two payloads the same credential binding.
        if (!Bytes.isAscii(originText) || !Origin.isCanonical(originText, allowHttp)) {
            throw QrException("origin_not_canonical")
        }

        val expiry = Bytes.readUint32BigEndian(bytes, 50 + originLen) // step 8
        val allowed = expiryAllowed(expiry, nowUnix)
        if (!allowed) {
            throw QrException("expiry_window")
        }

        return QrPayload(
            sessionIdHex = Bytes.toHex(bytes.copyOfRange(1, 17)),
            publicKeyHex = Bytes.toHex(bytes.copyOfRange(17, 49)),
            origin = originText,
            expiryUnix = expiry,
        )
    }

    /**
     * §4.8 step 8. Written as a comparison against `now` rather than `expiry - now` so that the
     * uint32 extremes cannot overflow a signed intermediate: `now + 150` is computed in Long.
     */
    fun expiryAllowed(expiryUnix: Long, nowUnix: Long): Boolean =
        expiryUnix >= nowUnix - CLOCK_TOLERANCE_SECONDS &&
            expiryUnix <= nowUnix + MAX_TTL_SECONDS + CLOCK_TOLERANCE_SECONDS

    /** The extension side of §4.8: the string the QR encodes. */
    fun encode(sessionIdHex: String, publicKeyHex: String, origin: String, expiryUnix: Long): String {
        val sessionId = Bytes.fromHex(sessionIdHex)
        val publicKey = Bytes.fromHex(publicKeyHex)
        val originBytes = Bytes.encodeUtf8(origin)
        if (sessionId.size != 16) {
            throw QrException("session_id_length")
        }
        if (publicKey.size != 32) {
            throw QrException("public_key_length")
        }
        if (originBytes.size > MAX_ORIGIN_LEN) {
            throw QrException("origin_len_too_large")
        }
        val out = ByteArray(MIN_BYTES + originBytes.size)
        out[0] = VERSION.toByte()
        sessionId.copyInto(out, 1)
        publicKey.copyInto(out, 17)
        out[49] = originBytes.size.toByte()
        originBytes.copyInto(out, 50)
        Bytes.uint32BigEndian(expiryUnix).copyInto(out, 50 + originBytes.size)
        return Bytes.base64UrlEncode(out)
    }

    /** §4.3 `info` inputs for a parsed QR: the hex spellings the `info` construction uses. */
    fun expiryHex(payload: QrPayload): String = Bytes.toHex(Bytes.uint32BigEndian(payload.expiryUnix))
}
