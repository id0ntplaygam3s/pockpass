// PROTOCOL.md §4.3 info parameter, Kotlin side.
//
// DRAFT (Phase 2). info = SHA-256(version_label || len32be(session_id) || session_id ||
// len32be(origin) || origin || len32be(expiry)), each length a big-endian uint32 counting
// ASCII bytes of the hex / origin spellings the section names. Every field length is checked
// before hashing: a length-prefix format is only unambiguous if the field it describes is what
// it claims to be, and both stacks must feed HPKE the identical 32 bytes (§11.4).
package pockpass.crypto

class InfoException(code: String) : Rejection(code)

object Info {
    const val VERSION_LABEL: String = "pockpass-v1"

    /** The 87-byte pre-image for the documented vector. */
    fun raw(
        versionLabel: String,
        sessionIdHex: String,
        origin: String,
        expiryHex: String,
    ): ByteArray {
        if (!Bytes.isAscii(versionLabel)) {
            throw InfoException("version_label_ascii")
        }
        val label = Bytes.encodeUtf8(versionLabel)
        if (label.size != 11) {
            throw InfoException("version_label_length")
        }
        if (sessionIdHex.length != 32 || !isLowerHex(sessionIdHex)) {
            throw InfoException("session_id_hex") // §4.3: 128 bits, lowercase, 32 ASCII chars
        }
        if (expiryHex.length != 8 || !isLowerHex(expiryHex)) {
            throw InfoException("expiry_hex") // §4.3: big-endian uint32 as 8 ASCII chars
        }
        val originBytes = Bytes.encodeUtf8(origin)
        if (!Bytes.isAscii(origin)) {
            throw InfoException("origin_ascii")
        }

        val parts = listOf(
            label,
            Bytes.uint32BigEndian(sessionIdHex.length.toLong()),
            Bytes.encodeUtf8(sessionIdHex),
            Bytes.uint32BigEndian(originBytes.size.toLong()),
            originBytes,
            Bytes.uint32BigEndian(expiryHex.length.toLong()),
            Bytes.encodeUtf8(expiryHex),
        )
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var offset = 0
        for (part in parts) {
            part.copyInto(out, offset)
            offset += part.size
        }
        return out
    }

    /**
     * The 32-byte HPKE `info`, authenticated by the HPKE key schedule (§4.3). The
     * Seal/Open AAD is empty: the binding lives in the key schedule, not the AAD.
     */
    fun build(
        versionLabel: String,
        sessionIdHex: String,
        origin: String,
        expiryHex: String,
    ): ByteArray {
        val digest = Bytes.sha256(raw(versionLabel, sessionIdHex, origin, expiryHex))
        if (digest.size != 32) {
            throw InfoException("digest_length")
        }
        return digest
    }

    /** `info` straight from a parsed QR, so the phone cannot drift from what it displayed. */
    fun fromQr(payload: QrPayload): ByteArray =
        build(VERSION_LABEL, payload.sessionIdHex, payload.origin, Qr.expiryHex(payload))

    private fun isLowerHex(text: String): Boolean = text.all {
        (it in '0'..'9') || (it in 'a'..'f')
    }
}
