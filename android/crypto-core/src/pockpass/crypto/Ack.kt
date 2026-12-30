// PROTOCOL.md §4.7 and §7.2 ack message, Kotlin side.
//
// DRAFT (Phase 2). The ack is the one frame in the protocol that is not HPKE-encrypted: the
// extension has no public key to encrypt to, so both sides derive the same AES-256-GCM key from
// the HPKE exporter of the recipient context that opened the credential (§4.7). The phone checks
// the ack against the session id it just read out of the QR (§7.2), which is what makes an ack
// from a different session useless.
package pockpass.crypto

class AckException(code: String) : Rejection(code)

data class Ack(val status: Int, val sessionIdPrefixHex: String, val errorCode: Int)

object AckFormat {
    const val PLAINTEXT_BYTES: Int = 31 // 1 + 4 + 1 + 25
    const val NONCE_BYTES: Int = 12
    const val TAG_BYTES: Int = 16
    const val FRAME_BYTES: Int = 59
    const val SESSION_PREFIX_BYTES: Int = 4
    const val RESERVED_BYTES: Int = 25
    const val STATUS_SUCCESS: Int = 0x00
    const val STATUS_ERROR: Int = 0x01

    /** §4.7 AAD, ASCII. */
    const val AAD: String = "pockpass-ack"
    fun aad(): ByteArray = Bytes.encodeUtf8(AAD)

    /** §7.2 plaintext. [sessionIdHex] is the 32-hex-character session id from the QR. */
    fun plaintext(status: Int, sessionIdHex: String, errorCode: Int): ByteArray {
        if (status != STATUS_SUCCESS && status != STATUS_ERROR) {
            throw AckException("status")
        }
        if (status == STATUS_SUCCESS && errorCode != 0) {
            throw AckException("error_code_on_success") // §7.2: error_code is 0x00 when status is 0
        }
        val prefix = sessionIdPrefix(sessionIdHex)
        val out = ByteArray(PLAINTEXT_BYTES)
        out[0] = status.toByte()
        prefix.copyInto(out, 1)
        out[5] = errorCode.toByte()
        // out[6..30] stay zero: §7.2 reserves them, and a non-zero value there would be a field
        // this version does not define.
        return out
    }

    fun sessionIdPrefix(sessionIdHex: String): ByteArray {
        if (sessionIdHex.length != 32) {
            throw AckException("session_id_hex")
        }
        val sessionId = try {
            Bytes.fromHex(sessionIdHex)
        } catch (e: BytesException) {
            throw AckException("session_id_hex")
        }
        return sessionId.copyOfRange(0, SESSION_PREFIX_BYTES)
    }

    fun parse(bytes: ByteArray): Ack {
        if (bytes.size != PLAINTEXT_BYTES) {
            throw AckException("plaintext_length")
        }
        val status = bytes[0].toInt() and 0xff
        if (status != STATUS_SUCCESS && status != STATUS_ERROR) {
            throw AckException("status")
        }
        val reserved = bytes.copyOfRange(6, PLAINTEXT_BYTES)
        if (reserved.any { it.toInt() != 0 }) {
            throw AckException("reserved_non_zero") // §7.2: reserved for future use, zeroed
        }
        return Ack(
            status = status,
            sessionIdPrefixHex = Bytes.toHex(bytes.copyOfRange(1, 1 + SESSION_PREFIX_BYTES)),
            errorCode = bytes[5].toInt() and 0xff,
        )
    }

    /**
     * The phone's check of a received ack: open it with the exporter key, then compare the
     * session prefix against the QR it just scanned. Comparison is constant-time and runs even
     * when [status] is an error, so an error ack cannot be distinguished from a foreign one by
     * timing (§7.2).
     */
    fun verify(frame: ByteArray, key: ByteArray, nonce: ByteArray, sessionIdHex: String): Ack {
        val plaintext = Hpke.aesGcmOpen(key, nonce, aad(), frame)
        val ack = parse(plaintext)
        if (!Bytes.constantTimeEquals(ack.sessionIdPrefixHex, Bytes.toHex(sessionIdPrefix(sessionIdHex)))) {
            throw AckException("session_prefix_mismatch")
        }
        return ack
    }
}
