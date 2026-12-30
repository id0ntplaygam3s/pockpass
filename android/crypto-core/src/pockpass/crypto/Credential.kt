// PROTOCOL.md §7.1 plaintext credential format, Kotlin side.
//
// DRAFT (Phase 2). Fixed 512-byte layout: type(1) username_len(1) username+pad(through 131)
// password_len(132) password+pad(through 261) padding(262..511). The origin is NOT a field of
// this structure (§7.1): it is bound through the HPKE `info` (§4.3) and travels in the QR text
// payload (§4.8), so a credential sealed for one origin cannot be opened at another.
//
// Rejections follow §7.1 outright: total size, the reserved type byte, a length byte over its
// maximum, a field that is not valid UTF-8. Non-zero pad bytes are deliberately NOT rejected:
// §7.1 says the reader extracts each string with its length byte and ignores padding.
package pockpass.crypto

/** The plaintext is not a well-formed §7.1 credential. [code] names the rule that fired. */
class CredentialException(code: String) : Rejection(code)

data class Credential(val type: Int, val username: String, val password: String)

object CredentialLayout {
    const val SIZE: Int = 512
    const val TYPE_USERNAME_PASSWORD: Int = 1
    const val MAX_FIELD_BYTES: Int = 127
    const val USERNAME_OFFSET: Int = 2
    const val PASSWORD_LEN_OFFSET: Int = 132
    const val PASSWORD_OFFSET: Int = 133
    const val PADDING_OFFSET: Int = 262

    /** Reads the plaintext a §4.6 `open` produced. */
    fun parse(bytes: ByteArray): Credential {
        if (bytes.size != SIZE) {
            throw CredentialException("size") // §7.1: total decoded size must be 512
        }
        val type = bytes[0].toInt() and 0xff
        if (type != TYPE_USERNAME_PASSWORD) {
            throw CredentialException("type") // 0x01, the byte value, not 0x31
        }
        val usernameLen = bytes[1].toInt() and 0xff
        if (usernameLen > MAX_FIELD_BYTES) {
            throw CredentialException("username_len")
        }
        if (USERNAME_OFFSET + usernameLen > PASSWORD_LEN_OFFSET) {
            throw CredentialException("username_overflow")
        }
        val passwordLen = bytes[PASSWORD_LEN_OFFSET].toInt() and 0xff
        if (passwordLen > MAX_FIELD_BYTES) {
            throw CredentialException("password_len")
        }
        if (PASSWORD_OFFSET + passwordLen > PADDING_OFFSET) {
            throw CredentialException("password_overflow")
        }
        val username = decodeField(bytes, USERNAME_OFFSET, usernameLen, "username_utf8")
        val password = decodeField(bytes, PASSWORD_OFFSET, passwordLen, "password_utf8")
        return Credential(type, username, password)
    }

    private fun decodeField(bytes: ByteArray, offset: Int, length: Int, code: String): String =
        try {
            Bytes.decodeUtf8Strict(bytes.copyOfRange(offset, offset + length))
        } catch (e: BytesException) {
            throw CredentialException(code)
        }

    /**
     * The phone side of §7.1: the fixed-size plaintext handed to HPKE seal. Every byte after the
     * two strings is zero, so the encoder is deterministic and a re-encode of the same
     * username/password is byte-identical in Kotlin and TypeScript (§11.4).
     */
    fun encode(username: String, password: String): ByteArray {
        val usernameBytes = Bytes.encodeUtf8(username)
        val passwordBytes = Bytes.encodeUtf8(password)
        if (usernameBytes.size > MAX_FIELD_BYTES) {
            throw CredentialException("username_len")
        }
        if (passwordBytes.size > MAX_FIELD_BYTES) {
            throw CredentialException("password_len")
        }
        val out = ByteArray(SIZE)
        out[0] = TYPE_USERNAME_PASSWORD.toByte()
        out[1] = usernameBytes.size.toByte()
        usernameBytes.copyInto(out, USERNAME_OFFSET)
        out[PASSWORD_LEN_OFFSET] = passwordBytes.size.toByte()
        passwordBytes.copyInto(out, PASSWORD_OFFSET)
        return out
    }
}
