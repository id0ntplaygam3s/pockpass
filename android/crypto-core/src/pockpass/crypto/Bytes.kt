// Byte-level helpers for the pockpass crypto core: hex, strict base64url, strict UTF-8,
// big-endian integers, SHA-256 and constant-time comparison.
//
// DRAFT (Phase 2). These are the only encoding primitives the protocol needs; §11.4 requires
// that Kotlin and TypeScript agree on every byte, so each helper here is deliberately strict:
// it refuses inputs a forgiving decoder would repair.
package pockpass.crypto

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/** An input was not the encoding the protocol defines. */
class BytesException(code: String) : Rejection(code)

object Bytes {

    private const val BASE64URL_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val BASE64URL_INDEX: IntArray = IntArray(256) { -1 }.also { table ->
        BASE64URL_ALPHABET.forEachIndexed { value, char -> table[char.code] = value }
    }

    /** Lowercase hex, as §11.4 records every binary value. */
    fun fromHex(text: String): ByteArray {
        if (text.length % 2 != 0) {
            throw BytesException("hex_length")
        }
        val out = ByteArray(text.length / 2)
        for (i in text.indices step 2) {
            val high = hexDigit(text[i])
            val low = hexDigit(text[i + 1])
            out[i / 2] = ((high shl 4) or low).toByte()
        }
        return out
    }

    private fun hexDigit(char: Char): Int {
        return when (char) {
            in '0'..'9' -> char - '0'
            in 'a'..'f' -> char - 'a' + 10
            // Uppercase hex is a second encoding of the same bytes: §11.4 forbids that ambiguity.
            else -> throw BytesException("hex_alphabet")
        }
    }

    fun toHex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            out.append(HEX_DIGITS[(b.toInt() shr 4) and 0x0f])
            out.append(HEX_DIGITS[b.toInt() and 0x0f])
        }
        return out.toString()
    }

    private const val HEX_DIGITS = "0123456789abcdef"

    /**
     * RFC 4648 §5 base64url without padding (§4.8 step 1).
     *
     * Rejects padding characters, any character outside the base64url alphabet, and the
     * impossible `length % 4 == 1` form. A trailing group of two or three characters must
     * carry zero in its unused bits, which is what an encoder produces; accepting non-zero
     * bits would allow two different strings to decode to the same payload.
     */
    fun base64UrlDecode(text: String): ByteArray {
        if (text.contains('=')) {
            throw BytesException("base64url_padding")
        }
        val remainder = text.length % 4
        if (remainder == 1) {
            throw BytesException("base64url_length")
        }
        val tailBytes = when (remainder) {
            0 -> 0
            2 -> 1
            3 -> 2
            else -> throw BytesException("base64url_length")
        }
        val out = ByteArray(text.length / 4 * 3 + tailBytes)
        var offset = 0
        var index = 0
        while (index + 4 <= text.length) {
            val a = base64Value(text[index])
            val b = base64Value(text[index + 1])
            val c = base64Value(text[index + 2])
            val d = base64Value(text[index + 3])
            out[offset++] = ((a shl 2) or (b shr 4)).toByte()
            out[offset++] = (((b and 0x0f) shl 4) or (c shr 2)).toByte()
            out[offset++] = (((c and 0x03) shl 6) or d).toByte()
            index += 4
        }
        if (remainder == 2) {
            val a = base64Value(text[index])
            val b = base64Value(text[index + 1])
            if (b and 0x0f != 0) {
                throw BytesException("base64url_padding_bits")
            }
            out[offset] = ((a shl 2) or (b shr 4)).toByte()
        } else if (remainder == 3) {
            val a = base64Value(text[index])
            val b = base64Value(text[index + 1])
            val c = base64Value(text[index + 2])
            if (c and 0x03 != 0) {
                throw BytesException("base64url_padding_bits")
            }
            out[offset++] = ((a shl 2) or (b shr 4)).toByte()
            out[offset] = (((b and 0x0f) shl 4) or (c shr 2)).toByte()
        }
        return out
    }

    private fun base64Value(char: Char): Int {
        if (char.code >= BASE64URL_INDEX.size) {
            throw BytesException("base64url_alphabet")
        }
        val value = BASE64URL_INDEX[char.code]
        if (value < 0) {
            throw BytesException("base64url_alphabet")
        }
        return value
    }

    /** The canonical encoding: never emits padding, always base64url (§11.4). */
    fun base64UrlEncode(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size + 2) / 3 * 4)
        var index = 0
        while (index + 3 <= bytes.size) {
            val a = bytes[index].toInt() and 0xff
            val b = bytes[index + 1].toInt() and 0xff
            val c = bytes[index + 2].toInt() and 0xff
            out.append(BASE64URL_ALPHABET[a shr 2])
            out.append(BASE64URL_ALPHABET[((a and 0x03) shl 4) or (b shr 4)])
            out.append(BASE64URL_ALPHABET[((b and 0x0f) shl 2) or (c shr 6)])
            out.append(BASE64URL_ALPHABET[c and 0x3f])
            index += 3
        }
        when (bytes.size - index) {
            1 -> {
                val a = bytes[index].toInt() and 0xff
                out.append(BASE64URL_ALPHABET[a shr 2])
                out.append(BASE64URL_ALPHABET[(a and 0x03) shl 4])
            }
            2 -> {
                val a = bytes[index].toInt() and 0xff
                val b = bytes[index + 1].toInt() and 0xff
                out.append(BASE64URL_ALPHABET[a shr 2])
                out.append(BASE64URL_ALPHABET[((a and 0x03) shl 4) or (b shr 4)])
                out.append(BASE64URL_ALPHABET[(b and 0x0f) shl 2])
            }
        }
        return out.toString()
    }

    /**
     * UTF-8 decode that reports malformed input instead of substituting U+FFFD.
     *
     * §4.8 step 7 and §7.1 both require valid UTF-8, and a decoder that silently replaces
     * invalid bytes would let a phone and an extension end up with different strings for the
     * same credential.
     */
    fun decodeUtf8Strict(bytes: ByteArray): String {
        // CharsetDecoder defaults to REPORT for malformed and unmappable input, so the stock
        // decoder is the strict one: overlong forms, surrogates encoded as bytes and truncated
        // sequences all throw instead of yielding U+FFFD.
        val text = try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: CharacterCodingException) {
            throw BytesException("utf8")
        }
        // Then require the bytes to be the canonical encoding of that string: a decoder that
        // accepted a non-shortest form would survive the first step and fail here.
        if (!constantTimeEquals(bytes, encodeUtf8(text))) {
            throw BytesException("utf8_not_canonical")
        }
        return text
    }

    fun encodeUtf8(text: String): ByteArray = text.toByteArray(StandardCharsets.UTF_8)

    /** Big-endian unsigned 32-bit integer (§4.8 step 8, §4.3). */
    fun readUint32BigEndian(bytes: ByteArray, offset: Int): Long {
        if (offset + 4 > bytes.size) {
            throw BytesException("uint32_bounds")
        }
        return ((bytes[offset].toLong() and 0xff) shl 24) or
            ((bytes[offset + 1].toLong() and 0xff) shl 16) or
            ((bytes[offset + 2].toLong() and 0xff) shl 8) or
            (bytes[offset + 3].toLong() and 0xff)
    }

    fun uint32BigEndian(value: Long): ByteArray {
        if (value < 0 || value > 0xffffffffL) {
            throw BytesException("uint32_range")
        }
        return byteArrayOf(
            ((value shr 24) and 0xff).toByte(),
            ((value shr 16) and 0xff).toByte(),
            ((value shr 8) and 0xff).toByte(),
            (value and 0xff).toByte(),
        )
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    /**
     * Length-independent comparison, used for the session-id prefix in the ack (§7.2) and for
     * origin strings (§7.3): a mismatch must not be detectable earlier through a short-circuit.
     */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun constantTimeEquals(a: String, b: String): Boolean =
        MessageDigest.isEqual(encodeUtf8(a), encodeUtf8(b))

    fun isAscii(text: String): Boolean = text.all { it.code <= 0x7f }
}
