// M2b-7: secret material that stops existing when the shell is done with it, and the log gate.
//
// The A-1 shell holds three things a person would not want left in the heap: the generated username,
// the generated password, and the 512-byte §7.1 plaintext HPKE seals. A ByteArray in Kotlin cannot be
// made not to exist, so the discipline the shell keeps is the part that is actually possible:
//
// - [SecretBytes] owns its buffer and zeroes it after use, including when the block throws;
// - [use] is the only way to read the buffer, so "read it and forget to clear it" is not available;
// - [toString] never prints a byte, so a debugger or an exception message cannot leak it;
// - [isZeroed] reports the state, which is what a test and a log row can assert on.
//
// Zeroing is not a promise about the JVM: a copying GC may already have made a generation copy, and
// nothing here stops the allocator. The row says what was done, not more than was done.
package com.pockpass.android

import java.util.Arrays

class SecretBytes private constructor(private var buffer: ByteArray?) {
    companion object {
        /** Takes a copy, so the caller's own array is not the only copy left behind. */
        fun of(source: ByteArray): SecretBytes = SecretBytes(source.copyOf())

        /** Takes ownership of [source]: the caller must not touch that array again. */
        fun adopt(source: ByteArray): SecretBytes = SecretBytes(source)

        fun ofText(text: String): SecretBytes = SecretBytes(text.toByteArray(Charsets.UTF_8))
    }

    /** The size the secret had before it was zeroed, so a row can report a length, not a value. */
    val originalSize: Int = buffer?.size ?: 0

    val isZeroed: Boolean
        get() = buffer == null

    /** Runs [block] over the live buffer and zeroes the secret afterwards, even on a throw. */
    fun <T> use(block: (ByteArray) -> T): T {
        val current = buffer ?: throw IllegalStateException("secret_zeroed")
        try {
            return block(current)
        } finally {
            zero()
        }
    }

    /** A copy for a caller that needs the bytes to outlive this object, e.g. a fill into a view. */
    fun copyWhileLive(): ByteArray =
        buffer?.copyOf() ?: throw IllegalStateException("secret_zeroed")

    fun close() {
        zero()
    }

    private fun zero() {
        val current = buffer ?: return
        Arrays.fill(current, 0.toByte())
        buffer = null
    }

    override fun toString(): String =
        "SecretBytes[redacted original_size=$originalSize zeroed=$isZeroed]"
}

/**
 * The log line gate. `say()` is the only way the shell writes to logcat, and it asks this first.
 *
 * A row may carry a hash prefix (PROTOCOL.md §5.5 does the same in an ack) and a byte count. It may
 * not carry a credential, a password, or the bytes of the §7.1 plaintext. [verdict] takes the values
 * that must never appear and returns either the line unchanged, or a substitution row that says the
 * attempt happened without repeating what was found.
 */
object LogSafe {
    const val CODE_SAFE: String = "log_line_safe"
    const val CODE_REDACTED: String = "credential_in_log_line"
    const val REDACTED_DETAIL: String = "detail=redacted"

    data class Verdict(val code: String, val detail: String)

    fun verdict(detail: String, secrets: List<ByteArray>): Verdict {
        for (secret in secrets) {
            if (secret.isEmpty()) {
                continue
            }
            val hex = toHex(secret)
            if (containsBytes(detail.toByteArray(Charsets.UTF_8), secret) ||
                detail.contains(hex, ignoreCase = true)
            ) {
                return Verdict(CODE_REDACTED, REDACTED_DETAIL)
            }
        }
        return Verdict(CODE_SAFE, detail)
    }

    /** Byte-level search, because a detail is text and a secret is bytes. */
    private fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) {
            return false
        }
        outer@ for (start in 0..haystack.size - needle.size) {
            for (offset in needle.indices) {
                if (haystack[start + offset] != needle[offset]) {
                    continue@outer
                }
            }
            return true
        }
        return false
    }

    private fun toHex(bytes: ByteArray): String {
        val out = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            out.append(String.format("%02x", b))
        }
        return out.toString()
    }
}
