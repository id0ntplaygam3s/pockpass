// Unit tests for the secret-handling and log-line gates (M2b-7).
//
// `SecretBytes` is the discipline the shell can actually keep: it owns a buffer, it hands that buffer out
// only through `use`, and it zeroes it afterwards, including when the block throws. `LogSafe` is the gate
// on the other end: `say()` is the only way the shell writes to logcat, and it asks this object whether
// the line it is about to write repeats a credential.
//
// Zeroing here is a claim about one array, not about the JVM: nothing in this file can stop a copying GC
// or an allocator, and no test below pretends otherwise.
package com.pockpass.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.Bytes
import pockpass.crypto.CredentialLayout

class SecretBytesTest {
    @Test
    fun ofTakesACopySoMutatingTheSourceCannotChangeTheSecret() {
        val source = byteArrayOf(1, 2, 3, 4)
        val secret = SecretBytes.of(source)
        source[0] = 99.toByte()
        val seen = secret.use { it.copyOf() }
        assertNotSame(source, seen)
        assertTrue(seen[0] == 1.toByte())
    }

    @Test
    fun adoptTakesOwnershipAndZeroesTheArrayItWasGiven() {
        val owned = byteArrayOf(7, 7, 7, 7, 7)
        val secret = SecretBytes.adopt(owned)
        secret.close()
        // The proof of ownership: the caller's own array is the one that ends up zero.
        assertTrue(owned.all { it == 0.toByte() })
        assertTrue(secret.isZeroed)
    }

    @Test
    fun ofTextRoundTripsTextBuiltInsideTheBlock() {
        val secret = SecretBytes.ofText("pockpass")
        // The value is made *inside* the block. `use` hands out the live array and zeroes it when the
        // block returns, so anything derived from the bytes has to be derived before the block ends.
        val text = secret.use { String(it.copyOf(), Charsets.UTF_8) }
        assertEquals("pockpass", text)
        assertTrue(secret.isZeroed)
    }

    @Test
    fun anArrayThatEscapesTheBlockComesBackZeroed() {
        // The rule the shell depends on, stated as a test: the array `use` passes in is the secret itself,
        // not a copy, so a reference that outlives the block points at zeros. A value the caller needs has
        // to be built inside the block (`ofTextRoundTripsTextBuiltInsideTheBlock` above is the same fact
        // from the other side).
        var escaped: ByteArray? = null
        val secret = SecretBytes.ofText("pockpass")
        secret.use { escaped = it }
        assertTrue(escaped!!.all { it == 0.toByte() })
    }

    @Test
    fun useZeroesAfterTheBlockAndReportsIt() {
        val secret = SecretBytes.of(byteArrayOf(5, 5, 5))
        assertFalse(secret.isZeroed)
        secret.use { it.size }
        assertTrue(secret.isZeroed)
    }

    @Test
    fun useZeroesEvenWhenTheBlockThrows() {
        val secret = SecretBytes.of(byteArrayOf(5, 5, 5))
        val failure = runCatching { secret.use { throw IllegalStateException("seal_failed") } }
        assertEquals("seal_failed", failure.exceptionOrNull()?.message)
        assertTrue("a thrown seal must still zero the plaintext", secret.isZeroed)
    }

    @Test
    fun aZeroedSecretRefusesToBeReadAgain() {
        val secret = SecretBytes.of(byteArrayOf(5, 5, 5))
        secret.close()
        val failure = runCatching { secret.use { it.size } }
        assertEquals("secret_zeroed", failure.exceptionOrNull()?.message)
        assertEquals("secret_zeroed", runCatching { secret.copyWhileLive() }.exceptionOrNull()?.message)
    }

    @Test
    fun copyWhileLiveHandsOutACopyAndLeavesTheOriginalAlone() {
        val secret = SecretBytes.of(byteArrayOf(3, 3, 3))
        val copy = secret.copyWhileLive()
        copy[0] = 42.toByte()
        val again = secret.copyWhileLive()
        assertTrue(again[0] == 3.toByte())
        secret.close()
    }

    @Test
    fun originalSizeSurvivesTheZeroing() {
        val secret = SecretBytes.of(ByteArray(512) { 1.toByte() })
        assertEquals(512, secret.originalSize)
        secret.close()
        assertEquals(512, secret.originalSize)
    }

    @Test
    fun toStringNeverPrintsAByte() {
        val secret = SecretBytes.of(byteArrayOf(0x61.toByte(), 0x62.toByte(), 0x63.toByte())) // "abc"
        val printed = secret.toString()
        assertTrue(printed.contains("redacted"))
        assertTrue(printed.contains("original_size=3"))
        assertFalse(printed.contains("abc"))
        assertFalse(printed.contains("616263"))
        secret.close()
        assertTrue(secret.toString().contains("zeroed=true"))
    }

    @Test
    fun aSealedPlaintextIsZeroedByTheSameUseThatReadsIt() {
        // The §7.1 plaintext, exactly the 512 bytes HPKE seals. Two identical encodes: one to keep, one to
        // hand over and have zeroed under the caller's hands.
        val expected = CredentialLayout.encode("a-1", "pw-1")
        val plaintext = CredentialLayout.encode("a-1", "pw-1")
        val secret = SecretBytes.adopt(plaintext)
        val seen = secret.use { plaintextBytes ->
            assertEquals(CredentialLayout.SIZE, plaintextBytes.size)
            plaintextBytes.copyOf()
        }
        assertArrayEquals(expected, seen)
        assertTrue("the array handed to use must come back zeroed", plaintext.all { it == 0.toByte() })
        assertTrue(secret.isZeroed)
    }
}

class LogSafeTest {
    private val secret = byteArrayOf(0x10.toByte(), 0x20.toByte(), 0x30.toByte(), 0x40)

    @Test
    fun aLineWithNoCredentialAroundIsPassedThroughUnchanged() {
        val v = LogSafe.verdict("frame_bytes=722 status=ok", emptyList())
        assertEquals(LogSafe.CODE_SAFE, v.code)
        assertEquals("frame_bytes=722 status=ok", v.detail)
    }

    @Test
    fun aLineThatRepeatsTheCredentialIsReplaced() {
        val v = LogSafe.verdict("password=" + String(secret, Charsets.ISO_8859_1), listOf(secret))
        assertEquals(LogSafe.CODE_REDACTED, v.code)
        assertEquals(LogSafe.REDACTED_DETAIL, v.detail)
    }

    @Test
    fun aLineThatRepeatsTheHexFormIsReplacedToo() {
        val hex = Bytes.toHex(secret)
        assertEquals(LogSafe.CODE_REDACTED, LogSafe.verdict("value=$hex", listOf(secret)).code)
        assertEquals(LogSafe.CODE_REDACTED, LogSafe.verdict("value=" + hex.uppercase(), listOf(secret)).code)
    }

    @Test
    fun aRedactedLineCarriesNoByteOfWhatItFound() {
        val v = LogSafe.verdict("password=" + String(secret, Charsets.ISO_8859_1), listOf(secret))
        assertFalse(v.detail.contains(String(secret, Charsets.ISO_8859_1)))
        assertFalse(v.detail.contains(Bytes.toHex(secret)))
    }

    @Test
    fun a512BytePlaintextInALineIsRefused() {
        val plaintext = CredentialLayout.encode("a-1", "pw-1")
        val v = LogSafe.verdict("plaintext=" + Bytes.toHex(plaintext), listOf(plaintext))
        assertEquals(LogSafe.CODE_REDACTED, v.code)
        assertEquals(LogSafe.REDACTED_DETAIL, v.detail)
    }

    @Test
    fun anyOfSeveralSecretsTriggersTheGate() {
        val other = "second".toByteArray(Charsets.UTF_8)
        val v = LogSafe.verdict("second=second", listOf(secret, other))
        assertEquals(LogSafe.CODE_REDACTED, v.code)
    }

    @Test
    fun anEmptySecretIsSkippedRatherThanMatchingEverything() {
        val v = LogSafe.verdict("step=start", listOf(ByteArray(0)))
        assertEquals(LogSafe.CODE_SAFE, v.code)
    }

    @Test
    fun aPartialOccurrenceIsNotCaughtAndTheTestSaysSo() {
        // The gate refuses a whole secret appearing in a line. A fragment of one - the first two bytes in
        // hex - is not detectable as "the credential", and this is the honest limit of the check: it stops
        // a value being logged, it does not stop a value being hinted at.
        val fragment = Bytes.toHex(secret).take(4)
        assertEquals(LogSafe.CODE_SAFE, LogSafe.verdict("hint=$fragment", listOf(secret)).code)
    }

    @Test
    fun aLongerNeedleThanTheLineCannotMatch() {
        val huge = ByteArray(4096) { 1.toByte() }
        assertEquals(LogSafe.CODE_SAFE, LogSafe.verdict("short line", listOf(huge)).code)
    }

    @Test
    fun theTwoCodesAreStableStringsBecauseLogcatAssertsOnThem() {
        assertEquals("log_line_safe", LogSafe.CODE_SAFE)
        assertEquals("credential_in_log_line", LogSafe.CODE_REDACTED)
        assertEquals("detail=redacted", LogSafe.REDACTED_DETAIL)
    }
}
