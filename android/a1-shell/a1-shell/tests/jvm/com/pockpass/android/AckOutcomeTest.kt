// What a verified ack means, read off the one byte §7.2 defines for it.
//
// Plain JVM, like QrRejectTest: no emulator, no Robolectric, no socket, no Keystore. It exists because the
// shell used to print `result=success` for every ack that opened, including the one whose status byte said
// the browser had refused to fill — a phone reporting a completed login beside an extension popup reporting
// fill_failed, on the same session, in the same second.
//
// The mirror on the other stack is `suiteFillOutcome` in extension/test/fill-outcome.test.mjs, which pins
// the same two values from the side that writes the byte.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.AckFormat

class AckOutcomeTest {
    @Test
    fun statusValuesMatchProtocol() {
        // §7.2: 0x00 filled, 0x01 the extension failed. If either side ever renumbers these, this row is
        // the one that notices.
        assertEquals(0x00, AckFormat.STATUS_SUCCESS)
        assertEquals(0x01, AckFormat.STATUS_ERROR)
    }

    @Test
    fun filledOnlyForZero() {
        assertTrue(AckOutcome.filled(AckFormat.STATUS_SUCCESS))
        assertFalse(AckOutcome.filled(AckFormat.STATUS_ERROR))
    }

    @Test
    fun codesAreTheWordsTheLogsAreGreppedFor() {
        assertEquals("fill_confirmed", AckOutcome.code(AckFormat.STATUS_SUCCESS))
        assertEquals("fill_refused", AckOutcome.code(AckFormat.STATUS_ERROR))
        assertEquals("fill_confirmed", AckOutcome.CODE_FILLED)
        assertEquals("fill_refused", AckOutcome.CODE_REFUSED)
    }

    @Test
    fun aStatusProtocolDoesNotDefineIsNotASuccess() {
        for (status in listOf(0x02, 0x10, 0xff, 1 shl 8)) {
            assertFalse("status 0x${status.toString(16)} read as a fill", AckOutcome.filled(status))
            assertEquals(AckOutcome.CODE_UNKNOWN, AckOutcome.code(status))
        }
    }

    @Test
    fun refusalSentenceNamesTheBrowserAndPointsAtTheReason() {
        val refusal = AckOutcome.userMessage(AckFormat.STATUS_ERROR)
        assertTrue(refusal, refusal.contains("refused"))
        assertTrue(refusal, refusal.contains("browser"))
        assertTrue(refusal, refusal.contains("extension popup"))
        // The whole point of the fix: a refused fill must not be described as a pairing that succeeded.
        assertFalse(refusal, refusal.contains("succeeded"))
    }

    @Test
    fun successSentenceClaimsAFillNotJustAnAck() {
        val success = AckOutcome.userMessage(AckFormat.STATUS_SUCCESS)
        assertTrue(success, success.contains("fill confirmed"))
    }

    @Test
    fun noSentenceCarriesCredentialOrKeyMaterial() {
        // The ack carries no text, so nothing here should either: no hex runs, no digests, no field values.
        for (status in listOf(AckFormat.STATUS_SUCCESS, AckFormat.STATUS_ERROR, 0x02)) {
            val message = AckOutcome.userMessage(status)
            assertFalse(message, Regex("[0-9a-f]{32,}").containsMatchIn(message.lowercase()))
            assertFalse(message, message.contains("sha256"))
            assertFalse(message, message.contains("password"))
            assertFalse(message, message.contains("username"))
        }
    }
}
