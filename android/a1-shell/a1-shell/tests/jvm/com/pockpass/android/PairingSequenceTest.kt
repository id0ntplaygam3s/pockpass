// The order the shell runs a pairing in: the scan *opens* a pairing, the person fills in the two
// fields, and only then does anything leave the phone.
//
// Plain JVM, like QrRejectTest: no emulator, no Robolectric, no socket, no Keystore, no camera. What it
// pins is the sequence, because the sequence is what the person experiences. Until run 18 the shell ran
// the whole pairing inside the QR callback: a scan generated a credential the person had not chosen and
// sealed it before the fields were ever shown, so the fields appeared after the credential was gone and
// there was nothing left to send.
//
// The rules here are the ones §4.8 and §9 already require — the QR's own expiry is re-checked at send
// time, not only at scan time, and no build sends a credential nobody typed (run 16 removed the debug
// fallback that used to generate one) — plus one the shell needs to be usable: a pairing is openable
// once, sendable once, and clearable.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.Qr

class PairingSequenceTest {
    private fun hexOfRange(offset: Int, count: Int): String =
        (0 until count).joinToString("") { "%02x".format((it + offset) and 0xff) }

    private val sessionIdHex: String = hexOfRange(0xb1, 16)
    private val publicKeyHex: String = hexOfRange(0x21, 32)
    private val origin: String = "https://www.loaded.com"
    private val now: Long = 1_780_000_000L

    private fun qrText(expiryUnix: Long): String = Qr.encode(sessionIdHex, publicKeyHex, origin, expiryUnix)

    private fun debug() = PairingSequence()

    // --- 1. the scan opens a pairing, it does not complete one -------------------

    @Test
    fun aValidScanOpensAPairingAndHoldsIt() {
        val seq = debug()
        val opened = seq.open(qrText(now + 90), now)
        assertTrue(opened.code, opened.allowed)
        assertEquals(PairingSequence.CODE_OPEN, opened.code)
        assertNotNull(opened.payload)
        assertEquals(origin, opened.payload?.origin)
        assertTrue("a pairing that is open is pending", seq.isPending)
        // Nothing has been sent, and nothing may be sent before the person acts.
        assertFalse(seq.hasSent)
    }

    @Test
    fun aRefusedQrOpensNothing() {
        // The parser's own refusals stay the parser's: §6.2(d) relay shapes, bad base64url, an origin that
        // is not canonical. PairingSequence passes the code through and leaves no pairing open.
        for (shape in listOf("wss://evil.example.test/connect", "not-base64url!!", "pockpass://relay=evil")) {
            val seq = debug()
            val opened = seq.open(shape, now)
            assertFalse("$shape opened a pairing", opened.allowed)
            assertTrue("$shape gave no code", opened.code.isNotEmpty())
            assertTrue("$shape was reported as opened", opened.code != PairingSequence.CODE_OPEN)
            assertNull(opened.payload)
            assertFalse(seq.isPending)
        }
    }

    @Test
    fun aScanOfAQRThatAlreadyExpiredIsRefusedAtTheScan() {
        val seq = debug()
        val opened = seq.open(qrText(now - 600), now)
        assertFalse("an expired QR opened a pairing", opened.allowed)
        assertEquals("expiry_window", opened.code) // §4.8 step 8, the parser's own name for it.
        assertFalse(seq.isPending)
    }

    @Test
    fun aSecondScanWhileAPairingIsOpenIsRefused() {
        // The person scanning twice (or a second QR flashing past the camera mid-pairing) must not quietly
        // retarget a pairing that a credential may already be halfway into.
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val again = seq.open(qrText(now + 90), now)
        assertFalse(again.allowed)
        assertEquals(PairingSequence.CODE_PENDING, again.code)
        assertNull(again.payload)
    }

    // --- 2. sending is a separate act, with its own refusals ---------------------

    @Test
    fun sendingWithoutAnOpenedPairingIsRefused() {
        val seq = debug()
        val send = seq.sendDecision("alice", "hunter2", now)
        assertFalse(send.allowed)
        assertEquals(PairingSequence.CODE_NO_PENDING, send.code)
        assertEquals(PairingSequence.SOURCE_NONE, send.source)
    }

    @Test
    fun theQrExpiryIsCheckedAgainWhenThePersonSends() {
        // §4.8: the pairing is valid at the moment of use, not at the moment it was read. The clock the
        // person spends typing is paid out of the QR's own TTL, so a slow entry ends in a refusal rather
        // than a credential that the relay is already going to drop.
        val seq = debug()
        assertTrue(seq.open(qrText(now + 30), now).allowed)
        val late = seq.sendDecision("alice", "hunter2", now + 60)
        assertFalse("an expired pairing was allowed to send", late.allowed)
        assertEquals(PairingSequence.CODE_EXPIRED, late.code)
        assertEquals(PairingSequence.SOURCE_NONE, late.source)
    }

    @Test
    fun noBuildInventsACredentialWhenBothFieldsAreEmpty() {
        // Run 16: the refusal is the same in every build. A debug build used to fall back to generated
        // values here, because the emulator harnesses that drive it have no fingers; the owner asked for
        // the fabrication to go. The refusal is also what the person sees on screen, so the message has
        // to name the two fields it is asking for.
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val empty = seq.sendDecision("", "", now + 5)
        assertFalse("the shell invented a credential for the person", empty.allowed)
        assertEquals(PairingSequence.CODE_EMPTY_FIELDS, empty.code)
        assertEquals(PairingSequence.SOURCE_NONE, empty.source)
        assertTrue(empty.userMessage, empty.userMessage.contains("username"))
        assertTrue(empty.userMessage, empty.userMessage.contains("password"))
    }

    @Test
    fun aHalfTypedCredentialIsSentAsTyped() {
        // Run 16: one field filled is a credential the person chose - the username half or the password
        // half - and it goes as typed. The extension labels the write `partial_fill_username_only` or
        // `partial_fill_password_only`; the phone's job is only to send what came out of the fields.
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val usernameOnly = seq.sendDecision("alice@example.com", "", now + 5)
        assertTrue(usernameOnly.allowed)
        assertEquals(PairingSequence.CODE_READY, usernameOnly.code)
        assertEquals(PairingSequence.SOURCE_TYPED, usernameOnly.source)
        // One credential per pairing: the password-only half needs its own pairing to send from.
        seq.clear()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val passwordOnly = seq.sendDecision("", "hunter2!", now + 5)
        assertTrue(passwordOnly.allowed)
        assertEquals(PairingSequence.SOURCE_TYPED, passwordOnly.source)
    }

    @Test
    fun typedValuesAreTheSourceWheneverBothAreThere() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val typed = seq.sendDecision("alice@example.com", "hunter2!", now + 5)
        assertTrue("typed fields were ignored", typed.allowed)
        assertEquals(PairingSequence.CODE_READY, typed.code)
        assertEquals(PairingSequence.SOURCE_TYPED, typed.source)
    }

    @Test
    fun aPairingIsSendableExactlyOnce() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        assertTrue(seq.sendDecision("alice", "hunter2", now + 5).allowed)
        seq.markSent()
        assertTrue(seq.hasSent)
        assertFalse(seq.isPending)
        val twice = seq.sendDecision("alice", "hunter2", now + 6)
        assertFalse("a credential was allowed to be sent twice", twice.allowed)
        assertEquals(PairingSequence.CODE_ALREADY_SENT, twice.code)
        // A refusal is not a second send: clearing is what lets the next pairing start.
        seq.clear()
        assertFalse(seq.hasSent)
        assertEquals(PairingSequence.CODE_NO_PENDING, seq.sendDecision("alice", "hunter2", now + 7).code)
    }

    @Test
    fun aQrThatWasAlreadySentDoesNotQuietlyOpenAnotherPairing() {
        // The extension keeps its QR on screen while the pairing runs, so the same code is still in front
        // of the camera a second after this shell has served it. Re-scanning it must not start a second
        // pairing for a session that is already closed.
        val seq = debug()
        val text = qrText(now + 90)
        assertTrue(seq.open(text, now).allowed)
        assertTrue(seq.sendDecision("alice", "hunter2", now + 5).allowed)
        seq.markSent()
        val stale = seq.open(text, now + 6)
        assertFalse("a consumed QR opened a second pairing", stale.allowed)
        assertEquals(PairingSequence.CODE_REUSED_QR, stale.code)
        // Clearing is the deliberate act that says "start over", after which the same QR is fair game.
        seq.clear()
        assertTrue(seq.open(text, now + 7).allowed)
    }

    @Test
    fun clearingAnOpenPairingEndsIt() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        seq.clear()
        assertFalse(seq.isPending)
        // After a clear the camera may open the next pairing, so a scan is accepted again.
        assertTrue(seq.open(qrText(now + 90), now).allowed)
    }

    // --- 3. the countdown the person sees ----------------------------------------

    @Test
    fun secondsRemainingCountsDownFromTheQrExpiryAndStopsAtZero() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        assertEquals(90L, seq.secondsRemaining(now))
        assertEquals(60L, seq.secondsRemaining(now + 30))
        assertEquals(1L, seq.secondsRemaining(now + 89))
        assertEquals("a countdown that went negative would print nonsense", 0L, seq.secondsRemaining(now + 91))
        seq.clear()
        assertEquals(0L, seq.secondsRemaining(now))
    }

    // --- 4. what the sentences say -----------------------------------------------

    @Test
    fun theOpenSentenceTellsThePersonWhatStillHasToHappen() {
        val opened = debug().open(qrText(now + 90), now)
        assertTrue(opened.userMessage, opened.userMessage.contains("username"))
        assertTrue(opened.userMessage, opened.userMessage.contains("password"))
        assertTrue(opened.userMessage, opened.userMessage.contains("Send"))
        assertTrue(opened.userMessage, opened.userMessage.contains("90"))
    }

    @Test
    fun theExpiredSentenceSaysThePairingIsGoneAndHowToStartAnother() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 30), now).allowed)
        val late = seq.sendDecision("alice", "hunter2", now + 60)
        assertTrue(late.userMessage, late.userMessage.contains("expired"))
        assertTrue(late.userMessage, late.userMessage.contains("new QR"))
    }

    @Test
    fun noSentenceCarriesWhatThePersonTyped() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        val messages = listOf(
            seq.sendDecision("alice@example.com", "hunter2!", now + 5).userMessage,
            seq.sendDecision("", "", now + 5).userMessage,
            seq.sendDecision("alice", "hunter2", now + 500).userMessage,
        )
        for (message in messages) {
            assertFalse(message, message.contains("alice"))
            assertFalse(message, message.contains("hunter2"))
            assertFalse(message, Regex("[0-9a-f]{32,}").containsMatchIn(message.lowercase()))
        }
    }

    @Test
    fun theOriginThePairingIsForIsKnownToTheCaller() {
        // §9 wants the confirmation screen to name the origin, and §6.3 re-checks it at fill time on the
        // other side. PairingSequence hands the payload over so the shell can print the origin before it
        // sends, and never guesses one.
        val opened = debug().open(qrText(now + 90), now)
        assertEquals(origin, opened.payload?.origin)
        assertEquals(sessionIdHex.take(12), opened.payload?.sessionIdHex?.take(12))
        assertEquals(now + 90, opened.payload?.expiryUnix)
    }

    // --- 5. run 15: a refusal that transferred nothing is an undo, not a dead end ---------
    //
    // `markSent` runs before the approval prompt and the biometric gate, because a double tap must not
    // seal two credentials from one pairing. Before run 15 that ordering made every pre-relay refusal
    // terminal: the pairing was consumed before anything had been sent, so the same QR came back
    // `pairing_qr_already_used` and a retry was `pairing_already_sent`. The owner's report - "Back
    // during the fingerprint prompt leaves the app showing 'pairing approved', and only a restart gets
    // out" - is exactly this state. `restoreUnsent` is the undo; these tests pin what it may and may
    // not do, because the exactly-one-credential-per-pairing rule (§5.4.4) is the thing it must not
    // weaken.

    @Test
    fun aRefusalThatTransferredNothingRestoresThePairing() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        assertTrue(seq.sendDecision("alice@example.com", "hunter2!", now + 5).allowed)
        seq.markSent()
        // The approval was declined, the fingerprint prompt was walked away from, or the seal failed -
        // none of these reached the relay, so the pairing goes back exactly as it was.
        assertTrue(seq.restoreUnsent())
        assertTrue("the pairing is open again", seq.isPending)
        assertFalse("nothing was ever sent", seq.hasSent)
        assertEquals(origin, seq.pending?.origin)
        assertEquals(sessionIdHex, seq.pending?.sessionIdHex)
        assertEquals(now + 90, seq.pending?.expiryUnix)
        // And the retry is a real retry: the send decision is allowed again, with the same expiry check.
        val retry = seq.sendDecision("alice@example.com", "hunter2!", now + 10)
        assertTrue(retry.code, retry.allowed)
        assertEquals(PairingSequence.CODE_READY, retry.code)
    }

    @Test
    fun aRestoredPairingStillRefusesAnExpiredQr() {
        val seq = debug()
        assertTrue(seq.open(qrText(now + 30), now).allowed)
        seq.markSent()
        assertTrue(seq.restoreUnsent())
        // The restore hands back the same expiry, not a fresh window: the QR's own TTL (§4.8) is spent,
        // and a restored pairing that has run out stays the refusal a tap would have got anyway.
        val late = seq.sendDecision("alice@example.com", "hunter2!", now + 40)
        assertFalse(late.allowed)
        assertEquals(PairingSequence.CODE_EXPIRED, late.code)
    }

    @Test
    fun theSameQrCanOpenAgainAfterARestoreButNotAfterADelivery() {
        val seq = debug()
        val text = qrText(now + 90)
        assertTrue(seq.open(text, now).allowed)
        seq.markSent()
        // A QR that was served is refused: this half is unchanged by the restore.
        val reused = seq.open(text, now + 5)
        assertFalse(reused.allowed)
        assertEquals(PairingSequence.CODE_REUSED_QR, reused.code)
        // A QR that was never served is not: the restore clears the consumed mark, because the credential
        // never left the phone and the extension is still showing this pairing.
        assertTrue(seq.restoreUnsent())
        val reopened = seq.open(text, now + 6)
        assertFalse("the restore already made it pending, so a scan is refused as a pending pairing", reopened.allowed)
        assertEquals(PairingSequence.CODE_PENDING, reopened.code)
        // The fact that matters: once the pending pairing is cleared, the same QR opens again - it was
        // never consumed, so `pairing_qr_already_used` would be a lie.
        seq.clear()
        val fresh = seq.open(text, now + 7)
        assertTrue(fresh.code, fresh.allowed)
        assertEquals(PairingSequence.CODE_OPEN, fresh.code)
    }

    @Test
    fun restoreUnsentDoesNothingWhenThereWasNothingToPutBack() {
        // A fresh sequence has no stashed pairing.
        val seq = debug()
        assertFalse(seq.restoreUnsent())
        // An open pairing that was never marked sent has nothing to restore - and a restore must not
        // touch it either way.
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        assertFalse(seq.restoreUnsent())
        assertTrue(seq.isPending)
        // A cleared pairing has nothing to restore: `clear` ends the pairing for good.
        seq.clear()
        assertFalse(seq.restoreUnsent())
        assertFalse(seq.isPending)
    }

    @Test
    fun restoreUnsentNeverClobbersAPairingThatOpenedSince() {
        val seq = debug()
        val first = qrText(now + 90)
        assertTrue(seq.open(first, now).allowed)
        seq.markSent()
        // The extension moved on and a new QR was scanned while the first pairing was refused. The
        // stashed undo must not displace the pairing that is actually open.
        val second = qrText(now + 100)
        assertTrue(seq.open(second, now + 5).allowed)
        assertFalse(seq.restoreUnsent())
        assertEquals(now + 100, seq.pending?.expiryUnix)
        assertTrue(seq.isPending)
    }

    @Test
    fun aRestoreDoesNotBuyASecondSendFromTheSamePairing() {
        // The exactly-one-credential rule, from the other side: a restored pairing can be sent once
        // more, and only once more. Re-marking it consumed makes the second refusal the same refusal.
        val seq = debug()
        assertTrue(seq.open(qrText(now + 90), now).allowed)
        seq.markSent()
        assertTrue(seq.restoreUnsent())
        assertTrue(seq.sendDecision("alice@example.com", "hunter2!", now + 10).allowed)
        seq.markSent()
        val twice = seq.sendDecision("alice@example.com", "hunter2!", now + 11)
        assertFalse(twice.allowed)
        assertEquals(PairingSequence.CODE_ALREADY_SENT, twice.code)
        assertFalse("the re-marked pairing is consumed again", seq.isPending)
        assertTrue(seq.hasSent)
        // Each mark-and-refuse cycle gets exactly one undo: the second `markSent` stashed the pairing
        // again, so a further refusal of that attempt can restore it - but a restore never stacks into
        // two pairings, because one restore empties the stash.
        assertTrue(seq.restoreUnsent())
        assertFalse(seq.restoreUnsent())
    }
}
