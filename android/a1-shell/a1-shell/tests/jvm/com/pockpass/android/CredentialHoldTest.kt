// Unit tests for the credential pause hold (run 17, owner field feedback: the autofill bug).
//
// The defect this round exists for, stated exactly: `MainActivity.onPause()` used to call
// `clearCredential(EVENT_ON_PAUSE)` unconditionally - autofill session cancelled, both fields
// emptied, visibility taken down - every time the activity paused, for any reason. But the system's
// autofill picker (Google Password Manager, Bitwarden) is an activity of its own: picking a saved
// login pauses the shell before any value is delivered, so the pause cleared the credential out from
// under the fill, and the person came back to fields that were empty or gone. The biometric prompt
// has the same shape whenever an overlay above it pauses the activity.
//
// The fix is a hold ([CredentialHold]): a pause records its start and defers the clear by
// [CredentialHold.GRACE_MS]; a resume inside the grace voids the pending clear; a pause that
// outlives the grace is a real backgrounding and the clear runs then. The first three tests below
// are the owner's three sentences, in the owner's order.
//
// What a pure JVM test can and cannot carry: the fill itself is delivered by the platform into the
// fields (`setText` / `autofill(AutofillValue)`); `AutofillValue` is framework code that throws in a
// unit test, and there is no app-side callback for a fill landing, so the hold's credential-live
// record - set where the fields become live for a credential - is what these tests read as "the
// fields hold a value". The real fill, on a real phone, with Google Password Manager and Bitwarden,
// is the owner's round-3 verification; what is measured here is the rule the shell applies around
// it. The source pins at the bottom read `MainActivity.kt` itself, in the style `PasswordRevealTest`
// and `ScanRequestTest` established: a change that clears on pause again fails here rather than on
// someone's phone.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CredentialHoldTest {
    @Test
    fun theGraceIsThirtySeconds() {
        // The grace is a documented behaviour, not a tuning knob: thirty seconds covers the
        // autofill picker and the biometric prompt at a human pace, and a person who leaves the
        // app longer than that has left it. A change to it is a change to that sentence.
        assertEquals(30_000L, CredentialHold.GRACE_MS)
    }

    @Test
    fun anAutofillStyleFillKeepsTheFieldsAcrossASystemUiPause() {
        // The owner's first sentence: a saved-login pick fills the fields and they KEEP the values.
        val hold = CredentialHold()
        // The fields are live for a credential - this is what the scan path and the manual-entry
        // panel record in the shell, and what a fill from the picker lands in.
        hold.credentialBecameLive()
        // The picker is an activity of its own: picking a saved login pauses the shell here.
        val deadline = hold.onPause(nowMs = 1_000L)
        assertEquals("the clear is deferred one grace past the pause", 31_000L, deadline)
        assertTrue("the pause is held, not acted on", hold.isPaused)
        assertFalse("nothing falls due inside the grace", hold.isClearDue(2_000L))
        // The pick completes, the picker closes, the shell resumes - and the pending clear is void.
        hold.onResume()
        assertFalse("the resume voids the pending clear", hold.isClearDue(3_000L))
        assertTrue("the fields keep the filled values", hold.isCredentialLive)
    }

    @Test
    fun backgroundingPastTheGraceClearsTheCredential() {
        // The owner's second sentence: a real backgrounding still clears the fields.
        val hold = CredentialHold()
        hold.credentialBecameLive()
        hold.onPause(nowMs = 0L)
        assertFalse("one millisecond short of the grace, nothing is due", hold.isClearDue(29_999L))
        assertTrue("at the grace the pause is a real backgrounding", hold.isClearDue(30_000L))
        // The deferred runnable in the shell does exactly two things at that point: a standing
        // biometric attempt is closed, and `clearCredential` ends the credential - which is what
        // `credentialEnded` below records.
        hold.credentialEnded()
        assertFalse("the credential is gone", hold.isCredentialLive)
    }

    @Test
    fun aBiometricPromptPauseDoesNotClearTheCredential() {
        // The owner's third sentence: the fingerprint prompt does not clear the fields. The prompt
        // is a dialog over the shell, and when an overlay above it pauses the activity, the pause
        // is the prompt's - not the person leaving - and the hold treats it as such.
        val hold = CredentialHold()
        hold.credentialBecameLive()
        hold.onPause(nowMs = 0L)
        assertTrue("the prompt's pause is a pause like any other", hold.isPaused)
        hold.onResume()
        assertFalse("the answered prompt resumes into kept fields", hold.isClearDue(8_000L))
        assertTrue(hold.isCredentialLive)
    }

    @Test
    fun aPauseWithNoCredentialIsStillBookkept() {
        // The hold's record is not a gate: the shell's deferred clear runs at the grace whether or
        // not a credential was live, because a clear with nothing to clear is the honest row today's
        // shell already writes (`credential_cleared ... username_chars=0 password_chars=0`).
        val hold = CredentialHold()
        hold.onPause(nowMs = 0L)
        assertTrue(hold.isClearDue(30_000L))
        assertFalse(hold.isCredentialLive)
    }

    @Test
    fun aResumeAfterTheGraceDoesNotUnClear() {
        // The honest edge: the grace elapsed - the clear ran - and only then the person came back.
        // A resume voids a PENDING clear; it cannot resurrect one that ran.
        val hold = CredentialHold()
        hold.credentialBecameLive()
        hold.onPause(nowMs = 0L)
        assertTrue(hold.isClearDue(30_000L))
        hold.credentialEnded()
        hold.onResume()
        assertFalse("nothing is pending any more", hold.isPaused)
        assertFalse("the credential does not come back", hold.isCredentialLive)
        assertFalse(hold.isClearDue(31_000L))
    }

    @Test
    fun theShellSchedulesThePauseClearFromTheHoldGraceAndCancelsItOnResume() {
        val source = shellSource()
        // The schedule is derived from the hold's own constant, not a second copy of the number -
        // the rule `PasswordRevealTest` pins for the reveal window.
        assertTrue(
            "the deferred clear must be scheduled from CredentialHold.GRACE_MS",
            source.contains("CredentialHold.GRACE_MS"),
        )
        assertTrue("the pause must record itself in the hold", source.contains("credentialHold.onPause("))
        assertTrue(
            "a resume must void the pending clear",
            source.contains("credentialHold.onResume()") && source.contains("cancelPauseCredentialClear()"),
        )
    }

    @Test
    fun theDeferredClearAsksTheHoldBeforeItEndsTheCredential() {
        val source = shellSource()
        // The runnable re-reads the hold at fire time, so a runnable that outlives its cancel
        // clears nothing; and when it does fire, it ends the credential the way every other end
        // ends it - `clearCredential` with the pause's own reason.
        assertTrue(source.contains("isClearDue("))
        assertTrue(source.contains("clearCredential(CredentialScreen.EVENT_ON_PAUSE)"))
    }

    @Test
    fun theHoldRecordsEveryStateThatAMustNotEndAndEndsWithTheCredential() {
        val source = shellSource()
        // Three places make the credential screen a state a pause must not end: the fields live for
        // entry after a scan, a value on screen after manual entry, and the live-for-retype state
        // after a refusal puts the pairing back. The record ends inside `clearCredential`, however
        // the credential ended.
        val becameLive = Regex("""credentialHold\.credentialBecameLive\(\)""").findAll(source).count()
        assertTrue("expected at least three credentialBecameLive sites, found $becameLive", becameLive >= 3)
        assertTrue(
            "clearCredential must end the hold's record",
            source.contains("credentialHold.credentialEnded()"),
        )
    }

    /**
     * The shell's own source, read the way `ScanRequestTest` reads it: the module directory is the
     * working directory of a Gradle unit test, and the search walks up rather than trusting one
     * spelling so a failure says where it looked.
     */
    private fun shellSource(): String {
        val relative = "src/com/pockpass/android/MainActivity.kt"
        val dir = generateSequence(File(".")) { it.parentFile }
            .take(6)
            .firstOrNull { File(it, relative).isFile }
            ?: throw AssertionError("no $relative within 6 levels of ${File(".").absolutePath}")
        return File(dir, relative).readText()
    }
}
