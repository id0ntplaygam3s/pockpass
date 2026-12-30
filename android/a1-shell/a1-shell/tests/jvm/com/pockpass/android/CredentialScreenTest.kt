// The credential screen, described once and then built from that description.
//
// Plain JVM, like AckOutcomeTest: no emulator, no Robolectric, no framework View. It asserts the two
// things the owner asked for on the credential fields, and the one thing that keeps them from being a
// liability:
//
//   - the fields say what they are in the platform's own vocabulary (`username`, `password`, a real
//     `textPassword` input type, `importantForAutofill = yes`);
//   - every end of a credential — a confirmed fill, a refused fill, a failed send, an expiry, a pause —
//     cancels the autofill session, so the password manager is never handed a committed context whose
//     savable views changed (which is the only thing an autofill save offer is built from);
//   - the fallback panel that shows the credential after a refused fill shows it in fields that are out
//     of the autofill structure, so a person can still read and retype it with nothing to save.
//
// [CredentialScreen.fields] is what MainActivity builds its EditTexts from, so these assertions are on
// the screen the device runs and not on a diagram of it.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CredentialScreenTest {
    @Test
    fun entryModeNamesEachFieldThePlatformsOwnWay() {
        val username = CredentialScreen.username(CredentialScreen.Mode.ENTRY)
        val password = CredentialScreen.password(CredentialScreen.Mode.ENTRY)

        assertEquals("username", username.autofillHint)
        assertEquals("text", username.inputType)
        assertEquals(CredentialScreen.AUTOFILL_YES, username.autofill)

        assertEquals("password", password.autofillHint)
        // Not "textPasswordVisible": the visible variation is the one the platform documents as
        // answering with a saved-credential offer. Run 16: the shell keeps the value readable
        // instead with a bounded reveal - the eye beside the field, ten seconds, `PasswordReveal` -
        // and the platform's own obscuring transformation stays on by default.
        assertEquals("textPassword", password.inputType)
        assertEquals(CredentialScreen.AUTOFILL_YES, password.autofill)
    }

    @Test
    fun fieldsAreInOrderAndAgreeWithTheFillPlan() {
        // ManualEntry puts the username first; the screen must describe the same two halves in the same
        // order or the value the person typed lands in the other field.
        assertEquals(listOf("username", "password"), CredentialScreen.fields(CredentialScreen.Mode.ENTRY).map { it.autofillHint })
        assertEquals(ManualEntry.HINT_USERNAME, CredentialScreen.HINT_USERNAME)
        assertEquals(ManualEntry.HINT_PASSWORD, CredentialScreen.HINT_PASSWORD)
    }

    @Test
    fun everyFieldStaysReadable() {
        // M2b-6: the credential is something the person has to read in order to type it somewhere
        // else. Run 16 kept the contract and changed the delivery: the password field is masked by
        // default and revealed on ask for a bounded window (the shell side is pinned by
        // `PasswordRevealTest`); the spec still says readable because the value is readable, however
        // the shell chooses to show it.
        for (mode in CredentialScreen.Mode.values()) {
            for (field in CredentialScreen.fields(mode)) {
                assertTrue("${field.autofillHint} in $mode", field.readable)
            }
        }
    }

    @Test
    fun readOnlyModeIsEntryModeWithTheAutofillTakenOut() {
        val entry = CredentialScreen.fields(CredentialScreen.Mode.ENTRY)
        val readOnly = CredentialScreen.fields(CredentialScreen.Mode.READ_ONLY)

        assertEquals(entry.map { it.autofillHint }, readOnly.map { it.autofillHint })
        assertEquals(entry.map { it.inputType }, readOnly.map { it.inputType })
        for (field in readOnly) {
            assertEquals("${field.autofillHint} is not autofillable", CredentialScreen.AUTOFILL_NO, field.autofill)
        }
    }

    @Test
    fun onlyEntryModeIsAutofillable() {
        for (mode in CredentialScreen.Mode.values()) {
            val autofillable = CredentialScreen.fields(mode).all { it.autofill == CredentialScreen.AUTOFILL_YES }
            assertEquals(mode == CredentialScreen.Mode.ENTRY, autofillable)
        }
    }

    @Test
    fun theEndsTheOwnerNamedAllCancel() {
        // "After a successful send, a failure, an expiry or onPause" — named as constants so a call site
        // that invents its own spelling is the difference a test sees.
        assertTrue(CredentialScreen.cancelEvents.contains(CredentialScreen.EVENT_FILL_CONFIRMED))
        assertTrue(CredentialScreen.cancelEvents.contains(CredentialScreen.EVENT_FILL_REFUSED))
        assertTrue(CredentialScreen.cancelEvents.contains(CredentialScreen.EVENT_SEND_FAILED))
        assertTrue(CredentialScreen.cancelEvents.contains(CredentialScreen.EVENT_PAIRING_EXPIRED))
        assertTrue(CredentialScreen.cancelEvents.contains(CredentialScreen.EVENT_ON_PAUSE))
        assertEquals(
            listOf("fill_confirmed", "fill_refused", "send_failed", "pairing_expired", "on_pause"),
            CredentialScreen.cancelEvents,
        )
    }

    @Test
    fun cancelRowReportsModeCountsAndService() {
        val row = CredentialScreen.row(
            mode = CredentialScreen.Mode.READ_ONLY,
            reason = CredentialScreen.EVENT_FILL_REFUSED,
            managerPresent = true,
            fieldsCleared = 2,
            service = "com.example/.TestAutofillService",
        )
        assertTrue(row, row.contains("code=${CredentialScreen.CODE_CANCELLED}"))
        assertTrue(row, row.contains("reason=fill_refused"))
        assertTrue(row, row.contains("mode=read_only"))
        assertTrue(row, row.contains("manager=present"))
        assertTrue(row, row.contains("fields_cleared=2"))
        assertTrue(row, row.contains("autofill=no"))
        assertTrue(row, row.contains("service=com.example/.TestAutofillService"))
    }

    @Test
    fun aDeviceWithoutAnAutofillManagerSaysSo() {
        val row = CredentialScreen.row(
            mode = CredentialScreen.Mode.READ_ONLY,
            reason = CredentialScreen.EVENT_ON_PAUSE,
            managerPresent = false,
            fieldsCleared = 2,
            service = "none",
        )
        assertTrue(row, row.contains("code=${CredentialScreen.CODE_MANAGER_ABSENT}"))
        assertTrue(row, row.contains("manager=absent"))
        assertTrue(row, row.contains("service=none"))
        assertFalse(row, row.contains(CredentialScreen.CODE_CANCELLED))
    }

    @Test
    fun noRowCarriesAValue() {
        // The row is a logcat line. Hints, modes, counts and a component name are safe; a half of a
        // credential is not, and none of these arguments is one.
        val row = CredentialScreen.row(
            mode = CredentialScreen.Mode.ENTRY,
            reason = CredentialScreen.EVENT_SEND_FAILED,
            managerPresent = true,
            fieldsCleared = 2,
            service = "none",
        )
        assertEquals(7, row.split(" ").size)
        assertFalse(row, row.contains("value"))
        assertFalse(row, row.contains("username="))
        assertFalse(row, row.contains("password="))
    }
}
