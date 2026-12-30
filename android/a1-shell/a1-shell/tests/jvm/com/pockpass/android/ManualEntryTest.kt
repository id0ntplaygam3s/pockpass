// Unit tests for the manual-entry fill (M2b-6).
//
// The shell has no autofill service, so the credential it generated is filled into two fields the shell
// owns. What is testable off-device is the plan those fields are filled from: which half goes where, that
// an empty half is a refusal rather than a silent empty field, and that a plan can be logged without
// printing either half. The credential is decoded from the real §7.1 layout, not from a shape this test
// invented.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.CredentialLayout

class ManualEntryTest {
    private fun layout(username: String, password: String) =
        CredentialLayout.parse(CredentialLayout.encode(username, password))

    @Test
    fun aWellFormedCredentialPlansTwoFieldsInFormOrder() {
        val fields = ManualEntry.plan(layout("a-1", "pw-1"))
        assertEquals(2, fields.size)
        assertEquals(ManualEntry.HINT_USERNAME, fields[0].autofillHint)
        assertEquals("a-1", fields[0].value)
        assertEquals(ManualEntry.HINT_PASSWORD, fields[1].autofillHint)
        assertEquals("pw-1", fields[1].value)
    }

    @Test
    fun theHintsAreTheOnesThePlatformDocuments() {
        // android.view.View.AUTOFILL_HINT_USERNAME / _PASSWORD, spelled the way the platform spells them.
        assertEquals("username", ManualEntry.HINT_USERNAME)
        assertEquals("password", ManualEntry.HINT_PASSWORD)
    }

    @Test
    fun anEmptyUsernameIsARefusalNotAnEmptyField() {
        val e = runCatching { ManualEntry.plan(layout("", "pw-1")) }.exceptionOrNull()
        assertTrue(e is ManualEntryException)
        assertEquals(ManualEntry.CODE_EMPTY_USERNAME, (e as ManualEntryException).code)
        assertEquals(ManualEntry.MSG_EMPTY_USERNAME, e.userMessage)
    }

    @Test
    fun anEmptyPasswordIsARefusalOfItsOwn() {
        val e = runCatching { ManualEntry.plan(layout("a-1", "")) }.exceptionOrNull()
        assertEquals(ManualEntry.CODE_EMPTY_PASSWORD, (e as ManualEntryException).code)
    }

    @Test
    fun anEmptyBothIsItsOwnCode() {
        val e = runCatching { ManualEntry.plan(layout("", "")) }.exceptionOrNull()
        assertEquals(ManualEntry.CODE_BOTH_EMPTY, (e as ManualEntryException).code)
    }

    @Test
    fun aRowCarriesHintsAndCharacterCountsAndNeverAValue() {
        val fields = ManualEntry.plan(layout("a-1", "pw-1"))
        val row = ManualEntry.row(fields)
        assertTrue(row.contains("code=${ManualEntry.CODE_OK}"))
        assertTrue(row.contains("fields=2"))
        assertTrue(row.contains("hints=username,password"))
        assertTrue(row.contains("chars=3,4"))
        assertFalse(row.contains("a-1"))
        assertFalse(row.contains("pw-1"))
    }

    @Test
    fun aFieldCannotPrintItsOwnValue() {
        val printed = ManualEntry.plan(layout("a-1", "pw-1")).joinToString("; ")
        assertFalse(printed.contains("a-1"))
        assertFalse(printed.contains("pw-1"))
        assertTrue(printed.contains("value_chars=3"))
    }

    @Test
    fun theLongestFieldsTheLayoutAllowsStillPlan() {
        // §7.1 caps each field at 127 bytes; a 127-character username is the widest fill there is.
        val long = "u".repeat(CredentialLayout.MAX_FIELD_BYTES)
        val fields = ManualEntry.plan(layout(long, "pw-1"))
        assertEquals(long, fields[0].value)
        assertEquals(127, fields[0].value.length)
    }

    @Test
    fun aFieldWithASingleSpaceIsNotEmptyAndFills() {
        // "empty" means zero characters. A space is a character, and the shell is not in a position to
        // decide that a person's password is wrong because it starts with one.
        val fields = ManualEntry.plan(layout(" ", " "))
        assertEquals(" ", fields[0].value)
        assertEquals(" ", fields[1].value)
    }
}
