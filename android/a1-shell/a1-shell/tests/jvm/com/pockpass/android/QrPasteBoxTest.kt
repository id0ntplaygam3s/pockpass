// Unit tests for the debug QR paste box's autofill exclusion (run 18, owner field feedback:
// issue 1 - the picker's username lands in the "Paste QR text here" box).
//
// The defect this round exists for, stated exactly: on the owner's Pixel, picking a saved login in
// the autofill picker routed the username into the debug QR paste box while the password landed
// in its own field. The box is a plain editable EditText, and the platform derives an autofill
// type for editable text views on its own: `TextView.getAutofillType()` answers
// AUTOFILL_TYPE_TEXT for anything editable (measured in the android-37.0 sources), so the box
// passes `AutofillManager.isAutofillable()` - type not NONE, activity allowed, single line, no
// denylisted IME action - and the AFAA heuristic inclusion path (default ON on the device) puts
// it in the assist structure as a genuine autofill candidate. A hint-less single-line text field
// sitting directly above the username field is exactly what a provider classifies as a username.
//
// `importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO` (run 1.13) does not block that path: it
// keeps the box out of the *important* views, while the AFAA path is precisely the one that adds
// not-important candidates. The forced-inclusion paths are dead for this app (no
// requestAutofill call ever, compat off, PCC classification default false), so the one kill
// switch that closes the live path is the type itself.
//
// The fix is [QrPasteBox]: an EditText subclass whose `getAutofillType()` answers
// AUTOFILL_TYPE_NONE. `isAutofillable()` early-returns false on type NONE before any heuristic
// runs, so the box leaves the structure under every inclusion path, on every framework version
// that derives types this way. These tests are source contracts, read the way [PasswordRevealTest]
// reads the shell: the module directory is the working directory of a Gradle unit test, and the
// search walks up rather than trusting one spelling so a failure says where it looked. The
// subclass cannot be instantiated in a plain JVM test (no Robolectric in this stack), so the
// contract is what the source must say - the framework's answer to the override is what the
// round-4 field test measures on a real device.
package com.pockpass.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class QrPasteBoxTest {

    /** The shell's own source, read the way [PasswordRevealTest] reads it. */
    private fun shellSource(relative: String): String {
        val dir = generateSequence(File(".")) { it.parentFile }
            .take(6)
            .firstOrNull { File(it, relative).isFile }
            ?: throw AssertionError("no $relative within 6 levels of ${File(".").absolutePath}")
        return File(dir, relative).readText()
    }

    private fun mainActivitySource(): String = shellSource("src/com/pockpass/android/MainActivity.kt")

    private fun qrPasteBoxSource(): String = shellSource("src/com/pockpass/android/QrPasteBox.kt")

    /**
     * The kill switch: the paste box class must answer AUTOFILL_TYPE_NONE from getAutofillType().
     * This is the one override that closes the AFAA heuristic path, because isAutofillable()
     * early-returns false on type NONE before any importance or heuristic check runs.
     */
    @Test
    fun pasteBoxClassAnswersNoneAutofillType() {
        val source = qrPasteBoxSource()
        assertTrue("QrPasteBox must be an EditText subclass", source.contains("class QrPasteBox") && source.contains(": EditText"))
        assertTrue("QrPasteBox must override getAutofillType()", source.contains("override fun getAutofillType"))
        assertTrue(
            "the override must answer AUTOFILL_TYPE_NONE - the only value that leaves the structure under every inclusion path",
            Regex("""override fun getAutofillType\(\)[\s\S]{0,200}?AUTOFILL_TYPE_NONE""").containsMatchIn(source),
        )
    }

    /**
     * The paste box must be built from the subclass. A plain `EditText(this)` here is the defect
     * itself: the platform then derives AUTOFILL_TYPE_TEXT and the AFAA path admits the box.
     */
    @Test
    fun mainActivityBuildsThePasteBoxFromQrPasteBox() {
        val source = mainActivitySource()
        assertTrue("the paste box must be constructed as QrPasteBox(this)", source.contains("qrPasteBox = QrPasteBox(this)"))
    }

    /**
     * Run 1.13 guards must survive the fix: the box stays out of the important-views structure and
     * the IME keeps offering nothing for base64url. Defense in depth around the type override, not
     * a replacement for it.
     */
    @Test
    fun run113GuardsSurviveOnThePasteBox() {
        val source = mainActivitySource()
        val start = source.indexOf("qrPasteBox = QrPasteBox(this)")
        assertTrue("the paste box construction site must exist", start >= 0)
        // The block runs to the next statement (the paste button); the guards live inside it.
        val end = source.indexOf("qrPasteButton = ", start)
        assertTrue("the paste box block must be followed by the paste button", end > start)
        val block = source.substring(start, end)
        assertTrue("the box must keep IMPORTANT_FOR_AUTOFILL_NO (run 1.13)", block.contains("IMPORTANT_FOR_AUTOFILL_NO"))
        assertTrue("the box must keep TYPE_TEXT_FLAG_NO_SUGGESTIONS (run 1.13)", block.contains("TYPE_TEXT_FLAG_NO_SUGGESTIONS"))
        assertTrue(
            "the box must stay debug-only: the construction site sits inside the isDebugBuild() gate",
            source.lastIndexOf("if (isDebugBuild())", start) in 0 until start,
        )
    }

    /**
     * The fix must not overreach: the two credential fields keep their autofill wiring - hints and
     * importance flag per mode - because the owner's requirement is that a pick fills the real
     * fields. Stripping hints from those fields to silence the box would break the fill the fix
     * exists to protect.
     */
    @Test
    fun credentialFieldsKeepTheirsAutofillWiring() {
        val source = mainActivitySource()
        val start = source.indexOf("private fun newCredentialField")
        assertTrue("newCredentialField must exist", start >= 0)
        val end = source.indexOf("private fun autofillFlag", start)
        assertTrue("autofillFlag must follow newCredentialField", end > start)
        val builder = source.substring(start, end)
        assertTrue("the credential field must set its autofill hints", builder.contains("setAutofillHints(spec.autofillHint)"))
        assertTrue("the credential field must set its importance flag", builder.contains("importantForAutofill = autofillFlag(spec.autofill)"))
        // And the mode switch still moves the fields in and out of the structure with their hints.
        val modeStart = source.indexOf("private fun applyCredentialFieldMode")
        assertTrue("applyCredentialFieldMode must exist", modeStart >= 0)
        val modeBlock = source.substring(modeStart, minOf(modeStart + 1600, source.length))
        assertTrue("ENTRY mode must keep hints on the fields", modeBlock.contains("it.setAutofillHints(spec.autofillHint)"))
        assertFalse("the mode switch must not answer NONE for the fields' type - that is the box's job alone", source.contains("usernameField?.getAutofillType"))
    }
}