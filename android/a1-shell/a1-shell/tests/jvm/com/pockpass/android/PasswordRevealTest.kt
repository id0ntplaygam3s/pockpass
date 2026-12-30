// Unit tests for the password reveal window (run 16, owner field feedback on the Pixel 9 Pro).
//
// The owner's ask, verbatim from the field feedback: the password field is hidden by default, and the
// show icon reveals it for ~10 s then hides it again. Two facts in that sentence are measurements and
// belong in a test rather than in a comment: the window is ten seconds, and the reveal ends on its own
// at the window's end even if nothing taps the icon again. The third fact - that the field starts
// masked - is the shell's wiring, and the source pins below are where the argument happens if a future
// change makes the password readable by default again.
//
// The window arithmetic is pure (a deadline in, a boolean out), so it is tested here the way the rest
// of this module's decisions are: no emulator, no Robolectric, no framework View. The pins at the
// bottom read `MainActivity.kt` itself, in the style `ScanRequestTest` established: a change that
// removes the auto-hide, the mask, or the log row fails here rather than on someone's phone.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class PasswordRevealTest {
    @Test
    fun theWindowIsTheTenSecondsTheOwnerAskedFor() {
        // "reveals ~10 s then auto-hides": ten seconds is the number in the sentence, and a change to
        // it is a change to the owner's ask, not a tuning knob.
        assertEquals(10_000L, PasswordReveal.WINDOW_MS)
    }

    @Test
    fun aRevealIsOpenForExactlyTheWindow() {
        val revealedUntil = PasswordReveal.revealUntil(1_000L)
        assertEquals("the reveal ends one window after it started", 11_000L, revealedUntil)
        assertTrue("just inside the window, still revealed", PasswordReveal.isRevealed(1_999L, revealedUntil))
        assertTrue("at nine seconds in, still revealed", PasswordReveal.isRevealed(10_000L, revealedUntil))
        // The deadline is exclusive: at exactly ten seconds the window has ended. A reveal that is
        // still open at its own deadline would be a reveal with no deadline.
        assertFalse("at the deadline the window has ended", PasswordReveal.isRevealed(11_000L, revealedUntil))
        assertFalse("after the deadline, hidden", PasswordReveal.isRevealed(12_345L, revealedUntil))
    }

    @Test
    fun aSecondRevealExtendsTheWindowInsteadOfStacking() {
        val first = PasswordReveal.revealUntil(0L)
        // Tapping the icon again inside the window re-arms it from now, so the person who taps at
        // 8 s gets a full ten seconds from that tap, not the two seconds left on the old one.
        val second = PasswordReveal.revealUntil(first - 2_000L)
        assertEquals(18_000L, second)
        assertTrue(PasswordReveal.isRevealed(9_000L, second))
        // At 11 s the old deadline (10 s) has passed, but this reveal was re-armed at 8 s and runs to
        // 18 s: the old deadline must not end the new reveal.
        assertTrue("the re-armed reveal outlives the old deadline", PasswordReveal.isRevealed(11_000L, second))
    }

    @Test
    fun theHiddenStateIsNeverRevealed() {
        // 0 is the shell's "hidden" deadline: after a hide, a clear, or a launch, nothing is revealed.
        for (now in listOf(0L, 1L, 9_999L, 1_000_000_000L)) {
            assertFalse("now=$now", PasswordReveal.isRevealed(now, 0L))
        }
    }

    @Test
    fun theRowCarriesStateReasonAndWindowAndNeverAValue() {
        val revealed = PasswordReveal.row(PasswordReveal.STATE_REVEALED, "user_toggle")
        assertEquals("state=revealed reason=user_toggle window_ms=10000", revealed)
        val hidden = PasswordReveal.row(PasswordReveal.STATE_HIDDEN, "window_expired")
        assertEquals("state=hidden reason=window_expired window_ms=10000", hidden)
        // The row is a logcat line about a credential field. It names states and a window; it carries
        // no value, no length, no mask shape.
        for (row in listOf(revealed, hidden)) {
            assertFalse(row, row.contains("value"))
            assertFalse(row, row.contains("chars"))
            assertFalse(row, row.contains("password="))
        }
    }

    @Test
    fun theShellMasksByDefaultAndTheToggleIsTheOnlyReveal() {
        val source = shellSource()
        // The mask is the platform's own, restored by name: the reveal turns it off and the hide, the
        // auto-hide and the credential clear all turn it back on through the same writer.
        assertTrue("the shell must restore the platform mask by name", source.contains("PasswordTransformationMethod.getInstance()"))
        // The old M2b-6 wiring - the readable spec nulling the transformation at build time - is gone:
        // a password field that is readable the moment it is built is a password field nobody asked to
        // see. The reveal is an act now, with a row and a deadline.
        assertFalse(
            "the field must not be built readable: the reveal is an act, not a default",
            source.contains("setTransformationMethod(null)"),
        )
    }

    @Test
    fun theAutoHideIsScheduledFromThePureWindowAndEndsTheReveal() {
        val source = shellSource()
        assertTrue(
            "the auto-hide must be scheduled from PasswordReveal.WINDOW_MS, not a second copy of the number",
            source.contains("PasswordReveal.WINDOW_MS"),
        )
        assertTrue("a hide must exist as the one writer of the hidden state", source.contains("fun hidePasswordReveal("))
        // The deadline decides at fire time, so a re-tap inside the window cannot be masked by the
        // runnable scheduled before the re-tap.
        assertTrue(
            "the auto-hide runnable must ask the window, not mask unconditionally",
            source.contains("PasswordReveal.isRevealed("),
        )
    }

    @Test
    fun clearingACredentialHidesTheReveal() {
        val source = shellSource()
        // A credential that is gone has no value on screen to be revealed. The clear names its own
        // reason, the way every other end of a credential does.
        assertTrue(
            "clearCredential must hide the reveal with its own reason",
            source.contains("""hidePasswordReveal("credential_cleared_"""),
        )
    }

    @Test
    fun everyVisibilityChangeIsARowAndBothIconsHaveAStateName() {
        val source = shellSource()
        // ScanRequest's lesson: an act that leaves no row is an act nobody can check. Both directions
        // of the reveal log through the same label, and the icon swap carries a content description
        // naming the state, because the icon alone is not a state a screen reader can read.
        val rows = Regex("""say\(\s*"password_reveal""").findAll(source).count()
        assertTrue("expected at least two password_reveal rows (reveal and hide), found $rows", rows >= 2)
        assertTrue(source.contains("R.drawable.ic_eye_off"))
        assertTrue(source.contains("R.drawable.ic_eye"))
        assertTrue(source.contains("\"Show password\""))
        assertTrue(source.contains("\"Hide password\""))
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