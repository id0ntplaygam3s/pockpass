// Run 16 (owner field feedback, Pixel 9 Pro): the password field is hidden by default, and the show
// icon reveals it for about ten seconds, then hides it again without a second tap.
//
// The owner's sentence has two facts that are measurements rather than opinions - the window is ten
// seconds, and the reveal ends on its own at the window's end - so the arithmetic lives here as pure
// functions, the way the rest of this module's decisions do (see `PairingSequence` for the shape: the
// clock is a parameter, nothing here reads `System.currentTimeMillis` on its own). `MainActivity` owns
// the deadline as a field and the auto-hide runnable asks [isRevealed] at fire time, which is what
// makes a re-tap inside the window extend it instead of being cut short by the runnable scheduled
// before the re-tap.
//
// What is not here: the field, the icon, the transformation. A window is a number in, a boolean out;
// the screen is the shell's business, and the shell's source pins in `PasswordRevealTest` are where
// the wiring is argued about.
package com.pockpass.android

object PasswordReveal {
    /** The window the owner asked for: ten seconds, not a tuning knob. */
    const val WINDOW_MS: Long = 10_000L

    const val STATE_HIDDEN: String = "hidden"
    const val STATE_REVEALED: String = "revealed"

    /** The deadline a reveal starting at `nowMs` ends at: one window later, and exclusive of it. */
    fun revealUntil(nowMs: Long): Long = nowMs + WINDOW_MS

    /**
     * Whether a reveal whose deadline is `revealedUntilMs` is still showing at `nowMs`. `0` - the
     * shell's hidden state - is never revealed, for any clock.
     */
    fun isRevealed(nowMs: Long, revealedUntilMs: Long): Boolean = revealedUntilMs > nowMs

    /** What one log row may say about a visibility change: the state, the act that caused it, the window. */
    fun row(state: String, reason: String): String =
        "state=$state reason=$reason window_ms=$WINDOW_MS"
}