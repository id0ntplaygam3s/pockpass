package com.pockpass.android

/**
 * Run 17: the pause-hold decision behind the autofill fix, as a pure object the unit tests can drive.
 *
 * The defect: `MainActivity.onPause()` used to call `clearCredential(EVENT_ON_PAUSE)` unconditionally -
 * autofill session cancelled, both fields emptied, visibility taken down - for every pause, whatever
 * caused it. But the system's autofill picker (Google Password Manager, Bitwarden) is an activity of
 * its own: picking a saved login pauses the shell before any value is delivered, so the pause cleared
 * the credential out from under the fill, and the person came back to fields that were empty or gone.
 * The biometric prompt has the same shape whenever an overlay above it pauses the activity.
 *
 * The hold replaces "clear on pause" with "defer the clear by [GRACE_MS]":
 *  - a pause records its start and returns the deadline at which the deferred clear falls due;
 *  - a resume inside the grace voids the pending clear - the pause was a system UI, not the person
 *    leaving, and the credential is still live on screen;
 *  - a pause that outlives the grace is a real backgrounding, and the shell's deferred runnable then
 *    does what today's pause does: close a standing biometric attempt and `clearCredential` with the
 *    pause's own reason, secrets and all.
 *
 * The record is bookkeeping, not a gate: [isCredentialLive] says whether a credential is live, and the
 * deferred clear runs at the grace either way - a clear with nothing to clear is the honest row today's
 * shell already writes. The shell marks the record live where the fields become live for a credential
 * (after a scan, on manual entry, and after a refusal's restore) and ends it inside `clearCredential`,
 * so every end - send, failure, expiry, the deferred pause clear - updates the record through the one
 * path that ends credentials.
 *
 * What this object does not do: it holds no clock, no handler, and no View. The shell schedules the
 * deferred clear from the deadline [onPause] returns and cancels it on resume; the arithmetic here is
 * pure so the owner's three rules - fill keeps the fields, backgrounding still clears, the prompt does
 * not clear - are tested without an emulator (`CredentialHoldTest`).
 */
/**
 * One activity's hold, mutable by design: the shell's lifecycle callbacks drive it, and the deferred
 * runnable reads it. Not thread-safe beyond what the main-thread lifecycle guarantees - the same
 * contract every other piece of shell state in `MainActivity` lives under.
 */
class CredentialHold {
    companion object {
        /**
         * The grace a pause gets before its deferred clear falls due. Thirty seconds covers the autofill
         * picker and the biometric prompt at a human pace, and a person who leaves the app longer than
         * that has left it. The number is behaviour, not tuning: a change to it is a change to that
         * sentence, and `CredentialHoldTest` pins it.
         */
        const val GRACE_MS: Long = 30_000L
    }
    /** Whether a credential is live on the fields - set by the scan/manual/restore paths, ended by [credentialEnded]. */
    var isCredentialLive: Boolean = false
        private set

    /** Whether a pause is currently pending - set by [onPause], voided by [onResume] or by the deferred clear. */
    var isPaused: Boolean = false
        private set

    /** The monotonic time the pending pause started; valid while [isPaused]. */
    private var pausedAtMs: Long = 0L

    /**
     * Record that a pause started. Returns the deadline at which the deferred clear falls due:
     * [pausedAtMs] + [CredentialHold.GRACE_MS]. The shell posts its runnable to that deadline and
     * cancels it on resume; the deadline is computed here so the schedule and the re-check can never
     * disagree about when the pause becomes a real backgrounding.
     */
    fun onPause(nowMs: Long): Long {
        isPaused = true
        pausedAtMs = nowMs
        return nowMs + CredentialHold.GRACE_MS
    }

    /**
     * Record that the activity is back. A pending clear is void - the pause was a system UI (the
     * autofill picker, the biometric prompt) and the person never left; a clear that already ran is
     * not resurrected, because the grace elapsed and the credential is gone.
     */
    fun onResume() {
        isPaused = false
    }

    /** Whether the pending pause has outlived the grace - the deferred runnable re-reads this at fire time. */
    fun isClearDue(nowMs: Long): Boolean = isPaused && nowMs - pausedAtMs >= CredentialHold.GRACE_MS

    /** The fields became live for a credential - a pause must not end them inside the grace. */
    fun credentialBecameLive() {
        isCredentialLive = true
    }

    /** The credential ended - whatever the way, `clearCredential` records it through here. */
    fun credentialEnded() {
        isCredentialLive = false
    }
}