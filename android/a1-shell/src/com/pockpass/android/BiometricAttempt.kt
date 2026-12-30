// Run 14 (D-DESIGN, camera + biometric stage): one biometric attempt, held as an object.
//
// The defect this class exists for, stated exactly. `BiometricGate` used to wait on a `CountDownLatch`
// beside an `AtomicReference` pre-seeded with `FillGate.CODE_PROMPT_UNAVAILABLE`, and every way the wait
// could end without a decision left that seed in place: the person pressed Back, a platform dismissed the
// dialog without calling `onAuthenticationError`, the callback reported an error code this shell does not
// name, nobody answered inside `PROMPT_TIMEOUT_MS`, or the activity was destroyed while the prompt was up.
// `FillGate` reads `biometric_prompt_unavailable` as a property of the *device* - no sensor, no enrolment -
// and a debug build is allowed to fall back over a device absence. So on the debug APK all five of those
// ended with a credential being sent, and the owner's report "pressing Back during the fingerprint prompt
// leaves the app as if I am authorised" was the correct reading of the behaviour.
//
// What is enforced here, in code rather than in a comment:
//   * an attempt has exactly one terminal outcome, and the first one wins, so a platform callback that
//     arrives after the shell gave up cannot revive an attempt or rewrite what was reported;
//   * a wait that ends with no decision is closed as `biometric_cancelled`, and a shell-side close (Back,
//     a pause, a destroyed activity) as `biometric_attempt_closed`. Both are refusals in a debug build too:
//     the debug fallback is for a phone with no sensor, not for a prompt that was walked away from;
//   * an open attempt is registered, so the shell's lifecycle can reach it. `BiometricAttempts.close` is
//     what makes a Back press terminal *now* rather than 20 seconds later, on the pairing thread that is
//     still blocked in `await`.
//
// Nothing here reaches Android, so the whole rule - the single terminal outcome, the refusal a cancelled
// attempt produces, the late callback that changes nothing - is measured by a JVM test against the same
// object the gate uses. `BiometricAttemptTest` is that measurement; `BiometricGate` is not a second,
// parallel model of it.
package com.pockpass.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class BiometricAttempt(private val debugBuild: Boolean) {
    companion object {
        /** The state before anything has been decided. It is never a code a fill decision accepts. */
        const val CODE_AWAITING: String = "biometric_awaiting"

        /** The prompt got no answer within the timeout. A person did not choose this; nobody did. */
        const val REASON_NO_ANSWER: String = "no_answer"

        /** The closes this shell causes from its own lifecycle, as opposed to a prompt left standing. */
        val SHELL_REASONS: Set<String> = setOf("on_pause", "activity_destroyed", "back_pressed")
    }

    private val latch = CountDownLatch(1)
    private val outcome = AtomicReference<String?>(null)
    private val closeReason = AtomicReference<String>("")
    private val onClosedHook = AtomicReference<(() -> Unit)?>(null)

    /**
     * What to do whenever this attempt ends by *our* decision - platform `CancellationSignal.cancel()` for
     * `BiometricGate`, passed in rather than reached for, so closing an attempt also stops the prompt that
     * is still on screen.
     */
    fun onClosed(action: () -> Unit) {
        onClosedHook.set(action)
    }

    /**
     * Record what the platform reported. Returns false when the attempt was already terminal, which is how
     * the gate logs "a callback arrived after the attempt was closed" without letting it change the answer.
     */
    fun record(code: String): Boolean {
        if (!outcome.compareAndSet(null, code)) return false
        latch.countDown()
        return true
    }

    /**
     * End the attempt from this side. A lifecycle reason is `biometric_attempt_closed`; a prompt nobody
     * answered is `biometric_cancelled`. Counting the latch down here is what releases the pairing thread
     * immediately, so a Back press is terminal at the moment it happens.
     */
    fun close(reason: String): Boolean {
        closeReason.set(reason)
        val code = if (reason in SHELL_REASONS) FillGate.CODE_ATTEMPT_CLOSED else FillGate.CODE_CANCELLED
        val first = outcome.compareAndSet(null, code)
        // The hook runs whichever way this attempt ended: a prompt still open is closed even when a
        // decision already arrived, because nothing should keep authenticating after the answer is in.
        onClosedHook.getAndSet(null)?.invoke()
        latch.countDown()
        return first
    }

    /**
     * Wait for the terminal outcome, and close the attempt when the wait runs out. A timeout is never read
     * as "this device has no biometric": that reading is the bug, and it is gone rather than softened.
     */
    fun await(timeoutMs: Long): String {
        if (!latch.await(timeoutMs, TimeUnit.MILLISECONDS)) close(REASON_NO_ANSWER)
        return outcome.get() ?: FillGate.CODE_REQUIRED
    }

    /** The code this attempt carries now, or the state of not having been decided yet. */
    val code: String get() = outcome.get() ?: CODE_AWAITING

    val isTerminal: Boolean get() = outcome.get() != null

    /** Why it ended, when this shell is the one that ended it. */
    val reason: String get() = closeReason.get()

    /** The fill gate's own answer to this attempt's outcome, in the code the rest of the shell reads. */
    fun fillDecision(): FillGate.Decision = FillGate.decide(code, debugBuild)

    /** The question asked immediately before a byte leaves the phone. */
    fun sendAllowed(): Boolean = fillDecision().allowed
}

/**
 * The one biometric attempt this shell may have open, reachable from the activity's lifecycle.
 *
 * `BiometricGate.evaluate` runs on the pairing thread; Back, `onPause` and `onDestroy` happen on the UI
 * thread. Without a registration those two halves cannot meet, and the only thing the UI thread could do
 * about a prompt it can see is wait for the pairing thread to time out.
 */
object BiometricAttempts {
    private val open = AtomicReference<BiometricAttempt?>(null)

    fun open(attempt: BiometricAttempt) {
        open.set(attempt)
    }

    fun current(): BiometricAttempt? = open.get()

    /**
     * Close whatever attempt is open, as this shell's decision. Returns the code it ended with, or null
     * when there was nothing open - which is the common case, and is reported as such rather than as a
     * cancellation that did not happen.
     */
    fun close(reason: String): String? {
        val attempt = open.get() ?: return null
        attempt.close(reason)
        return attempt.code
    }

    /** Stop registering an attempt that already reached its own outcome. The outcome is not touched. */
    fun release(attempt: BiometricAttempt) {
        open.compareAndSet(attempt, null)
    }
}
