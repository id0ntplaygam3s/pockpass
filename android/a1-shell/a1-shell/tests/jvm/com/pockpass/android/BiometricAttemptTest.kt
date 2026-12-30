// Unit tests for the biometric attempt and its registry (run 14, the Back-during-fingerprint defect).
//
// The behaviour under test is the one the owner reported from a Pixel 9 Pro: pressing Back while the
// fingerprint prompt is up left the app behaving as though a biometric had been accepted. `BiometricGate`
// used to wait on a latch beside an `AtomicReference` pre-seeded with `biometric_prompt_unavailable`, and
// every way that wait could end without a decision left the seed in place. `FillGate` reads that code as a
// property of the *device* — no sensor, no enrolment — and a debug build is permitted to fall back over a
// device absence. So Back, a platform dismissal that never called back, an error code this shell does not
// name, `onPause`, `onDestroy` and a prompt nobody answered all ended with a credential being sent on the
// debug APK.
//
// `BiometricAttempt` is the object that replaced that pair, and this file measures it: one terminal outcome,
// the first one wins, a wait with no answer is a refusal rather than a device absence, a shell-side close is
// terminal at the moment it happens, and a callback that arrives after the attempt is closed changes nothing.
// The codes are asserted against `FillGate` itself, so what is proven here is the decision a send would act
// on — not the wording a screen shows.
//
// `BiometricGate` is deliberately not exercised: reaching it means reaching `BiometricPrompt`,
// `BiometricManager` and a live `Activity`, and a JVM unit test would be measuring stubs. The gate's own
// behaviour on a real sensor is a device reading (§12p of `docs/DEVICE_TEST_PLAN.md`).
package com.pockpass.android

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

class BiometricAttemptTest {
    /** The same order of magnitude as `BiometricGate.PROMPT_TIMEOUT_MS`, without reaching the Android class. */
    private val promptTimeoutMs: Long = 20_000L

    /** The registry is process-wide, so every attempt opened here is released again. */
    private val opened = ArrayList<BiometricAttempt>()

    @After
    fun releaseWhatThisTestOpened() {
        for (attempt in opened) BiometricAttempts.release(attempt)
        opened.clear()
        assertNull("an attempt survived a test", BiometricAttempts.current())
    }

    private fun attempt(debugBuild: Boolean = true): BiometricAttempt {
        val attempt = BiometricAttempt(debugBuild)
        opened.add(attempt)
        BiometricAttempts.open(attempt)
        return attempt
    }

    // --- the state before anyone answers --------------------------------------

    @Test
    fun anAttemptHasNoOutcomeUntilSomethingEndsIt() {
        val attempt = attempt()
        assertEquals(BiometricAttempt.CODE_AWAITING, attempt.code)
        assertFalse(attempt.isTerminal)
        // The state that used to be a pre-seeded code is not a code a send decision accepts, in either
        // build: "nothing has happened yet" cannot be read as "this device has no biometric".
        for (debug in listOf(true, false)) {
            val decision = FillGate.decide(attempt.code, debug)
            assertFalse("awaiting must never authorise a send", decision.allowed)
            assertEquals(FillGate.CODE_REQUIRED, decision.code)
        }
    }

    @Test
    fun aWaitThatNobodyAnswersIsARefusalAndNotADeviceAbsence() {
        val attempt = attempt()
        val started = System.nanoTime()
        val code = attempt.await(40L)
        val waitedMs = (System.nanoTime() - started) / 1_000_000L
        assertEquals(FillGate.CODE_CANCELLED, code)
        assertEquals(BiometricAttempt.REASON_NO_ANSWER, attempt.reason)
        // The timeout that used to hand back `biometric_prompt_unavailable` — the code a debug build falls
        // back over — is gone, and what replaces it is refused in a debug build as loudly as in a release one.
        assertFalse(FillGate.UNAVAILABLE.contains(code))
        for (debug in listOf(true, false)) {
            val decision = FillGate.decide(code, debug)
            assertFalse("an unanswered prompt must not fall back", decision.allowed)
            assertEquals("debug=$debug", FillGate.CODE_CANCELLED, decision.code)
            assertEquals("debug=$debug", FillGate.MSG_CANCELLED, decision.userMessage)
        }
        assertTrue("await returned after $waitedMs ms, the wait was not honoured", waitedMs >= 40L)
    }

    // --- a person's own answers ------------------------------------------------

    @Test
    fun aBiometricThatSucceedsIsTheOneOutcomeThatAllowsASend() {
        val attempt = attempt()
        assertTrue(attempt.record(FillGate.CODE_OK))
        assertEquals(FillGate.CODE_OK, attempt.await(promptTimeoutMs))
        assertTrue(attempt.sendAllowed())
        assertTrue(BiometricAttempt(debugBuild = false).apply { record(FillGate.CODE_OK) }.sendAllowed())
    }

    @Test
    fun aNegativeButtonIsAPersonRefusingAndStaysRefusedInADebugBuild() {
        val attempt = attempt()
        assertTrue(attempt.record(FillGate.CODE_DENIED))
        val code = attempt.await(promptTimeoutMs)
        assertEquals(FillGate.CODE_DENIED, code)
        val decision = attempt.fillDecision()
        assertFalse(decision.allowed)
        assertEquals(FillGate.MSG_DENIED, decision.userMessage)
        assertFalse(FillGate.decide(code, false).allowed)
    }

    // --- Back, the defect this class exists for --------------------------------

    @Test
    fun aBackPressClosesAStandingPromptAndRefusesOnEveryBuild() {
        val attempt = attempt()
        assertTrue(attempt.close("back_pressed"))
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, attempt.code)
        assertEquals("back_pressed", attempt.reason)
        for (debug in listOf(true, false)) {
            val decision = FillGate.decide(attempt.code, debug)
            assertFalse("a walked-away prompt must never send", decision.allowed)
            assertEquals("debug=$debug", FillGate.CODE_ATTEMPT_CLOSED, decision.code)
            assertEquals("debug=$debug", FillGate.MSG_ATTEMPT_CLOSED, decision.userMessage)
        }
        // What the person is told is the closed-attempt message, not the debug-fallback line: a later build
        // that stops falling back does not change this, so the screen and the decision agree.
        assertFalse(attempt.fillDecision().userMessage.contains(FillGate.MSG_DEBUG_FALLBACK))
    }

    @Test
    fun closingAnAttemptReleasesTheThreadWaitingOnItImmediately() {
        val attempt = attempt()
        val waiting = CountDownLatch(1)
        val finished = CountDownLatch(1)
        var codeFromWait: String? = null
        val waiter = Thread {
            waiting.countDown()
            codeFromWait = attempt.await(30_000L) // the gate's own order of magnitude
            finished.countDown()
        }
        waiter.start()
        assertTrue(waiting.await(5L, java.util.concurrent.TimeUnit.SECONDS))
        val started = System.nanoTime()
        BiometricAttempts.close("back_pressed")
        assertTrue("the pairing thread is still blocked after a Back press", finished.await(5L, java.util.concurrent.TimeUnit.SECONDS))
        val releasedMs = (System.nanoTime() - started) / 1_000_000L
        assertTrue("released after $releasedMs ms; a close must not wait out the timeout", releasedMs < 2_000L)
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, codeFromWait)
    }

    @Test
    fun aSuccessThatArrivesAfterTheAttemptWasClosedChangesNothing() {
        val attempt = attempt()
        BiometricAttempts.close("back_pressed")
        // The platform can still call back — a finger already on the sensor completes a second later. The
        // attempt is terminal, the callback is refused, and the refusal is what the fill gate acts on.
        assertFalse(attempt.record(FillGate.CODE_OK))
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, attempt.code)
        assertFalse(attempt.sendAllowed())
        assertFalse(FillGate.decide(attempt.code, true).allowed)
    }

    @Test
    fun aCloseAfterAnAnswerKeepsTheAnswerAndStillStopsThePrompt() {
        val attempt = attempt()
        val cancelled = AtomicInteger(0)
        attempt.onClosed { cancelled.incrementAndGet() }
        assertTrue(attempt.record(FillGate.CODE_DENIED))
        assertFalse(attempt.close("back_pressed"))
        assertEquals(FillGate.CODE_DENIED, attempt.code)
        assertEquals(1, cancelled.get())
        // The hook runs once per attempt, whichever way it ended: a prompt must not stay open after an
        // answer, and a second close must not claim a cancellation it did not cause.
        assertFalse(attempt.close("back_pressed"))
        assertEquals(1, cancelled.get())
    }

    // --- the lifecycle closes --------------------------------------------------

    @Test
    fun leavingTheForegroundOrDestroyingTheActivityClosesTheAttemptAsShellCaused() {
        for (reason in BiometricAttempt.SHELL_REASONS) {
            val attempt = attempt()
            assertTrue(reason, attempt.close(reason))
            assertEquals(reason, FillGate.CODE_ATTEMPT_CLOSED, attempt.code)
            assertFalse(reason, attempt.sendAllowed())
            assertFalse(reason, FillGate.decide(attempt.code, false).allowed)
        }
        assertEquals(
            "the shell-caused closes `MainActivity` names",
            setOf("on_pause", "activity_destroyed", "back_pressed"),
            BiometricAttempt.SHELL_REASONS,
        )
    }

    @Test
    fun aPromptLeftStandingClosesAsCancelledRatherThanShellCaused() {
        val attempt = attempt()
        assertTrue(attempt.close(BiometricAttempt.REASON_NO_ANSWER))
        assertEquals(FillGate.CODE_CANCELLED, attempt.code)
        assertFalse(attempt.sendAllowed())
    }

    // --- the registry the activity lifecycle reaches ----------------------------

    @Test
    fun theRegistryClosesWhateverIsOpenAndSaysWhenNothingWas() {
        assertNull("nothing should be open at the start of this test", BiometricAttempts.close("back_pressed"))
        val attempt = attempt()
        assertNotNull(BiometricAttempts.current())
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, BiometricAttempts.close("back_pressed"))
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, attempt.code)
        // Releasing is not closing: the outcome a terminal attempt already has survives it.
        BiometricAttempts.release(attempt)
        assertNull(BiometricAttempts.current())
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, attempt.code)
        assertNull(BiometricAttempts.close("back_pressed"))
    }

    @Test
    fun releasingAnAttemptThatIsNotRegisteredLeavesTheOpenOneAlone() {
        val stale = BiometricAttempt(debugBuild = true) // opened by nobody
        val live = attempt()
        BiometricAttempts.release(stale)
        assertEquals(live, BiometricAttempts.current())
        assertEquals(BiometricAttempt.CODE_AWAITING, live.code)
    }

    // --- the codes themselves ---------------------------------------------------

    @Test
    fun neitherNewCodeIsADeviceAbsence() {
        // `FillGate.UNAVAILABLE` is the set a debug build is permitted to fall back over. Both codes added
        // for this defect are outside it, which is the whole fix stated as a set membership.
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_CANCELLED))
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_ATTEMPT_CLOSED))
        // And they are codes a release build genuinely produces — Back is not a debug-build behaviour — so
        // unlike the debug fallback they must be nameable in a release build. "Permitted" there means "this
        // code may appear at all", never "a send is permitted": the decisions below still refuse.
        assertTrue(FillGate.releasePermitted(FillGate.CODE_CANCELLED))
        assertTrue(FillGate.releasePermitted(FillGate.CODE_ATTEMPT_CLOSED))
        for (code in listOf(FillGate.CODE_CANCELLED, FillGate.CODE_ATTEMPT_CLOSED)) {
            for (debug in listOf(true, false)) {
                val decision = FillGate.decide(code, debug)
                assertFalse("$code debug=$debug must not allow a send", decision.allowed)
                assertEquals("$code debug=$debug", code, decision.code)
            }
        }
    }

    @Test
    fun everyTerminalNonSuccessOutcomeRefusesOnADebugBuildToo() {
        for (code in listOf(
            FillGate.CODE_DENIED,
            FillGate.CODE_CANCELLED,
            FillGate.CODE_ATTEMPT_CLOSED,
            FillGate.CODE_SECURITY_EXCEPTION,
            FillGate.CODE_REQUIRED,
        )
        ) {
            val held = BiometricAttempt(debugBuild = true)
            assertTrue(code, held.record(code))
            assertFalse("$code must not allow a send", held.sendAllowed())
        }
    }

    @Test
    fun concurrentAnswersProduceExactlyOneOutcome() {
        val attempt = attempt()
        val accepted = CountDownLatch(1)
        val codes = listOf(FillGate.CODE_OK, FillGate.CODE_DENIED, FillGate.CODE_CANCELLED, FillGate.CODE_ATTEMPT_CLOSED)
        val wins = AtomicInteger(0)
        val threads = codes.map { code ->
            Thread {
                accepted.await()
                if (attempt.record(code)) wins.incrementAndGet()
            }.apply { start() }
        }
        accepted.countDown()
        threads.forEach { it.join(5_000L) }
        assertEquals("exactly one outcome may win", 1, wins.get())
        assertTrue(attempt.isTerminal)
        assertTrue(attempt.code, codes.contains(attempt.code))
        assertFalse(attempt.record(FillGate.CODE_OK))
    }
}
