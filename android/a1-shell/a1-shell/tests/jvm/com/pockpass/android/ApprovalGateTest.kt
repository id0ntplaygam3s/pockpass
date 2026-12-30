// Unit tests for the approval gate and the fill gate (M2b-4, M2b-5 decision half).
//
// These are the two decisions the A-1 shell makes before a credential leaves the phone: did a person
// say yes to this pairing, and did a biometric prove the person who said yes is holding the device.
// Both are pure functions of their inputs, so every branch is reachable here, including the branches a
// device without a fingerprint sensor cannot produce at run time. What is asserted is the code and the
// direction (allowed or not), and that a log row never carries a credential.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApprovalGateTest {
    private val origin = "pockpass.example:443"
    private val prefix = "001122334455"

    private fun request(window: Long = ApprovalGate.WINDOW_SECONDS) = ApprovalRequest(
        origin = origin,
        sessionPrefixHex = prefix,
        requestedAtEpochSec = 1_700_000_000L,
        windowSeconds = window,
    )

    @Test
    fun approveInsideWindowWithACredentialIsApproved() {
        val d = ApprovalGate.decide(request(), ApprovalGate.ACTION_APPROVE, 1_700_000_010L, true)
        assertEquals(ApprovalGate.CODE_APPROVED, d.code)
        assertTrue(d.approved)
        assertEquals(ApprovalGate.MSG_APPROVED, d.userMessage)
    }

    // --- the sentence a person reads before pressing yes (run 10 item 2) --------------------
    //
    // The claim under test is narrow: the prompt names the relay the phone is about to dial, not only the
    // origin it is pairing with. Two relays can serve one origin, and the one being handed a sealed
    // credential is the one a person has to be able to read before they press yes. These assert the
    // sentence itself; the emulator test asserts the same sentence rendered on the screen.

    private val dial = RelayEndpoint("relay.example", 8443, true)

    @Test
    fun promptNamesTheRelayHostAndPortItIsAboutToDial() {
        val text = ApprovalGate.promptText(origin, prefix, ApprovalGate.WINDOW_SECONDS, dial)
        assertTrue(text, text.contains("Relay relay.example:8443 over wss."))
    }

    @Test
    fun promptKeepsTheOriginSessionAndWindowLinesItAlreadyHad() {
        val text = ApprovalGate.promptText(origin, prefix, ApprovalGate.WINDOW_SECONDS, dial)
        assertTrue(text, text.contains("Approve pairing with $origin?"))
        assertTrue(text, text.contains("Session $prefix. You have ${ApprovalGate.WINDOW_SECONDS} seconds."))
        assertEquals(3, text.lines().size)
    }

    @Test
    fun promptSaysOutrightWhenThereIsNoRelayToDial() {
        val text = ApprovalGate.promptText(origin, prefix, ApprovalGate.WINDOW_SECONDS, null)
        assertTrue(text, text.contains("No relay configured: this phone dials nothing."))
        assertFalse(text, text.contains("Relay "))
    }

    @Test
    fun promptCarriesNoCleartextSchemeAndNoCredential() {
        val text = ApprovalGate.promptText(origin, prefix, ApprovalGate.WINDOW_SECONDS, dial)
        assertFalse(text, text.contains("ws://"))
        assertFalse(text, text.contains("http://"))
        // A 12-hex session prefix is allowed; anything shaped like a 32-byte secret or a full session id is not.
        assertFalse(text, Regex("[0-9a-f]{32}").containsMatchIn(text))
    }

    @Test
    fun promptNamesAnInsecureEndpointAsInsecure() {
        val text = ApprovalGate.promptText(
            origin,
            prefix,
            ApprovalGate.WINDOW_SECONDS,
            RelayEndpoint("10.0.2.2", 8080, false),
        )
        assertTrue(text, text.contains("Relay 10.0.2.2:8080 over ws."))
    }

    @Test
    fun approvalExactlyAtTheWindowEdgeIsStillInsideIt() {
        val d = ApprovalGate.decide(request(30L), ApprovalGate.ACTION_APPROVE, 1_700_000_030L, true)
        assertEquals(ApprovalGate.CODE_APPROVED, d.code)
    }

    @Test
    fun oneSecondPastTheWindowIsAnExpiryNotAnApproval() {
        val d = ApprovalGate.decide(request(30L), ApprovalGate.ACTION_APPROVE, 1_700_000_031L, true)
        assertEquals(ApprovalGate.CODE_EXPIRED, d.code)
        assertFalse(d.approved)
        assertEquals(ApprovalGate.MSG_EXPIRED, d.userMessage)
    }

    @Test
    fun aDeclineIsADeclineEvenInsideTheWindow() {
        val d = ApprovalGate.decide(request(), ApprovalGate.ACTION_DENY, 1_700_000_001L, true)
        assertEquals(ApprovalGate.CODE_DENIED, d.code)
        assertFalse(d.approved)
    }

    @Test
    fun aDeclineAfterTheWindowIsStillADecline() {
        // Order matters: "you said no" and "the window closed" are different facts, and the person's
        // refusal is the one worth reporting.
        val d = ApprovalGate.decide(request(10L), ApprovalGate.ACTION_DENY, 1_700_000_999L, true)
        assertEquals(ApprovalGate.CODE_DENIED, d.code)
    }

    @Test
    fun anActionThatIsNeitherAnswerIsRefused() {
        val d = ApprovalGate.decide(request(), "maybe", 1_700_000_001L, true)
        assertEquals(ApprovalGate.CODE_ACTION_UNKNOWN, d.code)
        assertFalse(d.approved)
    }

    @Test
    fun anEmptyOriginIsRefusedBeforeAnythingElseIsAsked() {
        val d = ApprovalGate.decide(request(window = ApprovalGate.WINDOW_SECONDS).copy(origin = "  "),
            ApprovalGate.ACTION_APPROVE, 1_700_000_001L, true)
        assertEquals(ApprovalGate.CODE_ORIGIN_MISSING, d.code)
    }

    @Test
    fun approvingWhenThereIsNothingToSendIsRefused() {
        val d = ApprovalGate.decide(request(), ApprovalGate.ACTION_APPROVE, 1_700_000_001L, false)
        assertEquals(ApprovalGate.CODE_NOTHING_TO_FILL, d.code)
        assertFalse(d.approved)
    }

    @Test
    fun aRowNamesTheOriginAndSessionPrefixAndNothingElse() {
        val req = request()
        val row = ApprovalGate.row(req, ApprovalGate.decide(req, ApprovalGate.ACTION_APPROVE, 1_700_000_005L, true), 5L)
        assertTrue(row.contains("origin=$origin"))
        assertTrue(row.contains("session_prefix=$prefix"))
        assertTrue(row.contains("window_seconds=${ApprovalGate.WINDOW_SECONDS}"))
        assertTrue(row.contains("open_seconds=5"))
        // A row is assertable in logcat, so it must not be able to carry a secret. The gate is not given
        // one and cannot invent one: assert the shape a leaked credential would break.
        assertFalse(row.contains("password"))
        assertFalse(row.contains("username"))
    }

    @Test
    fun fillBeforeAnyAnswerIsAwaiting() {
        val d = ApprovalGate.fillAllowed(null, FillGate.CODE_OK, true)
        assertEquals(ApprovalGate.CODE_AWAITING, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun approvedPlusBiometricAllowsTheFill() {
        val approval = ApprovalGate.decide(request(), ApprovalGate.ACTION_APPROVE, 1_700_000_001L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_OK, false)
        assertEquals(FillGate.CODE_OK, d.code)
        assertTrue(d.allowed)
    }

    @Test
    fun anExpiredApprovalIsNotRescuedByABiometric() {
        val approval = ApprovalGate.decide(request(5L), ApprovalGate.ACTION_APPROVE, 1_700_000_999L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_OK, true)
        assertEquals(ApprovalGate.CODE_EXPIRED, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun aDeclinedApprovalIsNotRescuedByABiometric() {
        val approval = ApprovalGate.decide(request(), ApprovalGate.ACTION_DENY, 1_700_000_001L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_OK, true)
        assertEquals(ApprovalGate.CODE_DENIED, d.code)
        assertFalse(d.allowed)
    }

    // --- run 19: the biometric setting -------------------------------------------------------
    //
    // The claim under test is narrow: turning the biometric gate off in settings changes the second
    // gate only. The approval is still asked first, so "off" cannot send a pairing nobody approved,
    // and a call that does not name the setting is the M2b-5 rule unchanged.

    @Test
    fun theSettingOffSendsAnApprovedPairingWithoutABiometric() {
        val approval = ApprovalGate.decide(request(), ApprovalGate.ACTION_APPROVE, 1_700_000_001L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_SETTING_OFF, false, false)
        assertEquals(FillGate.CODE_SETTING_OFF, d.code)
        assertTrue(d.allowed)
        assertEquals(FillGate.MSG_SETTING_OFF, d.userMessage)
    }

    @Test
    fun theSettingOffDoesNotRescueADeclinedApproval() {
        val approval = ApprovalGate.decide(request(), ApprovalGate.ACTION_DENY, 1_700_000_001L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_SETTING_OFF, true, false)
        assertEquals(ApprovalGate.CODE_DENIED, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun theSettingOffDoesNotRescueAnExpiredApproval() {
        val approval = ApprovalGate.decide(request(5L), ApprovalGate.ACTION_APPROVE, 1_700_000_999L, true)
        val d = ApprovalGate.fillAllowed(approval, FillGate.CODE_SETTING_OFF, true, false)
        assertEquals(ApprovalGate.CODE_EXPIRED, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun aCallThatDoesNotNameTheSettingIsTheRuleUnchanged() {
        // No fourth argument: the default must be "the gate is on", which is what M2b-5 has always
        // meant. If a future default ever flips, this test is where it shows up.
        val approval = ApprovalGate.decide(request(), ApprovalGate.ACTION_APPROVE, 1_700_000_001L, true)
        assertEquals(FillGate.CODE_OK, ApprovalGate.fillAllowed(approval, FillGate.CODE_OK, false).code)
        assertEquals(FillGate.CODE_REQUIRED, ApprovalGate.fillAllowed(approval, null, false).code)
    }
}

class FillGateTest {
    @Test
    fun biometricOkIsTheOnlyCodeThatProvesAPersonIsPresent() {
        val d = FillGate.decide(FillGate.CODE_OK, false)
        assertEquals(FillGate.CODE_OK, d.code)
        assertTrue(d.allowed)
    }

    @Test
    fun aBiometricRefusalIsTerminalEvenInADebugBuild() {
        val d = FillGate.decide(FillGate.CODE_DENIED, true)
        assertEquals(FillGate.CODE_DENIED, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun aDeviceWithoutBiometricsFallsBackOnlyInADebugBuild() {
        for (code in FillGate.UNAVAILABLE) {
            val debug = FillGate.decide(code, true)
            assertEquals("$code must fall back in a debug build", FillGate.CODE_DEBUG_FALLBACK, debug.code)
            assertTrue("$code must fall back in a debug build", debug.allowed)
            val release = FillGate.decide(code, false)
            assertEquals(FillGate.CODE_REQUIRED, release.code)
            assertFalse("$code must be refused in a release build", release.allowed)
        }
    }

    @Test
    fun anAbsentGateIsNotSilentlyAllowed() {
        val d = FillGate.decide(null, true)
        assertEquals(FillGate.CODE_REQUIRED, d.code)
        assertFalse(d.allowed)
    }

    @Test
    fun anUnrecognisedCodeIsRefusedInBothBuilds() {
        val invented = "biometric_something_new"
        assertFalse(FillGate.UNAVAILABLE.contains(invented))
        assertFalse(FillGate.decide(invented, true).allowed)
        assertFalse(FillGate.decide(invented, false).allowed)
    }

    @Test
    fun onlySuccessAndAFailedAttemptAreCodesAReleaseBuildMaySee() {
        assertTrue(FillGate.releasePermitted(FillGate.CODE_OK))
        assertTrue(FillGate.releasePermitted(FillGate.CODE_DENIED))
        for (code in FillGate.UNAVAILABLE) {
            assertFalse(FillGate.releasePermitted(code))
        }
        assertFalse(FillGate.releasePermitted(FillGate.CODE_DEBUG_FALLBACK))
        assertFalse(FillGate.releasePermitted(FillGate.CODE_REQUIRED))
    }

    @Test
    fun theFallbackIsNamedAsAFallbackInItsOwnMessage() {
        val d = FillGate.decide(FillGate.CODE_NOT_ENROLLED, true)
        assertEquals(FillGate.MSG_DEBUG_FALLBACK, d.userMessage)
        assertTrue(d.code.contains("debug"))
    }

    @Test
    fun theUnavailableSetIsDeviceAbsencesAndNotAPersonsRefusal() {
        assertEquals(
            setOf(
                FillGate.CODE_NO_HARDWARE,
                FillGate.CODE_NOT_ENROLLED,
                FillGate.CODE_PROMPT_UNAVAILABLE,
            ),
            FillGate.UNAVAILABLE,
        )
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_DENIED))
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_OK))
        // A lockout is a person's refusal reached through the platform - too many failed attempts -
        // not an absence of the device, so it must never join the rescue set.
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_LOCKED_OUT))
    }

    @Test
    fun aLockoutIsRefusedInBothBuildsAndNeverRescuedAsAnAbsence() {
        // The debug fallback exists for a phone with no sensor. A phone that is temporarily locked
        // out has a sensor and a person who just failed it enough times: falling back would open
        // the fill exactly when the platform has closed it, so both builds refuse.
        val debug = FillGate.decide(FillGate.CODE_LOCKED_OUT, true)
        assertFalse("a locked-out prompt must never send", debug.allowed)
        assertFalse("a lockout must never answer debug_fallback", debug.code == FillGate.CODE_DEBUG_FALLBACK)
        val release = FillGate.decide(FillGate.CODE_LOCKED_OUT, false)
        assertFalse("a locked-out prompt must never send", release.allowed)
        assertFalse("a lockout must never answer debug_fallback", release.code == FillGate.CODE_DEBUG_FALLBACK)
    }

    @Test
    fun aBiometricQuestionThePlatformRefusedIsNotADeviceAbsence() {
        // `biometric_security_exception` is what a broken build produces: BiometricManager refuses the
        // call because the manifest did not declare USE_BIOMETRIC. A debug build must not fall back over
        // it, because falling back would pair the shell while the gate is broken rather than absent.
        assertFalse(FillGate.UNAVAILABLE.contains(FillGate.CODE_SECURITY_EXCEPTION))
        assertFalse(FillGate.releasePermitted(FillGate.CODE_SECURITY_EXCEPTION))
        val debug = FillGate.decide(FillGate.CODE_SECURITY_EXCEPTION, true)
        assertFalse(debug.allowed)
        assertEquals(FillGate.CODE_REQUIRED, debug.code)
        assertEquals(FillGate.MSG_REQUIRED, debug.userMessage)
        assertFalse(FillGate.decide(FillGate.CODE_SECURITY_EXCEPTION, false).allowed)
    }

    // --- run 19: the setting decides before the gate does ------------------------------------

    @Test
    fun theSettingOffIsAllowedWhateverCodeComesWithIt() {
        // With the gate turned off no prompt runs, so the code that arrives is the shell's own
        // sentinel - but the rule must not depend on it: a wrong code, a null, even a refusal must
        // not be read as "the gate decided", because with the setting off the gate did not decide.
        val codes = listOf(FillGate.CODE_SETTING_OFF, null, FillGate.CODE_DENIED, FillGate.CODE_OK)
        for (code in codes) {
            val d = FillGate.decide(code, false, false)
            assertEquals("setting off must answer biometric_setting_off for every incoming code", FillGate.CODE_SETTING_OFF, d.code)
            assertTrue("setting off must allow the fill", d.allowed)
            assertEquals(FillGate.MSG_SETTING_OFF, d.userMessage)
        }
    }

    @Test
    fun theSettingOnIsTheDefaultAndChangesNothingTheRuleSaid() {
        // The two-argument form is the M2b-5 form. Every outcome above was written against it; this
        // re-asserts the two anchors so a future signature change cannot quietly move them.
        assertEquals(FillGate.CODE_OK, FillGate.decide(FillGate.CODE_OK, false).code)
        assertTrue(FillGate.decide(FillGate.CODE_OK, false).allowed)
        assertFalse(FillGate.decide(FillGate.CODE_DENIED, true).allowed)
        assertEquals(FillGate.CODE_REQUIRED, FillGate.decide(null, false).code)
        // And naming the setting explicitly as on is the same answer as not naming it.
        assertEquals(FillGate.decide(FillGate.CODE_OK, false).code, FillGate.decide(FillGate.CODE_OK, false, true).code)
    }
}
