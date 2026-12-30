// M2b-4: the approval screen, expressed as a decision a test can check.
//
// The shell generates a credential (§7.1) and seals it (§4.6). Before any of it leaves the phone a
// person has to say yes to *this* pairing, for *this* origin, inside a window. So the gate is a
// function of four things: what was asked, what the person did, when they did it, and whether there
// is anything to send. Each refusal has its own code, because "you said no" and "the window closed"
// and "there was nothing to approve" are different facts.
//
// The credential never appears here. `sessionPrefixHex` is the first 12 hex characters of the
// session id, the same truncation §5.5 uses in an ack, so an approval row can be asserted on in
// logcat without putting a pairing secret in a log.
package com.pockpass.android

data class ApprovalRequest(
    val origin: String,
    val sessionPrefixHex: String,
    val requestedAtEpochSec: Long,
    val windowSeconds: Long = ApprovalGate.WINDOW_SECONDS,
)

object ApprovalGate {
    /** How long a yes stays a yes. A prompt left open on a table is not consent. */
    const val WINDOW_SECONDS: Long = 60L

    const val ACTION_APPROVE: String = "approve"
    const val ACTION_DENY: String = "deny"

    const val CODE_APPROVED: String = "approval_approved"
    const val CODE_DENIED: String = "approval_denied"
    const val CODE_EXPIRED: String = "approval_expired"
    const val CODE_ORIGIN_MISSING: String = "approval_origin_missing"
    const val CODE_ACTION_UNKNOWN: String = "approval_action_unknown"
    const val CODE_NOTHING_TO_FILL: String = "approval_nothing_to_fill"
    const val CODE_AWAITING: String = "approval_awaiting"

    const val MSG_APPROVED: String = "pairing approved"
    const val MSG_DENIED: String = "you declined this pairing"
    const val MSG_EXPIRED: String = "the approval window closed"
    const val MSG_ORIGIN_MISSING: String = "the pairing has no origin to approve"
    const val MSG_ACTION_UNKNOWN: String = "the approval action is not recognised"
    const val MSG_NOTHING_TO_FILL: String = "there is no credential to approve"
    const val MSG_AWAITING: String = "waiting for you to approve this pairing"

    data class Decision(val code: String, val approved: Boolean, val userMessage: String)

    /**
     * The answer to the second question, which is not the same question as "did a person approve".
     *
     * A separate type keeps the two vocabularies apart in the code as well as in the log: an approval is
     * `approved` or not, a fill is `allowed` or not, and a value that carries the word `approved` cannot be
     * mistaken for proof that a biometric was presented.
     */
    data class FillDecision(val code: String, val allowed: Boolean, val userMessage: String)

    /**
     * The whole rule as a function: no logging, no views, no clock of its own, so every branch is
     * reachable from a JVM test. A decline is checked before the window because a decline is
     * terminal: it is not a retry, and it is not "the window was too short".
     */
    fun decide(
        request: ApprovalRequest,
        action: String,
        actionEpochSec: Long,
        credentialPresent: Boolean,
    ): Decision {
        if (request.origin.isBlank()) {
            return Decision(CODE_ORIGIN_MISSING, false, MSG_ORIGIN_MISSING)
        }
        if (action == ACTION_DENY) {
            return Decision(CODE_DENIED, false, MSG_DENIED)
        }
        if (action != ACTION_APPROVE) {
            return Decision(CODE_ACTION_UNKNOWN, false, MSG_ACTION_UNKNOWN)
        }
        if (actionEpochSec - request.requestedAtEpochSec > request.windowSeconds) {
            return Decision(CODE_EXPIRED, false, MSG_EXPIRED)
        }
        if (!credentialPresent) {
            return Decision(CODE_NOTHING_TO_FILL, false, MSG_NOTHING_TO_FILL)
        }
        return Decision(CODE_APPROVED, true, MSG_APPROVED)
    }

    /**
     * What the person reads before pressing yes (run 10 item 2).
     *
     * Three lines, each answering a different question: *who* is asking (the origin), *which* pairing this
     * is (the session prefix, the same truncation §5.5 uses in an ack), and *which machine the phone is
     * about to dial* (the relay host and port, over wss, because §4.3 forbids cleartext and this shell
     * never offers it). Naming only the origin was the gap run 10 measured: two different relays can serve
     * the same origin, and the one being handed a sealed credential is the one the person has to be able
     * to see. Pure, so a JVM test asserts the sentence and the on-device test asserts the same sentence
     * rendered on the screen.
     */
    fun promptText(
        origin: String,
        sessionPrefixHex: String,
        windowSeconds: Long,
        relay: RelayEndpoint?,
    ): String {
        val dialLine = if (relay == null) {
            "No relay configured: this phone dials nothing."
        } else {
            "Relay ${relay.host}:${relay.port} over ${relay.scheme}."
        }
        return "Approve pairing with $origin?\n" +
            "Session $sessionPrefixHex. You have $windowSeconds seconds.\n" +
            dialLine
    }

    /** The row logcat gets: origin and session prefix, never a credential. */
    fun row(request: ApprovalRequest, decision: Decision, openSeconds: Long): String =
        "code=" + decision.code + " origin=" + request.origin +
            " session_prefix=" + request.sessionPrefixHex +
            " window_seconds=" + request.windowSeconds + " open_seconds=" + openSeconds

    /**
     * Whether a credential may be sent or filled. An approval is necessary but not sufficient: the
     * fill also needs the biometric gate (M2b-5), and the two refusals stay distinct because they
     * mean different things to the person holding the phone.
     *
     * Run 19: [biometricRequired] is the person's settings choice about the second gate. It is the
     * last parameter and defaults to true, so a call that does not name it is the whole M2b-5 rule
     * unchanged. The approval is still checked before it: turning the biometric off removes the
     * biometric proof, never the pairing's on-screen confirmation.
     */
    fun fillAllowed(
        approval: Decision?,
        biometricCode: String?,
        debugBuild: Boolean,
        biometricRequired: Boolean = true,
    ): FillDecision {
        if (approval == null) {
            return FillDecision(CODE_AWAITING, false, MSG_AWAITING)
        }
        if (!approval.approved) {
            return FillDecision(approval.code, false, approval.userMessage)
        }
        val fill = FillGate.decide(biometricCode, debugBuild, biometricRequired)
        return FillDecision(fill.code, fill.allowed, fill.userMessage)
    }
}

/**
 * M2b-5's decision half: which biometric outcome lets a credential be sent or filled.
 *
 * `biometric_ok` is the only code that says "a person proved they are here". A refusal
 * (`biometric_denied`) is terminal even in a debug build: what a person said no to is not the same
 * as a phone with no sensor. An *absence* of biometrics - no sensor, no enrolment, no API on this
 * Android version - is a property of the device, and only a debug build may proceed without it; a
 * release build refuses, because there is no build in which the gate is quietly absent.
 *
 * Run 19 added the one way a release build may proceed without a biometric, and it is not quiet:
 * the person turns the gate off in the app's settings ([BiometricSetting]), every fill then answers
 * `biometric_setting_off`, and the on-screen approval still stands in front of it. The gate is no
 * longer always there, but it is only ever absent by a recorded decision of the person holding the
 * phone - which is a different fact from a phone that cannot ask.
 *
 * Run 14 added the third case, which is neither of those two: a prompt that was shown and then left.
 * Back pressed, the dialog dismissed by a platform that delivers no error callback, an error this shell
 * does not name, nobody answering inside `BiometricGate.PROMPT_TIMEOUT_MS`, or the activity going away
 * while the prompt is up. Before run 14 all five reported `biometric_prompt_unavailable`, and a debug
 * build reads that code as "this phone has no fingerprint sensor" and sends the credential. That is the
 * whole of the owner's report "pressing Back during the fingerprint prompt leaves the app as if I am
 * authorised", and the fix is a code that cannot be read as a device absence.
 */
object FillGate {
    const val CODE_OK: String = "biometric_ok"
    const val CODE_DENIED: String = "biometric_denied"
    const val CODE_CANCELLED: String = "biometric_cancelled"
    const val CODE_NO_HARDWARE: String = "biometric_no_hardware"
    const val CODE_NOT_ENROLLED: String = "biometric_not_enrolled"
    const val CODE_PROMPT_UNAVAILABLE: String = "biometric_prompt_unavailable"
    const val CODE_LOCKED_OUT: String = "biometric_temporarily_locked"
    const val CODE_SECURITY_EXCEPTION: String = "biometric_security_exception"
    const val CODE_DEBUG_FALLBACK: String = "biometric_debug_fallback"
    const val CODE_REQUIRED: String = "biometric_required"
    const val CODE_ATTEMPT_CLOSED: String = "biometric_attempt_closed"
    // Run 19: the seventh outcome, and the only one that is not about the device or the prompt. The
    // person turned the gate off in the app's settings, so the gate does not decide at all.
    const val CODE_SETTING_OFF: String = "biometric_setting_off"

    const val MSG_DENIED: String = "biometric authentication failed"
    const val MSG_CANCELLED: String = "the fingerprint prompt was closed without a decision, so nothing was sent"
    const val MSG_REQUIRED: String = "this build will not send a credential without biometric proof"
    const val MSG_DEBUG_FALLBACK: String = "debug build proceeding without a biometric"
    const val MSG_SECURITY_EXCEPTION: String = "the shell may not ask the biometric subsystem"
    const val MSG_ATTEMPT_CLOSED: String = "the pairing attempt was cancelled, so nothing was sent"
    const val MSG_SETTING_OFF: String = "biometric approval is turned off in this app's settings"

    /** The absences a device can have, as opposed to a person's refusal. */
    val UNAVAILABLE: Set<String> = setOf(
        CODE_NO_HARDWARE,
        CODE_NOT_ENROLLED,
        CODE_PROMPT_UNAVAILABLE,
    )
    // Deliberately not in UNAVAILABLE: `biometric_security_exception` means the platform refused the
    // shell's question, which is a broken build (a missing permission), not a device that has no
    // biometric. Treating it as an absence would let a debug build fall back over a real defect.
    // `biometric_temporarily_locked` is deliberately not in it either: a lockout is a person's
    // refusal reached through the platform, and a debug build that fell back over it would open the
    // fill exactly when the platform has closed it.

    data class Decision(val code: String, val allowed: Boolean, val userMessage: String)

    fun decide(biometricCode: String?, debugBuild: Boolean, biometricRequired: Boolean = true): Decision {
        // Run 19: the person's settings choice is checked before anything else, including the null
        // below: a gate that was turned off is a decision the person made, not an absence the shell
        // has to make up for. The on-screen approval is asked before this runs (`fillAllowed` checks
        // it first), so "off" removes the biometric proof, never the pairing's human confirmation.
        if (!biometricRequired) {
            return Decision(CODE_SETTING_OFF, true, MSG_SETTING_OFF)
        }
        val code = biometricCode ?: CODE_REQUIRED
        if (code == CODE_OK) {
            return Decision(CODE_OK, true, "biometric authentication succeeded")
        }
        if (code == CODE_DENIED) {
            return Decision(CODE_DENIED, false, MSG_DENIED)
        }
        // Run 14: the two ways a prompt ends without a decision. Both are refusals in a debug build too,
        // because the debug fallback exists for a phone with no sensor, and a phone whose prompt was walked
        // away from has a sensor and a person who left it.
        if (code == CODE_CANCELLED) {
            return Decision(CODE_CANCELLED, false, MSG_CANCELLED)
        }
        if (code == CODE_ATTEMPT_CLOSED) {
            return Decision(CODE_ATTEMPT_CLOSED, false, MSG_ATTEMPT_CLOSED)
        }
        if (debugBuild && code in UNAVAILABLE) {
            return Decision(CODE_DEBUG_FALLBACK, true, MSG_DEBUG_FALLBACK)
        }
        return Decision(CODE_REQUIRED, false, MSG_REQUIRED)
    }

    /** Whether the code the gate reported is one a release build is allowed to see at all. */
    fun releasePermitted(code: String): Boolean =
        code == CODE_OK || code == CODE_DENIED || code == CODE_CANCELLED || code == CODE_ATTEMPT_CLOSED
}
