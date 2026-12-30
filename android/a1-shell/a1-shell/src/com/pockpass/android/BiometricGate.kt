// M2b-5: the biometric gate, on the platform APIs this shell already has.
//
// Deliberately no androidx.biometric: this module pins zxing and junit and nothing else, and
// android.hardware.biometrics.BiometricPrompt (API 28+) plus android.security.keystore does everything
// the gate needs. The gate reports one of the codes FillGate knows about, and it never logs a key, a
// MAC, a template, or a sensor's own error string.
//
// Order matters. First the device: does it have a Class 3 (BIOMETRIC_STRONG) authenticator at all?
// Only then does a prompt get shown. Run 19: the prompt asks for the strong biometric and adds the
// phone's lock-screen credential as the fallback, so a person whose sensor cannot be used right now -
// a wet or injured finger, a locked-out sensor - still has the phone's own lock to fall back on. The
// feature check below still requires biometric hardware: the fallback is for an enrolled sensor that
// cannot be used at this moment, not a substitute for having one - a phone with no sensor at all is
// still refused here, and the settings toggle is that phone's escape.
//
// The Keystore probe runs alongside: it is what shows the fill key is really gated, rather than this
// class merely hoping it is.
package com.pockpass.android

import android.app.Activity
import android.content.Context
import android.content.DialogInterface
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

object BiometricGate {
    /** How long a prompt is waited for. A prompt nobody answers is not an authentication. */
    const val PROMPT_TIMEOUT_MS: Long = 20_000L

    /** BiometricPrompt is API 28; below it the platform has nothing to ask with. */
    const val PROMPT_MIN_SDK: Int = 28

    /**
     * The strength the gate asks for, as the log names it. Run 19 added the lock-screen credential
     * to the strong biometric; `authentication_type=` on the outcome row says which of the two
     * actually answered (2 the sensor, 1 the credential).
     */
    const val STRENGTH_LABEL: String = "BIOMETRIC_STRONG_OR_DEVICE_CREDENTIAL"

    /**
     * Ask the device, then ask the person, and return the FillGate code the shell acts on.
     *
     * [log] is the shell's `say()`, passed in rather than reached for, so every row this produces is a
     * measurement step in the same stream as the pairing rows.
     */
    fun evaluate(activity: Activity, debugBuild: Boolean, log: (String, String, String) -> Unit): String {
        val fingerprint = activity.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
        val face = activity.packageManager.hasSystemFeature(PackageManager.FEATURE_FACE)
        log(
            "biometric_device",
            "ok",
            "fingerprint_feature=$fingerprint face_feature=$face " +
                "sdk=${Build.VERSION.SDK_INT} prompt_min=$PROMPT_MIN_SDK",
        )
        if (!(fingerprint || face)) {
            log("biometric_gate", "denied", "code=" + FillGate.CODE_NO_HARDWARE)
            return FillGate.CODE_NO_HARDWARE
        }
        if (Build.VERSION.SDK_INT < PROMPT_MIN_SDK) {
            log("biometric_gate", "denied", "code=" + FillGate.CODE_PROMPT_UNAVAILABLE)
            return FillGate.CODE_PROMPT_UNAVAILABLE
        }
        val manager = managerFor(activity)
        // `canAuthenticate(int)` is the API 30 form, the only one that can be asked about a strength.
        // Below it the platform has the strength-blind question, and answering "success" to that is not
        // a claim that a Class 3 authenticator is enrolled: the SDK check above is what keeps the two
        // apart, so a 28/29 device is reported as a device that cannot answer the question this gate asks.
        //
        // The question is asked inside a catch. `canAuthenticate` reaches a system service, and a service
        // that refuses the caller throws SecurityException - which happened on an emulator run when the
        // manifest did not declare USE_BIOMETRIC. A gate that throws takes the pairing thread with it, and
        // a pairing thread that dies quietly is a credential that nobody cleared.
        val status = try {
            when {
                manager == null -> BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE
                Build.VERSION.SDK_INT >= 30 -> manager.canAuthenticate(KeystoreHmac.PROMPT_AUTH_MASK)
                else -> BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE
            }
        } catch (e: Exception) {
            log(
                "biometric_gate",
                "denied",
                "code=" + FillGate.CODE_SECURITY_EXCEPTION + " error=${e.javaClass.simpleName} " +
                    "manager=${if (manager == null) "absent" else "present"} strength=$STRENGTH_LABEL",
            )
            return FillGate.CODE_SECURITY_EXCEPTION
        }
        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            val code = fillCodeForStatus(status)
            log(
                "biometric_gate",
                "denied",
                "code=$code can_authenticate=${nameOfStatus(status)} strength=$STRENGTH_LABEL " +
                    "manager=${if (manager == null) "absent" else "present"}",
            )
            return code
        }

        val probe = KeystoreHmac.probe(activity)
        log("keystore_probe", if (probe.first == KeystoreHmac.CODE_UNEXPECTED_USE) "fail" else "ok", probe.second)
        val fromKeystore = fillCodeForKeystore(probe.first)
        if (fromKeystore != null) {
            log("biometric_gate", "denied", "code=$fromKeystore keystore=${probe.first}")
            return fromKeystore
        }

        val mac = KeystoreHmac.cryptoMac()
        if (mac == null) {
            log("biometric_gate", "denied", "code=" + FillGate.CODE_NOT_ENROLLED + " crypto_object=unavailable")
            return FillGate.CODE_NOT_ENROLLED
        }

        // Run 14: the attempt is an object with one terminal outcome, not a latch beside a pre-seeded code.
        // The seed is where "no decision" used to become `biometric_prompt_unavailable`, and that code is
        // what a debug build falls back over. See the head comment of `BiometricAttempt`.
        val attempt = BiometricAttempt(debugBuild)
        val cancellation = CancellationSignal()
        attempt.onClosed { cancellation.cancel() }
        BiometricAttempts.open(attempt)
        val errorCode = AtomicInteger(-1)
        val authType = AtomicInteger(-1)
        val executor = Executor { runnable -> activity.runOnUiThread(runnable) }
        val builder = BiometricPrompt.Builder(activity)
            .setTitle("Approve this pairing")
            .setDescription("Authenticate to send the credential to the relay.")
        if (Build.VERSION.SDK_INT >= 30) {
            // Ask for Class 3 specifically. Without this the platform would accept a Class 1
            // authenticator, and a fingerprint that only meets Class 1 is not what gates a credential.
            // Run 19 adds the lock-screen credential as the fallback for when the sensor cannot be
            // used; the key's binding (KeystoreHmac.KEY_AUTH_MASK) states the same two authenticators,
            // so a credential session produces a CryptoObject the platform will honour.
            builder.setAllowedAuthenticators(KeystoreHmac.PROMPT_AUTH_MASK)
        }
        // No negative button. With DEVICE_CREDENTIAL allowed, the platform puts its own credential
        // option where the negative button would be, and combining the two is an error at build()
        // time. A dismissal that arrives without the credential option - Back, or the wait running
        // out - reaches onAuthenticationError as BIOMETRIC_ERROR_USER_CANCELED, which the mapping
        // records as the person's refusal, exactly as the Cancel button used to.
        val prompt = builder.build()
        try {
            prompt.authenticate(
                BiometricPrompt.CryptoObject(mac),
                cancellation,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                        recordOutcome(attempt, FillGate.CODE_OK, log)
                        if (Build.VERSION.SDK_INT >= 30 && result != null) {
                            // Which authenticator answered: 2 is the sensor, 1 the lock-screen
                            // credential (run 19's fallback, an expected path now, not an anomaly).
                            // The audit trail of a fill is the finger-versus-PIN distinction, and
                            // this is where it is recorded.
                            authType.set(result.authenticationType)
                        }
                    }

                    override fun onAuthenticationFailed() {
                        // Do NOT close the attempt — let the person try again. Only a terminal event
                        // (success, an error, a cancel, or the wait running out) ends it.
                        log("biometric_prompt", "info", "attempt_failed — try again")
                    }

                    override fun onAuthenticationError(error: Int, errString: CharSequence?) {
                        errorCode.set(error)
                        recordOutcome(attempt, fillCodeForPromptError(error), log)
                    }
                },
            )
        } catch (e: Exception) {
            log("biometric_prompt", "fail", "error=${e.javaClass.simpleName}")
            // Nothing was ever shown, so this really is a device that could not show one. It is the only
            // remaining path in this function that reports an absence, and it is reached before the prompt.
            attempt.close("authenticate_threw")
            BiometricAttempts.release(attempt)
            log("biometric_gate", "denied", "code=" + FillGate.CODE_PROMPT_UNAVAILABLE + " prompt=never_shown")
            return FillGate.CODE_PROMPT_UNAVAILABLE
        }
        val code = attempt.await(PROMPT_TIMEOUT_MS)
        BiometricAttempts.release(attempt)
        if (code == FillGate.CODE_CANCELLED || code == FillGate.CODE_ATTEMPT_CLOSED) {
            log(
                "biometric_prompt",
                "closed",
                "reason=${attempt.reason} within_ms=$PROMPT_TIMEOUT_MS outcome=${attempt.code} " +
                    "prompt_error=${errorCode.get()}",
            )
        }
        log(
            "biometric_gate",
            if (code == FillGate.CODE_OK) "ok" else "denied",
            "code=$code strength=$STRENGTH_LABEL prompt_error=${errorCode.get()} " +
                "authentication_type=${authType.get()} prompt_close_reason=${attempt.reason} " +
                "debug_build=$debugBuild",
        )
        return code
    }

    /**
     * Hand the platform's answer to the attempt, and say out loud when the answer arrived too late to count.
     *
     * A success callback that reaches an attempt the shell already closed is the shape this guard exists
     * for: the pairing thread has already refused, so the refusal is what the fill gate acts on, and the
     * row here is what stops the log from reading as though a biometric was accepted.
     */
    private fun recordOutcome(
        attempt: BiometricAttempt,
        code: String,
        log: (String, String, String) -> Unit,
    ) {
        if (attempt.record(code)) return
        log("biometric_prompt", "ignored", "late_outcome=$code attempt_code=${attempt.code}")
    }

    /**
     * The platform's BiometricManager, obtained the way the platform exposes it.
     *
     * `android.hardware.biometrics.BiometricManager` has no public constructor and no `from(...)`; that
     * factory belongs to androidx. On the platform the manager is a system service, so this is the only
     * way to ask the question without adding a dependency this module does not have.
     */
    private fun managerFor(activity: Activity): BiometricManager? =
        activity.getSystemService(Context.BIOMETRIC_SERVICE) as? BiometricManager

    /** What a `canAuthenticate` refusal means for the fill gate. */
    private fun fillCodeForStatus(status: Int): String = when (status) {
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> FillGate.CODE_NOT_ENROLLED
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> FillGate.CODE_NO_HARDWARE
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> FillGate.CODE_PROMPT_UNAVAILABLE
        else -> FillGate.CODE_PROMPT_UNAVAILABLE
    }

    /**
     * What the Keystore probe means for the fill gate, or null when the key is there and gated.
     *
     * A key that signed with no biometric session is the one outcome this gate must never let through,
     * in any build: the person would not have been asked, so the gate is decoration. A device that
     * refused to create such a key has no enrolled biometric, which is a device absence (a debug build
     * may fall back; a release build may not).
     */
    private fun fillCodeForKeystore(code: String): String? = when (code) {
        KeystoreHmac.CODE_UNEXPECTED_USE -> FillGate.CODE_DENIED
        KeystoreHmac.CODE_CREATE_REFUSED -> FillGate.CODE_NOT_ENROLLED
        KeystoreHmac.CODE_NO_KEYSTORE -> FillGate.CODE_PROMPT_UNAVAILABLE
        KeystoreHmac.CODE_ERROR -> FillGate.CODE_PROMPT_UNAVAILABLE
        else -> null
    }

    /**
     * A cancel is a refusal by the person; a named device absence is a device absence; anything else this
     * shell cannot read is treated as a closed attempt.
     *
     * The names are the platform's own: `BiometricPrompt.BIOMETRIC_ERROR_*`. There is no
     * `ERROR_NEGATIVE_BUTTON` on the platform (that one is androidx's), and run 19 removed the prompt's
     * Cancel button anyway - with DEVICE_CREDENTIAL allowed the platform puts its own credential option
     * there instead. A dismissal now arrives as `BIOMETRIC_ERROR_USER_CANCELED` - Back, or the wait
     * running out - and that is the refusal this mapping has always recorded.
     *
     * A missing device credential (`BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL`, 14, new with run 19) joins
     * the closing branch on purpose: it says nothing about the sensor, so it must not read as
     * `biometric_not_enrolled` - which a debug build is permitted to fall back over - and it is not a
     * person's refusal either.
     *
     * The `else` branch used to answer `biometric_prompt_unavailable`, which is the code `FillGate` reads
     * as "this device has no biometric" and a debug build is permitted to fall back over. That answer was
     * not supportable: the device question was already answered above, by `canAuthenticate`, and a prompt
     * had in fact been shown — so an error code this shell does not name is not evidence about the sensor.
     * It is an attempt that ended without an answer, which is refused on every build. The number the
     * platform actually sent is logged either way, so a real device problem is still findable in the log
     * even though it no longer buys a fallback.
     *
     * Internal rather than private so `BiometricGateTest` can pin the mapping on the JVM: the error
     * numbers are inlined constants, so the reading can be checked without a device.
     */
    internal fun fillCodeForPromptError(error: Int): String = when (error) {
        BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED,
        BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
        -> FillGate.CODE_DENIED
        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT,
        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
        -> FillGate.CODE_LOCKED_OUT
        BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS,
        BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
        -> FillGate.CODE_NOT_ENROLLED
        else -> FillGate.CODE_ATTEMPT_CLOSED
    }

    /** Names a `canAuthenticate` status instead of printing a bare int a reader has to look up. */
    private fun nameOfStatus(status: Int): String = when (status) {
        BiometricManager.BIOMETRIC_SUCCESS -> "success"
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "not_enrolled"
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "no_hardware"
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "hw_unavailable"
        else -> "status_$status"
    }
}
