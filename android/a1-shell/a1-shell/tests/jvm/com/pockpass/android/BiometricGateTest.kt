// Unit tests for the pure half of the fill gate's prompt reading (M2b-5, run 19).
//
// `BiometricGate.evaluate` needs a device - a prompt, a sensor, a Keystore - so it is measured on the
// phone, not here. What this file pins is the one reading the gate makes that has to be right on every
// build: how the platform's prompt error numbers become FillGate codes. The numbers are BiometricPrompt's
// own constants, inlined at compile time, so the JVM can check the mapping without a device. A test that
// showed a prompt here would only prove that the stubbed android.jar is stubbed.
package com.pockpass.android

import android.hardware.biometrics.BiometricPrompt
import org.junit.Assert.assertEquals
import org.junit.Test

class BiometricGateTest {
    @Test
    fun aRefusalInThePromptIsARefusalByThePerson() {
        // Back at the prompt, or the wait running out and cancelling it: the person ended the attempt.
        // Both platform numbers for it read as the gate's denial, which is a permitted outcome on every
        // build. Run 19 removed the prompt's Cancel button - with DEVICE_CREDENTIAL allowed the platform
        // puts its own credential option there instead - but a dismissal still arrives as one of these
        // two numbers, so the refusal path did not move.
        assertEquals(10, BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED)
        assertEquals(FillGate.CODE_DENIED, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED))
        assertEquals(FillGate.CODE_DENIED, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_CANCELED))
    }

    @Test
    fun aLockedOutSensorIsLockedOutNotMerelyDenied() {
        // Repeated wrong tries lock the biometric subsystem. The code is in FillGate's UNAVAILABLE set:
        // a release build refuses and the log says why. It must not collapse into DENIED, which would
        // read as a person's choice rather than a device state.
        assertEquals(FillGate.CODE_LOCKED_OUT, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT))
        assertEquals(FillGate.CODE_LOCKED_OUT, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT))
    }

    @Test
    fun aMissingSensorIsAnAbsenceNotARetal() {
        // The prompt reporting the sensor absent is a device absence, not a person's refusal: a debug
        // build may fall back over it, a release build may not.
        assertEquals(FillGate.CODE_NOT_ENROLLED, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS))
        assertEquals(FillGate.CODE_NOT_ENROLLED, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT))
    }

    @Test
    fun aMissingDeviceCredentialSaysNothingAboutTheSensor() {
        // Run 19: with DEVICE_CREDENTIAL allowed, the platform can report 14 - there was no
        // lock-screen credential to offer. That is an attempt that ended without an answer, and it must
        // stay on the refused-everywhere branch: reading it as NOT_ENROLLED would tell a debug build it
        // may fall back over, and reading it as DENIED would put a device absence in a person's column.
        // The number is logged either way, so a real device problem is still findable.
        assertEquals(14, BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL)
        assertEquals(FillGate.CODE_ATTEMPT_CLOSED, BiometricGate.fillCodeForPromptError(BiometricPrompt.BIOMETRIC_ERROR_NO_DEVICE_CREDENTIAL))
    }
}