// Unit tests for the pure half of the Keystore HMAC gate (M2b-5).
//
// `KeystoreHmac.probe` needs a device, so it is measured on the emulator, not here. What this file pins is
// the facts the probe and `BiometricGate` both reason from: which Android versions can hold an HMAC key in
// AndroidKeyStore at all, which authentication strength the key demands, and the codes the probe reports.
// A test that called `probe` on the JVM would only prove that the stubbed android.jar is stubbed.
package com.pockpass.android

import android.hardware.biometrics.BiometricManager
import android.security.keystore.KeyProperties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreHmacTest {
    @Test
    fun hmacKeysBeginAtApi31BecauseThatIsWhenTheStoreLearnedThem() {
        assertEquals(31, KeystoreHmac.HMAC_MIN_SDK)
        assertFalse(KeystoreHmac.hmacSupported(26))
        assertFalse(KeystoreHmac.hmacSupported(30))
        assertTrue(KeystoreHmac.hmacSupported(31))
        assertTrue(KeystoreHmac.hmacSupported(37))
    }

    @Test
    fun theShellDemandsClassThreeStrengthNotClassOne() {
        // BIOMETRIC_STRONG from android.hardware.biometrics.BiometricAuthenticator: 0x0000000F. A Class 1
        // authenticator (BIOMETRIC_WEAK, 0x00000008) is not what gates a credential.
        assertEquals(15, KeystoreHmac.BIOMETRIC_STRONG)
        assertFalse(KeystoreHmac.BIOMETRIC_STRONG == 8)
    }

    @Test
    fun theKeyIsNamedSoOneDeviceHoldsOneFillKey() {
        assertEquals("pockpass-a1-fill-hmac", KeystoreHmac.KEY_ALIAS)
        assertEquals("AndroidKeyStore", KeystoreHmac.ANDROID_KEYSTORE)
        assertEquals("HmacSHA256", KeystoreHmac.HMAC_TRANSFORMATION)
    }

    @Test
    fun theFourProbeCodesAreDistinctBecauseTheyAreFourDifferentFacts() {
        val codes = setOf(
            KeystoreHmac.CODE_KEY_ONLY,
            KeystoreHmac.CODE_NO_KEYSTORE,
            KeystoreHmac.CODE_CREATE_REFUSED,
            KeystoreHmac.CODE_UNEXPECTED_USE,
        )
        assertEquals(4, codes.size)
        // A key that exists and refuses to sign is the good outcome; a key that signs anyway is the one
        // this probe exists to catch, and the two must never collapse into the same string.
        assertTrue(KeystoreHmac.CODE_KEY_ONLY.contains("biometric"))
        assertEquals("keystore_hmac_used_without_biometric", KeystoreHmac.CODE_UNEXPECTED_USE)
        assertFalse(KeystoreHmac.CODE_KEY_ONLY == KeystoreHmac.CODE_UNEXPECTED_USE)
    }

    @Test
    fun aRefusedKeyCreationIsNotReportedAsAGatedKey() {
        // The distinction the emulator run depends on: "this device would not create the key" is not
        // evidence that an existing key refused to sign without a biometric.
        assertEquals("keystore_hmac_create_refused", KeystoreHmac.CODE_CREATE_REFUSED)
        assertEquals("this device refused to create a biometric-gated key", KeystoreHmac.MSG_CREATE_REFUSED)
        assertEquals("the Keystore key refused to sign without a biometric", KeystoreHmac.MSG_KEY_ONLY)
    }

    @Test
    fun thePromptMaskIsTheStrongBiometricPlusTheLockScreenCredential() {
        // Run 19: the gate may fall back to the phone's lock-screen credential, so the mask the prompt
        // and `canAuthenticate` are asked with carries both authenticator numbers. The numbers are
        // BiometricManager.Authenticators' (15 | 32768 = 32783), not anything from KeyProperties.
        assertEquals(32768, BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        assertEquals(32783, KeystoreHmac.PROMPT_AUTH_MASK)
        // The fallback must be visible in the mask: a mask equal to BIOMETRIC_STRONG alone would be
        // the run-18 shape, which never offers the credential.
        assertFalse(KeystoreHmac.PROMPT_AUTH_MASK == KeystoreHmac.BIOMETRIC_STRONG)
    }

    @Test
    fun theKeyMaskIsStatedInKeyPropertiesSpaceNotThePromptSpace() {
        // The run-18 mistake this replaces: `createKey` stated `setUserAuthenticationParameters(0, 15)`,
        // where 15 is the prompt's BIOMETRIC_STRONG. In KeyProperties space the numbers are
        // AUTH_DEVICE_CREDENTIAL=1 and AUTH_BIOMETRIC_STRONG=2, so 15 set bit 0 - the device credential -
        // plus two bits that name nothing. The key's binding is now stated in its own space, and the two
        // spaces must never be confused again.
        assertEquals(1, KeyProperties.AUTH_DEVICE_CREDENTIAL)
        assertEquals(2, KeyProperties.AUTH_BIOMETRIC_STRONG)
        assertEquals(3, KeystoreHmac.KEY_AUTH_MASK)
        assertFalse(KeystoreHmac.KEY_AUTH_MASK == KeystoreHmac.BIOMETRIC_STRONG)
        assertFalse(KeystoreHmac.KEY_AUTH_MASK == 15)
    }

    @Test
    fun theLiveKeyIsNamedApartFromTheRetiredOne() {
        // A key keeps the parameters it was created with, and the binding changed, so the v2 key gets
        // its own alias and the v1 key is retired rather than reused.
        assertEquals("pockpass-a1-fill-hmac", KeystoreHmac.KEY_ALIAS)
        assertEquals("pockpass-a1-fill-hmac-v2", KeystoreHmac.KEY_ALIAS_V2)
        assertFalse(KeystoreHmac.KEY_ALIAS == KeystoreHmac.KEY_ALIAS_V2)
    }

    @Test
    fun theMigrationPlanNeverLeavesTheRetiredKeyStanding() {
        // The decision table the probe runs: neither key present -> create v2; only v1 -> retire it and
        // create v2; v2 present -> use it. Both present (a downgrade re-created v1 after v2 existed) ->
        // v2 wins and v1 is swept, so the retired generation never survives the gate.
        assertEquals(KeystoreHmac.KeyMigration.CREATE, KeystoreHmac.migrationPlan(false, false))
        assertEquals(KeystoreHmac.KeyMigration.RETIRE_AND_RECREATE, KeystoreHmac.migrationPlan(true, false))
        assertEquals(KeystoreHmac.KeyMigration.USE_EXISTING, KeystoreHmac.migrationPlan(false, true))
        assertEquals(KeystoreHmac.KeyMigration.USE_EXISTING, KeystoreHmac.migrationPlan(true, true))
    }
}
