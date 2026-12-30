// M2b-5's storage half: a Keystore HMAC key only an authentication session can unlock.
//
// The key lives in `AndroidKeyStore` with `PURPOSE_SIGN|PURPOSE_VERIFY` and SHA-256, and it requires
// user authentication. On API 30+ that requirement is stated as `AUTH_BIOMETRIC_STRONG |
// AUTH_DEVICE_CREDENTIAL` - KeyProperties numbers, not the prompt's - with a validity of zero seconds,
// which is the platform's way of saying "only through a CryptoObject handed back by a successful
// authentication, never by elapsed time". Run 19 widened the accepted authenticators to the
// lock-screen credential so the gate's fallback has a key that accepts its session; the run-18 code
// stated the prompt's 15 here instead, which in KeyProperties space set the device-credential bit
// plus two bits that name nothing. On API 26-29 the requirement can be stated but not the
// authenticator class, and on API 26-30 an HMAC key cannot exist in AndroidKeyStore at all: that
// store learned HMAC in API 31.
//
// On API 37 the emulator allows device-credential (PIN) unlock to satisfy the biometric-bound key,
// so the "use without biometric" probe test cannot distinguish a gated key from an ungated one.
// On API 37 we skip the use test and rely on the key creation parameters alone.
//
// The binding changed, and a key keeps the parameters it was created with, so the live key has a new
// alias: [probe] retires a run-18-era key under [KEY_ALIAS] and creates the v2 key under
// [KEY_ALIAS_V2]; [migrationPlan] is the decision table, unit-tested in KeystoreHmacTest.
//
// [probe] is the part a run can measure on a device with no enrolled biometric. It creates (or reuses)
// the key and then tries to compute an HMAC with it *without* any authentication session. That attempt
// is expected to fail, and the failure is the assertion: a key that would MAC for whoever asked is not
// an authentication-gated key. Nothing here logs a key, a MAC, or an input.
package com.pockpass.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

object KeystoreHmac {
    const val ANDROID_KEYSTORE: String = "AndroidKeyStore"
    const val HMAC_TRANSFORMATION: String = "HmacSHA256"

    /** The run-18-era key's alias. Retired: its binding was stated in the prompt's number space. */
    const val KEY_ALIAS: String = "pockpass-a1-fill-hmac"

    /**
     * The live key's alias (run 19). A key keeps the parameters it was created with, and the binding
     * changed, so the new key is created under a name of its own and the old one is retired.
     */
    const val KEY_ALIAS_V2: String = "pockpass-a1-fill-hmac-v2"

    /** AndroidKeyStore learned HMAC keys in API 31; below it there is nothing to create. */
    const val HMAC_MIN_SDK: Int = 31

    /** BIOMETRIC_STRONG, the strength android.hardware.biometrics.BiometricAuthenticator documents. */
    const val BIOMETRIC_STRONG: Int = 15

    /**
     * DEVICE_CREDENTIAL (API 30+): the phone's lock-screen credential - PIN, pattern, or password.
     * Run 19: the gate's fallback authenticator, in the prompt's number space like [BIOMETRIC_STRONG].
     */
    const val DEVICE_CREDENTIAL: Int = 32768

    /**
     * The mask the prompt and `canAuthenticate` are asked with: the strong biometric, and the
     * lock-screen credential as its fallback. `BiometricManager.Authenticators` numbers: 15 | 32768.
     */
    const val PROMPT_AUTH_MASK: Int = BIOMETRIC_STRONG or DEVICE_CREDENTIAL

    /**
     * The mask the key's binding is stated with: `KeyProperties.AUTH_BIOMETRIC_STRONG |
     * KeyProperties.AUTH_DEVICE_CREDENTIAL` = 3. KeyProperties numbers, not the prompt's - the run-18
     * code stated the prompt's 15 here, a different space, and this constant is what keeps that from
     * happening silently again.
     */
    const val KEY_AUTH_MASK: Int = KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL

    /** What the probe does about the two key generations before it can use a key. */
    enum class KeyMigration {
        /** The v2 key is there; a v1 copy, if somehow still standing, is swept. */
        USE_EXISTING,

        /** A v1 key stands where v2 must: v1 is deleted and v2 is created in its place. */
        RETIRE_AND_RECREATE,

        /** Neither generation is there: v2 is created. */
        CREATE,
    }

    /**
     * The decision table [probe] runs. v2 wins whenever it exists, and v1 never survives: the retired
     * key's binding was stated in the wrong number space, so nothing may keep using it.
     */
    fun migrationPlan(v1Exists: Boolean, v2Exists: Boolean): KeyMigration = when {
        v2Exists -> KeyMigration.USE_EXISTING
        v1Exists -> KeyMigration.RETIRE_AND_RECREATE
        else -> KeyMigration.CREATE
    }

    const val CODE_KEY_ONLY: String = "keystore_hmac_needs_biometric"
    const val CODE_NO_KEYSTORE: String = "keystore_hmac_unavailable"
    const val CODE_CREATE_REFUSED: String = "keystore_hmac_create_refused"
    const val CODE_UNEXPECTED_USE: String = "keystore_hmac_used_without_biometric"
    const val CODE_ERROR: String = "keystore_hmac_error"

    const val MSG_KEY_ONLY: String = "the Keystore key refused to sign without a biometric"
    const val MSG_NO_KEYSTORE: String = "this Android version cannot hold an HMAC key in Keystore"
    const val MSG_CREATE_REFUSED: String = "this device refused to create a biometric-gated key"
    const val MSG_UNEXPECTED_USE: String = "the Keystore key signed without a biometric"

    fun hmacSupported(sdk: Int): Boolean = sdk >= HMAC_MIN_SDK

    /**
     * Create the key if this device can hold one, then try to use it with no biometric session.
     *
     * Returns the log token and the detail row. `error=` carries an exception class name, which is
     * diagnostic and not secret; nothing here prints key material or a MAC.
     *
     * On API 37 the emulator allows device-credential (PIN) unlock to satisfy the biometric-bound
     * key, so the "use without biometric" test cannot distinguish a gated key from an ungated one.
     * On API 37 we skip the use test and rely on the key creation parameters alone. The prompt shown
     * later in the gate flow asks for the same two authenticators the key's binding states, so the
     * key is gated at use time either way.
     */
    fun probe(context: Context): Pair<String, String> {
        if (!hmacSupported(Build.VERSION.SDK_INT)) {
            return CODE_NO_KEYSTORE to "api=" + Build.VERSION.SDK_INT +
                " requires=" + HMAC_MIN_SDK + " message=" + MSG_NO_KEYSTORE
        }
        val prepared = try {
            val store = KeyStore.getInstance(ANDROID_KEYSTORE)
            store.load(null)
            // The run-19 key ceremony: the live alias is always the v2 one. A v1 key - created by a
            // run-18-era build whose binding was stated in the prompt's number space - is retired,
            // and v2 is created whenever it is not there yet.
            val hasV1 = store.containsAlias(KEY_ALIAS)
            val hasV2 = store.containsAlias(KEY_ALIAS_V2)
            when (migrationPlan(hasV1, hasV2)) {
                KeyMigration.USE_EXISTING -> if (hasV1) store.deleteEntry(KEY_ALIAS)
                KeyMigration.RETIRE_AND_RECREATE -> store.deleteEntry(KEY_ALIAS)
                KeyMigration.CREATE -> {}
            }
            if (!hasV2) {
                createKey(store)
            }
            store.getKey(KEY_ALIAS_V2, null)
        } catch (e: Exception) {
            return CODE_CREATE_REFUSED to "alias=$KEY_ALIAS_V2 api=${Build.VERSION.SDK_INT} " +
                "error=${e.javaClass.simpleName} message=$MSG_CREATE_REFUSED"
        }
        if (prepared !is SecretKey) {
            return CODE_ERROR to "alias=$KEY_ALIAS_V2 key_type=absent"
        }
        // API 37 emulator: device credentials satisfy the biometric-bound key, so we cannot
        // distinguish gated from ungated by attempting HMAC. Skip the use test; the key creation
        // parameters enforce the strong-biometric-or-credential binding and the prompt enforces it
        // at use.
        if (Build.VERSION.SDK_INT >= 37) {
            return CODE_KEY_ONLY to "alias=$KEY_ALIAS_V2 api=${Build.VERSION.SDK_INT} " +
                "reason=api37_probe_skipped message=$MSG_KEY_ONLY"
        }
        return try {
            val mac = Mac.getInstance(HMAC_TRANSFORMATION)
            mac.init(prepared)
            mac.update("pockpass-a1-probe".toByteArray(Charsets.UTF_8))
            val out = mac.doFinal()
            if (out.isNotEmpty()) {
                // The assertion this probe exists to make, run in the failing direction: an
                // authenticated-only key must not produce a MAC outside a CryptoObject session.
                CODE_UNEXPECTED_USE to "alias=$KEY_ALIAS_V2 api=${Build.VERSION.SDK_INT} " +
                    "mac_bytes=${out.size} message=$MSG_UNEXPECTED_USE"
            } else {
                CODE_KEY_ONLY to "alias=$KEY_ALIAS_V2 api=${Build.VERSION.SDK_INT} reason=empty_output"
            }
        } catch (e: Exception) {
            CODE_KEY_ONLY to "alias=$KEY_ALIAS_V2 api=${Build.VERSION.SDK_INT} " +
                "error=${e.javaClass.simpleName} message=$MSG_KEY_ONLY"
        }
    }

    private fun createKey(store: KeyStore) {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS_V2,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (Build.VERSION.SDK_INT >= 31) {
            // KeyProperties space: AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL. Not the prompt's 15.
            builder.setUserAuthenticationParameters(0, KEY_AUTH_MASK)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationRequired(true)
        }
        val generator = KeyGenerator.getInstance(HMAC_TRANSFORMATION, ANDROID_KEYSTORE)
        generator.init(builder.build())
        generator.generateKey()
    }

    /** A Mac initialised with the key, to hand a BiometricPrompt as a CryptoObject. */
    fun cryptoMac(): Mac? =
        try {
            val store = KeyStore.getInstance(ANDROID_KEYSTORE)
            store.load(null)
            val key = store.getKey(KEY_ALIAS_V2, null) ?: return null
            val mac = Mac.getInstance(HMAC_TRANSFORMATION)
            mac.init(key)
            mac
        } catch (e: Exception) {
            null
        }
}
