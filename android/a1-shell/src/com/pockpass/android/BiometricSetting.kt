// Run 19: the owner's choice about the second gate, stored as a setting of this app.
//
// M2b-5 made the biometric gate a property of the build: a release build refuses a credential
// without it, a debug build may fall back over a device that cannot ask. Run 19 adds the one way
// that rule changes - the person holding the phone turns the gate off in settings, and the fill
// then answers `biometric_setting_off` (Approval.kt). The on-screen approval (M2b-4) is never
// touched by this file: what the setting removes is the biometric proof, not the pairing's human
// confirmation.
//
// The stored value is a choice, not a secret: it says whether the phone asks, never what was asked
// or what came back. It lives in its own prefs file so the relay file (RelaySettings.kt) stays what
// its header says it is - an address book - and a future security setting has somewhere to go.
//
// The decode rule is the one a security setting must have: only an explicit "false" turns the gate
// off. Nothing stored, an empty value, a value this version cannot read - all of those are the gate
// on. A setting that cannot be read is not a permission.
package com.pockpass.android

import android.content.Context

object BiometricSetting {
    const val PREFS_NAME = "pockpass_security"
    const val KEY_BIOMETRIC_REQUIRED = "biometric_required"

    /** The value stored when the person has never been asked: the gate is on. */
    const val DEFAULT_REQUIRED: Boolean = true

    /**
     * The pure half: what a stored string means. Kept free of Android types so the default rule is
     * testable on a plain JVM, the way `RelaySettings.parse` and `FillGate.decide` are.
     */
    fun decode(stored: String?): Boolean = stored != "false"

    /** The spelling `store` writes; `decode` accepts nothing else as an "off". */
    fun encode(required: Boolean): String = if (required) "true" else "false"

    /** Whether this phone asks for a biometric before a credential is sent. Defaults to on. */
    fun required(context: Context): Boolean =
        decode(prefs(context).getString(KEY_BIOMETRIC_REQUIRED, null))

    /** Save the person's choice. */
    fun store(context: Context, required: Boolean) {
        // commit(), not apply(): this value decides whether the next pairing asks for a biometric,
        // and apply() writes on a background thread. Same reasoning as RelaySettings.store.
        prefs(context).edit().putString(KEY_BIOMETRIC_REQUIRED, encode(required)).commit()
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}