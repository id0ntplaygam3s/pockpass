// M2b-6: the manual-entry fill, and the autofill hints the fields carry.
//
// This shell provides no autofill *service* (D-AUTOFILL in docs/OWNER_DECISIONS.md). Since run 1.13 its
// credential fields are nevertheless autofillable *views*: a provider the person has installed may offer
// a saved value into them, and may offer to save what they typed. What bounds that is CredentialScreen —
// the description MainActivity builds the two fields from, and the reason every end of a credential
// cancels the autofill session — so read this file for the fill plan and CredentialScreen.kt for what
// the fields are on the device. [plan] still names each half with the platform's own hint, because
// `username` and `password` are the values android.view.View.setAutofillHints documents, and a real
// autofill service reading this shell would put the right half in the right field.
//
// [plan] is pure: a decoded credential in, an ordered list out. It refuses an empty half, because an
// empty username in a login form looks like a successful fill and is not one. And a [FillField]
// cannot print its own value, so a plan can be logged and asserted on without putting a credential
// in logcat.
package com.pockpass.android

import pockpass.crypto.Credential

/** A credential that is not a well-formed thing to fill. [code] names the rule that fired. */
class ManualEntryException(val code: String, val userMessage: String) : Exception(userMessage)

data class FillField(val autofillHint: String, val value: String) {
    override fun toString(): String = "FillField[hint=$autofillHint value_chars=${value.length}]"
}

object ManualEntry {
    const val HINT_USERNAME: String = "username"
    const val HINT_PASSWORD: String = "password"

    const val CODE_OK: String = "fill_plan_ok"
    const val CODE_EMPTY_USERNAME: String = "fill_username_empty"
    const val CODE_EMPTY_PASSWORD: String = "fill_password_empty"
    const val CODE_BOTH_EMPTY: String = "fill_fields_empty"

    const val MSG_EMPTY_USERNAME: String = "the credential has no username to fill"
    const val MSG_EMPTY_PASSWORD: String = "the credential has no password to fill"
    const val MSG_BOTH_EMPTY: String = "the credential has nothing to fill"

    /** The decoded §7.1 plaintext in, the two fields out, in the order the form shows them. */
    fun plan(credential: Credential): List<FillField> {
        val userEmpty = credential.username.isEmpty()
        val passEmpty = credential.password.isEmpty()
        if (userEmpty && passEmpty) {
            throw ManualEntryException(CODE_BOTH_EMPTY, MSG_BOTH_EMPTY)
        }
        if (userEmpty) {
            throw ManualEntryException(CODE_EMPTY_USERNAME, MSG_EMPTY_USERNAME)
        }
        if (passEmpty) {
            throw ManualEntryException(CODE_EMPTY_PASSWORD, MSG_EMPTY_PASSWORD)
        }
        return listOf(
            FillField(HINT_USERNAME, credential.username),
            FillField(HINT_PASSWORD, credential.password),
        )
    }

    /** What a log row is allowed to say about a plan: hints and character counts, never values. */
    fun row(fields: List<FillField>): String =
        "code=" + CODE_OK + " fields=" + fields.size + " hints=" +
            fields.joinToString(separator = ",") { it.autofillHint } + " chars=" +
            fields.joinToString(separator = ",") { it.value.length.toString() }
}
