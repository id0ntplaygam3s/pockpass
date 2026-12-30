// Run 1.13: the credential screen's autofill contract.
//
// The two credential fields hold a real password a person typed, on a phone that has a password
// manager installed. Two demands meet on that screen:
//
//   1. Describe each field in the platform's own vocabulary: `username` and `password` hints, a
//      `textPassword` input type, `importantForAutofill = yes`. That is what makes the field a real
//      field to the OS — and it is also what lets a provider offer to SAVE what was typed there.
//   2. End the autofill context before the credential stops being needed. The save offer comes from
//      a *committed* context whose savable views changed (android.view.autofill.AutofillManager:
//      "after the autofill context is commited (i.e., not cancelled), the Android System shows an
//      autofill save UI if the value of savable views have changed"), so the lever the app owns is
//      `AutofillManager.cancel()` — the app saying "do not commit this one" — and it has to be
//      pulled while the activity is still resumed and the fields still hold the values. Cancel
//      first, clear second.
//
// Run 17 (owner field feedback: the autofill bug) amended one word of that contract: *when*. The
// cancel used to fire on every `onPause`, but the autofill picker is an activity of its own -
// picking a saved login pauses the shell before the fill is delivered - so a cancel on pause killed
// the fill in flight and cleared the credential out from under it. The pause is now held
// ([CredentialHold], scheduled in `MainActivity`): the session stays committed across the picker's
// pause, and the cancel runs with the deferred clear only when the pause outlives the grace - a real
// backgrounding - or at any of the other ends below. The save-offer side effect (the framework
// commits the context at `super.onPause()`) is the accepted price of the fill surviving the pick;
// the credential itself is still cleared at the grace, on send, on failure and on expiry.
//
// The screen therefore has two modes, and [fields] is what MainActivity builds its views from.
// ENTRY is where a person types. READ_ONLY is what the same two views become once the pairing is
// over: the credential may stay on screen for a human to read and retype — that is what the
// manual-entry panel exists for after a refused fill — but the views are out of the autofill
// context, so there is nothing a provider could save.
//
// [cancelEvents] names the four ends the owner listed (a successful send, a failure, an expiry,
// onPause). The shell cancels on every other end of a credential too: a credential that is gone has
// no reason to keep a context open. [row] reports mode, counts and the enabled service; never a
// value.
package com.pockpass.android

object CredentialScreen {
    // The two halves are named by the fill plan (`ManualEntry`), so the screen and the plan cannot end up
    // calling the same field by different names.
    const val HINT_USERNAME: String = ManualEntry.HINT_USERNAME
    const val HINT_PASSWORD: String = ManualEntry.HINT_PASSWORD

    /** The two `android:inputType` values the screen uses, named without importing the framework. */
    const val INPUT_TYPE_TEXT: String = "text"
    const val INPUT_TYPE_TEXT_PASSWORD: String = "textPassword"

    const val AUTOFILL_YES: String = "yes"
    const val AUTOFILL_NO: String = "no"

    /** The four ends of a credential the owner named. */
    const val EVENT_FILL_CONFIRMED: String = "fill_confirmed"
    const val EVENT_FILL_REFUSED: String = "fill_refused"
    const val EVENT_SEND_FAILED: String = "send_failed"
    const val EVENT_PAIRING_EXPIRED: String = "pairing_expired"
    const val EVENT_ON_PAUSE: String = "on_pause"

    const val CODE_CANCELLED: String = "autofill_cancelled"
    const val CODE_MANAGER_ABSENT: String = "autofill_manager_absent"
    const val CODE_CANCEL_THREW: String = "autofill_cancel_threw"

    enum class Mode { ENTRY, READ_ONLY }

    /**
     * One credential field as the shell wants it. `readable` is the M2b-6 decision that survives the
     * password input type: the value is something the person has to read in order to type it
     * somewhere else. Run 16 (owner field feedback) refined how the shell delivers that: the
     * username field shows it in the clear because nothing obscures it; the password field starts
     * masked and the person reveals it with the eye beside the field for a bounded window
     * (`PasswordReveal`), then it hides again on its own. The flag stays true for both because the
     * contract is about the value - it is readable - not about which pixels are lit at launch.
     */
    data class FieldSpec(
        val autofillHint: String,
        val inputType: String,
        val autofill: String,
        val readable: Boolean,
    )

    /** Every end of a credential cancels the autofill session; these are the four that were asked for. */
    val cancelEvents: List<String> =
        listOf(EVENT_FILL_CONFIRMED, EVENT_FILL_REFUSED, EVENT_SEND_FAILED, EVENT_PAIRING_EXPIRED, EVENT_ON_PAUSE)

    fun username(mode: Mode): FieldSpec = FieldSpec(
        autofillHint = HINT_USERNAME,
        inputType = INPUT_TYPE_TEXT,
        autofill = if (mode == Mode.ENTRY) AUTOFILL_YES else AUTOFILL_NO,
        readable = true,
    )

    fun password(mode: Mode): FieldSpec = FieldSpec(
        autofillHint = HINT_PASSWORD,
        inputType = INPUT_TYPE_TEXT_PASSWORD,
        autofill = if (mode == Mode.ENTRY) AUTOFILL_YES else AUTOFILL_NO,
        readable = true,
    )

    /** The two fields, in the order the screen shows them. */
    fun fields(mode: Mode): List<FieldSpec> = listOf(username(mode), password(mode))

    /** What one log row may say about ending an autofill session: mode, counts, service. No values. */
    fun row(mode: Mode, reason: String, managerPresent: Boolean, fieldsCleared: Int, service: String): String =
        "code=" + (if (managerPresent) CODE_CANCELLED else CODE_MANAGER_ABSENT) +
            " reason=" + reason +
            " mode=" + modeName(mode) +
            " manager=" + (if (managerPresent) "present" else "absent") +
            " fields_cleared=" + fieldsCleared +
            " autofill=" + fields(mode).first().autofill +
            " service=" + service

    fun modeName(mode: Mode): String = when (mode) {
        Mode.ENTRY -> "entry"
        Mode.READ_ONLY -> "read_only"
    }
}
