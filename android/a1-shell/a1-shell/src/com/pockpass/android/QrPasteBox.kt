// The debug QR paste box's view class (run 18, owner field feedback: the picker's username landed
// in this box).
//
// Why a subclass and not an attribute: the box is an editable single-line EditText, and the
// platform derives an autofill type for editable text views on its own - `TextView.getAutofillType()`
// answers AUTOFILL_TYPE_TEXT for anything editable (measured in the android-37.0 sources). From
// there `AutofillManager.isAutofillable()` says yes (type not NONE, activity allowed, single line,
// IME action not denylisted), and the AFAA heuristic inclusion path - default ON on the device -
// admits the box into the assist structure as a genuine autofill candidate, not-important or not.
// A hint-less single-line text field directly above the username field is exactly what a provider
// classifies as a username; that is the owner's round-3 report.
//
// `importantForAutofill = IMPORTANT_FOR_AUTOFILL_NO` (run 1.13) keeps the box out of the
// *important* views, which is not the path that admitted it: AFAA is precisely the path that adds
// not-important candidates. The forced-inclusion paths are dead for this shell (no requestAutofill
// call ever, autofill compat off, PCC classification default false), so the one kill switch that
// closes the live path is the type itself: `isAutofillable()` early-returns false on
// AUTOFILL_TYPE_NONE before any importance or heuristic check runs, which leaves the box out of
// the structure under every inclusion path.
package com.pockpass.android

import android.content.Context
import android.view.View
import android.widget.EditText

/** The paste box: an EditText that declares it is not an autofill candidate, full stop. */
class QrPasteBox(context: Context) : EditText(context) {
    override fun getAutofillType(): Int = View.AUTOFILL_TYPE_NONE
}