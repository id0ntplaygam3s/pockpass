// PROTOCOL.md §7.2 ack outcome, as the shell reports it.
//
// The ack carries one status byte and one error-code byte, and nothing else: no text, no reason. So the
// most this app can ever know about a fill is `0x00` (the browser filled the form) or `0x01` (the browser
// refused). Deciding what a *verified* ack meant used to be inlined in the exchange, and the inline
// version printed `result=success` for both values, which is how the phone read a delivered credential as
// a completed login while the extension popup on the same session read `fill_failed`.
//
// This class is the part of that decision that can be tested without a device, a relay or a browser. It
// changes no frame and no byte: it reads a byte the phone was already holding.
package com.pockpass.android

import pockpass.crypto.AckFormat

object AckOutcome {
    const val CODE_FILLED: String = "fill_confirmed"
    const val CODE_REFUSED: String = "fill_refused"
    const val CODE_UNKNOWN: String = "ack_status_unknown"

    /** §7.2 defines 0x00 and 0x01 only. Anything else is not an outcome the protocol allows. */
    fun filled(status: Int): Boolean = status == AckFormat.STATUS_SUCCESS

    fun code(status: Int): String =
        when (status) {
            AckFormat.STATUS_SUCCESS -> CODE_FILLED
            AckFormat.STATUS_ERROR -> CODE_REFUSED
            else -> CODE_UNKNOWN
        }

    /** The sentence a person sees. It names who refused, and where the reason lives, and never claims a
     *  login happened. */
    fun userMessage(status: Int): String =
        when (status) {
            AckFormat.STATUS_SUCCESS -> "pairing succeeded, fill confirmed by the browser"
            AckFormat.STATUS_ERROR ->
                "the credential was delivered, but the browser refused to fill the form " +
                    "(ack status 0x01). Open the extension popup: it names the reason."
            else -> "the ack carried a status §7.2 does not define (0x${status.toString(16)}). Treating it as a failure."
        }
}
