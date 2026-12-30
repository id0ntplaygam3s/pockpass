// The order a pairing runs in, on the phone side.
//
// M2b-8. A pairing has two acts, and only the second one sends anything:
//
//   1. scanning a QR *opens* a pairing: the payload is parsed under §4.8 and held, and the person is
//      shown the two fields that have to be filled in;
//   2. tapping Send *completes* it: the typed values become the §7.1 plaintext, HPKE seals it, and the
//      relay gets one credential for the origin that was scanned.
//
// Before this split, the shell ran both acts inside the QR callback: a scan invented a credential the
// person had not chosen, sealed it, and sent it, and the fields appeared afterwards as an echo of
// something already gone. A pairing that the browser then refused to fill left the person staring at a
// credential with no way to send it.
//
// What this class owns is the sequence and its refusals. It holds no credential and no key material: the
// plaintext is still created by the caller, inside the block that zeroes it (§7.1), and the sealed frame
// is still one per pairing (§5.4.4) — `markSent` is what makes "exactly once" a fact instead of a habit.
// It changes no frame, no byte, and no deadline: the expiry it re-checks at send time is the expiry the
// QR itself carries (§4.8 step 8), which is what pays for the time the person spends typing.
package com.pockpass.android

import pockpass.crypto.Qr
import pockpass.crypto.QrException
import pockpass.crypto.QrPayload

/** The answer to "this scan opened a pairing" or "this scan opened nothing". */
data class PairingOpen(val allowed: Boolean, val code: String, val payload: QrPayload?, val userMessage: String)

/** The answer to "may this credential be sent now, and where did it come from". */
data class PairingSend(val allowed: Boolean, val code: String, val source: String, val userMessage: String)

class PairingSequence {
    companion object {
        const val CODE_OPEN: String = "pairing_open"
        const val CODE_PENDING: String = "pairing_pending"
        const val CODE_REUSED_QR: String = "pairing_qr_already_used"
        const val CODE_NO_PENDING: String = "no_pending_pairing"
        const val CODE_ALREADY_SENT: String = "pairing_already_sent"
        const val CODE_EXPIRED: String = "pairing_expired"
        // Run 16: the value lost its `_release` suffix with the debug fallback that made the suffix
        // meaningful. Both fields empty is refused in every build now, so the code says what happened.
        const val CODE_EMPTY_FIELDS: String = "empty_fields"
        const val CODE_READY: String = "ready"

        /** Where the credential that is about to be sealed came from, as the log names it. */
        const val SOURCE_TYPED: String = "typed"
        const val SOURCE_NONE: String = "none"
    }

    /** The pairing that is open and waiting, or null when there is none. */
    var pending: QrPayload? = null
        private set

    /** The text the open pairing came from, so a repeat scan of it is recognisable. */
    private var pendingText: String? = null

    /** The text of the pairing this sequence already sent. A stale QR on screen is refused against it. */
    private var consumedText: String? = null

    /** True once this pairing has been handed to the send path. Cleared with the pairing. */
    var hasSent: Boolean = false
        private set

    /**
     * Run 15: the pairing as [markSent] found it, so a refusal that transferred nothing can put it back.
     * Set by [markSent], cleared by [restoreUnsent], [clear], and the next [markSent].
     */
    private var unsent: Pair<QrPayload, String>? = null

    val isPending: Boolean
        get() = pending != null

    /**
     * §4.8 in full, at the moment the code is read. A payload that parses becomes the open pairing;
     * anything the parser refuses is reported with the parser's own code, and nothing is opened. A
     * pairing that is already open is not replaced by the next code that happens to be in front of the
     * camera: the person sends it or clears it first.
     */
    fun open(text: String, nowUnix: Long): PairingOpen {
        if (isPending) {
            return PairingOpen(
                false,
                CODE_PENDING,
                null,
                "a pairing is already open: send it, or tap Clear credential and scan a new QR",
            )
        }
        if (consumedText != null && text == consumedText) {
            return PairingOpen(
                false,
                CODE_REUSED_QR,
                null,
                "that QR already served this pairing: scan the new QR the extension is showing",
            )
        }
        val payload = try {
            // §7.4: the phone never opts in to an http origin. Frozen posture, unchanged by the split.
            Qr.parse(text, nowUnix, false)
        } catch (e: QrException) {
            return PairingOpen(false, e.code, null, "that QR was refused: ${e.code}")
        }
        pending = payload
        pendingText = text
        val seconds = secondsAt(payload, nowUnix)
        return PairingOpen(
            true,
            CODE_OPEN,
            payload,
            "pairing open for ${payload.origin}: enter the username and password, then tap Send " +
                "credential. This pairing expires in $seconds s.",
        )
    }

    /** How much of the QR's own lifetime is left, never negative: the number shown on screen. */
    fun secondsRemaining(nowUnix: Long): Long = pending?.let { secondsAt(it, nowUnix) } ?: 0L

    private fun secondsAt(payload: QrPayload, nowUnix: Long): Long = (payload.expiryUnix - nowUnix).coerceAtLeast(0L)

    /**
     * May the credential be sent now. The expiry is asked about again here, at the moment of use, rather
     * than trusted from the scan: the seconds the person spent typing came out of the same TTL (§4.8), and
     * a pairing that has run out is refused on the phone instead of dying anonymously at the relay.
     *
     * Run 16: every build sends what the person typed and nothing else. A half-typed credential is sent
     * as typed - the extension fills the half it is given and labels the write `partial_fill_username_only`
     * or `partial_fill_password_only` - and both fields empty is a refusal shown on screen. The debug
     * fallback that used to generate a credential when the fields were empty is gone: the harnesses that
     * drive the emulator type into the fields like everyone else.
     */
    fun sendDecision(typedUsername: String, typedPassword: String, nowUnix: Long): PairingSend {
        val payload = pending
        if (payload == null) {
            return if (hasSent) {
                PairingSend(
                    false,
                    CODE_ALREADY_SENT,
                    SOURCE_NONE,
                    "this pairing was already sent: scan a new QR to start another one",
                )
            } else {
                PairingSend(
                    false,
                    CODE_NO_PENDING,
                    SOURCE_NONE,
                    "there is no pairing open: scan the QR the extension is showing",
                )
            }
        }
        if (payload.expiryUnix < nowUnix) {
            return PairingSend(
                false,
                CODE_EXPIRED,
                SOURCE_NONE,
                "this pairing expired ${nowUnix - payload.expiryUnix} s ago: scan a new QR from the " +
                    "extension popup (its options let you raise the pairing time, up to 120 s)",
            )
        }
        val username = typedUsername.trim()
        val password = typedPassword.trim()
        if (username.isEmpty() && password.isEmpty()) {
            return PairingSend(
                false,
                CODE_EMPTY_FIELDS,
                SOURCE_NONE,
                "enter a username or a password, then tap Send credential",
            )
        }
        // Run 16: one field filled is a credential the person chose - the username half or the password
        // half - and it goes as typed. §7.1 carries each half separately, and the vectors already pin the
        // empty halves (`cred_empty_fields`), so a partial send is protocol, not a compromise.
        return PairingSend(
            true,
            CODE_READY,
            SOURCE_TYPED,
            "sending the credential you typed to ${payload.origin}",
        )
    }

    /** Hand the open pairing to the send path. After this, nothing else can be sent from it. */
    fun markSent() {
        // Run 15: keep what is being consumed. `markSent` runs before the approval prompt and the
        // biometric gate, because a double tap must not seal two credentials from one pairing - but that
        // ordering made every pre-relay refusal a dead end, because the pairing was consumed before
        // anything had been sent. The stash is what [restoreUnsent] puts back. Both halves are non-null
        // here in practice (`sendCredentialNow` refuses before calling this without an open pairing);
        // the stash is written from whatever is actually there, so a misuse consumes rather than corrupts.
        val openPayload = pending
        val openText = pendingText
        unsent = if (openPayload != null && openText != null) openPayload to openText else null
        consumedText = pendingText
        pending = null
        pendingText = null
        hasSent = true
    }

    /**
     * Run 15: put the pairing back after a refusal that transferred nothing.
     *
     * The rule this protects - exactly one credential per pairing - is untouched: a credential is still
     * sealed and sent at most once, and only from a pairing that reached the send path. A pairing that
     * was refused *before* the relay never had a credential to consume, so handing it back is not a
     * second chance at a sent credential; it is the undo of an act that had not happened yet. What comes
     * back is the same payload, the same QR text, and the same expiry: [sendDecision] still re-checks
     * the QR's own TTL at the moment of use, so a restored pairing that has run out stays a refusal, and
     * a restored pairing whose QR the extension has moved on from is refused by the same expiry.
     *
     * Callers must call this only on paths where nothing was handed to the relay: approval refusals,
     * fill-gate refusals, HPKE setup or seal failures. Never after the exchange - a frame that reached
     * the relay has spent the pairing whether or not an ack came back.
     *
     * @return true when a pairing was restored; false when there was nothing to put back, or something
     *   is already open (a restore never clobbers an open pairing).
     */
    fun restoreUnsent(): Boolean {
        val stash = unsent ?: return false
        if (pending != null) return false
        unsent = null
        pending = stash.first
        pendingText = stash.second
        consumedText = null
        hasSent = false
        return true
    }

    /** End the pairing, open or sent: the camera may accept the next QR, and a new pairing may start. */
    fun clear() {
        pending = null
        pendingText = null
        consumedText = null
        hasSent = false
        unsent = null
    }
}
