package com.pockpass.android

/**
 * Run 14 §12p: whether the person asked for the camera, and which act ended that asking.
 *
 * The permission and the request are deliberately separate. `checkSelfPermission(CAMERA)` answers what the OS
 * permits; this answers what the person asked for, and `MainActivity.maybeOpenCamera` refuses on the second
 * before it looks at the first. That is why a launch with CAMERA already granted still reads *Scan*, and why
 * granting the permission opens a device only because the tap that asked for it is still standing.
 *
 * The reasons matter as much as the flag. §12p.5 is the claim that a camera which paused itself shut stays
 * shut: press Home while the feed is live, come back, and the panel must read *Scan* rather than show a feed
 * that returned on its own. A request that outlived the foreground is exactly what made a camera come back by
 * itself, so the closes this shell causes on the person's behalf - a pause, a destruction, a cleared relay, a
 * code that already decoded - end it, and the closes the camera caused while the person was still aiming
 * leave it standing for `MainActivity.scheduleReopen` to spend its budget on.
 *
 * It is an object rather than a `@Volatile Boolean` because the reason a request ended is part of the record a
 * log line has to carry, and because the lifecycle callbacks and the camera callbacks that reach it are
 * different acts with different answers. `MainActivity` reaches it from the main looper and from the scan
 * worker thread, so its methods are synchronised rather than relying on a field a caller must remember to
 * annotate.
 */
class ScanRequest {
    private var requested = false
    private var releasedBy: String? = null

    /** True only between a tap on *Scan* and whatever ended that request. */
    @Synchronized
    fun isActive(): Boolean = requested

    /** The reason this request last ended, or null when it never began. */
    @Synchronized
    fun releasedBy(): String? = releasedBy

    /**
     * The tap on *Scan*. Nothing else in this shell raises a request: not a launch, not a resume, not a
     * granted permission, not a QR that has already been read.
     */
    @Synchronized
    fun ask(): Boolean {
        requested = true
        releasedBy = null
        return true
    }

    /**
     * Ends the request, remembering which act ended it. Returns false when nothing was standing, so a caller
     * can log one honest row per release rather than one row per call.
     */
    @Synchronized
    fun release(reason: String): Boolean {
        if (!requested) return false
        requested = false
        releasedBy = reason
        return true
    }

    /**
     * Whether closing the camera for `reason` also ends the request.
     *
     * The four reasons that keep it are the ones where the phone is still in the person's hand aimed at the
     * same code and the camera, not the person, stopped. Every other reason ends it, and the set is kept small
     * on purpose: a close that is not listed here is a decision this shell made, and a decision does not get
     * to keep asking on someone's behalf.
     *
     * A reason is compared on its name. `MainActivity` logs the detail it knows in the same field —
     * `camera_error=3`, `open_failed_attempt=2` — and the number is part of the record, not part of the act.
     * Comparing the whole string would read `camera_error=3` as an unnamed close, end the request, and turn
     * every retry in `scheduleReopen` into a refusal that tells the person to tap *Scan* again.
     */
    fun closeEndsRequest(reason: String): Boolean = reason.substringBefore('=') !in KEEPING_CLOSE_REASONS

    companion object {
        /** Camera-caused closes, and only these. A close outside this set ends the request. */
        val KEEPING_CLOSE_REASONS: Set<String> = setOf(
            "camera_disconnected",
            "camera_error",
            "open_failed_attempt",
            "session_throw",
        )
    }
}
