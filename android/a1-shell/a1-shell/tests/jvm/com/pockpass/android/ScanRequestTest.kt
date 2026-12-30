// Unit tests for the scan request (run 14, §12p of `docs/DEVICE_TEST_PLAN.md`).
//
// §12p.1 and §12p.5 are claims about a camera that is *off*, and the shell used to hold that fact in a
// `@Volatile Boolean` beside the permission flag. Two defects came from that shape. A granted permission and
// a wanted camera were two booleans in the same class, and the read that mattered — "did this person ask for
// a camera just now" — was a field any callback could set. And `closeCamera` never touched it, so a camera
// that paused itself shut still had a standing request behind it, which is what let a feed come back on its
// own when the person returned from Home.
//
// `ScanRequest` is the replacement, and this file measures the rule that fixed the second defect: which act
// ended a close decides whether the request survives it. A pause, a destruction, a cleared relay, a code that
// already decoded, and the person's own tap end it; the four closes the camera caused while the phone was
// still aimed at the code do not, because `MainActivity.scheduleReopen` spends its retry budget on a request
// that is still standing. The last three tests read `MainActivity.kt` itself, so the table cannot drift into a
// silent one: a new close reason that quietly keeps a request alive, a return of the old flag, or a release that
// prints no row fails here rather than on someone's phone.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ScanRequestTest {
    @Test
    fun aFreshShellHasNotAskedForACamera() {
        val request = ScanRequest()
        assertFalse("a launch must not carry a scan request (§12p.1)", request.isActive())
        assertNull("a request that never began has no release", request.releasedBy())
    }

    @Test
    fun onlyATapOnScanStartsARequest() {
        val request = ScanRequest()
        assertTrue("ask() is the entry point the Scan control uses", request.ask())
        assertTrue(request.isActive())
        // Asking twice is one person pressing the control twice: still one request, still standing.
        request.ask()
        assertTrue(request.isActive())
        assertNull(request.releasedBy())
    }

    @Test
    fun aCloseThisShellCausedOnSomeonesBehalfEndsTheRequest() {
        // Every one of these is a decision the shell made, not a camera fault. Each must leave nothing
        // behind that a later onResume or scheduleReopen could reopen: §12p.5 (§12p.6 for the decode).
        val decided = listOf(
            "on_pause",
            "activity_destroyed",
            "scan_toggle_off",
            "relay_cleared",
            "qr_decoded",
            "surface_destroyed",
            "permission_denied",
        )
        for (reason in decided) {
            val request = ScanRequest()
            request.ask()
            assertTrue("$reason must end the scan request", request.closeEndsRequest(reason))
            assertTrue("$reason released nothing", request.release(reason))
            assertFalse("$reason left a request standing: the next resume would reopen a camera", request.isActive())
            assertEquals(reason, request.releasedBy())
        }
    }

    @Test
    fun aCloseTheCameraCausedWhileAimingKeepsTheRequestStanding() {
        // The person is still holding the phone at the same code; the camera, not the person, stopped.
        // `scheduleReopen` is allowed to spend its budget here and only here.
        for (reason in ScanRequest.KEEPING_CLOSE_REASONS) {
            val request = ScanRequest()
            request.ask()
            assertTrue("$reason must not end the scan request", !request.closeEndsRequest(reason))
            assertTrue("$reason must still be standing for a retry", request.isActive())
        }
    }

    @Test
    fun aCameraFaultNamedWithItsDetailIsStillACameraFault() {
        // `MainActivity` writes what it knows into the same field: camera_error=3, open_failed_attempt=2.
        // A reason compared whole would read as an unnamed close and end the request, which turns every
        // retry into a refusal that tells the person to tap Scan again.
        for (reason in listOf("camera_error=3", "open_failed_attempt=2", "camera_disconnected=0")) {
            val request = ScanRequest()
            request.ask()
            assertTrue("$reason must not end the scan request", !request.closeEndsRequest(reason))
            assertTrue(request.isActive())
        }
        // The same shape on a decision must still end it.
        val request = ScanRequest()
        request.ask()
        assertTrue(request.closeEndsRequest("credential_cleared=2"))
    }

    @Test
    fun releasingAnAlreadyClosedRequestReportsOnlyOneRelease() {
        val request = ScanRequest()
        assertFalse("nothing was standing to release", request.release("on_pause"))
        request.ask()
        assertTrue(request.release("on_pause"))
        assertFalse("a second release would double-count the same act", request.release("activity_destroyed"))
        assertEquals("the first act is the one recorded", "on_pause", request.releasedBy())
    }

    @Test
    fun aRequestThatEndedStaysEndedUntilSomebodyAsksAgain() {
        val request = ScanRequest()
        request.ask()
        request.release("on_pause")
        // A resume is not a request. Nothing short of a tap on Scan brings it back.
        assertFalse(request.isActive())
        assertFalse(request.closeEndsRequest("on_pause") && request.isActive())
        assertTrue(request.ask())
        assertTrue(request.isActive())
        assertNull("a new ask clears the old reason", request.releasedBy())
    }

    @Test
    fun theKeepingSetIsExactlyTheCameraFaultsThisShellClosesOn() {
        // A fifth name here would keep a request alive for a close that never happens; a missing one would
        // silently drop the retry budget for a real fault. Both are pinned to the shell's own log strings.
        val logged = closeCameraReasonsInShellSource().map { it.substringBefore('=') }.toSet()
        for (keeping in ScanRequest.KEEPING_CLOSE_REASONS) {
            assertTrue("$keeping is not a reason MainActivity closes the camera with", keeping in logged)
        }
        assertEquals(
            "the keeping set must stay a subset of the closes the shell actually performs",
            ScanRequest.KEEPING_CLOSE_REASONS.size,
            ScanRequest.KEEPING_CLOSE_REASONS.count { it in logged },
        )
    }

    @Test
    fun everyCloseTheShellPerformsIsAccountedForAndTheOldFlagIsGone() {
        val source = shellSource()
        val logged = closeCameraReasonsInShellSource()
        // A new close reason is a new decision, and a decision ends the request. If that is not what someone
        // meant, this test is the place where the argument happens.
        for (reason in logged) {
            val name = reason.substringBefore('=')
            val keeps = !ScanRequest().closeEndsRequest(reason)
            val shouldKeep = name in ScanRequest.KEEPING_CLOSE_REASONS
            assertEquals("$reason: kept=$keeps expected=$shouldKeep", shouldKeep, keeps)
        }
        assertTrue("the shell logged ${logged.size} close reasons; expected at least 8", logged.size >= 8)
        assertFalse(
            "the boolean the request replaced is back: two sources of truth for one camera",
            source.contains("cameraWanted"),
        )
        assertTrue("MainActivity must gate on the request", source.contains("scanRequest.isActive()"))
        assertTrue(
            "a decoded code must close the camera and end the request (§12p.6)",
            source.contains("closeCamera(\"qr_decoded\")") && source.contains("scanRequest.release(\"qr_decoded\")"),
        )
        assertTrue(
            "the gate must name the scan request as a missing precondition",
            source.contains("missing.add(\"scan_toggle\")"),
        )
        assertTrue(
            "a failed open must end the request, or the panel keeps claiming a camera the service refused",
            source.contains("scanRequest.release(\"retries_exhausted\")"),
        )
    }

    /**
     * A release is an act, and an act that leaves no row is an act nobody can check. Pass 7 of the emulator
     * capture found exactly that: pressing *Stop scanning* ended the request correctly — no reopen, no client,
     * the control back to *Scan* — and printed no `scan_request` row, because `toggleCamera` released first
     * and `closeCamera`'s guarded release then found nothing standing and stayed silent. The state was right
     * and the evidence for it was missing, which on a device reading is the same as not happening.
     *
     * So each call site that ends a request asks the boolean and writes the row itself, and `closeCamera`
     * remains the one place a release needs no `if` of its own because it is already inside the row it prints.
     */
    @Test
    fun everyReleaseOfTheScanRequestIsARowTheCallItselfWrites() {
        val source = shellSource()
        val bare = mutableListOf<String>()
        source.lines().forEachIndexed { index, line ->
            val trimmed = line.trim()
            if (!trimmed.contains("scanRequest.release(")) return@forEachIndexed
            if (trimmed == "if (scanRequest.closeEndsRequest(reason) && scanRequest.release(reason)) {") {
                return@forEachIndexed
            }
            if (trimmed.startsWith("if (scanRequest.release(")) return@forEachIndexed
            bare.add("line ${index + 1}: $trimmed")
        }
        assertEquals("releases no log row can report: ${bare.joinToString("; ")}", emptyList<String>(), bare)
        // The other half: a row naming a reason must belong to a guarded release of that same reason, so the
        // two lists cannot drift apart in either direction.
        val guarded = Regex("""if \(scanRequest\.release\("([a-z_]+)"\)\)""").findAll(source)
            .map { it.groupValues[1] }.toList()
        val rows = Regex("""say\(\s*"scan_request",\s*"released",\s*"reason=([a-z_]+)""").findAll(source)
            .map { it.groupValues[1] }.toList()
        assertEquals("guarded releases and printed rows must name the same reasons: $guarded vs $rows",
            guarded.sorted(), rows.sorted())
        for (reason in listOf("scan_toggle_off", "qr_decoded", "permission_denied", "retries_exhausted")) {
            assertTrue("$reason must be released by a call that prints its own row", reason in guarded)
        }
    }

    /**
     * The shell's own source, read from the tree this test was compiled out of. A Gradle unit test runs with
     * the module directory as its working directory; the search walks up a few levels rather than trusting
     * one spelling, so the failure message says where it looked instead of looking again by hand.
     */
    private fun shellSource(): String {
        val relative = "src/com/pockpass/android/MainActivity.kt"
        val dir = generateSequence(File(".")) { it.parentFile }
            .take(6)
            .firstOrNull { File(it, relative).isFile }
            ?: throw AssertionError("no $relative within 6 levels of ${File(".").absolutePath}")
        return File(dir, relative).readText()
    }

    /** Every literal reason string `MainActivity` closes the camera with, in source order. */
    private fun closeCameraReasonsInShellSource(): List<String> {
        val matches = Regex("""closeCamera\("([a-z_]+)(=[^"]*)?"\)""").findAll(shellSource())
        return matches.map { it.groupValues[1] + it.groupValues[2] }.toList()
    }
}
