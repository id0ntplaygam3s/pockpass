// Unit tests for the phone's relay setting (M2b-2). Plain JVM: no emulator, no Robolectric, no
// android.util.Log on any path these tests reach. `testDebugUnitTest` in CI runs them, which is what
// turns the `NO-SOURCE` line M2a-10 recorded into a real test run.
//
// The accept/reject table here is deliberately the same shape as the extension's
// `extension/test/relay-settings.test.mjs`: same hosts, same schemes, same refusals. Two stacks, one
// rule, two tables that have to agree.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.Qr

class RelaySettingsTest {
    private fun accepted(raw: String, debugBuild: Boolean): RelayEndpoint =
        RelaySettings.parse(raw, debugBuild)

    private fun refusedCode(raw: String, debugBuild: Boolean): String = try {
        RelaySettings.parse(raw, debugBuild)
        "NOT_REFUSED"
    } catch (e: RelaySettingException) {
        e.code
    }

    // --- wss is always fine ----------------------------------------------------

    @Test
    fun wssHostWithNoPortIsCanonicalisedTo443() {
        val endpoint = accepted("wss://relay.example.com", false)
        assertEquals("relay.example.com", endpoint.host)
        assertEquals(443, endpoint.port)
        assertTrue(endpoint.secure)
        assertEquals("wss://relay.example.com:443", endpoint.url)
    }

    @Test
    fun wssPortIsKeptAndTheWsSpellingIsTheSameSetting() {
        assertEquals(8443, accepted("wss://relay.example.com:8443", false).port)
        val fromWs = accepted("ws://127.0.0.1:8080", true)
        assertEquals(8080, fromWs.port)
        assertFalse(fromWs.secure)
    }

    @Test
    fun httpsSpellingIsAcceptedAsTheSameRelay() {
        // The extension stores the https spelling and derives the socket from it
        // (extension/protocol/relay-settings.js); the phone accepts either spelling and canonicalises
        // to the scheme it dials.
        val a = accepted("https://relay.example.com", false)
        val b = accepted("wss://relay.example.com", false)
        assertEquals("relay.example.com", a.host)
        assertTrue(a.secure)
        assertEquals(b.host, a.host)
        assertEquals(b.port, a.port)
    }

    @Test
    fun hostIsLowercasedAndTrailingSlashIsNotAPath() {
        val endpoint = accepted("wss://RELAY.example.com/", false)
        assertEquals("relay.example.com", endpoint.host)
    }

    @Test
    fun ipv6LoopbackLosesItsBracketsAndMatchesTheLoopbackSet() {
        assertTrue(RelaySettings.parse("ws://[::1]:8080", true).host == "::1")
        assertTrue(RelaySettings.LOOPBACK_HOSTS.contains("::1"))
    }

    // --- cleartext is the part a release build refuses -------------------------

    @Test
    fun cleartextOnALoopbackHostNeedsADebugBuild() {
        assertEquals("cleartext_requires_debug_build", refusedCode("ws://127.0.0.1:8080", false))
        assertEquals("cleartext_requires_debug_build", refusedCode("ws://localhost:8080", false))
        assertNotNull(accepted("ws://localhost:8080", true))
    }

    @Test
    fun cleartextOnARealHostIsRefusedEvenInADebugBuild() {
        assertEquals("cleartext_host_refused", refusedCode("ws://relay.example.com:8443", true))
        assertEquals("cleartext_host_refused", refusedCode("http://relay.example.com", true))
    }

    @Test
    fun theEmulatorHostAliasIsHonouredOnlyInADebugBuild() {
        // 10.0.2.2 is the emulator's alias for the host machine's loopback. It is not in
        // LOOPBACK_HOSTS: it is reached through the debug allowance in EMULATOR_HOST_ALIASES, so the
        // cleartext path the emulator demo uses is a named, debug-only exception.
        assertTrue(RelaySettings.parse("ws://10.0.2.2:8080", true).host == "10.0.2.2")
        assertFalse(RelaySettings.LOOPBACK_HOSTS.contains("10.0.2.2"))
        assertEquals("cleartext_host_refused", refusedCode("ws://10.0.2.2:8080", false))
    }

    @Test
    fun anUnsupportedSchemeIsRefusedBeforeAnythingElse() {
        assertEquals("unsupported_scheme", refusedCode("relay.example.com", true))
        assertEquals("unsupported_scheme", refusedCode("ftp://relay.example.com", true))
    }

    // --- host and port only ---------------------------------------------------

    @Test
    fun shapeRefusalsMatchTheExtensionGrammar() {
        // The codes are the phone's own tokens; the classes are the extension's. `checkRelayUrl` answers
        // "the relay setting is not a URL" for a spelling java.net.URI also refuses, and
        // "only allowed for a loopback host" for cleartext on a real host, which is what these rows pair.
        assertEquals("relay_url_required", refusedCode("", true))
        assertEquals("invalid_url", refusedCode("wss://", true))
        assertEquals("no_path", refusedCode("wss://relay.example.com/pair", true))
        assertEquals("no_query", refusedCode("wss://relay.example.com?s=1", true))
        assertEquals("no_fragment", refusedCode("wss://relay.example.com#x", true))
        assertEquals("no_userinfo", refusedCode("wss://user:pw@relay.example.com", true))
        assertEquals("invalid_host", refusedCode("ws://:8080", true))
    }

    @Test
    fun thePhoneIsStricterThanTheExtensionAboutShape() {
        // Measured divergence, recorded rather than hidden: `checkRelayUrl` in
        // extension/protocol/relay-client.js accepts https/http only and keeps whatever path the user
        // typed, so `https://relay.example.com/pair` is a valid PC-side setting. The phone refuses it.
        // Refusing is the stricter of the two answers, and the relay's own paths (/connect, /session) are
        // appended by the clients, so a stored relay address carrying a path is a mistake either way.
        // The divergence is D-RELAYURL in docs/OWNER_DECISIONS.md.
        assertEquals("no_path", refusedCode("wss://relay.example.com/pair", true))
        assertEquals("no_path", refusedCode("https://relay.example.com/pair", true))
    }

    @Test
    fun anOutOfRangePortIsRefused() {
        // java.net.URI rejects the port at construction; the point is that it never reaches the socket.
        assertEquals("invalid_port", refusedCode("wss://relay.example.com:99999", true))
    }

    // --- precedence: which address a launch dials ------------------------------

    @Test
    fun ASavedAddressIsTheRelayThePhoneDials() {
        // §6.2(d): the relay is the address configured in the phone's settings. An address spelled on the
        // launch does not beat it, even in a debuggable build.
        val r = RelaySettings.resolve(
            typedUrl = "wss://typed.example.com",
            hostExtra = null,
            portExtra = null,
            storedUrl = "wss://saved.example.com",
            debugBuild = true,
        )
        assertEquals("saved.example.com", r.endpoint?.host)
        assertEquals(RelaySettings.SOURCE_STORED, r.source)
    }

    @Test
    fun aReleaseBuildIgnoresEveryDeveloperAddress() {
        // An intent is not a user setting. A release build dials the saved address or nothing at all.
        val typed = RelaySettings.resolve("wss://typed.example.com", null, null, null, false)
        assertNull(typed.endpoint)
        assertEquals("relay_not_configured", typed.code)

        val harness = RelaySettings.resolve(null, "127.0.0.1", 8080, null, false)
        assertNull(harness.endpoint)
        assertEquals("relay_not_configured", harness.code)
    }

    @Test
    fun aLaunchExtraIsUsedOnlyWhenNothingIsSaved() {
        val r = RelaySettings.resolve(
            typedUrl = "wss://typed.example.com",
            hostExtra = "10.0.2.2",
            portExtra = 8080,
            storedUrl = null,
            debugBuild = true,
        )
        assertEquals("typed.example.com", r.endpoint?.host)
        assertEquals(RelaySettings.SOURCE_LAUNCH_EXTRA, r.source)
    }

    @Test
    fun aHarnessExtraBeatsTheDebugDefault() {
        val r = RelaySettings.resolve(
            typedUrl = null,
            hostExtra = "127.0.0.1",
            portExtra = 9999,
            storedUrl = null,
            debugBuild = true,
        )
        assertEquals(9999, r.endpoint?.port)
        assertEquals(RelaySettings.SOURCE_HARNESS, r.source)
    }

    @Test
    fun aHarnessHostWithoutAPortGetsTheWsSpelling() {
        val r = RelaySettings.resolve(null, "127.0.0.1", null, null, true)
        assertEquals("ws://127.0.0.1:80", r.endpoint?.url)
        assertEquals(RelaySettings.SOURCE_HARNESS, r.source)
    }

    @Test
    fun theEmulatorDefaultOnlyExistsForADebugBuild() {
        val debug = RelaySettings.resolve(null, null, null, null, true)
        assertEquals(RelaySettings.SOURCE_DEBUG_DEFAULT, debug.source)
        assertEquals(8080, debug.endpoint?.port)

        val release = RelaySettings.resolve(null, null, null, null, false)
        assertNull(release.endpoint)
        assertEquals("relay_not_configured", release.code)
        assertEquals(RelaySettings.MSG_NOT_CONFIGURED, release.userMessage)
    }

    @Test
    fun aRefusedSavedAddressDoesNotFallThroughToADeveloperAddress() {
        // §6.2(d): dialling a relay the user did not name is the failure this setting exists to prevent,
        // so a saved address the dial path refuses stops the launch instead of quietly using the harness
        // extra or the emulator default.
        val r = RelaySettings.resolve(
            typedUrl = null,
            hostExtra = "10.0.2.2",
            portExtra = 8080,
            storedUrl = "ws://relay.example.com",
            debugBuild = true,
        )
        assertNull(r.endpoint)
        assertEquals("cleartext_host_refused", r.code)
    }

    @Test
    fun aRefusedLaunchExtraDoesNotFallThroughToTheDebugDefault() {
        val r = RelaySettings.resolve(
            typedUrl = "ws://relay.example.com",
            hostExtra = "10.0.2.2",
            portExtra = 8080,
            storedUrl = null,
            debugBuild = true,
        )
        assertNull(r.endpoint)
        assertEquals("cleartext_host_refused", r.code)
    }

    @Test
    fun aSavedCleartextRelayIsRefusedByAReleaseBuild() {
        val r = RelaySettings.resolve(null, null, null, "ws://127.0.0.1:8080", false)
        assertNull(r.endpoint)
        assertEquals("cleartext_requires_debug_build", r.code)
        assertEquals("this release build will not dial a cleartext relay", r.userMessage)
    }

    // --- what the user is told when the session is not there ------------------

    @Test
    fun sessionUnavailableBecomesTheSentenceAboutTheRelay() {
        assertEquals(
            RelaySettings.MSG_SESSION_NOT_FOUND,
            RelaySettings.relayMessage(RelaySettings.CODE_SESSION_UNAVAILABLE),
        )
        // §9: the relay answers the same way for unknown and expired, and the phone repeats that.
        assertEquals(
            RelaySettings.MSG_SESSION_NOT_FOUND,
            RelaySettings.relayMessage(RelaySettings.CODE_SESSION_EXPIRED),
        )
        assertEquals(
            "the relay refused the connection",
            RelaySettings.relayMessage("something_this_phone_has_not_seen"),
        )
    }

    @Test
    fun aClaimedSessionWarnsAboutInterceptionAsSection9Promises() {
        // §9 promises the phone shows a loud "session already claimed, possible interception"
        // error when its join is rejected: winning the race to a session may not be benign, so
        // the sentence carries the warning the spec promises, not just the bare fact.
        assertEquals(
            "session already claimed, possible interception - another phone joined this session first",
            RelaySettings.relayMessage("phone_attached"),
        )
    }

    @Test
    fun theSentenceCarriesNoCredentialMaterial() {
        // It is shown on the screen and in logcat, so it must not grow into something that quotes a
        // session id or a credential: the sentence names the relay, nothing else.
        val message = RelaySettings.relayMessage(RelaySettings.CODE_SESSION_UNAVAILABLE)
        assertEquals(RelaySettings.MSG_SESSION_NOT_FOUND, message)
        assertFalse(message.any { it.isDigit() })
        assertFalse(message.contains("session_id"))
        assertFalse(message.contains("credential"))
    }

    @Test
    fun theGrammarOfARefusalIsReadableWithoutAJsonParser() {
        // The three pieces the socket layer hands `MainActivity`: the status, the body length, the code.
        // `writeJSONError` in relay/server.go is what produces them.
        assertEquals(403, RelaySettings.statusCodeOf("HTTP/1.1 403 Forbidden"))
        assertEquals(0, RelaySettings.statusCodeOf(null))
        assertEquals(0, RelaySettings.statusCodeOf("garbage"))

        val headers = listOf("Content-Type: application/json", "Content-Length: 31")
        assertEquals(31, RelaySettings.contentLengthOf(headers))
        assertEquals(0, RelaySettings.contentLengthOf(listOf("Content-Type: application/json")))

        assertEquals("session_unavailable", RelaySettings.errorCodeOf("""{"error":"session_unavailable"}"""))
        assertNull(RelaySettings.errorCodeOf("{}"))
        // A code is a lowercase token. Anything else is not quoted back into logcat.
        assertNull(RelaySettings.errorCodeOf("""{"error":"Session Unavailable"}"""))
    }

    // --- §6.2(d): a QR cannot carry a relay address ---------------------------

    private fun hexOfRange(offset: Int, count: Int): String =
        (0 until count).joinToString("") { "%02x".format((it + offset) and 0xff) }

    @Test
    fun aPayloadWithAnythingAfterTheExpiryFieldIsRefused() {
        val valid = Qr.encode(
            sessionIdHex = hexOfRange(0xa1, 16),
            publicKeyHex = hexOfRange(0x11, 32),
            origin = "https://bank.example.com",
            expiryUnix = 1_780_000_000L,
        )
        val withTail = valid + "a"
        val code = try {
            Qr.parse(withTail, 1_780_000_000L, false)
            "NOT_REFUSED"
        } catch (e: pockpass.crypto.QrException) {
            e.code
        }
        // One character more than the payload's own length is a refusal at the encoding layer, before
        // any field is read. A relay URL tacked onto a QR is a longer tail than one character, and the
        // same two checks are what refuse it.
        assertEquals("base64url_length", code)
    }

    @Test
    fun theOriginFieldCannotBeUsedToSmuggleARelayAddress() {
        // The payload's only free-text field is defined as a canonical site origin, so the one place a
        // URL could ride is closed: a wss:// origin is not a canonical origin and the parser refuses it.
        val smuggled = Qr.encode(
            sessionIdHex = hexOfRange(0xa1, 16),
            publicKeyHex = hexOfRange(0x11, 32),
            origin = "wss://relay.evil.example.com",
            expiryUnix = 1_780_000_000L,
        )
        val code = try {
            Qr.parse(smuggled, 1_780_000_000L, false)
            "NOT_REFUSED"
        } catch (e: pockpass.crypto.QrException) {
            e.code
        }
        assertEquals("origin_not_canonical", code)
    }
}
