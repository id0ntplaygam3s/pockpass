// Unit tests for the phone's connection test (Run 15 §4). Plain JVM: no emulator, no network.
// The live GET is exercised on the emulator and reported there as emulator evidence, never here;
// what is pinned below is the pure half - the health URL derivation and the response
// classification - so that what a successful test claims to verify cannot drift from what the
// code actually does. The grammar refusals that protect the check are pinned too, against the
// same table RelaySettingsTest holds: a test can never dial an address Save would refuse.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayHealthTest {
    private fun endpoint(host: String, port: Int, secure: Boolean) = RelayEndpoint(host, port, secure)

    // --- healthUrl: the derivation ---------------------------------------------------------

    @Test
    fun healthUrlOfASecureEndpointIsHttps() {
        assertEquals(
            "https://relay.example.com:8443/health",
            RelayHealth.healthUrl(endpoint("relay.example.com", 8443, true)),
        )
    }

    @Test
    fun healthUrlOfAnInsecureEndpointIsHttp() {
        assertEquals(
            "http://127.0.0.1:8080/health",
            RelayHealth.healthUrl(endpoint("127.0.0.1", 8080, false)),
        )
    }

    @Test
    fun healthUrlCarriesTheDefaultPortParseFilledIn() {
        assertEquals(
            "https://relay.example.com:443/health",
            RelayHealth.healthUrl(endpoint("relay.example.com", 443, true)),
        )
        assertEquals(
            "http://127.0.0.1:80/health",
            RelayHealth.healthUrl(endpoint("127.0.0.1", 80, false)),
        )
    }

    @Test
    fun healthUrlGivesTheIpv6LiteralItsBracketsBack() {
        // RelaySettings.parse strips the brackets off "::1"; a URL without them back is not a
        // URL, so healthUrl puts them back. This is the one host shape that needs the rule.
        assertEquals(
            "http://[::1]:8080/health",
            RelayHealth.healthUrl(endpoint("::1", 8080, false)),
        )
    }

    @Test
    fun healthUrlOfAParsedEndpointMatchesTheTypedAddress() {
        // End to end through the grammar: whatever parse accepts, healthUrl is the same
        // host, port and scheme family with /health on the end - no path, no query, nothing else.
        val parsed = RelaySettings.parse("wss://relay.example.com:8443", allowCleartextLoopback = false)
        assertEquals(
            "https://relay.example.com:8443/health",
            RelayHealth.healthUrl(parsed),
        )
        val loopback = RelaySettings.parse("ws://127.0.0.1:8080", allowCleartextLoopback = true)
        assertEquals("http://127.0.0.1:8080/health", RelayHealth.healthUrl(loopback))
    }

    // --- classify: the accept/refuse table --------------------------------------------------

    @Test
    fun classifyAcceptsOnlyTheHealthBodyOnHttp200() {
        val ok = RelayHealth.classify(
            200,
            """{"status":"ok","uptime_seconds":12,"active_sessions":0}""",
        )
        assertTrue(ok.ok)
        assertEquals("health_ok", ok.code)
    }

    @Test
    fun classifyRefusesEveryOtherStatusAndNamesIt() {
        // 301/302 matter most: check() does not follow redirects, so a relay that redirects
        // /health is a refusal, not a silent pass.
        for (status in listOf(301, 302, 307, 400, 401, 403, 404, 405, 429, 500, 502, 503)) {
            val result = RelayHealth.classify(status, null)
            assertFalse("HTTP $status must not pass as healthy", result.ok)
            assertEquals("health_status_$status", result.code)
        }
    }

    @Test
    fun classifyRefusesHttp200WithoutTheHealthBody() {
        // Some other server on the port, or a proxy in front: a 200 that is not the health
        // object is not a pass, because the check's whole claim is that a Pockpass relay answered.
        val other = RelayHealth.classify(200, "<html><body>some other server</body></html>")
        assertFalse(other.ok)
        assertEquals("health_unexpected_body", other.code)
        val empty = RelayHealth.classify(200, null)
        assertFalse(empty.ok)
        assertEquals("health_unexpected_body", empty.code)
    }

    // --- what the verdict says ---------------------------------------------------------------

    @Test
    fun theSuccessMessageStatesWhatTheTestVerifiedAndWhatItDidNot() {
        // The brief (§4) asks for an explanation of what a successful connection test actually
        // verifies. The message is where that explanation lives, so its two halves are pinned:
        // what the pass proves, and the explicit "no pairing, no credential" it also owes.
        val ok = RelayHealth.classify(200, """{"status":"ok"}""")
        assertTrue(ok.ok)
        assertTrue(ok.message.contains("Nothing was paired"))
        assertTrue(ok.message.contains("no credential was sent"))
    }

    @Test
    fun everyRefusalMessageIsAUserMessageNotACode() {
        // A person reads these; the code belongs in the log line, the sentence in the view.
        val cases = listOf(
            RelayHealth.classify(404, null),
            RelayHealth.classify(200, "x"),
        )
        for (result in cases) {
            assertFalse(result.message.contains(result.code))
            assertTrue(result.message.isNotBlank())
        }
    }

    // --- the grammar in front of the check ---------------------------------------------------

    @Test
    fun aCleartextNonLoopbackAddressNeverReachesTheCheck() {
        // The check only ever runs on a parsed endpoint, and parse refuses a plaintext relay on
        // a non-loopback host in every build. Pinned here so the protection of the test action
        // and the protection of Save stay the same table.
        try {
            RelaySettings.parse("http://relay.example.com:8080", allowCleartextLoopback = false)
            throw AssertionError("NOT_REFUSED")
        } catch (e: RelaySettingException) {
            assertEquals("cleartext_host_refused", e.code)
        }
        try {
            RelaySettings.parse("http://relay.example.com:8080", allowCleartextLoopback = true)
            throw AssertionError("NOT_REFUSED")
        } catch (e: RelaySettingException) {
            assertEquals("cleartext_host_refused", e.code)
        }
    }

    @Test
    fun theEmulatorAliasIsAllowedForTheCheckOnlyWhenCleartextLoopbackIsOn() {
        // 10.0.2.2 is the emulator's NAT alias for the host's loopback: parse honours it only
        // when the caller passes allowCleartextLoopback (a debuggable build), and healthUrl is
        // then the plain-http spelling of the same host and port. This is the path the emulator
        // evidence uses. With the flag off the alias is not loopbackish at all, so the refusal
        // is the same one every non-loopback cleartext address gets.
        val parsed = RelaySettings.parse("ws://10.0.2.2:8080", allowCleartextLoopback = true)
        assertEquals("http://10.0.2.2:8080/health", RelayHealth.healthUrl(parsed))
        try {
            RelaySettings.parse("ws://10.0.2.2:8080", allowCleartextLoopback = false)
            throw AssertionError("NOT_REFUSED")
        } catch (e: RelaySettingException) {
            assertEquals("cleartext_host_refused", e.code)
        }
    }
}
