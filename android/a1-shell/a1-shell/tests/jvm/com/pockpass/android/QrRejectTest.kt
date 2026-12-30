// The four QR refusals run 10 names, read on the phone: a QR that is somebody else's relay address, a
// malformed payload, an expired pairing, and an origin that is not canonical (§6.2(d), §4.8).
//
// Plain JVM, like RelaySettingsTest: no emulator, no Robolectric, and nothing here touches a Keystore or
// a socket. The point is that every one of these refusals happens in the parser the phone scans with,
// before any code has chosen a host to dial. The mirror on the other stack is `suiteQrRejects` in
// extension/test/protocol.test.mjs.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import pockpass.crypto.Bytes
import pockpass.crypto.Origin
import pockpass.crypto.Qr
import pockpass.crypto.QrException

class QrRejectTest {
    private fun hexOfRange(offset: Int, count: Int): String =
        (0 until count).joinToString("") { "%02x".format((it + offset) and 0xff) }

    private val sessionIdHex: String = hexOfRange(0xa1, 16)
    private val publicKeyHex: String = hexOfRange(0x11, 32)

    /** A well-formed pairing the tests then damage on purpose. `now` is 1 780 000 000. */
    private fun validPayloadText(origin: String, expiryUnix: Long): String =
        Qr.encode(sessionIdHex, publicKeyHex, origin, expiryUnix)

    private fun validBytes(origin: String = "https://bank.example.com", expiryUnix: Long = 1_780_000_000L): ByteArray =
        Bytes.base64UrlDecode(validPayloadText(origin, expiryUnix))

    private fun parseCode(text: String, nowUnix: Long, allowHttp: Boolean): String = try {
        Qr.parse(text, nowUnix, allowHttp)
        "NOT_REFUSED"
    } catch (e: QrException) {
        e.code
    }

    private fun parseBytesCode(bytes: ByteArray, nowUnix: Long, allowHttp: Boolean): String = try {
        Qr.parseBytes(bytes, nowUnix, allowHttp)
        "NOT_REFUSED"
    } catch (e: QrException) {
        e.code
    }

    // --- (1) a QR that is a relay address --------------------------------------

    @Test
    fun aRelayAddressIsNotQrTextAtAll() {
        // §6.2(d): the phone takes its relay from its own settings, never from a scanned code. These are
        // the shapes a hostile code could print. None of them is base64url, so the refusal is the
        // encoding rule, and it fires before the parser looks for a host.
        val relayShapes = listOf(
            "wss://evil.example.test/connect?session_id=0123456789abcdef0123456789abcdef&role=extension",
            "https://evil.example.test/qr#0123456789abcdef",
            "ws://10.0.2.2:8080",
            "http://127.0.0.1:8080/connect",
            "pockpass://relay=evil.example.test",
        )
        for (shape in relayShapes) {
            val code = parseCode(shape, 1_780_000_000L, false)
            assertTrue(
                "$shape must be refused by the base64url rules, got $code",
                code == "base64url_alphabet" || code == "base64url_padding" || code == "base64url_length",
            )
        }
    }

    @Test
    fun aRelayAddressAppendedAfterAValidPayloadIsRefusedByTheLengthRule() {
        // The dangerous case is not a URL on its own, it is a real QR with one bolted on: the payload's
        // length is defined as 54 + origin_len, so extra bytes are a refusal and not a field nobody
        // declared. Encoded first as text (what a scanner would hand the parser), then on the bytes
        // where the reason is visible.
        val tail = Bytes.base64UrlEncode(Bytes.encodeUtf8("wss://evil.example.test/connect"))
        val smuggledText = validPayloadText("https://bank.example.com", 1_780_000_000L) + tail
        assertEquals("length_mismatch", parseCode(smuggledText, 1_780_000_000L, false))

        val withTail = validBytes() + Bytes.encodeUtf8("wss://evil.example.test/connect")
        assertEquals("length_mismatch", parseBytesCode(withTail, 1_780_000_000L, false))
    }

    @Test
    fun anHttpRelayAddressInTheOriginFieldIsRefusedAsNonCanonical() {
        // The only free-text field in the payload is the site origin, so it is the one place a URL could
        // ride. `wss://` and `http://host:port` are not canonical origins for a pairing, and the parser
        // closes both. The loopback exception is §6.6's decision, and it is exercised on the last line.
        val shapes = listOf(
            "wss://relay.evil.example.com",
            "wss://10.0.2.2:8080",
            "http://evil.example.com",
            "https://evil.example.com:8443/connect",
            "https://evil.example.com#frag",
        )
        for (origin in shapes) {
            assertEquals(origin, "origin_not_canonical", parseCode(validPayloadText(origin, 1_780_000_000L), 1_780_000_000L, false))
        }
        // §6.6 in the one place the phone is allowed to read an http origin: a loopback host, and only
        // when the caller says http is in scope for this build.
        assertEquals(
            "http://127.0.0.1:8080",
            Qr.parse(validPayloadText("http://127.0.0.1:8080", 1_780_000_000L), 1_780_000_000L, true).origin,
        )
        // What the flag changes, recorded rather than hidden: the QR parser enforces the scheme pair, not
        // the loopback half of §6.6. With http in scope, a plain http origin on a public host parses.
        // The loopback limit is `RelaySettings.parse`'s rule, and the phone's frozen `allowHttp = false`
        // (MainActivity.pairing, §7.4) is what keeps an http origin out of a pairing altogether.
        assertEquals(
            "http://evil.example.com",
            Qr.parse(validPayloadText("http://evil.example.com", 1_780_000_000L), 1_780_000_000L, true).origin,
        )
    }

    // --- (2) malformed payloads -------------------------------------------------

    @Test
    fun malformedPayloadsAreRefusedByName() {
        val good = validBytes()
        assertEquals("payload_too_short", parseBytesCode(good.copyOfRange(0, 53), 1_780_000_000L, false))

        val badVersion = good.copyOf()
        badVersion[0] = 0x00
        assertEquals("version", parseBytesCode(badVersion, 1_780_000_000L, false))

        val badVersionHigh = good.copyOf()
        badVersionHigh[0] = 0x02
        assertEquals("version", parseBytesCode(badVersionHigh, 1_780_000_000L, false))

        // origin_len claims more room than the payload has: steps 6 and 9 both refuse it.
        val lyingLen = good.copyOf()
        lyingLen[49] = (lyingLen.size + 1).toByte()
        assertEquals("length_mismatch", parseBytesCode(lyingLen, 1_780_000_000L, false))

        // origin_len is one byte, so the parser can never see a value above the 255 cap; the cap is
        // enforced where an origin is written (the encode side) and the mismatch is what a parser sees.
        val lyingLenBig = good.copyOf()
        lyingLenBig[49] = 200.toByte()
        assertEquals("length_mismatch", parseBytesCode(lyingLenBig, 1_780_000_000L, false))
        assertEquals(
            "origin_len_too_large",
            tryOrCode { Qr.encode(sessionIdHex, publicKeyHex, "https://bank.example.com/" + "a".repeat(238), 1_780_000_000L) },
        )

        // Truncated where the expiry field should be: the length rule, not a partial read.
        assertEquals("length_mismatch", parseBytesCode(good.copyOfRange(0, good.size - 2), 1_780_000_000L, false))

        // A lone UTF-8 lead byte where the origin starts.
        val badUtf8 = good.copyOf()
        badUtf8[50] = 0xc3.toByte()
        assertEquals("origin_utf8", parseBytesCode(badUtf8, 1_780_000_000L, false))

        // Field sizes the encoding layer owns.
        assertEquals("session_id_length", tryOrCode { Qr.encode(hexOfRange(0xa1, 15), publicKeyHex, "https://bank.example.com", 1_780_000_000L) })
        assertEquals("public_key_length", tryOrCode { Qr.encode(sessionIdHex, hexOfRange(0x11, 31), "https://bank.example.com", 1_780_000_000L) })
    }

    @Test
    fun base64urlTextThatIsNotCanonicalIsRefused() {
        // §11.4: padding or a non-canonical tail is not accepted, so a scanner cannot be talked into
        // reading a payload by adding characters.
        val text = validPayloadText("https://bank.example.com", 1_780_000_000L)
        assertEquals("base64url_padding", parseCode("$text=", 1_780_000_000L, false))
        // One character removed is still decodable base64url (a 3-character final group), so the refusal
        // arrives one layer later: the payload is 71 bytes and its own origin_len says 72.
        assertEquals("length_mismatch", parseCode(text.substring(0, text.length - 1), 1_780_000_000L, false))
    }

    // --- (3) expired pairings ---------------------------------------------------

    @Test
    fun anExpiredPairingIsRefusedByTheParserAndNotLeftToTheRelay() {
        // §4.8 step 8: now - 30 <= expiry <= now + 120 + 30. The phone refuses an expired pairing when it
        // scans, so a stale code never reaches the socket.
        val expiry = 1_780_000_000L
        assertEquals("NOT_REFUSED", parseCode(validPayloadText("https://bank.example.com", expiry), expiry, false))
        assertEquals("NOT_REFUSED", parseCode(validPayloadText("https://bank.example.com", expiry), expiry + 30, false))
        assertEquals("expiry_window", parseCode(validPayloadText("https://bank.example.com", expiry), expiry + 31, false))
        assertEquals("NOT_REFUSED", parseCode(validPayloadText("https://bank.example.com", expiry), expiry - 150, false))
        assertEquals("expiry_window", parseCode(validPayloadText("https://bank.example.com", expiry), expiry - 151, false))
        assertTrue(Qr.expiryAllowed(expiry, expiry + 30))
        assertEquals(false, Qr.expiryAllowed(expiry, expiry + 31))
    }

    // --- (4) non-canonical origins ----------------------------------------------

    @Test
    fun aNonCanonicalOriginIsRefusedRatherThanRewritten() {
        // §4.8 step 7: the origin on the payload is canonical. `Qr.encode` will print a value that is
        // not canonical - the QR is the extension's, and the extension's own builder is what gates it -
        // so this records what the phone's parser does with one: refuse it, never accept a near-miss.
        // `https://example.com:65536` and `https://example.com:0` are the port-range half of D43: the
        // builder accepts them, `canonicaliseOrigin` and this parser both refuse them.
        val shapes = listOf(
            "HTTPS://example.com/",
            "https://example.com:443/",
            "https://example.com./",
            "https://user@example.com/",
            "https://example.com/a/../",
            "https://EXAMPLE.com",
            "https://example.com?q=1",
            "not-an-origin",
            "https://example.com:65536",
            "https://example.com:0",
            "https://example.com:99999999999999999999",
            "https://.example.com",
            "https://example..com",
            "https://",
        )
        for (origin in shapes) {
            assertEquals(origin, "origin_not_canonical", parseCode(validPayloadText(origin, 1_780_000_000L), 1_780_000_000L, false))
        }
        // Non-ASCII is refused before the origin is even compared: the phone never sees a homoglyph host.
        assertEquals("origin_not_canonical", parseCode(validPayloadText("https://münchen.example", 1_780_000_000L), 1_780_000_000L, false))
        // An internationalised host cannot be decided on this classpath, and the parser says so instead of
        // guessing: `pockpass.crypto.Origin` reads the Unicode label-class table from a data file and
        // throws `label_classes_not_loaded` when it is absent (fail loudly, never skip). `testDebugUnitTest`
        // runs without that file, so an A-label host is refused here as `origin_not_canonical`. IDN
        // acceptance is proven where the table is loaded, by the 188-case corpus in
        // docs/vectors/origins.json, which expects this exact host to canonicalise to itself.
        assertEquals("label_classes_not_loaded", Origin.rejectionCode("https://xn--mnchen-3ya.example", false))
        assertEquals("origin_not_canonical", parseCode(validPayloadText("https://xn--mnchen-3ya.example", 1_780_000_000L), 1_780_000_000L, false))
    }

    private inline fun tryOrCode(block: () -> String): String = try {
        block()
        "NOT_REFUSED"
    } catch (e: QrException) {
        e.code
    }
}
