// Unit tests for the WebSocket frame grammar the hardened WsClient enforces (FINDINGS
// M2/M3/L2 hardening, 2026-12-24). Plain JVM: no socket, no emulator - the length reader
// and the accept derivation are pure functions of the wire bytes, so they are pinned
// here; the socket layer itself stays untested from here, the same line
// RelaySettings.statusCodeOf's comment draws.
//
// The RFC 6455 vectors below are the spec's own worked examples (§1.3 accept, §5.2
// length forms): two stacks, one rule, and the vectors are the shared receipt.
package com.pockpass.android

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.DataInputStream

class WsClientFrameTest {
    private fun streamOf(vararg bytes: Int): DataInputStream =
        DataInputStream(ByteArrayInputStream(ByteArray(bytes.size) { bytes[it].toByte() }))

    // --- §5.2 payload length grammar -------------------------------------------

    @Test
    fun lengthUnder126IsTakenAsIs() {
        assertEquals(5L, WsClient.readPayloadLength(streamOf(), 0x05))
        assertEquals(125L, WsClient.readPayloadLength(streamOf(), 125))
    }

    @Test
    fun length126FormReadsTwoBigEndianBytes() {
        assertEquals(256L, WsClient.readPayloadLength(streamOf(0x01, 0x00), 0x7e))
        assertEquals(10_000L, WsClient.readPayloadLength(streamOf(0x27, 0x10), 0x7e))
    }

    @Test
    fun length127FormReadsEightBigEndianBytes() {
        // The old reader truncated this form to the low 16 bits (70_000 -> 4_464): this is
        // the case that bug lived in.
        assertEquals(
            70_000L,
            WsClient.readPayloadLength(streamOf(0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x11, 0x70), 0x7f),
        )
    }

    @Test
    fun length127FormWithMsbSetIsAViolation() {
        // §5.2: the most significant bit of the 8-byte length MUST be zero. A claim above
        // 2^63-1 is refused, not clamped.
        try {
            WsClient.readPayloadLength(streamOf(0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), 0x7f)
            fail("expected FramePolicyViolation")
        } catch (e: WsClient.FramePolicyViolation) {
            // as expected
        }
    }

    @Test
    fun length127FormLargestPositiveIsAccepted() {
        // 0x7F followed by seven 0xFF: 2^63-1, the largest length the grammar can express.
        // Guards the sign check against an off-by-one.
        assertEquals(
            Long.MAX_VALUE,
            WsClient.readPayloadLength(streamOf(0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), 0x7f),
        )
    }

    // --- §5.2.1 accept derivation and pinned constants --------------------------

    @Test
    fun acceptMatchesRfcWorkedExample() {
        // RFC 6455 §1.3: key "dGhlIHNhbXBsZSBub25jZQ==" -> accept "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        assertEquals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", WsClient.computeAccept("dGhlIHNhbXBsZSBub25jZQ=="))
    }

    @Test
    fun wireConstantsArePinned() {
        // FINDINGS L2 caught a garbled copy of the GUID in prose; a typo in the constant
        // would make the client accept every peer, so the constants are pinned, not just used.
        assertEquals("258EAFA5-E914-47DA-95CA-C5AB0DC85B11", WsClient.WS_GUID)
        // The §5.4 caps must stay equal to relay/config.go and extension/protocol/*.js.
        assertEquals(10_000, WsClient.MAX_BINARY_FRAME)
        assertEquals(1_024, WsClient.MAX_TEXT_FRAME)
    }
}