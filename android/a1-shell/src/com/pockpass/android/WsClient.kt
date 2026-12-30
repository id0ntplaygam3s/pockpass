// A-1 Android shell: hand-written WebSocket client over plain TCP (emulator test) or
// SSLSocket (production).
//
// DRAFT (Phase 4). No third-party networking library: every byte is explicit so logcat
// is the receipt. The WebSocket framing follows RFC 6455 §5.2; the mask is set by the
// client (per §5.1 a client MUST mask every frame it sends) and a server MUST NOT mask -
// this client unmasks defensively anyway.
//
// 2026-12-24 hardening pass (FINDINGS M2/M3/L2/L3/L4 + two defects found while mapping):
// the old header claimed "the server must mask frames back (per §5.1)", which is the
// opposite of §5.1; wire-declared frame lengths were truncated to 16 bits in the 127 form
// and never checked against the §5.4 caps; control frames were skipped without consuming
// their payload (stream desync); this client's own close frame was unmasked; the TLS path
// had no read timeout; and the Sec-WebSocket-Accept value was never checked.
package com.pockpass.android

import android.content.res.AssetManager
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import javax.net.ssl.SSLSocket
import java.util.Base64

class WsClient(
    private val host: String,
    private val port: Int,
    private val useTls: Boolean,
    private val debugBuild: Boolean,
    private val assets: AssetManager?,
    private val connectTimeoutMs: Int,
    private val onLog: (String) -> Unit,
) {
    /** A frame that broke the wire policy this client enforces: §5.2 length grammar, §5.4
     *  payload caps, §5.5 control-frame rules. [readBinary] answers one with a 1008 close
     *  instead of an allocation sized by a hostile claim. internal so the JVM test can name it. */
    internal class FramePolicyViolation(message: String) : Exception(message)

    companion object {
        /** PROTOCOL.md §5.4 caps - the same numbers the relay enforces (relay/config.go
         *  maxBinaryFrameBytes / maxTextFrameBytes) and the extension (protocol/frames.js,
         *  protocol/wire.js). A wire-declared length is a claim, not a fact, and §2.1 lists
         *  the relay as an active adversary: every declared length is checked against its
         *  cap before a single byte is allocated. internal so the JVM test pins them. */
        internal const val MAX_BINARY_FRAME = 10_000
        internal const val MAX_TEXT_FRAME = 1_024

        /** RFC 6455 §5.2.1 magic GUID - same bytes as the vendored gorilla's keyGUID
         *  (relay/vendor/github.com/gorilla/websocket/util.go). Pinned by WsClientFrameTest
         *  against the RFC's canonical accept vector: FINDINGS L2 caught a garbled copy in
         *  prose, the first hardening draft dropped a character here too (the test caught
         *  it), and a typo in this constant would silently accept every peer. */
        internal const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

        private val SESSION_ID_IN_PATH = Regex("session_id=([^&\\s]*)")

        /** RFC 6455 §5.2.1: Sec-WebSocket-Accept = Base64(SHA-1(client key + GUID)).
         *  internal so the JVM test can pin it against the RFC's own worked example. */
        internal fun computeAccept(key: String): String =
            Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest((key + WS_GUID).toByteArray(Charsets.US_ASCII)),
            )

        /**
         * Payload length of a frame whose second header byte is [second], consuming any
         * extended length bytes from [stream] (RFC 6455 §5.2). The 127 form is 8 bytes
         * big-endian and its most significant bit MUST be zero, so a negative result means
         * the wire claimed more than 2^63-1 bytes: a policy violation, not a number to
         * clamp. Takes the stream as a parameter (not the instance's) so a plain JVM test
         * can drive it over a ByteArrayInputStream - the socket layer itself is not
         * reachable from a unit test, the same line RelaySettings.statusCodeOf is drawn on.
         */
        internal fun readPayloadLength(stream: DataInputStream, second: Int): Long {
            val len7 = second and 0x7f
            return when {
                len7 < 126 -> len7.toLong()
                len7 == 126 -> {
                    val hi = stream.readUnsignedByte()
                    val lo = stream.readUnsignedByte()
                    ((hi shl 8) or lo).toLong()
                }
                else -> {
                    var len = 0L
                    for (i in 0 until 8) len = (len shl 8) or stream.readUnsignedByte().toLong()
                    if (len < 0) throw FramePolicyViolation("payload length MSB set (claims > 2^63-1 bytes)")
                    len
                }
            }
        }
    }

    private lateinit var socket: Socket
    private lateinit var inStream: DataInputStream
    private lateinit var outStream: DataOutputStream

    /** Status of the last failed upgrade (0 when no HTTP response line arrived at all). */
    var lastUpgradeStatus: Int = 0
        private set

    /** The `error` value the relay named in that refusal, null when it named none. */
    var lastRelayCode: String? = null
        private set

    /**
     * Perform the TLS handshake (if enabled) + WebSocket upgrade. Returns true when
     * the upgrade succeeded.
     */
    fun connect(path: String): Boolean {
        try {
            if (useTls) {
                // M2b-3. Which trust anchors this connection may use is decided by TlsPolicy, and the
                // decision is recorded in logcat: a release build verifies the chain against the
                // platform store and the hostname against the certificate; only a debuggable build
                // accepts a certificate no anchor signed (the emulator test relay is self-signed).
                val mode = TlsPolicy.mode(debugBuild)
                val verifyHost = TlsPolicy.hostnameVerification(debugBuild)
                onLog("tls_mode: trust=$mode hostname_check=$verifyHost host=$host port=$port")
                socket = TlsPolicy.context(debugBuild).socketFactory.createSocket()
                TlsPolicy.apply(socket as SSLSocket, debugBuild)
                (socket as SSLSocket).connect(java.net.InetSocketAddress(host, port), connectTimeoutMs)
                // M3: the TCP path below sets soTimeout; the TLS path did not, so a peer that
                // accepted the connection and then said nothing could hold the handshake - and
                // the upgrade read - forever. Set before startHandshake so the handshake is
                // covered too; readBinary re-sets it per read.
                (socket as SSLSocket).soTimeout = connectTimeoutMs
                (socket as SSLSocket).startHandshake()
                onLog("tls_handshake:ok trust=$mode hostname_check=$verifyHost")
            } else {
                socket = Socket()
                socket.connect(java.net.InetSocketAddress(host, port), connectTimeoutMs)
                socket.soTimeout = connectTimeoutMs
                onLog("tcp_connect:ok timeout_ms=$connectTimeoutMs")
            }

            inStream = DataInputStream(socket.inputStream)
            outStream = DataOutputStream(socket.outputStream)

            // WebSocket upgrade request
            val nonce = ByteArray(16)
            SecureRandom().nextBytes(nonce)
            val key = Base64.getEncoder().encodeToString(nonce)

            val upgrade = buildString {
                append("GET $path HTTP/1.1\r\n")
                append("Host: $host:$port\r\n")
                append("Upgrade: websocket\r\n")
                append("Connection: Upgrade\r\n")
                append("Sec-WebSocket-Key: $key\r\n")
                append("Sec-WebSocket-Version: 13\r\n")
                append("\r\n")
            }
            outStream.write(upgrade.toByteArray(Charsets.US_ASCII))
            outStream.flush()
            // L3: the session id in the path is a bearer secret - whoever presents it first
            // joins the session - and logcat is a receipt people paste. Redact to the same
            // 12-char prefix convention the rest of the app uses for secret prefixes.
            onLog("ws_upgrade_sent:version=13 path=${loggablePath(path)}")

            // Read the HTTP response
            val response = readHttpLine(inStream)
            if (response == null || !response.startsWith("HTTP/1.1 101")) {
                // A join the relay refused is not a socket error, and the relay says why in the body it
                // sends with the status: `writeJSONError` in relay/server.go answers {"error":"<code>"}.
                // Reading that body is what lets the phone say "session not found on this relay" instead of
                // showing a status number a user cannot act on.
                lastUpgradeStatus = RelaySettings.statusCodeOf(response)
                val headers = mutableListOf<String>()
                while (true) {
                    val line = readHttpLine(inStream) ?: break
                    if (line.isEmpty()) break
                    headers.add(line)
                }
                val body = readErrorBody(RelaySettings.contentLengthOf(headers))
                lastRelayCode = RelaySettings.errorCodeOf(body)
                onLog(
                    "ws_upgrade:fail status=$lastUpgradeStatus headers=${headers.size} " +
                        "body_bytes=${body.length} relay_code=${lastRelayCode ?: "none"}",
                )
                return false
            }
            // Read remaining headers (skip until blank line)
            var acceptHeader: String? = null
            while (true) {
                val line = readHttpLine(inStream) ?: break
                if (line.isEmpty()) break
                onLog("ws_header: $line")
                if (line.substringBefore(':').trim().equals("sec-websocket-accept", ignoreCase = true)) {
                    acceptHeader = line.substringAfter(':').trim()
                }
            }
            // RFC 6455 §5.2.1 step 11: the client MUST close the connection unless
            // Sec-WebSocket-Accept is exactly Base64(SHA-1(key + GUID)). A 101 with a wrong
            // or missing accept is not a working WebSocket - it is what a transparent proxy
            // or an impersonator answers. Compared in constant time (MessageDigest.isEqual)
            // so the check is not itself a timing oracle. On failure the upgrade status is
            // reported (101, relay_code=none: the peer spoke HTTP but failed the handshake -
            // there is no relay error code to name).
            val expected = computeAccept(key).toByteArray(Charsets.US_ASCII)
            val actual = acceptHeader?.toByteArray(Charsets.US_ASCII)
            if (actual == null || !MessageDigest.isEqual(expected, actual)) {
                lastUpgradeStatus = RelaySettings.statusCodeOf(response)
                onLog("ws_upgrade:fail reason=accept_mismatch present=${acceptHeader != null}")
                return false
            }
            onLog("ws_upgrade:ok")
            return true
        } catch (e: Exception) {
            onLog("ws_connect:fail error=${e.javaClass.simpleName} message=${safe(e.message)}")
            return false
        }
    }

    /** Send a binary WebSocket frame (opcode 0x02, RFC 6455 §5.1 masked). */
    fun sendBinary(data: ByteArray) {
        val len = data.size
        val mask = ByteArray(4).also { SecureRandom().nextBytes(it) }
        val masked = ByteArray(len).also {
            for (i in it.indices) it[i] = (data[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        val header = when {
            len < 126 -> {
                byteArrayOf(0x82.toByte(), (len or 0x80).toByte()) + mask + masked
            }
            len < 0x10000 -> {
                byteArrayOf(0x82.toByte(), (126 or 0x80).toByte(), (len ushr 8).toByte(), len.toByte()) + mask + masked
            }
            else -> {
                // 127 form: EIGHT length bytes, big-endian (RFC 6455 §5.2). The old code wrote
                // only the low four - a latent malformed frame for any payload >= 64 KiB.
                // Shifts run through a Long because an Int shift count is masked to 5 bits
                // (ushr 32 == ushr 0 in Kotlin/Java).
                val wide = len.toLong()
                byteArrayOf(0x82.toByte(), (127 or 0x80).toByte()) +
                    byteArrayOf(
                        (wide ushr 56).toByte(),
                        (wide ushr 48).toByte(),
                        (wide ushr 40).toByte(),
                        (wide ushr 32).toByte(),
                        (wide ushr 24).toByte(),
                        (wide ushr 16).toByte(),
                        (wide ushr 8).toByte(),
                        wide.toByte(),
                    ) + mask + masked
            }
        }
        outStream.write(header)
        outStream.flush()
        onLog("ws_send_binary:bytes=${data.size}")
    }

    /** Read a binary WebSocket frame with a timeout (milliseconds).
     *  Skips text frames (relay control/error messages) and returns the next binary frame.
     *  Handles continuation frames (fin=0) by accumulating fragments.
     *  Returns null on timeout, on a relay close frame (terminal - the session is over), or
     *  on a frame policy violation (answered with a 1008 close - §5.4.5). Socket errors
     *  throw: the caller degrades. */
    fun readBinary(timeoutMs: Long): ByteArray? {
        socket.soTimeout = timeoutMs.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
        var fragments = mutableListOf<ByteArray>()
        var accumulated = 0L
        var fragmentCap = MAX_BINARY_FRAME.toLong()
        try {
            while (true) {
                val first = inStream.readUnsignedByte()
                val second = inStream.readUnsignedByte()
                val fin = first and 0x80 != 0
                val opcode = first and 0x0f
                val payloadLen = readPayloadLength(inStream, second)

                // Control frames (§5.5): payload <= 125 bytes, never fragmented.
                if (opcode >= 0x08) {
                    if (!fin) throw FramePolicyViolation("fragmented control frame opcode=$opcode")
                    if (payloadLen > 125) throw FramePolicyViolation("control opcode=$opcode length=$payloadLen > 125")
                    val payload = readMaskedPayload(second, payloadLen.toInt())
                    if (opcode == 0x08) {
                        // A close is terminal: waiting out the ack timeout for a frame that
                        // can no longer arrive would only misreport the failure.
                        val code = if (payload.size >= 2) {
                            ((payload[0].toInt() and 0xff) shl 8) or (payload[1].toInt() and 0xff)
                        } else {
                            0
                        }
                        onLog("ws_frame:close code=$code")
                        return null
                    }
                    onLog("ws_frame:control opcode=$opcode bytes=${payload.size}") // ping/pong: consume, ignore
                    continue
                }

                // Fragmented data message: the first fragment carries the data opcode with
                // fin=0, continuations carry opcode 0. The relay does not fragment (its
                // frames are small), so this path is defensive - the caps bound one fragment
                // and the reassembled total alike, because N fragments of cap bytes each are
                // still N*cap bytes of allocation.
                if (opcode == 0x00 || !fin) {
                    when (opcode) {
                        0x01, 0x02 -> {
                            fragmentCap = if (opcode == 0x01) MAX_TEXT_FRAME.toLong() else MAX_BINARY_FRAME.toLong()
                            fragments = mutableListOf()
                            accumulated = 0L
                        }
                        0x00 -> {
                            if (fragments.isEmpty()) throw FramePolicyViolation("continuation with no fragment in progress")
                        }
                        else -> throw FramePolicyViolation("fragmented frame with opcode=$opcode")
                    }
                    if (payloadLen > fragmentCap) throw FramePolicyViolation("fragment length $payloadLen > cap $fragmentCap")
                    accumulated += payloadLen
                    if (accumulated > fragmentCap) throw FramePolicyViolation("reassembled total $accumulated > cap $fragmentCap")
                    val data = readMaskedPayload(second, payloadLen.toInt())
                    fragments.add(data)
                    if (fin) {
                        val result = ByteArray(accumulated.toInt())
                        var offset = 0
                        for (frag in fragments) {
                            System.arraycopy(frag, 0, result, offset, frag.size)
                            offset += frag.size
                        }
                        onLog("ws_frame:ok bytes=${result.size} (reassembled ${fragments.size} fragments)")
                        return result
                    }
                    onLog("ws_frame:fragment opcode=$opcode bytes=${data.size}")
                    continue
                }

                // Single text frame (opcode=1): relay control/error messages. Capped at the
                // §5.4 text limit; the content is logged only in a debug build (L4: in a
                // release build a text frame's contents are not this app's to spill).
                if (opcode == 0x01) {
                    if (payloadLen > MAX_TEXT_FRAME) throw FramePolicyViolation("text frame $payloadLen > $MAX_TEXT_FRAME")
                    val data = readMaskedPayload(second, payloadLen.toInt())
                    if (debugBuild) {
                        onLog("ws_frame:text payload=${String(data, Charsets.UTF_8)}")
                    } else {
                        onLog("ws_frame:text bytes=${data.size}")
                    }
                    continue
                }

                if (opcode == 0x02) {
                    if (payloadLen > MAX_BINARY_FRAME) throw FramePolicyViolation("binary frame $payloadLen > $MAX_BINARY_FRAME")
                    val data = readMaskedPayload(second, payloadLen.toInt())
                    onLog("ws_frame:ok bytes=${data.size}")
                    return data
                }

                // Reserved/unknown opcode on a final frame: not answered with a close (the
                // peer may simply be wrong); give up on this read, as the old code did.
                onLog("ws_frame:fail opcode=$opcode expected=2")
                return null
            }
        } catch (e: FramePolicyViolation) {
            // §5.4.5: a frame that breaks the wire policy is answered with 1008 and the
            // connection ends. The socket is closed here so nothing more is read from the
            // peer that just lied about its framing; exchange()'s finally close() no-ops.
            onLog("ws_frame:policy_violation reason=${safe(e.message)}")
            sendClose(1008)
            try {
                socket.close()
            } catch (e: Exception) { /* already tearing down */ }
            return null
        }
    }

    fun close() {
        try {
            sendClose(1000) // normal closure
        } catch (e: Exception) { /* ignore close errors */ }
        try { socket.close() } catch (e: Exception) {}
        onLog("ws_close:ok")
    }

    /**
     * Send a masked close frame (§5.5.1 status code, no reason phrase). §5.1: a client MUST
     * mask every frame it sends - the hand-built close frame this used to emit was unmasked,
     * which a strict server would have treated as a protocol error.
     */
    private fun sendClose(code: Int) {
        val payload = byteArrayOf(((code ushr 8) and 0xff).toByte(), (code and 0xff).toByte())
        val mask = ByteArray(4).also { SecureRandom().nextBytes(it) }
        val masked = ByteArray(payload.size).also {
            for (i in it.indices) it[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        outStream.write(byteArrayOf(0x88.toByte(), (0x80 or payload.size).toByte()) + mask + masked)
        outStream.flush()
    }

    /**
     * Read [len] payload bytes plus the 4-byte mask key when the mask bit is set, unmasking
     * defensively (a server MUST NOT mask per §5.1, but this client unmasks anyway).
     * readFully, not read(): a short read would silently zero-fill the tail of the buffer
     * and hand the caller a frame that is not what the wire said.
     */
    private fun readMaskedPayload(second: Int, len: Int): ByteArray {
        val mask = if (second and 0x80 != 0) ByteArray(4).also { inStream.readFully(it) } else null
        val data = ByteArray(len)
        inStream.readFully(data)
        if (mask != null) {
            for (i in data.indices) data[i] = (data[i].toInt() xor mask[i % 4].toInt()).toByte()
        }
        return data
    }

    /** The upgrade path with any session_id redacted to a 12-char prefix (L3). The full id
     *  is a bearer secret; an id shorter than 16 chars is redacted whole rather than leaked
     *  in part. */
    private fun loggablePath(path: String): String =
        SESSION_ID_IN_PATH.replace(path) { m ->
            val id = m.groupValues[1]
            "session_id=" + (if (id.length >= 16) id.take(12) + "..." else "(redacted)")
        }

    private fun readHttpLine(stream: DataInputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = stream.readByte()
            if (b == '\r'.code.toByte()) continue
            if (b == '\n'.code.toByte()) return sb.toString()
            // NOT dead code (O12, re-reviewed 2026-12-24): readByte() returns a *signed*
            // Byte, so bytes 0x80-0xFF arrive negative and are rejected here - HTTP header
            // grammar is ASCII. EOF never reaches this line: readByte() throws EOFException.
            if (b < 0) return null
            sb.append(b.toChar())
        }
    }

    private fun safe(message: String?): String = message?.replace('\n', ' ')?.take(120) ?: ""

    /**
     * Read the body the relay sent with a refused upgrade, up to [length] bytes and never more than 512:
     * the relay's own error bodies are one flat JSON object, so anything larger is not what this client
     * expects and is dropped rather than trusted.
     */
    private fun readErrorBody(length: Int): String {
        if (length <= 0) return ""
        val cap = minOf(length, 512)
        val bytes = ByteArray(cap)
        var read = 0
        while (read < cap) {
            val n = try {
                inStream.read(bytes, read, cap - read)
            } catch (e: Exception) {
                -1
            }
            if (n <= 0) break
            read += n
        }
        return String(bytes, 0, read, Charsets.US_ASCII)
    }
}