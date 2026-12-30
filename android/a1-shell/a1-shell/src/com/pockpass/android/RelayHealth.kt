package com.pockpass.android

import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import javax.net.ssl.SSLException

/**
 * Run 15 §4: the Test connection action, and the only thing it is.
 *
 * One GET to the relay's /health endpoint - the endpoint `relay/server.go` serves under
 * PROTOCOL.md §5.5, and the same one the relay's own container healthcheck polls. A 200 whose
 * body carries the health object means: the address resolved, the transport completed (TLS for a
 * wss/https relay, plain HTTP for the loopback debug path) and a Pockpass relay is listening.
 *
 * What it deliberately is not: a pairing. No session is created, no wire byte is written, and no
 * token or credential travels - /health takes neither. The Run 15 brief (§4) requires that a
 * connection test must not send or receive a real password; the simplest way to honour that is to
 * ask the one question that involves no secret at all, and to say plainly what the answer proves.
 *
 * The check runs on the caller's thread, never on the main thread, never retries, and never keeps
 * a connection open. Certificate validation is the platform's default and is not touched: there is
 * no trust-all path here, and a TLS failure is reported as a failure.
 */
object RelayHealth {

    /** One check's verdict. [code] is the logcat token; [message] is what a person reads. */
    class Result(val ok: Boolean, val code: String, val message: String)

    /**
     * Timeouts for the one-shot check. Long enough for a slow mobile network to answer, short
     * enough that the button comes back without a person waiting on a dead address.
     */
    const val CONNECT_TIMEOUT_MS = 10_000
    const val READ_TIMEOUT_MS = 10_000

    /**
     * The health URL of a validated endpoint: the same host and port, the http(s) spelling of the
     * scheme (wss becomes https, ws becomes http), the path /health. [RelayEndpoint] has already
     * refused every address shape this must not see - userinfo, query, fragment, a path, a
     * non-loopback plaintext host - so there is nothing left to sanitise here.
     */
    fun healthUrl(endpoint: RelayEndpoint): String {
        val httpScheme = if (endpoint.secure) "https" else "http"
        // An IPv6 literal needs its brackets back: RelaySettings.parse strips them, and
        // "http://::1:8080/health" is not a URL. The extension's canonicalise comment records
        // the same bracket rule.
        val host = if (endpoint.host.contains(':')) "[${endpoint.host}]" else endpoint.host
        return "$httpScheme://$host:${endpoint.port}/health"
    }

    /**
     * Classify one response. Pure, so the accept/refuse table is unit-testable without a network:
     * only HTTP 200 with the health body this app expects is a success, and every other answer is
     * a failure with the status named - "the host answered but it is not the relay" and "the host
     * did not answer" are different problems for a person to fix, and the message says which.
     */
    fun classify(status: Int, body: String?): Result = when {
        status != 200 -> Result(
            false,
            "health_status_$status",
            "the host answered HTTP $status. The address is reachable, but this is not a Pockpass relay health response.",
        )
        body != null && body.contains("\"status\":\"ok\"") -> Result(
            true,
            "health_ok",
            "the relay answered /health: the address resolves, the transport completed and a Pockpass relay is listening. Nothing was paired and no credential was sent.",
        )
        else -> Result(
            false,
            "health_unexpected_body",
            "the host answered HTTP 200, but the body was not the health response a Pockpass relay sends.",
        )
    }

    /** The live check with the default timeouts. */
    fun check(endpoint: RelayEndpoint): Result = check(endpoint, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS)

    /**
     * The live check: one GET, two timeouts, no redirect followed (a relay that redirects /health
     * is not answering /health), no retry. Never throws: every failure comes back as a [Result]
     * with the failure named, so the caller has exactly one path to show.
     */
    fun check(endpoint: RelayEndpoint, connectTimeoutMs: Int, readTimeoutMs: Int): Result {
        // healthUrl is built from a RelayEndpoint, which RelaySettings.parse has already validated
        // down to scheme, host and port, so the URL constructor cannot fail here.
        val url = URL(healthUrl(endpoint))
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "GET"
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = false
            val status = conn.responseCode
            return classify(status, readBody(conn))
        } catch (e: SocketTimeoutException) {
            return Result(
                false,
                "health_timeout",
                "the relay did not answer within ${connectTimeoutMs / 1000} seconds. It may be down, or the address may be wrong.",
            )
        } catch (e: SSLException) {
            return Result(
                false,
                "health_tls_failed",
                "the TLS handshake with the relay failed. The address may need a certificate this device does not trust.",
            )
        } catch (e: UnknownHostException) {
            return Result(
                false,
                "health_host_unknown",
                "the relay host could not be resolved. Check the address.",
            )
        } catch (e: IOException) {
            return Result(
                false,
                "health_unreachable",
                "the relay could not be reached. It may be down, or a firewall may be blocking the address.",
            )
        } finally {
            conn.disconnect()
        }
    }

    /** The response body, error body included when the status line carries no stream of its own. */
    private fun readBody(conn: HttpURLConnection): String? = try {
        conn.inputStream.bufferedReader().use { it.readText() }
    } catch (e: IOException) {
        try {
            conn.errorStream?.bufferedReader()?.use { it.readText() }
        } catch (e2: IOException) {
            null
        }
    }
}
