// The relay address this phone dials, and what the phone tells the user when the session it was
// handed is not on that relay.
//
// PROTOCOL.md §6.2(d): "The phone app ignores any relay URL embedded in a QR code. It connects only
// to the relay address configured in the phone app's settings." So the address lives here, in the
// app's own private settings, and no part of the pairing path takes an address from QR text - the
// §4.8 payload has no relay field, and `Qr.parse` refuses a payload that carries anything after the
// origin and expiry fields.
//
// The grammar mirrors the extension's (`extension/protocol/relay-settings.js`, which hands every
// typed value to `checkRelayUrl` in `extension/protocol/relay-client.js`): host and port only,
// wss/https always, ws/http only for a loopback host and only when the caller has made the explicit
// development decision. The two stacks are separate implementations of one rule, and the accept/reject
// table in `tests/jvm/com/pockpass/android/RelaySettingsTest.kt` is the place where a divergence between
// them would show up as a failing test rather than as two products that behave differently.
//
// What is stored here is an address, not a secret: §6.5 keeps the relay token on the PC, and the phone
// never holds it, so this file has no token to protect.
package com.pockpass.android

import android.content.Context
import java.net.URI
import java.net.URISyntaxException

/** A relay the phone will dial. */
class RelayEndpoint(
    val host: String,
    val port: Int,
    val secure: Boolean,
) {
    val scheme: String = if (secure) "wss" else "ws"
    val url: String = "$scheme://$host:$port"
    fun hostPort(): String = "$host:$port"
    override fun toString(): String = url
}

/** A relay address that cannot be used. [code] is the logcat token; [userMessage] is what a user reads. */
class RelaySettingException(val code: String, val userMessage: String) : Exception(userMessage)

/** Where the address a launch ended up dialling came from, and why a launch may dial nothing. */
class RelayResolution(
    val endpoint: RelayEndpoint?,
    val source: String,
    val code: String,
    val userMessage: String,
)

object RelaySettings {
    const val PREFS_NAME = "pockpass_relay"
    const val KEY_RELAY_URL = "relay_url"

    /** The relay's own answer when the session id in the join is not one it knows (§5.3). */
    const val CODE_SESSION_UNAVAILABLE = "session_unavailable"
    const val CODE_SESSION_EXPIRED = "session_expired"
    const val MSG_SESSION_NOT_FOUND = "session not found on this relay"

    /** The same set the extension's `LOOPBACK_HOSTS` holds. */
    val LOOPBACK_HOSTS: Set<String> = setOf("127.0.0.1", "localhost", "::1")

    /**
     * The Android emulator's alias for the host machine's loopback interface. It is not a loopback
     * address - it is a NAT alias - so it is kept out of LOOPBACK_HOSTS and honoured only when the
     * caller says it is a debug build. The alternative (making the emulator demo speak TLS) is the
     * proxy item in `docs/MILESTONES.md` M2b-10; until that exists this is the one cleartext path
     * the phone takes, and it is labelled as such in every log line that uses it.
     */
    val EMULATOR_HOST_ALIASES: Set<String> = setOf("10.0.2.2")

    /** Sources a resolved relay address can come from. Logged on every launch. */
    const val SOURCE_STORED = "phone_settings"
    const val SOURCE_LAUNCH_EXTRA = "debug_launch_extra"
    const val SOURCE_HARNESS = "debug_harness_host_port_extra"
    const val SOURCE_DEBUG_DEFAULT = "debug_emulator_default"
    const val SOURCE_NONE = "none"

    /**
     * Validate and canonicalise one typed or stored address.
     *
     * @param allowCleartextLoopback true only for a debuggable build: it is what lets
     *                               `ws://127.0.0.1` and `ws://10.0.2.2` be dialled at all.
     */
    fun parse(raw: String?, allowCleartextLoopback: Boolean): RelayEndpoint {
        val typed = raw?.trim() ?: ""
        if (typed.isEmpty()) {
            throw RelaySettingException("relay_url_required", "no relay address is configured on this phone")
        }
        val uri = try {
            URI(typed)
        } catch (e: URISyntaxException) {
            throw RelaySettingException("invalid_url", "the relay address is not a URL")
        } catch (e: IllegalArgumentException) {
            // URI rejects an out-of-range port here rather than handing it back.
            throw RelaySettingException("invalid_port", "the relay address has a port out of range")
        }

        val scheme = (uri.scheme ?: "").lowercase()
        val secure = when (scheme) {
            "wss", "https" -> true
            "ws", "http" -> false
            else -> throw RelaySettingException(
                "unsupported_scheme",
                "the relay address must start with wss:// or ws://",
            )
        }

        // Brackets are the spelling of an IPv6 literal, not part of the host: without stripping them
        // the "::1" entry in LOOPBACK_HOSTS could never match, which is the same bug the extension's
        // checkRelayUrl comment records.
        val host = (uri.host ?: "").replace("[", "").replace("]", "").lowercase()
        if (host.isEmpty()) throw RelaySettingException("invalid_host", "the relay address has no host")
        if (uri.userInfo != null) {
            throw RelaySettingException("no_userinfo", "a relay address has no username or password")
        }
        val path = uri.path ?: ""
        if (path.isNotEmpty() && path != "/") {
            throw RelaySettingException("no_path", "a relay address is host and port only")
        }
        if (uri.query != null) throw RelaySettingException("no_query", "a relay address has no query string")
        if (uri.fragment != null) throw RelaySettingException("no_fragment", "a relay address has no fragment")

        var port = uri.port
        if (port == -1) port = if (secure) 443 else 80
        if (port < 1 || port > 65535) throw RelaySettingException("invalid_port", "the relay port is out of range")

        if (!secure) {
            val loopbackish = LOOPBACK_HOSTS.contains(host) ||
                (allowCleartextLoopback && EMULATOR_HOST_ALIASES.contains(host))
            if (!loopbackish) {
                throw RelaySettingException(
                    "cleartext_host_refused",
                    "a plaintext relay is only allowed for a loopback host",
                )
            }
            if (!allowCleartextLoopback) {
                throw RelaySettingException(
                    "cleartext_requires_debug_build",
                    "this release build will not dial a cleartext relay",
                )
            }
        }
        return RelayEndpoint(host, port, secure)
    }

    /**
     * Resolve which address a launch dials. Kept free of Android types so the precedence is testable
     * on a plain JVM: `MainActivity` supplies the four values and logs the result.
     *
     * In a release build (`debugBuild = false`) the only address the phone will dial is the one the user
     * saved in this app's settings: a launch extra naming another relay is ignored, and with nothing
     * saved the phone dials nothing and says so. That is §6.2(d) read strictly - the QR cannot name a
     * relay, and neither can an intent.
     *
     * In a debuggable build the developer paths are open as well, in this order: an address spelled on
     * this launch (`--es relay_url`), then the host/port pair a test harness passes (`--es relay_host
     * --es relay_port`), then the emulator default. An address the dial path refuses is reported as a
     * refusal and never falls through to another address, because dialling a relay the user did not name
     * is exactly the confusion §6.2(d) exists to avoid.
     */
    fun resolve(
        typedUrl: String?,
        hostExtra: String?,
        portExtra: Int?,
        storedUrl: String?,
        debugBuild: Boolean,
    ): RelayResolution {
        nonEmpty(storedUrl)?.let { return decide(it, SOURCE_STORED, debugBuild) }
        if (!debugBuild) {
            return RelayResolution(null, SOURCE_NONE, "relay_not_configured", MSG_NOT_CONFIGURED)
        }
        nonEmpty(typedUrl)?.let { return decide(it, SOURCE_LAUNCH_EXTRA, debugBuild) }
        nonEmpty(hostExtra)?.let { return decide(wsSpelling(it, portExtra), SOURCE_HARNESS, debugBuild) }
        return decide(wsSpelling(DEFAULT_DEBUG_HOST, DEFAULT_DEBUG_PORT), SOURCE_DEBUG_DEFAULT, debugBuild)
    }

    private fun nonEmpty(value: String?): String? = value?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * One candidate decides the launch. An address the dial path refuses is reported as a refusal: the
     * phone does not try a different relay behind the user's back.
     */
    private fun decide(raw: String, source: String, debugBuild: Boolean): RelayResolution = try {
        RelayResolution(parse(raw, debugBuild), source, "", "")
    } catch (e: RelaySettingException) {
        RelayResolution(null, SOURCE_NONE, e.code, e.userMessage)
    }

    /** The harness extras are a host and a port, not a URL; spell them as one so they meet `parse`. */
    fun wsSpelling(host: String, port: Int?): String {
        val portPart = if (port == null) "" else ":$port"
        return "ws://$host$portPart"
    }

    /** The saved address exactly as stored, unvalidated: `resolve` is what validates it. */
    fun rawStored(context: Context): String? = prefs(context).getString(KEY_RELAY_URL, null)

    /** Read the saved address. Returns null when nothing is saved; throws when what is saved is refused. */
    fun stored(context: Context, debugBuild: Boolean): RelayEndpoint? {
        val saved = rawStored(context) ?: return null
        return parse(saved, debugBuild)
    }

    /** Save an address after validating it, so a saved value is never something the dial path would refuse. */
    fun store(context: Context, raw: String?, debugBuild: Boolean): RelayEndpoint {
        val endpoint = parse(raw, debugBuild)
        // commit(), not apply(): this value decides which host the next launch dials, and apply()
        // writes on a background thread. A process killed between the tap and the flush would leave
        // the phone dialing the address the user just replaced. M2b-2 measured this on an emulator.
        prefs(context).edit().putString(KEY_RELAY_URL, endpoint.url).commit()
        return endpoint
    }

    fun clear(context: Context) {
        prefs(context).edit().remove(KEY_RELAY_URL).commit()
    }

    /**
     * Turn a relay error code into the sentence a user sees.
     *
     * The relay answers `session_unavailable` for a session it has never heard of and for one that has
     * expired, and says which it is not (§9, `relay/server.go`: "One answer for unknown and expired:
     * do not disclose which"). The phone repeats that ambiguity: "session not found on this relay" is
     * true whether the user typed the wrong relay address or the QR simply went stale, and the phone
     * does not claim to know which happened.
     */
    fun relayMessage(code: String): String = when (code) {
        CODE_SESSION_UNAVAILABLE, CODE_SESSION_EXPIRED -> MSG_SESSION_NOT_FOUND
        "origin_rejected" -> "this relay refused a phone connection that carried an Origin header"
        "extension_attached" -> "another extension is already attached to this session"
        // §9 promises the phone a loud "session already claimed, possible interception" error when
        // its join is rejected: the sentence carries the warning, not just the bare fact.
        "phone_attached" -> "session already claimed, possible interception - another phone joined this session first"
        "no_extension_attached" -> "no extension is attached to this session on this relay"
        "auth_failed" -> "the extension was not authenticated by this relay"
        "connect_rate_limited" -> "this relay is refusing new connections right now"
        else -> "the relay refused the connection"
    }

    /**
     * The numeric status of an upgrade response line (`HTTP/1.1 403 Forbidden` -> 403). Kept here rather
     * than in `WsClient` so a plain JVM test can cover it: the socket layer is not reachable from a unit
     * test, the grammar of what the relay answers is.
     */
    fun statusCodeOf(statusLine: String?): Int {
        val parts = statusLine?.trim()?.split(' ') ?: return 0
        if (parts.size < 2) return 0
        return parts[1].toIntOrNull() ?: 0
    }

    /** `Content-Length` from the header lines of an upgrade response, 0 when the relay sent none. */
    fun contentLengthOf(headerLines: List<String>): Int {
        for (line in headerLines) {
            val name = line.substringBefore(':', "").trim().lowercase()
            if (name == "content-length") {
                return line.substringAfter(':', "").trim().toIntOrNull() ?: 0
            }
        }
        return 0
    }

    /**
     * The `error` value out of the relay's JSON error body (`{"error":"session_unavailable"}`).
     *
     * `writeJSONError` in `relay/server.go` is the only writer of this body, and it emits a flat object
     * with one key, so a scan for that key is enough - and it is deliberately narrower than a JSON parser,
     * which would let a hostile body grow a field this phone then believed. Only [a-z_] runs are read, and
     * nothing longer than 64 characters is returned, so whatever arrives cannot become a log line carrying
     * payload.
     */
    fun errorCodeOf(body: String): String? {
        val marker = body.indexOf("\"error\":")
        if (marker < 0) return null
        val rest = body.substring(marker + "\"error\":".length)
        val opened = rest.indexOf('"')
        if (opened < 0) return null
        val closing = rest.indexOf('"', opened + 1)
        if (closing < 0) return null
        val candidate = rest.substring(opened + 1, closing)
        if (candidate.isEmpty() || candidate.length > 64) return null
        // Underscore is not a lowercase letter, so it has to be admitted by name: the relay's own codes
        // are snake_case (session_unavailable, origin_rejected).
        if (!candidate.all { it == '_' || (it.isLetter() && it.isLowerCase()) }) return null
        return candidate
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    const val MSG_NOT_CONFIGURED = "no relay address is configured on this phone"
    const val DEFAULT_DEBUG_HOST = "10.0.2.2"
    const val DEFAULT_DEBUG_PORT = 8080
}
