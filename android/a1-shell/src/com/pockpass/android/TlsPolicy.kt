// A-1 Android shell: which TLS trust anchors a connection to the relay may use.
//
// M2b-3. A release build uses the platform trust store and verifies the hostname against the
// certificate. A debuggable build additionally trusts user-installed certificates (the throwaway
// CA for test relays) via `network_security_config` <debug-overrides>; the platform reads this file
// when the APK is debuggable and injects the user store into the default SSLContext.
//
// `WsClient` asks this object for its SSLContext and for the socket parameters;
// `TlsPolicyTest` runs a real handshake against a throwaway certificate and shows the release path
// refusing it, so "the trust-everything path is unreachable in a release build" is a measurement
// rather than a reading of `WsClient`. Nothing here imports an Android type, so the same code the
// APK runs is what the JVM test exercises.
//
// Key design: both debug and release return `SSLContext.getDefault()`, which on Android respects
// `network_security_config`. The debug-only difference is that `endpointIdentificationAlgorithm`
// is set to `null` on the SSLSocket before the handshake, allowing self-signed certificates whose
// CN does not match the connection target (the throwaway CA's leaf cert is typically CN=relay.invalid
// or similar). The network_security_config debug-overrides supply the trust anchor; the null
// endpoint ID handles the name mismatch. Both are required for the throwaway CA path and both are
// unreachable in a release build.
package com.pockpass.android

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

object TlsPolicy {
    /** Platform trust anchors + HTTPS hostname verification. The only mode a release build gets. */
    const val SYSTEM: String = "system"

    /**
     * Debug mode: trusts user-installed CAs (via network_security_config debug-overrides on Android)
     * and skips hostname verification (null endpoint ID algorithm).
     * Reachable only when the APK is debuggable.
     */
    const val DEBUG_TRUST_USER_CA: String = "debug_trust_user_ca"

    fun mode(debugBuild: Boolean): String = if (debugBuild) DEBUG_TRUST_USER_CA else SYSTEM

    /**
     * Hostname verification is on exactly when the trust anchors are the platform's (release).
     * In debug mode the endpoint ID is cleared because the throwaway CA's leaf cert typically has
     * a CN that does not match the relay address; the trust anchor comes from network_security_config
     * debug-overrides, not from hostname matching. `null` means the algorithm is cleared,
     * which is the only way an SSLSocket stops checking the name.
     */
    fun endpointIdentificationAlgorithm(debugBuild: Boolean): String? = if (debugBuild) null else "HTTPS"

    fun hostnameVerification(debugBuild: Boolean): Boolean = endpointIdentificationAlgorithm(debugBuild) != null

    /**
     * The context `WsClient` connects with. Both debug and release return the platform default,
     * which on Android respects `network_security_config` (debug-overrides inject the user store).
     * A release build therefore gets system anchors only; a debug build gets system + user.
     */
    fun context(debugBuild: Boolean): SSLContext = SSLContext.getDefault()

    /** Set before the handshake: an SSLSocket reads these parameters when the handshake starts. */
    fun apply(ssl: SSLSocket, debugBuild: Boolean) {
        val params = ssl.sslParameters
        params.endpointIdentificationAlgorithm = endpointIdentificationAlgorithm(debugBuild)
        ssl.sslParameters = params
    }
}
