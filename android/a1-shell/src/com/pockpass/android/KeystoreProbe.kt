// A-1 Android shell: keystore probe that writes every keystore entry name and algorithm
// to logcat, so the receipt can prove the phone's keystore is reachable.
//
// DRAFT (Phase 4). No secrets are stored or logged: only the entry alias and algorithm are
// printed. (2026-12-24 review: this header used to add "the credential itself is generated
// from SecureRandom and never touches storage" - stale since run 16/M2b-7 removed credential
// generation; credentials are user-typed now, see PairingSequence. The probe lists keystore
// entries only; it reads no credential material.)
package com.pockpass.android

import java.security.KeyStore

class KeystoreProbe {
    companion object {
        /** Probe the Android keystore and log every entry. */
        @JvmStatic
        fun run(say: (String, String, String) -> Unit) {
            try {
                val ks = KeyStore.getInstance("AndroidKeyStore")
                ks.load(null)
                val aliases = ks.aliases()
                var count = 0
                while (aliases.hasMoreElements()) {
                    val alias = aliases.nextElement() as String
                    val entry = ks.getEntry(alias, null)
                    val algo = entry?.javaClass?.simpleName ?: "null"
                    say("keystore", "info", "entry=$alias algo=$algo")
                    count++
                }
                say("keystore", "ok", "entries=$count")
            } catch (e: Exception) {
                say("keystore", "fail", "error=${e.javaClass.simpleName} message=${safe(e.message)}")
            }
        }

        private fun safe(message: String?): String =
            message?.replace('\n', ' ')?.take(120) ?: ""
    }
}
