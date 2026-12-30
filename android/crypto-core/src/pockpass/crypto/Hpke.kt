// HPKE and the exporter-keyed ack, Kotlin side (PROTOCOL.md §4.5-§4.7, §11.4).
//
// DRAFT (Phase 2). Bouncy Castle is the Phase 2 library: the app-facing `android.crypto.hpke`
// classes are API level 37 (§3.1), so they are not available on the API levels this spec
// targets. The three Bouncy Castle behaviours the cross-implementation gate measured (decision
// D22) are encoded here so the draft cannot drift into them later:
//
//   1. `deriveKeyPair` returns the clamped X25519 scalar, which differs from the RFC's printed
//      private key. Everything this protocol exchanges is bound to the public key, so private
//      key bytes are never compared across libraries.
//   2. `AEAD(mode, key, nonce)` is stateful: its sequence number advances per operation. A new
//      instance is created for every seal and every open.
//   3. `AEAD.seal`/`open` work on ciphertext||tag. The §4.7 wire frame is
//      `nonce(12) || ciphertext || tag(16)`, so the nonce is prepended and stripped here.
package pockpass.crypto

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.AEAD
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.hpke.HPKEContext
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation

class HpkeException(code: String) : Rejection(code)

/** `enc || ciphertext`, the §5.4.3 E2E binary frame the relay forwards opaquely. */
data class SealedFrame(val encHex: String, val ciphertextHex: String) {
    val frameHex: String get() = encHex + ciphertextHex
    val frameLengthBytes: Int get() = (encHex.length + ciphertextHex.length) / 2
}

/**
 * The one ciphersuite the protocol allows: DHKEM_X25519_HKDF_SHA256 / HKDF_SHA256 /
 * AES_256_GCM, base mode (§11.4). Nothing else can be selected through this engine.
 */
object Hpke {
    const val KEM_ID: Int = 0x0020
    const val KDF_ID: Int = 0x0001
    const val AEAD_ID: Int = 0x0002
    const val ENC_BYTES: Int = 32
    const val TAG_BYTES: Int = 16

    /** §4.7 ack derivation. */
    const val EXPORTER_CONTEXT: String = "pockpass-ack-exporter"
    const val EXPORTER_LENGTH: Int = 32

    private fun suite(): HPKE = suite(KEM_ID, KDF_ID, AEAD_ID)

    /**
     * Raw ciphersuite constructor, used only by the vector harness to reproduce the RFC 9180
     * Appendix A vectors, which include AES_128_GCM. No protocol path may call it: every
     * seal/open/export in this file goes through `suite()`, so a negotiated downgrade has
     * nowhere to live.
     */
    fun suite(kemId: Int, kdfId: Int, aeadId: Int): HPKE = HPKE(
        HPKE.mode_base,
        kemId.toShort(),
        kdfId.toShort(),
        aeadId.toShort(),
    )

    /**
     * §4.5 sender context, exposed for the same reason `recipientContext` is: §4.7 makes the ack
     * key the exporter of the context the credential was *sealed* with, so a phone that verifies
     * the ack it receives has to hold its own sender context.
     */
    fun senderContext(publicKeyHex: String, ikmEHex: String, info: ByteArray): HPKEContextWithEncapsulation {
        val hpke = suite()
        val keyPairE = deriveKeyPair(hpke, ikmEHex)
        return try {
            hpke.setupBaseS(hpke.deserializePublicKey(Bytes.fromHex(publicKeyHex)), info, keyPairE)
        } catch (e: Exception) {
            throw HpkeException("setup_base_s")
        }
    }

    /** §4.5 sender (phone): seal a credential for the extension public key. */
    fun seal(publicKeyHex: String, ikmEHex: String, info: ByteArray, plaintext: ByteArray): SealedFrame =
        seal(senderContext(publicKeyHex, ikmEHex, info), plaintext)

    /** Seal with a sender context the caller holds, so the §4.7 export comes from that context. */
    fun seal(context: HPKEContextWithEncapsulation, plaintext: ByteArray): SealedFrame {
        val enc = context.encapsulation
        if (enc.size != ENC_BYTES) {
            throw HpkeException("enc_length")
        }
        val ciphertext = try {
            context.seal(ByteArray(0), plaintext)
        } catch (e: Exception) {
            throw HpkeException("seal")
        }
        return SealedFrame(Bytes.toHex(enc), Bytes.toHex(ciphertext))
    }

    /** §4.6 recipient (extension): open the single credential frame. */
    fun open(
        privateKeyHex: String,
        publicKeyHex: String,
        encHex: String,
        info: ByteArray,
        ciphertextHex: String,
    ): ByteArray = open(recipientContext(suite(), privateKeyHex, publicKeyHex, encHex, info), ciphertextHex)

    /**
     * Opens with a context the caller holds. The replay defence of §10.5 is a property of the
     * context, not of HPKE as a whole: the extension keeps exactly one recipient context per
     * session and wipes the private key after the first open, so a second open *on that context*
     * must fail.
     */
    fun open(context: HPKEContext, ciphertextHex: String): ByteArray =
        try {
            context.open(ByteArray(0), Bytes.fromHex(ciphertextHex))
        } catch (e: HpkeException) {
            throw e
        } catch (e: Exception) {
            throw HpkeException("open")
        }

    /** The recipient context, exposed so a caller can export from the context it opened with. */
    fun recipientContext(
        privateKeyHex: String,
        publicKeyHex: String,
        encHex: String,
        info: ByteArray,
    ): HPKEContext = recipientContext(suite(), privateKeyHex, publicKeyHex, encHex, info)

    /**
     * §4.7: the ack key is the exporter of the *same* recipient context the credential was
     * opened with, over context `"pockpass-ack-exporter"`, length 32.
     */
    fun ackKey(
        privateKeyHex: String,
        publicKeyHex: String,
        encHex: String,
        info: ByteArray,
    ): ByteArray =
        export(
            recipientContext(suite(), privateKeyHex, publicKeyHex, encHex, info),
            Bytes.encodeUtf8(EXPORTER_CONTEXT),
            EXPORTER_LENGTH,
        )

    fun ackKeyFromContext(context: HPKEContext): ByteArray =
        export(context, Bytes.encodeUtf8(EXPORTER_CONTEXT), EXPORTER_LENGTH)

    fun export(context: HPKEContext, exporterContext: ByteArray, length: Int): ByteArray =
        try {
            val value = context.export(exporterContext, length)
            if (value.size != length) {
                throw HpkeException("export_length")
            }
            value
        } catch (e: HpkeException) {
            throw e
        } catch (e: Exception) {
            throw HpkeException("export")
        }

    /** §4.7 ack frame: `nonce(12) || ciphertext(31) || tag(16)` = 59 bytes. */
    fun aesGcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val frame = try {
            newAead(key, nonce).seal(aad, plaintext)
        } catch (e: Exception) {
            throw HpkeException("aes_gcm_seal")
        }
        return nonce + frame
    }

    fun aesGcmOpen(key: ByteArray, nonce: ByteArray, aad: ByteArray, frame: ByteArray): ByteArray {
        if (frame.size < nonce.size + TAG_BYTES) {
            throw HpkeException("frame_too_short") // a frame without a full tag is refused
        }
        if (!Bytes.constantTimeEquals(frame.copyOfRange(0, nonce.size), nonce)) {
            throw HpkeException("nonce_mismatch")
        }
        return try {
            newAead(key, nonce).open(aad, frame.copyOfRange(nonce.size, frame.size))
        } catch (e: Exception) {
            throw HpkeException("aes_gcm_open")
        }
    }

    /** A fresh AEAD per operation (D22 note 2: BC's AEAD carries a sequence number). */
    private fun newAead(key: ByteArray, nonce: ByteArray): AEAD {
        if (key.size != 32) {
            throw HpkeException("key_length")
        }
        if (nonce.size != 12) {
            throw HpkeException("nonce_length")
        }
        return AEAD(HPKE.aead_AES_GCM256, key, nonce)
    }

    private fun recipientContext(
        hpke: HPKE,
        privateKeyHex: String,
        publicKeyHex: String,
        encHex: String,
        info: ByteArray,
    ): HPKEContext {
        val keyPair = try {
            hpke.deserializePrivateKey(Bytes.fromHex(privateKeyHex), Bytes.fromHex(publicKeyHex))
        } catch (e: Exception) {
            throw HpkeException("deserialize_private_key")
        }
        val enc = Bytes.fromHex(encHex)
        if (enc.size != ENC_BYTES) {
            throw HpkeException("enc_length")
        }
        return try {
            hpke.setupBaseR(enc, keyPair, info)
        } catch (e: Exception) {
            throw HpkeException("setup_base_r")
        }
    }

    private fun deriveKeyPair(hpke: HPKE, ikmEHex: String): AsymmetricCipherKeyPair =
        try {
            hpke.deriveKeyPair(Bytes.fromHex(ikmEHex))
        } catch (e: Exception) {
            throw HpkeException("derive_key_pair")
        }
}
