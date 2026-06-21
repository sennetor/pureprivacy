package app.pureprivacy.pqcrypto

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.json.JSONObject

/**
 * Hybrid post-quantum message envelope — byte-for-byte wire-compatible with
 * the server's `pp_crypto.envelope`.  Same key schedule, same transcript
 * binding, same AEAD, same JSON field names, so a message sealed on the phone
 * opens on the box and vice versa.
 *
 *   ss_classical = X25519(eph_priv, peer_x25519_pub)
 *   (ss_pq, kem_ct) = ML-KEM-768.encaps(peer_ml_kem_ek)
 *   key = HKDF-SHA256(ss_classical || ss_pq, info = transcript)
 *   ciphertext = AES-256-GCM(key, nonce, plaintext, aad = suite_id)
 */
object Envelope {

    const val ENVELOPE_VERSION = 1

    class EnvelopeException(message: String, cause: Throwable? = null) :
        Exception(message, cause)

    private val rng = SecureRandom()
    private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
    private fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)

    /** Bind suite + ephemeral key + KEM ciphertext into the HKDF info. */
    private fun transcript(suiteId: String, ephPub: ByteArray, kemCt: ByteArray): ByteArray {
        val sep = "|".toByteArray(Charsets.US_ASCII)
        return "PP-ENVELOPE|".toByteArray(Charsets.US_ASCII) +
            suiteId.toByteArray(Charsets.US_ASCII) + sep + ephPub + sep + kemCt
    }

    private fun deriveKey(ssClassical: ByteArray, ssPq: ByteArray, info: ByteArray): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ssClassical + ssPq, null, info))
        val out = ByteArray(32)
        hkdf.generateBytes(out, 0, 32)
        return out
    }

    private fun aesGcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD(aad)
        return c
    }

    /** Seal [plaintext] to [recipient]. Returns a JSON-serialisable envelope. */
    fun seal(plaintext: ByteArray, recipient: PublicBundle, suiteId: String? = null): JSONObject {
        val suite = suiteId ?: Ciphersuite.negotiate(
            Ciphersuite.supportedSuiteIds(), recipient.suites,
        )
        if (!Ciphersuite.isSupported(suite)) {
            throw EnvelopeException("unsupported suite: $suite")
        }
        try {
            // Ephemeral X25519 + ECDH.
            val ephPriv = X25519PrivateKeyParameters(rng)
            val ephPub = ephPriv.generatePublicKey().encoded
            val agreement = X25519Agreement()
            agreement.init(ephPriv)
            val ssClassical = ByteArray(agreement.agreementSize)
            agreement.calculateAgreement(
                X25519PublicKeyParameters(recipient.x25519Pub, 0), ssClassical, 0,
            )

            // ML-KEM encapsulation.
            val ek = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, recipient.mlKemEk)
            val enc = MLKEMGenerator(rng).generateEncapsulated(ek)
            val ssPq = enc.secret
            val kemCt = enc.encapsulation

            val key = deriveKey(ssClassical, ssPq, transcript(suite, ephPub, kemCt))

            val nonce = ByteArray(12).also { rng.nextBytes(it) }
            val ct = aesGcm(
                Cipher.ENCRYPT_MODE, key, nonce, suite.toByteArray(Charsets.US_ASCII),
            ).doFinal(plaintext)

            return JSONObject().apply {
                put("v", ENVELOPE_VERSION)
                put("suite", suite)
                put("epk", b64(ephPub))
                put("kem", b64(kemCt))
                put("n", b64(nonce))
                put("ct", b64(ct))
            }
        } catch (e: EnvelopeException) {
            throw e
        } catch (e: Exception) {
            throw EnvelopeException("seal failed: ${e.message}", e)
        }
    }

    /** Open an envelope sealed to [identity]. Throws on tamper / wrong recipient. */
    fun open(envelope: JSONObject, identity: HybridIdentity): ByteArray {
        val suite: String
        val ephPub: ByteArray
        val kemCt: ByteArray
        val nonce: ByteArray
        val ct: ByteArray
        try {
            if (envelope.optInt("v", -1) != ENVELOPE_VERSION) {
                throw EnvelopeException("unsupported envelope version: ${envelope.opt("v")}")
            }
            suite = envelope.getString("suite")
            if (!Ciphersuite.isSupported(suite)) {
                throw EnvelopeException("unsupported suite: $suite")
            }
            ephPub = unb64(envelope.getString("epk"))
            kemCt = unb64(envelope.getString("kem"))
            nonce = unb64(envelope.getString("n"))
            ct = unb64(envelope.getString("ct"))
        } catch (e: EnvelopeException) {
            throw e
        } catch (e: Exception) {
            throw EnvelopeException("malformed envelope: ${e.message}", e)
        }

        try {
            val agreement = X25519Agreement()
            agreement.init(identity.x25519PrivParams())
            val ssClassical = ByteArray(agreement.agreementSize)
            agreement.calculateAgreement(X25519PublicKeyParameters(ephPub, 0), ssClassical, 0)

            val ssPq = MLKEMExtractor(identity.mlKemPrivParams()).extractSecret(kemCt)

            val key = deriveKey(ssClassical, ssPq, transcript(suite, ephPub, kemCt))
            return aesGcm(
                Cipher.DECRYPT_MODE, key, nonce, suite.toByteArray(Charsets.US_ASCII),
            ).doFinal(ct)
        } catch (e: Exception) {
            // AEADBadTagException (tamper / wrong key) or any decode failure.
            throw EnvelopeException("authentication failed: envelope tampered or not for us", e)
        }
    }
}
