package app.pureprivacy.pqcrypto

import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import org.json.JSONObject

/**
 * Long-term hybrid identity keys — the Kotlin mirror of `pp_crypto.identity`.
 *
 * A participant holds a classical X25519 keypair and a post-quantum
 * ML-KEM-768 keypair.  The public halves (a [PublicBundle]) travel in the
 * pairing QR; the private halves stay on the device.
 *
 * Wire formats match the server: public-key and ciphertext byte encodings are
 * FIPS 203 / RFC 7748 standard, so a [PublicBundle] produced here interoperates
 * with one produced by the Python `pp_crypto`.
 */
private fun b64(b: ByteArray): String = Base64.getEncoder().encodeToString(b)
private fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)

/** A peer's public identity — what we need to seal a message to them. */
data class PublicBundle(
    val x25519Pub: ByteArray,
    val mlKemEk: ByteArray,
    val suites: List<String>,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("x25519_pub", b64(x25519Pub))
        put("ml_kem_ek", b64(mlKemEk))
        put("suites", suites)
    }

    companion object {
        fun fromJson(o: JSONObject): PublicBundle {
            val suites = mutableListOf<String>()
            o.optJSONArray("suites")?.let { arr ->
                for (i in 0 until arr.length()) suites.add(arr.getString(i))
            }
            return PublicBundle(
                x25519Pub = unb64(o.getString("x25519_pub")),
                mlKemEk = unb64(o.getString("ml_kem_ek")),
                suites = suites,
            )
        }
    }
}

class HybridIdentity private constructor(
    val x25519Priv: ByteArray,
    val mlKemDk: ByteArray,
    val mlKemEk: ByteArray,
) {
    internal fun x25519PrivParams() = X25519PrivateKeyParameters(x25519Priv, 0)
    internal fun mlKemPrivParams() =
        MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlKemDk)

    fun x25519PublicBytes(): ByteArray = x25519PrivParams().generatePublicKey().encoded

    fun bundle(): PublicBundle = PublicBundle(
        x25519Pub = x25519PublicBytes(),
        mlKemEk = mlKemEk,
        suites = Ciphersuite.supportedSuiteIds(),
    )

    fun toJson(): JSONObject = JSONObject().apply {
        put("x25519_priv", b64(x25519Priv))
        put("ml_kem_dk", b64(mlKemDk))
        put("ml_kem_ek", b64(mlKemEk))
    }

    companion object {
        private val rng = SecureRandom()

        fun generate(): HybridIdentity {
            val xGen = X25519KeyPairGenerator().apply {
                init(X25519KeyGenerationParameters(rng))
            }
            val xkp = xGen.generateKeyPair()
            val xPriv = (xkp.private as X25519PrivateKeyParameters).encoded

            val kGen = MLKEMKeyPairGenerator().apply {
                init(MLKEMKeyGenerationParameters(rng, MLKEMParameters.ml_kem_768))
            }
            val kkp = kGen.generateKeyPair()
            val ek = (kkp.public as MLKEMPublicKeyParameters).encoded
            val dk = (kkp.private as MLKEMPrivateKeyParameters).encoded

            return HybridIdentity(xPriv, dk, ek)
        }

        fun fromJson(o: JSONObject): HybridIdentity = HybridIdentity(
            x25519Priv = unb64(o.getString("x25519_priv")),
            mlKemDk = unb64(o.getString("ml_kem_dk")),
            mlKemEk = unb64(o.getString("ml_kem_ek")),
        )
    }
}
