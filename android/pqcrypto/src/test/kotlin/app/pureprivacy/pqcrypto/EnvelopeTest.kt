package app.pureprivacy.pqcrypto

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.json.JSONObject

/**
 * Pure-JVM tests — run with `./gradlew :pqcrypto:test`, no Android device.
 * Mirrors the server-side `crypto/tests/test_envelope.py`.
 */
class EnvelopeTest {

    private val bob = HybridIdentity.generate()
    private val alice = HybridIdentity.generate()

    @Test
    fun sealOpenRoundTrip() {
        val msg = "rendezvous at 0300".toByteArray()
        val env = Envelope.seal(msg, bob.bundle())
        assertTrue(String(Envelope.open(env, bob)) == "rendezvous at 0300")
    }

    @Test
    fun unicodePayload() {
        val msg = "post-quantum ✓ — Ω".toByteArray(Charsets.UTF_8)
        val env = Envelope.seal(msg, bob.bundle())
        assertTrue(Envelope.open(env, bob).contentEquals(msg))
    }

    @Test
    fun eachSealIsFresh() {
        val a = Envelope.seal("x".toByteArray(), bob.bundle())
        val b = Envelope.seal("x".toByteArray(), bob.bundle())
        assertNotEquals(a.getString("ct"), b.getString("ct"))
        assertNotEquals(a.getString("epk"), b.getString("epk"))
    }

    @Test
    fun wrongRecipientCannotOpen() {
        val env = Envelope.seal("for bob".toByteArray(), bob.bundle())
        assertFailsWith<Envelope.EnvelopeException> { Envelope.open(env, alice) }
    }

    private fun flip(env: JSONObject, field: String): JSONObject {
        val raw = Base64.getDecoder().decode(env.getString(field))
        raw[0] = (raw[0].toInt() xor 0x01).toByte()
        // shallow copy with one field mutated
        val copy = JSONObject(env.toString())
        copy.put(field, Base64.getEncoder().encodeToString(raw))
        return copy
    }

    @Test
    fun tamperedCiphertextRejected() {
        val env = Envelope.seal("authentic".toByteArray(), bob.bundle())
        assertFailsWith<Envelope.EnvelopeException> { Envelope.open(flip(env, "ct"), bob) }
    }

    @Test
    fun tamperedKemRejected() {
        val env = Envelope.seal("authentic".toByteArray(), bob.bundle())
        assertFailsWith<Envelope.EnvelopeException> { Envelope.open(flip(env, "kem"), bob) }
    }

    @Test
    fun tamperedEphemeralKeyRejected() {
        val env = Envelope.seal("authentic".toByteArray(), bob.bundle())
        assertFailsWith<Envelope.EnvelopeException> { Envelope.open(flip(env, "epk"), bob) }
    }

    @Test
    fun bundleJsonRoundTrip() {
        val b = bob.bundle()
        val again = PublicBundle.fromJson(JSONObject(b.toJson().toString()))
        assertTrue(again.x25519Pub.contentEquals(b.x25519Pub))
        assertTrue(again.mlKemEk.contentEquals(b.mlKemEk))
        assertEquals(b.suites, again.suites)
    }

    @Test
    fun negotiationPicksSupported() {
        val chosen = Ciphersuite.negotiate(
            Ciphersuite.supportedSuiteIds(), listOf("PP0-WEAK", Ciphersuite.DEFAULT_SUITE_ID),
        )
        assertEquals(Ciphersuite.DEFAULT_SUITE_ID, chosen)
    }
}
