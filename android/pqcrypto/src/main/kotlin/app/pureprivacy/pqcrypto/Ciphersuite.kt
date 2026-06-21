package app.pureprivacy.pqcrypto

/**
 * Versioned, negotiable ciphersuites — the Kotlin mirror of the server's
 * `pp_crypto.ciphersuite`.  Suite ids are identical strings on both sides so
 * a phone and the box negotiate the same suite.
 *
 * Every suite is hybrid (a classical KEM AND a post-quantum KEM); we never
 * ship a PQC-only suite.
 */
object Ciphersuite {

    data class Suite(
        val suiteId: String,
        val wireVersion: Int,
        val classicalKem: String,
        val pqKem: String,
        val kdf: String,
        val aead: String,
        val priority: Int,
    )

    val PP1 = Suite(
        suiteId = "PP1-X25519-MLKEM768-HKDF_SHA256-AES256GCM",
        wireVersion = 1,
        classicalKem = "X25519",
        pqKem = "ML-KEM-768",
        kdf = "HKDF-SHA256",
        aead = "AES-256-GCM",
        priority = 100,
    )

    val REGISTRY: Map<String, Suite> = mapOf(PP1.suiteId to PP1)

    const val DEFAULT_SUITE_ID = "PP1-X25519-MLKEM768-HKDF_SHA256-AES256GCM"

    /** Suite ids this build implements, strongest first (what we advertise). */
    fun supportedSuiteIds(): List<String> =
        REGISTRY.values.sortedByDescending { it.priority }.map { it.suiteId }

    fun isSupported(suiteId: String): Boolean = REGISTRY.containsKey(suiteId)

    class NoCommonSuite(message: String) : Exception(message)

    /**
     * Pick the highest-priority suite BOTH sides advertise, ranked by our own
     * registry priority (downgrade resistance — a peer can't reorder us into a
     * weaker choice).
     */
    fun negotiate(local: List<String>, remote: List<String>): String {
        val mutual = local.filter { it in remote && REGISTRY.containsKey(it) }
        if (mutual.isEmpty()) {
            throw NoCommonSuite("no shared ciphersuite (local=$local, remote=$remote)")
        }
        return mutual.maxByOrNull { REGISTRY[it]!!.priority }!!
    }
}
