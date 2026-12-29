package no.nav.security.mock.oauth2.token

import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier.DEFAULT_MAX_CLOCK_SKEW_SECONDS
import java.security.MessageDigest
import java.time.Instant

internal class RevokedAccessTokens(
    private val now: () -> Instant,
) {
    private val expiryByFingerprintOldestFirst: LinkedHashMap<String, Instant> = LinkedHashMap()

    fun revoke(
        accessToken: String,
        expiresAt: Instant,
    ) = revokeAll(mapOf(fingerprint(accessToken) to expiresAt))

    fun revokeAll(expiryByFingerprint: Map<String, Instant>) {
        synchronized(expiryByFingerprintOldestFirst) {
            val at = now()
            expiryByFingerprintOldestFirst.values.removeIf { !isAcceptedAt(it, at) }
            expiryByFingerprintOldestFirst.putAll(expiryByFingerprint.filterValues { isAcceptedAt(it, at) })
            evictOldestBeyondLimit()
        }
    }

    fun isRevoked(accessToken: String): Boolean = synchronized(expiryByFingerprintOldestFirst) { fingerprint(accessToken) in expiryByFingerprintOldestFirst }

    private fun evictOldestBeyondLimit() {
        val fingerprints = expiryByFingerprintOldestFirst.keys.iterator()
        while (expiryByFingerprintOldestFirst.size > LIMIT && fingerprints.hasNext()) {
            fingerprints.next()
            fingerprints.remove()
        }
    }

    companion object {
        private const val LIMIT = 10_000

        fun fingerprint(accessToken: String): String = Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(signingInput(accessToken))).toString()

        private fun signingInput(accessToken: String): ByteArray = accessToken.trim { it <= ' ' }.substringBeforeLast('.').toByteArray()

        fun isAcceptedAt(
            expiresAt: Instant,
            at: Instant,
        ): Boolean = expiresAt.plusSeconds(DEFAULT_MAX_CLOCK_SKEW_SECONDS.toLong()).isAfter(at)
    }
}
