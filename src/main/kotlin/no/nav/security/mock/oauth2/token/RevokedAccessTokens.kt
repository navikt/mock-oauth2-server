package no.nav.security.mock.oauth2.token

import java.time.Instant

internal class RevokedAccessTokens(
    private val now: () -> Instant,
) {
    private val expiryByJwtIdOldestFirst: LinkedHashMap<String, Instant> = LinkedHashMap()

    fun revoke(
        jwtId: String,
        expiresAt: Instant,
    ) {
        synchronized(expiryByJwtIdOldestFirst) {
            expiryByJwtIdOldestFirst.values.removeIf { !it.isAfter(now()) }
            expiryByJwtIdOldestFirst[jwtId] = expiresAt
            evictOldestBeyondLimit()
        }
    }

    fun revokeAll(expiryByJwtId: Map<String, Instant>) = expiryByJwtId.forEach { (jwtId, expiresAt) -> revoke(jwtId, expiresAt) }

    fun isRevoked(jwtId: String?): Boolean = jwtId != null && synchronized(expiryByJwtIdOldestFirst) { jwtId in expiryByJwtIdOldestFirst }

    private fun evictOldestBeyondLimit() {
        val jwtIds = expiryByJwtIdOldestFirst.keys.iterator()
        while (expiryByJwtIdOldestFirst.size > LIMIT && jwtIds.hasNext()) {
            jwtIds.next()
            jwtIds.remove()
        }
    }

    private companion object {
        const val LIMIT = 10_000
    }
}
