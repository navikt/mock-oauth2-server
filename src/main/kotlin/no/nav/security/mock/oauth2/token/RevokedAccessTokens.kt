package no.nav.security.mock.oauth2.token

import java.time.Instant

internal class RevokedAccessTokens(
    private val now: () -> Instant,
) {
    private val expiryByJwtId: MutableMap<String, Instant> = mutableMapOf()

    fun revoke(
        jwtId: String,
        expiresAt: Instant,
    ) {
        synchronized(expiryByJwtId) {
            expiryByJwtId.values.removeIf { !it.isAfter(now()) }
            expiryByJwtId[jwtId] = expiresAt
        }
    }

    fun isRevoked(jwtId: String?): Boolean = jwtId != null && synchronized(expiryByJwtId) { jwtId in expiryByJwtId }
}
