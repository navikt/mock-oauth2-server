package no.nav.security.mock.oauth2.token

import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test
import java.time.Instant

internal class RevokedAccessTokensTest {
    @Test
    fun `revocation should outlive expiry while the token is still accepted with clock skew`() {
        val expiresAt = Instant.parse("2026-01-01T00:00:00Z")
        var now = expiresAt.minusSeconds(1)
        val revokedAccessTokens = RevokedAccessTokens { now }
        revokedAccessTokens.revoke("token-a", expiresAt)

        now = expiresAt.plusSeconds(30)
        revokedAccessTokens.revoke("token-b", now.plusSeconds(60))

        revokedAccessTokens.isRevoked("token-a") shouldBe true
    }
}
