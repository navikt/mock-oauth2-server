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

    @Test
    fun `revocation should hold for the same token with another signature`() {
        val revokedAccessTokens = RevokedAccessTokens { Instant.parse("2026-01-01T00:00:00Z") }
        revokedAccessTokens.revoke("header.payload.signature", Instant.parse("2026-01-01T00:05:00Z"))

        revokedAccessTokens.isRevoked("header.payload.malleated-signature") shouldBe true
    }

    @Test
    fun `fingerprints should ignore ASCII padding trimmed by the JWT parser`() {
        val token = "header.payload.signature"

        RevokedAccessTokens.fingerprint("\t$token\r\n") shouldBe RevokedAccessTokens.fingerprint(token)
    }

    @Test
    fun `token that is no longer accepted should not take a place in the registry`() {
        val now = Instant.parse("2026-01-01T00:00:00Z")
        val revokedAccessTokens = RevokedAccessTokens { now }
        revokedAccessTokens.revoke("expired", now.minusSeconds(3600))

        revokedAccessTokens.isRevoked("expired") shouldBe false
    }
}
