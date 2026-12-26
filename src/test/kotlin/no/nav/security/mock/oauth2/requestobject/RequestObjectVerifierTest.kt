package no.nav.security.mock.oauth2.requestobject

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.PlainJWT
import com.nimbusds.jwt.SignedJWT
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import no.nav.security.mock.oauth2.OAuth2Exception
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.time.Instant
import java.util.Date

internal class RequestObjectVerifierTest {
    private val now = Instant.parse("2026-01-01T00:00:00Z")
    private val verifier = RequestObjectVerifier(mapOf("client1" to JWKSet(listOf(rsaKey, ecKey).map { it.toPublicJWK() })), { now })

    @Test
    fun `claims should become parameters without the claims about the request object`() {
        val requestObject =
            signed(
                claims()
                    .issuer("client1")
                    .subject("someone")
                    .audience(ISSUER)
                    .expirationTime(Date.from(now))
                    .notBeforeTime(Date.from(now))
                    .issueTime(Date.from(now))
                    .jwtID("id")
                    .claim("max_age", 300)
                    .claim("claims", mapOf("id_token" to mapOf("acr" to null)))
                    .claim("resource", listOf("https://a.example", "https://b.example")),
            )

        verifier.parameters(requestObject, "client1", ISSUER) shouldBe
            mapOf(
                "client_id" to listOf("client1"),
                "max_age" to listOf("300"),
                "claims" to listOf("""{"id_token":{"acr":null}}"""),
                "resource" to listOf("https://a.example", "https://b.example"),
            )
    }

    @Test
    fun `request object signed with a registered EC key and explicitly typed should be accepted`() {
        val header =
            JWSHeader
                .Builder(JWSAlgorithm.ES256)
                .keyID(ecKey.keyID)
                .type(JOSEObjectType("oauth-authz-req+jwt"))
                .build()
        val jwt = SignedJWT(header, claims().build()).apply { sign(ECDSASigner(ecKey)) }

        verifier.parameters(jwt.serialize(), "client1", ISSUER)["client_id"] shouldBe listOf("client1")
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("rejected")
    fun `request object should be rejected with invalid_request_object`(
        reason: String,
        requestObject: String,
    ) {
        shouldThrow<OAuth2Exception> {
            verifier.parameters(requestObject, "client1", ISSUER)
        }.errorObject?.code shouldBe "invalid_request_object"
    }

    @Test
    fun `request object of a client without registered keys should be rejected`() {
        shouldThrow<OAuth2Exception> {
            verifier.parameters(signed(claims()), "client2", ISSUER)
        }.errorObject?.code shouldBe "invalid_request_object"
    }

    companion object {
        private const val ISSUER = "http://localhost/default"
        private val rsaKey = RSAKeyGenerator(2048).keyID("rsa").generate()
        private val ecKey = ECKeyGenerator(Curve.P_256).keyID("ec").generate()

        private fun claims() = JWTClaimsSet.Builder().claim("client_id", "client1")

        private fun signed(
            claims: JWTClaimsSet.Builder,
            keyId: String? = rsaKey.keyID,
            type: String? = null,
        ): String {
            val header = JWSHeader.Builder(JWSAlgorithm.RS256).keyID(keyId)
            type?.let { header.type(JOSEObjectType(it)) }
            return SignedJWT(header.build(), claims.build()).apply { sign(RSASSASigner(rsaKey)) }.serialize()
        }

        private fun at(time: String) = Date.from(Instant.parse(time))

        @JvmStatic
        fun rejected(): List<Array<String>> {
            val otherKey = RSAKeyGenerator(2048).keyID(rsaKey.keyID).generate()
            val wrongSignature =
                SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.keyID).build(), claims().build())
                    .apply { sign(RSASSASigner(otherKey)) }
            val hmac =
                SignedJWT(JWSHeader(JWSAlgorithm.HS256), claims().build())
                    .apply { sign(MACSigner("0123456789012345678901234567890123456789")) }
            return listOf(
                arrayOf("not a JWT", "nonsense"),
                arrayOf("unsigned", PlainJWT(claims().build()).serialize()),
                arrayOf("signed with HMAC", hmac.serialize()),
                arrayOf("signed with another key", wrongSignature.serialize()),
                arrayOf("unknown kid", signed(claims(), keyId = "unknown")),
                arrayOf("another type", signed(claims(), type = "at+jwt")),
                arrayOf("no client_id", signed(JWTClaimsSet.Builder())),
                arrayOf("another client_id", signed(claims().claim("client_id", "client2"))),
                arrayOf("nested request", signed(claims().claim("request", "a.b.c"))),
                arrayOf("nested request_uri", signed(claims().claim("request_uri", "urn:example:request"))),
                arrayOf("another iss", signed(claims().issuer("client2"))),
                arrayOf("another aud", signed(claims().audience("http://localhost/other"))),
                arrayOf("expired", signed(claims().expirationTime(at("2025-12-31T23:58:59Z")))),
                arrayOf("not yet valid", signed(claims().notBeforeTime(at("2026-01-01T00:01:01Z")))),
                arrayOf("exp that is not a number", signed(claims().claim("exp", "tomorrow"))),
            )
        }
    }
}
