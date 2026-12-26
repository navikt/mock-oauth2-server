package no.nav.security.mock.oauth2.clientauth

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.PlainJWT
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.OAuth2Error
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.testutils.ClientAssertionType
import no.nav.security.mock.oauth2.testutils.generateRsaKey
import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test
import java.net.URLEncoder
import java.time.Instant
import java.util.Date

private const val ISSUER = "http://localhost/default"
private const val CLIENT_ID = "my-client"

class ClientAssertionValidatorTest {
    private val rsaKey = generateRsaKey()
    private val ecKey = ECKeyGenerator(Curve.P_256).keyID("ec").generate()
    private var time = Instant.parse("2030-01-01T00:00:00Z")
    private val validator = ClientAssertionValidator(mapOf(CLIENT_ID to JWKSet(listOf(rsaKey, ecKey)).toPublicJWKSet())) { time }

    @Test
    fun `accepts an assertion signed with a registered RSA key`() {
        validate(assertion())
    }

    @Test
    fun `accepts an assertion signed with a registered EC key and typed as client authentication`() {
        val jwt =
            SignedJWT(
                JWSHeader
                    .Builder(JWSAlgorithm.ES256)
                    .keyID("ec")
                    .type(JOSEObjectType("client-authentication+jwt"))
                    .build(),
                claims(),
            ).apply { sign(ECDSASigner(ecKey)) }

        validate(jwt.serialize())
    }

    @Test
    fun `accepts the full media type as typ`() {
        validate(assertion(type = JOSEObjectType("application/client-authentication+jwt")))
    }

    @Test
    fun `accepts a request without a client assertion`() {
        validator.validate(request("grant_type" to "client_credentials"), ISSUER)
    }

    @Test
    fun `refuses an assertion signed with a key that is not registered`() {
        shouldBeRefused(assertion(key = generateRsaKey(rsaKey.keyID)))
    }

    @Test
    fun `refuses a client without registered keys`() {
        shouldBeRefused(assertion(claims(issuer = "other", subject = "other")), "no keys are registered")
    }

    @Test
    fun `refuses unsigned and HMAC signed assertions`() {
        shouldBeRefused(PlainJWT(claims()).serialize(), "not a signed JWT")
        val hmac = SignedJWT(JWSHeader(JWSAlgorithm.HS256), claims()).apply { sign(MACSigner("s".repeat(32))) }
        shouldBeRefused(hmac.serialize())
    }

    @Test
    fun `refuses a token of another type`() {
        shouldBeRefused(assertion(type = JOSEObjectType("at+jwt")), "typ")
    }

    @Test
    fun `refuses a wrong issuer or a missing subject`() {
        shouldBeRefused(assertion(claims(issuer = "other")), "iss")
        shouldBeRefused(assertion(claims(subject = null)), "sub is required")
    }

    @Test
    fun `refuses any audience other than the issuer identifier alone`() {
        listOf(listOf("$ISSUER/token"), listOf(ISSUER, "$ISSUER/token"), listOf("$ISSUER/"), emptyList()).forEach {
            shouldBeRefused(assertion(claims(audience = it)), "only audience")
        }
    }

    @Test
    fun `refuses a missing, passed or distant expiry`() {
        shouldBeRefused(assertion(claims(expiry = null)), "exp")
        shouldBeRefused(assertion(claims(expiry = time.minusSeconds(61))), "Expired")
        shouldBeRefused(assertion(claims(expiry = time.plusSeconds(3601))), "at most 3600 seconds")
    }

    @Test
    fun `refuses an assertion that is not valid yet`() {
        shouldBeRefused(assertion(claims(notBefore = time.plusSeconds(61))), "before")
    }

    @Test
    fun `refuses a jti that has been used before, also within the clock skew after expiry`() {
        val assertion = assertion(claims(jwtId = "once", expiry = time.plusSeconds(60)))
        validate(assertion)

        shouldBeRefused(assertion, "jti has already been used")
        time = time.plusSeconds(119)
        shouldBeRefused(assertion, "jti has already been used")
    }

    @Test
    fun `accepts an assertion without jti more than once`() {
        val assertion = assertion(claims(jwtId = null))

        validate(assertion)
        validate(assertion)
    }

    @Test
    fun `refuses a jti only after the assertion has been verified`() {
        shouldBeRefused(assertion(claims(jwtId = "once"), key = generateRsaKey(rsaKey.keyID)))

        validate(assertion(claims(jwtId = "once")))
    }

    @Test
    fun `refuses a wrong or missing client_assertion_type`() {
        listOf(
            request("client_assertion" to assertion()),
            request("client_assertion" to assertion(), "client_assertion_type" to "urn:ietf:params:oauth:client-assertion-type:saml2-bearer"),
            request("client_assertion_type" to ClientAssertionType.JWT_BEARER),
        ).forEach { shouldBeRefused(it) }
    }

    @Test
    fun `refuses a repeated client_assertion or one that is not a JWT`() {
        val assertion = "client_assertion" to assertion()

        shouldBeRefused(request(assertion, assertion, "client_assertion_type" to ClientAssertionType.JWT_BEARER), "exactly one client_assertion")
        shouldBeRefused("garbage", "not a signed JWT")
    }

    @Test
    fun `refuses a second client authentication method`() {
        val assertion = "client_assertion" to assertion()
        val type = "client_assertion_type" to ClientAssertionType.JWT_BEARER

        shouldBeRefused(request(assertion, type, "client_secret" to "secret"), "only one client authentication method")
        shouldBeRefused(request(assertion, type, authorization = "Basic bXktY2xpZW50OnM="), "only one client authentication method")
    }

    @Test
    fun `refuses a client_id that is not the subject of the assertion`() {
        val request =
            request(
                "client_assertion" to assertion(),
                "client_assertion_type" to ClientAssertionType.JWT_BEARER,
                "client_id" to "other",
            )

        shouldBeRefused(request, "client_id does not match")
    }

    private fun claims(
        issuer: String = CLIENT_ID,
        subject: String? = CLIENT_ID,
        audience: List<String> = listOf(ISSUER),
        expiry: Instant? = time.plusSeconds(60),
        notBefore: Instant? = null,
        jwtId: String? = "id",
    ) = JWTClaimsSet
        .Builder()
        .issuer(issuer)
        .subject(subject)
        .audience(audience)
        .expirationTime(expiry?.let(Date::from))
        .notBeforeTime(notBefore?.let(Date::from))
        .jwtID(jwtId)
        .build()

    private fun assertion(
        claims: JWTClaimsSet = claims(),
        key: com.nimbusds.jose.jwk.RSAKey = rsaKey,
        type: JOSEObjectType? = null,
    ): String =
        SignedJWT(
            JWSHeader
                .Builder(JWSAlgorithm.RS256)
                .keyID(key.keyID)
                .type(type)
                .build(),
            claims,
        ).apply { sign(RSASSASigner(key)) }.serialize()

    private fun request(
        vararg parameters: Pair<String, String>,
        authorization: String? = null,
    ) = OAuth2HttpRequest(
        Headers
            .Builder()
            .add("Content-Type", "application/x-www-form-urlencoded")
            .apply { authorization?.let { add("Authorization", it) } }
            .build(),
        "POST",
        "$ISSUER/token".toHttpUrl(),
        parameters.joinToString("&") { "${it.first}=${URLEncoder.encode(it.second, Charsets.UTF_8)}" },
    )

    private fun validate(assertion: String) =
        validator.validate(
            request("client_assertion" to assertion, "client_assertion_type" to ClientAssertionType.JWT_BEARER),
            ISSUER,
        )

    private fun shouldBeRefused(
        assertion: String,
        reason: String = "invalid client_assertion",
    ) = shouldBeRefused(request("client_assertion" to assertion, "client_assertion_type" to ClientAssertionType.JWT_BEARER), reason)

    private fun shouldBeRefused(
        request: OAuth2HttpRequest,
        reason: String = "invalid client_assertion",
    ) {
        val error = shouldThrow<OAuth2Exception> { validator.validate(request, ISSUER) }
        error.errorObject?.code shouldBe OAuth2Error.INVALID_CLIENT.code
        error.message.orEmpty() shouldContain reason
    }
}
