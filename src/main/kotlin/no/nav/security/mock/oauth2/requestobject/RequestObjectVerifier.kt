package no.nav.security.mock.oauth2.requestobject

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.BadJOSEException
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.jwt.proc.JWTClaimsSetVerifier
import no.nav.security.mock.oauth2.invalidRequestObject
import no.nav.security.mock.oauth2.token.KeyGenerator
import tools.jackson.module.kotlin.jacksonObjectMapper
import java.text.ParseException
import java.time.Duration
import java.time.Instant

private val REQUEST_OBJECT_TYPES: Set<JOSEObjectType?> =
    setOf(
        null,
        JOSEObjectType.JWT,
        JOSEObjectType("oauth-authz-req+jwt"),
        JOSEObjectType("application/oauth-authz-req+jwt"),
    )

private val CLAIMS_ABOUT_THE_REQUEST_OBJECT = setOf("iss", "sub", "aud", "exp", "nbf", "iat", "jti")

private val PARAMETERS_REPEATED_FOR_EACH_VALUE = setOf("resource")

private val ALLOWED_CLOCK_SKEW: Duration = Duration.ofSeconds(60)

private val jsonMapper = jacksonObjectMapper()

/**
 * Verifies signed request objects (RFC 9101) against the keys registered for each client.
 */
internal class RequestObjectVerifier(
    private val clientKeys: Map<String, JWKSet>,
    private val now: () -> Instant,
) {
    /**
     * Returns the authorization request parameters held by [requestObject].
     */
    fun parameters(
        requestObject: String,
        clientId: String,
        issuer: String,
    ): Map<String, List<String>> {
        val keys = clientKeys[clientId] ?: invalidRequestObject("no request object keys are registered for the client")
        val jwt = parse(requestObject)
        verifyClaims(verifySignature(jwt, keys), clientId, issuer)
        return jwt.payload
            .toJSONObject()
            .filterKeys { it !in CLAIMS_ABOUT_THE_REQUEST_OBJECT }
            .mapNotNull { (name, value) -> value?.let { name to asParameterValues(name, it) } }
            .toMap()
    }

    private fun parse(requestObject: String): SignedJWT =
        try {
            SignedJWT.parse(requestObject)
        } catch (e: ParseException) {
            invalidRequestObject("the request object must be a signed JWT")
        }

    private fun verifySignature(
        jwt: SignedJWT,
        keys: JWKSet,
    ): JWTClaimsSet {
        val processor = DefaultJWTProcessor<SecurityContext?>()
        processor.jwsTypeVerifier = DefaultJOSEObjectTypeVerifier(REQUEST_OBJECT_TYPES)
        processor.jwsKeySelector = JWSVerificationKeySelector(SIGNING_ALGORITHMS, ImmutableJWKSet(keys))
        // the claims are verified against the server's clock instead of the system clock
        processor.jwtClaimsSetVerifier = JWTClaimsSetVerifier { _, _ -> }
        return try {
            processor.process(jwt, null)
        } catch (e: BadJOSEException) {
            invalidRequestObject("request object rejected: ${e.message}")
        } catch (e: JOSEException) {
            invalidRequestObject("request object rejected: ${e.message}")
        } catch (e: ParseException) {
            invalidRequestObject("request object rejected: ${e.message}")
        }
    }

    private fun verifyClaims(
        claims: JWTClaimsSet,
        clientId: String,
        issuer: String,
    ) {
        val at = now()
        when {
            claims.getClaim("client_id") != clientId -> {
                invalidRequestObject("the client_id in the request object must match the client_id parameter")
            }

            claims.getClaim("request") != null || claims.getClaim("request_uri") != null -> {
                invalidRequestObject("a request object must not contain request or request_uri")
            }

            claims.issuer != null && claims.issuer != clientId -> {
                invalidRequestObject("the iss of the request object must be the client_id")
            }

            claims.audience.isNotEmpty() && issuer !in claims.audience -> {
                invalidRequestObject("the aud of the request object must be $issuer")
            }

            claims.expirationTime?.toInstant()?.isBefore(at.minus(ALLOWED_CLOCK_SKEW)) == true -> {
                invalidRequestObject("the request object has expired")
            }

            claims.notBeforeTime?.toInstant()?.isAfter(at.plus(ALLOWED_CLOCK_SKEW)) == true -> {
                invalidRequestObject("the request object is not yet valid")
            }
        }
    }

    private fun asParameterValues(
        name: String,
        value: Any,
    ): List<String> =
        when {
            value is List<*> && name in PARAMETERS_REPEATED_FOR_EACH_VALUE -> value.map { it.toString() }
            value is Map<*, *> || value is List<*> -> listOf(jsonMapper.writeValueAsString(value))
            else -> listOf(value.toString())
        }

    internal companion object {
        val SIGNING_ALGORITHMS: Set<JWSAlgorithm> = (KeyGenerator.rsaAlgorithmFamily + KeyGenerator.ecAlgorithmFamily).toSet()
    }
}
