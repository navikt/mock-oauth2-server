package no.nav.security.mock.oauth2.clientauth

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
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.auth.JWTAuthentication
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.invalidClient
import java.text.ParseException
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

internal val CLIENT_ASSERTION_SIGNING_ALGORITHMS: Set<JWSAlgorithm> = JWSAlgorithm.Family.RSA + JWSAlgorithm.Family.EC - JWSAlgorithm.ES256K

private val CLIENT_ASSERTION_TYPES =
    setOf(
        null,
        JOSEObjectType.JWT,
        JOSEObjectType("client-authentication+jwt"),
        JOSEObjectType("application/client-authentication+jwt"),
    )

/**
 * Validates `private_key_jwt` client assertions as described in RFC 7523 section 3, with the audience rules of RFC 10070.
 * A request without a client assertion is left alone.
 */
internal class ClientAssertionValidator(
    private val clientKeys: Map<String, JWKSet>,
    private val now: () -> Instant,
) {
    private val usedIds = ConcurrentHashMap<UsedId, Instant>()

    @Volatile
    private var lastPurge: Instant = Instant.MIN

    fun validate(
        request: OAuth2HttpRequest,
        issuer: String,
    ) {
        val parameters = request.asNimbusHTTPRequest().bodyAsFormParameters
        val assertions = parameters["client_assertion"]
        val types = parameters["client_assertion_type"]
        if (assertions == null && types == null) return

        if (types?.singleOrNull() != JWTAuthentication.CLIENT_ASSERTION_TYPE) {
            reject("client_assertion_type must be ${JWTAuthentication.CLIENT_ASSERTION_TYPE}")
        }
        if (request.headers["Authorization"] != null || "client_secret" in parameters) {
            reject("only one client authentication method is allowed")
        }
        val assertion = assertions?.singleOrNull() ?: reject("exactly one client_assertion is required")

        val jwt = parse(assertion)
        val claims = parse(jwt)
        val clientId = claims.subject ?: reject("sub is required")
        if (parameters["client_id"]?.any { it != clientId } == true) reject("client_id does not match the sub claim")
        val keys = clientKeys[clientId] ?: reject("no keys are registered for client_id '$clientId'")

        verify(jwt, clientId, keys)
        if (claims.audience != listOf(issuer)) reject("the issuer identifier $issuer must be the only audience")
        if (claims.expirationTime.toInstant().isAfter(now().plus(MAX_LIFETIME))) {
            reject("exp must be at most ${MAX_LIFETIME.toSeconds()} seconds from now")
        }
        claims.jwtid?.let { rejectReplay(UsedId(issuer, clientId, it), claims.expirationTime.toInstant()) }
    }

    private fun parse(assertion: String): SignedJWT =
        try {
            SignedJWT.parse(assertion)
        } catch (e: ParseException) {
            reject("client_assertion is not a signed JWT")
        }

    private fun parse(jwt: SignedJWT): JWTClaimsSet =
        try {
            jwt.jwtClaimsSet
        } catch (e: ParseException) {
            reject("client_assertion has malformed claims")
        }

    private fun verify(
        jwt: SignedJWT,
        clientId: String,
        keys: JWKSet,
    ) {
        val processor =
            DefaultJWTProcessor<SecurityContext?>().apply {
                jwsTypeVerifier = DefaultJOSEObjectTypeVerifier(CLIENT_ASSERTION_TYPES)
                jwsKeySelector = JWSVerificationKeySelector(CLIENT_ASSERTION_SIGNING_ALGORITHMS, ImmutableJWKSet(keys))
                jwtClaimsSetVerifier =
                    object : DefaultJWTClaimsVerifier<SecurityContext?>(
                        JWTClaimsSet
                            .Builder()
                            .issuer(clientId)
                            .subject(clientId)
                            .build(),
                        setOf("exp"),
                    ) {
                        override fun currentTime(): Date = Date.from(now())
                    }
            }
        try {
            processor.process(jwt, null)
        } catch (e: BadJOSEException) {
            reject(e.message.orEmpty())
        } catch (e: JOSEException) {
            reject(e.message.orEmpty())
        }
    }

    private fun rejectReplay(
        id: UsedId,
        expiry: Instant,
    ) {
        val time = now()
        if (Duration.between(lastPurge, time) >= PURGE_INTERVAL) {
            lastPurge = time
            usedIds.values.removeIf { it.isBefore(time) }
        }
        // an expired assertion is still accepted within the clock skew, so its jti has to be kept that long too
        val keepUntil = expiry.plusSeconds(DefaultJWTClaimsVerifier.DEFAULT_MAX_CLOCK_SKEW_SECONDS.toLong())
        if (usedIds.putIfAbsent(id, keepUntil) != null) reject("jti has already been used")
    }

    private fun reject(reason: String): Nothing = invalidClient(ErrorObject.removeIllegalChars("invalid client_assertion: $reason"))

    private data class UsedId(
        val issuer: String,
        val clientId: String,
        val jwtId: String,
    )

    private companion object {
        val MAX_LIFETIME: Duration = Duration.ofHours(1)
        val PURGE_INTERVAL: Duration = Duration.ofMinutes(1)
    }
}
