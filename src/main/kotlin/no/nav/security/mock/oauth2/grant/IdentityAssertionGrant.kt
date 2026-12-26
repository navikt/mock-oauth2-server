package no.nav.security.mock.oauth2.grant

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.BadJOSEException
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWT
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.JWTBearerGrant
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication
import no.nav.security.mock.oauth2.IdentityAssertionGrantConfig
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.extensions.clientIdAsString
import no.nav.security.mock.oauth2.extensions.expiresIn
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.extensions.toIssuerUrl
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2TokenResponse
import no.nav.security.mock.oauth2.invalidClient
import no.nav.security.mock.oauth2.invalidRequest
import no.nav.security.mock.oauth2.missingParameter
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.net.URI
import java.text.ParseException
import java.util.Date

internal const val ID_JAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id-jag"
internal const val ID_JAG_GRANT_PROFILE = "urn:ietf:params:oauth:grant-profile:id-jag"
internal const val ID_JAG_JWT_TYPE = "oauth-id-jag+jwt"

private const val ID_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:id_token"
private const val MAX_LIFETIME_SECONDS = 300L
private val ID_JAG_JWT_TYPES = setOf(JOSEObjectType(ID_JAG_JWT_TYPE), JOSEObjectType("application/$ID_JAG_JWT_TYPE"))
private val ID_JAG_SIGNING_ALGORITHMS = JWSAlgorithm.Family.RSA + JWSAlgorithm.Family.EC - JWSAlgorithm.ES256K
private val COPIED_SUBJECT_CLAIMS = listOf("auth_time", "acr", "amr", "email", "tenant")

/**
 * The Identity Assertion JWT Authorization Grant (draft-ietf-oauth-identity-assertion-authz-grant):
 * issuing it through Token Exchange and redeeming it through the JWT Bearer grant.
 */
internal class IdentityAssertionGrant(
    private val config: IdentityAssertionGrantConfig,
    private val tokenProvider: OAuth2TokenProvider,
) {
    fun isRequested(request: OAuth2HttpRequest): Boolean = request.parameters()["requested_token_type"]?.contains(ID_JAG_TOKEN_TYPE) == true

    fun isAssertion(assertion: JWT): Boolean = (assertion.header.toJSONObject()["typ"] as? String)?.let { JOSEObjectType(it) } in ID_JAG_JWT_TYPES

    fun issue(
        request: OAuth2HttpRequest,
        issuerUrl: HttpUrl,
        oAuth2TokenCallback: OAuth2TokenCallback,
    ): OAuth2TokenResponse {
        if (ClientAuthentication.parse(request.asNimbusHTTPRequest()) == null) invalidClient("client authentication is required")
        val parameters = request.parameters()
        if (parameters["subject_token_type"] != listOf(ID_TOKEN_TYPE)) invalidRequest("subject_token_type must be $ID_TOKEN_TYPE")
        if ("authorization_details" in parameters) invalidRequest("authorization_details is not supported")
        val audiences = parameters["audience"].orEmpty()
        val audience = audiences.singleOrNull()?.takeIf { it.isNotBlank() } ?: invalidRequest("exactly one audience is required")
        if (config.allowedAudiences != null && audience !in config.allowedAudiences) {
            invalidTarget("audience is not a trusted resource authorization server")
        }
        val resources = parameters["resource"].orEmpty().distinct()
        if (!resources.all { it.isResourceIdentifier() }) invalidTarget("resource must be an absolute URI without a fragment")

        val tokenRequest = request.asTokenExchangeRequest()
        val clientId = tokenRequest.clientIdAsString()
        val subject = verifySubjectToken(parameters["subject_token"]?.singleOrNull(), issuerUrl, clientId)

        val claims =
            buildMap<String, Any> {
                COPIED_SUBJECT_CLAIMS.forEach { name -> subject.getClaim(name)?.let { put(name, it) } }
                put("sub", subject.subject)
                put("client_id", clientId)
                tokenRequest.scope?.let { put("scope", it.toString()) }
                if (resources.isNotEmpty()) put("resource", resources.singleOrNull() ?: resources)
                putAll(oAuth2TokenCallback.addClaims(tokenRequest))
                put("aud", audience)
            }
        val assertion =
            tokenProvider.identityAssertionGrant(
                claims,
                issuerUrl,
                minOf(oAuth2TokenCallback.tokenExpiry(), MAX_LIFETIME_SECONDS),
                ID_JAG_JWT_TYPE,
            )
        return OAuth2TokenResponse(
            tokenType = "N_A",
            issuedTokenType = ID_JAG_TOKEN_TYPE,
            accessToken = assertion.serialize(),
            expiresIn = assertion.expiresIn(tokenProvider.now()),
            scope = claims["scope"]?.toString(),
        )
    }

    fun redeem(
        tokenRequest: TokenRequest,
        issuerUrl: HttpUrl,
        oAuth2TokenCallback: OAuth2TokenCallback,
    ): OAuth2TokenResponse {
        if (tokenRequest.clientAuthentication == null) invalidClient("client authentication is required")
        val assertion = verifyAssertion((tokenRequest.authorizationGrant as JWTBearerGrant).jwtAssertion, issuerUrl)
        if (assertion.getClaim("client_id") != tokenRequest.clientIdAsString()) {
            invalidAssertion("client_id does not match the authenticated client")
        }
        if (assertion.getClaim("cnf") != null) invalidAssertion("sender-constrained assertions are not supported")
        if (assertion.getClaim("authorization_details") != null) invalidAssertion("authorization_details is not supported")
        val resources = assertion.resources()
        val scope = grantedScope(tokenRequest.scope, assertion)

        val claims =
            JWTClaimsSet
                .Builder(assertion)
                .claim("resource", null)
                .claim("scope", scope)
                .build()
        val accessToken =
            tokenProvider.exchangeAccessToken(
                tokenRequest,
                issuerUrl,
                claims,
                RestrictedTokenCallback(oAuth2TokenCallback, resources),
            )
        return OAuth2TokenResponse(
            tokenType = "Bearer",
            accessToken = accessToken.serialize(),
            expiresIn = accessToken.expiresIn(tokenProvider.now()),
            scope = scope,
        )
    }

    private fun verifySubjectToken(
        subjectToken: String?,
        issuerUrl: HttpUrl,
        clientId: String,
    ): JWTClaimsSet {
        val token = subjectToken ?: missingParameter("subject_token")
        // any failure to parse or verify, whatever its type, means the subject token is not acceptable
        val claims =
            runCatching {
                val jwt = SignedJWT.parse(token)
                tokenProvider.verify(issuerUrl, token).takeIf { jwt.header.type == JOSEObjectType.JWT && tokenProvider.isIdToken(jwt) }
            }.getOrNull() ?: invalidRequest("subject_token is not a valid ID token from this issuer")
        if (claims.subject == null) invalidRequest("subject_token has no sub claim")
        if (clientId !in claims.audience) invalidRequest("subject_token was not issued to client_id '$clientId'")
        return claims
    }

    private fun verifyAssertion(
        assertion: JWT,
        issuerUrl: HttpUrl,
    ): JWTClaimsSet {
        val jwt = assertion as? SignedJWT ?: invalidAssertion("it is not signed")
        val issuer =
            try {
                jwt.jwtClaimsSet.issuer
            } catch (e: ParseException) {
                null
            } ?: invalidAssertion("iss is required")
        // the draft forbids an issuer to answer its own ID-JAG with an access token, as that could broaden the authorization
        if (issuer == issuerUrl.toString()) invalidAssertion("it was issued by this issuer")
        val keys = keysOf(issuer, issuerUrl) ?: invalidAssertion("the issuer is not trusted")
        val processor =
            DefaultJWTProcessor<SecurityContext?>().apply {
                jwsTypeVerifier = DefaultJOSEObjectTypeVerifier(ID_JAG_JWT_TYPES)
                jwsKeySelector = JWSVerificationKeySelector(ID_JAG_SIGNING_ALGORITHMS, ImmutableJWKSet(keys))
                jwtClaimsSetVerifier =
                    object : DefaultJWTClaimsVerifier<SecurityContext?>(
                        JWTClaimsSet.Builder().issuer(issuer).build(),
                        setOf("sub", "aud", "client_id", "jti", "iat", "exp"),
                    ) {
                        override fun currentTime(): Date = Date.from(tokenProvider.now())
                    }
            }
        val claims =
            try {
                processor.process(jwt, null)
            } catch (e: BadJOSEException) {
                invalidAssertion(e.message.orEmpty())
            } catch (e: JOSEException) {
                invalidAssertion(e.message.orEmpty())
            }
        if (claims.audience != listOf(issuerUrl.toString())) invalidAssertion("the issuer identifier $issuerUrl must be the only audience")
        return claims
    }

    private fun keysOf(
        issuer: String,
        issuerUrl: HttpUrl,
    ): JWKSet? = config.trustedIssuers[issuer] ?: issuer.toLocalIssuerUrl(issuerUrl)?.let { tokenProvider.publicJwkSet(it.issuerId()) }

    private fun String.toLocalIssuerUrl(issuerUrl: HttpUrl): HttpUrl? =
        toHttpUrlOrNull()?.takeIf {
            it.scheme == issuerUrl.scheme && it.host == issuerUrl.host && it.port == issuerUrl.port && it.toIssuerUrl().toString() == this
        }

    private fun JWTClaimsSet.resources(): List<String> {
        val resources =
            when (val claim = getClaim("resource")) {
                null -> return emptyList()
                is String -> listOf(claim)
                is List<*> -> claim.filterIsInstance<String>().takeIf { it.size == claim.size }
                else -> null
            }
        return resources?.takeIf { it.isNotEmpty() && it.all { resource -> resource.isResourceIdentifier() } }
            ?: invalidAssertion("resource must be one or more absolute URIs")
    }

    private fun grantedScope(
        requested: Scope?,
        assertion: JWTClaimsSet,
    ): String? {
        val granted = assertion.getClaim("scope")?.let { it as? String ?: invalidAssertion("scope must be a string") }
        if (requested == null) return granted
        if (!Scope.parse(granted).orEmpty().containsAll(requested)) {
            throw error(OAuth2Error.INVALID_SCOPE, "requested scope was not granted by the assertion")
        }
        return requested.toString()
    }

    private fun OAuth2HttpRequest.parameters(): Map<String, List<String>> = asNimbusHTTPRequest().bodyAsFormParameters

    private fun String.isResourceIdentifier(): Boolean = runCatching { URI(this) }.getOrNull()?.let { it.isAbsolute && it.fragment == null } == true

    private fun invalidAssertion(reason: String): Nothing = throw error(OAuth2Error.INVALID_GRANT, "invalid assertion: $reason")

    private fun invalidTarget(description: String): Nothing = throw error(ErrorObject("invalid_target", "Invalid target", 400), description)

    private fun error(
        errorObject: ErrorObject,
        description: String,
    ) = OAuth2Exception(errorObject.setDescription(ErrorObject.removeIllegalChars(description)), description)

    /** Keeps the granted scope, and restricts the audience to the resources of the assertion, whatever the callback says. */
    private class RestrictedTokenCallback(
        private val delegate: OAuth2TokenCallback,
        private val resources: List<String>,
    ) : OAuth2TokenCallback by delegate {
        override fun audience(tokenRequest: TokenRequest): List<String> = resources.ifEmpty { delegate.audience(tokenRequest) }

        override fun addClaims(tokenRequest: TokenRequest): Map<String, Any> {
            val claims = delegate.addClaims(tokenRequest) - "scope"
            return if (resources.isEmpty()) claims else claims - "aud"
        }
    }
}
