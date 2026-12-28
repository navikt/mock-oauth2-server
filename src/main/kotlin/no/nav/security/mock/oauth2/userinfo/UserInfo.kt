package no.nav.security.mock.oauth2.userinfo

import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.http.HTTPResponse
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.dpop.DPOP
import no.nav.security.mock.oauth2.dpop.DPoP
import no.nav.security.mock.oauth2.dpop.dpopKey
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.USER_INFO
import no.nav.security.mock.oauth2.extensions.toIssuerUrl
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.RequestHandler
import no.nav.security.mock.oauth2.http.Route
import no.nav.security.mock.oauth2.http.authorizationCredentials
import no.nav.security.mock.oauth2.http.json
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.Headers

private val log = KotlinLogging.logger { }

internal fun Route.Builder.userInfo(
    tokenProvider: OAuth2TokenProvider,
    dpop: DPoP? = null,
): Route.Builder {
    val userInfoResponse: RequestHandler = {
        log.debug { "received request to userinfo endpoint, returning claims from token" }
        val claims = if (dpop == null) it.verifyBearerToken(tokenProvider) else it.verifyDpopOrBearerToken(tokenProvider, dpop)
        json(claims.toJSONObject())
    }
    return get(USER_INFO, requestHandler = userInfoResponse)
        .post(USER_INFO, userInfoResponse)
}

private fun OAuth2HttpRequest.verifyDpopOrBearerToken(
    tokenProvider: OAuth2TokenProvider,
    dpop: DPoP,
): JWTClaimsSet {
    val dpopToken = headers.authorizationCredentials(DPOP)
    if (dpopToken == null) {
        if (headers["Authorization"] == null) throw dpop.missingTokenError(this)
        val claims = verifyBearerToken(tokenProvider)
        if (claims.dpopKey() != null) throw dpop.bearerDowngradeError(this)
        return claims
    }
    val claims =
        runCatching { tokenProvider.verify(url.toIssuerUrl(), dpopToken) }
            .getOrElse { throw dpop.resourceError(this, "invalid_token", it.message ?: "could not verify access token") }
    val boundKey = claims.dpopKey() ?: throw dpop.resourceError(this, "invalid_token", "access token is not DPoP-bound")
    dpop.verifyResourceRequest(this, dpopToken, boundKey)
    return claims
}

private fun OAuth2HttpRequest.verifyBearerToken(tokenProvider: OAuth2TokenProvider): JWTClaimsSet =
    try {
        tokenProvider.verify(url.toIssuerUrl(), this.headers.bearerToken())
    } catch (e: Exception) {
        throw invalidToken(e.message ?: "could not verify bearer token")
    }

private fun Headers.bearerToken(): String = authorizationCredentials("Bearer") ?: throw invalidToken("missing bearer token")

// OpenID Connect Core - https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
// OAuth 2.0 Bearer Token Usage - https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
private fun invalidToken(msg: String) =
    OAuth2Exception(
        ErrorObject(
            "invalid_token",
            msg,
            HTTPResponse.SC_UNAUTHORIZED,
        ),
        msg,
    )
