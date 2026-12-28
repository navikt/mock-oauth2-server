package no.nav.security.mock.oauth2.grant

import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.GrantType
import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.RefreshTokenGrant
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenRequest
import io.github.oshai.kotlinlogging.KotlinLogging
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.dpop.DPoP
import no.nav.security.mock.oauth2.extensions.clientIdAsString
import no.nav.security.mock.oauth2.extensions.expiresIn
import no.nav.security.mock.oauth2.extensions.issuerId
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2TokenResponse
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.HttpUrl

private val log = KotlinLogging.logger {}

internal class RefreshTokenGrantHandler(
    private val tokenProvider: OAuth2TokenProvider,
    private val refreshTokenManager: RefreshTokenManager,
    private val rotateRefreshToken: Boolean = false,
    private val dpop: DPoP? = null,
    private val enqueuedCallbackSupplier: ((issuerId: String) -> OAuth2TokenCallback?)? = null,
) : GrantHandler {
    override fun tokenResponse(
        request: OAuth2HttpRequest,
        issuerUrl: HttpUrl,
        oAuth2TokenCallback: OAuth2TokenCallback,
    ): OAuth2TokenResponse {
        val tokenRequest = request.asNimbusTokenRequest()
        var refreshToken = tokenRequest.refreshTokenGrant().refreshToken.value
        log.debug { "issuing token for refreshToken=$refreshToken" }
        val issuerId = issuerUrl.issuerId()
        val storedState =
            refreshTokenManager.state(refreshToken)
                ?: throw OAuth2Exception(OAuth2Error.INVALID_GRANT.setDescription("unknown refresh_token"), "unknown refresh_token")
        storedState.requireIssuedTo(issuerId, tokenRequest.clientIdAsString())
        val proofKey = dpop?.proofKey(request)
        if (storedState.dpopKey != null && storedState.dpopKey != proofKey) {
            refreshTokenMismatch("refresh_token is bound to a DPoP key that was not proven", "refresh_token DPoP key mismatch")
        }
        val storedCallback = storedState.tokenCallback
        val scope: String? =
            tokenRequest.scope
                .withinGrantedScope(storedState.grantedScope)
                ?.takeUnless { it.isEmpty() }
                ?.toString()
        if (rotateRefreshToken) {
            refreshToken = refreshTokenManager.rotate(refreshToken)
        }
        if (proofKey != null && tokenRequest.clientAuthentication == null) {
            refreshTokenManager.bindToKey(refreshToken, proofKey)
        }
        val resolvedCallback = enqueuedCallbackSupplier?.invoke(issuerId) ?: storedCallback
        val idToken =
            if (storedState.openIdRequested) {
                tokenProvider.idToken(tokenRequest, issuerUrl, resolvedCallback, null, storedState.idTokenSubject, storedState.authTime)
            } else {
                null
            }
        val accessToken: SignedJWT = tokenProvider.accessToken(tokenRequest, issuerUrl, resolvedCallback)
        if (!rotateRefreshToken) {
            refreshTokenManager.markUsed(refreshToken)
        }

        return OAuth2TokenResponse(
            tokenType = "Bearer",
            idToken = idToken?.serialize(),
            accessToken = accessToken.serialize(),
            refreshToken = refreshToken,
            expiresIn = accessToken.expiresIn(tokenProvider.now()),
            scope = scope,
        )
    }

    private fun RefreshTokenState.requireIssuedTo(
        issuerId: String,
        clientId: String,
    ) {
        if (tokenCallback.issuerId() != issuerId) {
            refreshTokenMismatch("refresh_token was issued by a different issuer", "refresh_token issuer mismatch")
        }
        if (this.clientId != clientId) {
            refreshTokenMismatch("refresh_token was issued to a different client", "refresh_token client mismatch")
        }
    }

    private fun refreshTokenMismatch(
        description: String,
        message: String,
    ): Nothing = throw OAuth2Exception(OAuth2Error.INVALID_GRANT.setDescription(description), message)

    private fun Scope?.withinGrantedScope(grantedScope: Scope?): Scope? {
        if (this == null || grantedScope == null) {
            return this ?: grantedScope
        }
        val notGranted = this - grantedScope
        if (notGranted.isNotEmpty()) {
            val msg = "requested scope was not granted: ${notGranted.joinToString(" ")}"
            throw OAuth2Exception(OAuth2Error.INVALID_SCOPE.setDescription(ErrorObject.removeIllegalChars(msg)), msg)
        }
        return this
    }

    private fun TokenRequest.refreshTokenGrant(): RefreshTokenGrant =
        (this.authorizationGrant as? RefreshTokenGrant)
            ?: throw OAuth2Exception(
                OAuth2Error.INVALID_GRANT.setDescription("grant_type ${GrantType.REFRESH_TOKEN} not supported."),
                "grant_type ${GrantType.REFRESH_TOKEN} not supported.",
            )
}
