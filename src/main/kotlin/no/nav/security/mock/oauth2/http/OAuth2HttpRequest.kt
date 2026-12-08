package no.nav.security.mock.oauth2.http

import com.nimbusds.oauth2.sdk.GrantType
import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod
import com.nimbusds.oauth2.sdk.http.HTTPRequest
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import no.nav.security.mock.oauth2.extensions.clientAuthentication
import no.nav.security.mock.oauth2.extensions.keyValuesToMap
import no.nav.security.mock.oauth2.extensions.requirePrivateKeyJwt
import no.nav.security.mock.oauth2.extensions.toAuthorizationEndpointUrl
import no.nav.security.mock.oauth2.extensions.toEndSessionEndpointUrl
import no.nav.security.mock.oauth2.extensions.toIntrospectUrl
import no.nav.security.mock.oauth2.extensions.toIssuerUrl
import no.nav.security.mock.oauth2.extensions.toJwksUrl
import no.nav.security.mock.oauth2.extensions.toRevocationEndpointUrl
import no.nav.security.mock.oauth2.extensions.toTokenEndpointUrl
import no.nav.security.mock.oauth2.extensions.toUserInfoUrl
import no.nav.security.mock.oauth2.missingParameter
import okhttp3.Headers
import okhttp3.HttpUrl
import java.net.URI

data class OAuth2HttpRequest(
    val headers: Headers,
    val method: String,
    val originalUrl: HttpUrl,
    val body: String? = null,
) {
    val url: HttpUrl get() = proxyAwareUrl()
    val formParameters: Parameters = Parameters(body)
    val cookies: Map<String, String> = headers["Cookie"]?.keyValuesToMap(";") ?: emptyMap()

    fun asTokenExchangeRequest(): TokenRequest {
        val httpRequest: HTTPRequest = this.asNimbusHTTPRequest()
        val clientAuthentication = httpRequest.clientAuthentication()
        if (clientAuthentication.method == ClientAuthenticationMethod.PRIVATE_KEY_JWT) {
            clientAuthentication.requirePrivateKeyJwt(
                requiredAudience = this.url.toIssuerUrl().toString(),
                maxLifetimeSeconds = 120,
                additionalAcceptedAudience = this.url.toString(),
            )
        }
        return TokenRequest.parse(
            this.asNimbusHTTPRequest(),
        )
    }

    @Suppress("MemberVisibilityCanBePrivate")
    fun asNimbusHTTPRequest(): HTTPRequest {
        val inputBody = body
        return HTTPRequest(HTTPRequest.Method.valueOf(method), url.toUrl())
            .apply {
                headers.forEach { header -> this.setHeader(header.first, header.second) }
                body = inputBody
            }
    }

    fun asNimbusTokenRequest(): TokenRequest =
        TokenRequest.parse(
            this.asNimbusHTTPRequest(),
        )

    fun asAuthenticationRequest(): AuthenticationRequest = AuthenticationRequest.parse(authorizationRequestUrl().toUri())

    internal fun isFormPostedAuthorizationRequest(): Boolean = method == "POST" && url.query == null

    internal fun authorizationRequestUrl(): HttpUrl = if (isFormPostedAuthorizationRequest()) url.newBuilder().encodedQuery(body.orEmpty()).build() else url

    fun grantType(): GrantType =
        this.formParameters.map["grant_type"]
            ?.ifBlank { null }
            ?.let { GrantType(it) }
            ?: missingParameter("grant_type")

    fun toWellKnown() =
        WellKnown(
            issuer = this.proxyAwareUrl().toIssuerUrl().toString(),
            authorizationEndpoint = this.proxyAwareUrl().toAuthorizationEndpointUrl().toString(),
            tokenEndpoint = this.proxyAwareUrl().toTokenEndpointUrl().toString(),
            endSessionEndpoint = this.proxyAwareUrl().toEndSessionEndpointUrl().toString(),
            revocationEndpoint = this.proxyAwareUrl().toRevocationEndpointUrl().toString(),
            introspectionEndpoint = this.proxyAwareUrl().toIntrospectUrl().toString(),
            jwksUri = this.proxyAwareUrl().toJwksUrl().toString(),
            userInfoEndpoint = this.proxyAwareUrl().toUserInfoUrl().toString(),
        )

    internal fun proxyAwareUrl(): HttpUrl {
        val (host, hostHeaderPort) = parseHostHeader() ?: (originalUrl.host to -1)
        return HttpUrl
            .Builder()
            .scheme(resolveScheme())
            .host(host)
            .port(resolvePort(hostHeaderPort))
            .encodedPath(originalUrl.encodedPath)
            .encodedQuery(originalUrl.encodedQuery)
            .build()
    }

    private fun resolveScheme(): String = headers["x-forwarded-proto"] ?: originalUrl.scheme

    private fun resolvePort(hostHeaderPort: Int): Int {
        val xForwardedProto = this.headers["x-forwarded-proto"]
        val xForwardedPort = this.headers["x-forwarded-port"]?.toInt() ?: -1
        return when {
            xForwardedPort != -1 -> {
                xForwardedPort
            }

            hostHeaderPort != -1 -> {
                hostHeaderPort
            }

            xForwardedProto != null -> {
                if (xForwardedProto == "https") {
                    443
                } else {
                    80
                }
            }

            else -> {
                originalUrl.port
            }
        }
    }

    private fun parseHostHeader(): Pair<String, Int>? = hostAndPortFromHostHeader(this.headers["host"])

    data class Parameters(
        val parameterString: String?,
    ) {
        val map: Map<String, String> = parameterString?.keyValuesToMap("&") ?: emptyMap()

        fun get(name: String): String? = map[name]
    }
}

/**
 * Splits an HTTP `Host` header into host and port, returning `null` for a missing, blank or
 * unparseable header and `-1` as the port when there is no explicit, in-range one.
 */
internal fun hostAndPortFromHostHeader(hostHeader: String?): Pair<String, Int>? {
    if (hostHeader.isNullOrBlank()) {
        return null
    }

    val uri = runCatching { URI("//$hostHeader") }.getOrNull() ?: return null
    if (uri.rawAuthority != hostHeader || uri.rawUserInfo != null) {
        return null
    }

    if (hostHeader.startsWith("[")) {
        val host = uri.host?.takeIf { it.isValidUrlHost() } ?: return null
        return host to uri.port.asHostHeaderPort()
    }

    val parts = hostHeader.split(":", limit = 3)
    val host = parts[0]
    if (host.isValidUrlHost()) {
        when (parts.size) {
            1 -> {
                return host to -1
            }

            2 -> {
                val port = parts[1].toIntOrNull()?.asHostHeaderPort() ?: -1
                return host to port
            }
        }
    }

    return null
}

internal fun hasValidHostHeaders(
    hostHeaders: List<String>,
    hostHeaderRequired: Boolean,
): Boolean =
    when (hostHeaders.size) {
        0 -> !hostHeaderRequired
        1 -> isValidHostHeader(hostHeaders.single())
        else -> false
    }

internal fun isValidHostHeader(hostHeader: String): Boolean {
    if (hostAndPortFromHostHeader(hostHeader) == null) {
        return false
    }
    val port = if (hostHeader.startsWith("[")) hostHeader.substringAfter("]").removePrefix(":") else hostHeader.substringAfter(":", "")
    return port.all { it.isDigit() }
}

private fun String.isValidUrlHost(): Boolean = runCatching { HttpUrl.Builder().host(this) }.isSuccess

private fun Int.asHostHeaderPort(): Int = if (this in 1..65535) this else -1

internal fun Headers.authorizationCredentials(scheme: String): String? {
    val (headerScheme, credentials) = this["Authorization"]?.trim()?.split(" ", limit = 2)?.takeIf { it.size == 2 } ?: return null
    return credentials.trim().takeIf { headerScheme.equals(scheme, ignoreCase = true) && it.isNotEmpty() }
}
