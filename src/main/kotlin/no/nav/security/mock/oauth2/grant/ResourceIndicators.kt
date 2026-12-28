package no.nav.security.mock.oauth2.grant

import com.nimbusds.oauth2.sdk.OAuth2Error
import com.nimbusds.oauth2.sdk.TokenRequest
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import java.net.URI
import java.net.URLEncoder

// RFC 8707 resource indicators. Nimbus already refuses values that are not absolute URIs without a fragment.
internal fun TokenRequest.resourcesOrEmpty(): List<URI> = resources.orEmpty()

internal fun TokenRequest.requireResourcesWithin(granted: List<URI>) {
    if (granted.isNotEmpty() && !granted.containsAll(resourcesOrEmpty())) {
        val msg = "requested resource was not granted"
        throw OAuth2Exception(OAuth2Error.INVALID_TARGET.setDescription(msg), msg)
    }
}

/**
 * The token request as the token callbacks should see it: when it names no resource of its own,
 * it asks for every resource of the grant.
 */
internal fun OAuth2HttpRequest.asTokenRequestForResources(granted: List<URI>): TokenRequest {
    val tokenRequest = asNimbusTokenRequest()
    if (tokenRequest.resourcesOrEmpty().isNotEmpty() || granted.isEmpty()) {
        return tokenRequest
    }
    val resources = granted.joinToString("&") { "resource=" + URLEncoder.encode(it.toString(), Charsets.UTF_8) }
    return copy(body = "$body&$resources").asNimbusTokenRequest()
}
