package no.nav.security.mock.oauth2.par

import com.nimbusds.oauth2.sdk.id.Identifier
import java.time.Duration
import java.time.Instant

internal data class PushedAuthorizationRequest(
    val encodedParameters: String,
    val clientId: String,
    val issuerId: String,
    val expiresAt: Instant,
)

internal class PushedAuthorizationRequestStore(
    val lifetime: Duration,
    private val now: () -> Instant,
    private val limit: Int = DEFAULT_LIMIT,
) {
    private val requestsOldestFirst: LinkedHashMap<String, PushedAuthorizationRequest> = LinkedHashMap()

    @Synchronized
    fun push(
        encodedParameters: String,
        clientId: String,
        issuerId: String,
    ): String {
        val pushedAt = now()
        requestsOldestFirst.values.removeIf { it.isExpired(pushedAt) }
        val requestUri = REQUEST_URI_PREFIX + Identifier().value
        requestsOldestFirst[requestUri] = PushedAuthorizationRequest(encodedParameters, clientId, issuerId, pushedAt.plus(lifetime))
        while (requestsOldestFirst.size > limit) {
            requestsOldestFirst.remove(requestsOldestFirst.keys.first())
        }
        return requestUri
    }

    @Synchronized
    fun find(requestUri: String): PushedAuthorizationRequest? = requestsOldestFirst[requestUri]?.takeUnless { it.isExpired(now()) }

    @Synchronized
    fun consume(requestUri: String): PushedAuthorizationRequest? = find(requestUri)?.also { requestsOldestFirst.remove(requestUri) }

    private fun PushedAuthorizationRequest.isExpired(at: Instant): Boolean = !at.isBefore(expiresAt)

    internal companion object {
        const val REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
        private const val DEFAULT_LIMIT = 10_000
    }
}
