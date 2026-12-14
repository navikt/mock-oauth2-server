package no.nav.security.mock.oauth2.introspect

import com.nimbusds.jose.JWSAlgorithm
import io.kotest.assertions.asClue
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.maps.shouldContain
import io.kotest.matchers.maps.shouldContainAll
import io.kotest.matchers.maps.shouldContainExactly
import io.kotest.matchers.shouldBe
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.INTROSPECT
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.http.OAuth2HttpResponse
import no.nav.security.mock.oauth2.http.Route
import no.nav.security.mock.oauth2.http.routes
import no.nav.security.mock.oauth2.testutils.nimbusTokenRequest
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.token.KeyProvider
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.token.RevokedAccessTokens
import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue
import java.time.Instant
import java.time.temporal.ChronoUnit

internal class IntrospectTest {
    private val rs384TokenProvider = OAuth2TokenProvider(keyProvider = KeyProvider(initialKeys = emptyList(), algorithm = JWSAlgorithm.RS384.name))

    @ParameterizedTest
    @CsvSource(
        "JWT, true",
        "at+jwt, true",
        "application/at+jwt, true",
        "JWT2, false",
    )
    fun `introspect should return expected active status for typ header`(
        typeHeader: String,
        expectedActive: Boolean,
    ) {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val token =
            tokenProvider.accessToken(
                tokenRequest = nimbusTokenRequest("yolo", "grant_type" to "client_credentials"),
                issuerUrl = issuerUrl.toHttpUrl(),
                oAuth2TokenCallback = DefaultOAuth2TokenCallback(typeHeader = typeHeader, claims = mapOf()),
            )
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContain ("active" to expectedActive)
        }
    }

    @Test
    fun `introspect should return active and claims from bearer token`() {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
            )
        val token = tokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContainAll claims
            response shouldContain ("active" to true)
        }
    }

    @Test
    fun `introspect should return active and claims for non-default algorithm from bearer token`() {
        val issuerUrl = "http://localhost/default"
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
            )
        val token = rs384TokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(rs384TokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContainAll claims
            response shouldContain ("active" to true)
        }
    }

    @Test
    fun `introspect should return active and claims from token when using a custom timeProvider in the OAuth2TokenProvider`() {
        val issuerUrl = "http://localhost/default"
        val yesterday = Instant.now().minus(1, ChronoUnit.DAYS)
        val tokenProvider = OAuth2TokenProvider(timeProvider = { yesterday })
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
            )
        val token = tokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContainAll claims
            response shouldContain ("active" to true)
        }
    }

    @Test
    fun `introspect should return iat and exp from claims when present in token`() {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
                "iat" to Instant.now().epochSecond,
                "exp" to Instant.now().plus(1, ChronoUnit.DAYS).epochSecond,
            )

        val token = tokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<IntrospectResponse>()
            response.active shouldBe true
            response.iat shouldBe claims["iat"]
            response.exp shouldBe claims["exp"]
        }
    }

    @Test
    fun `introspect should return single audience as string`() {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
                "aud" to "some-audience",
            )
        val token = tokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContainAll claims
            response shouldContain ("active" to true)
        }
    }

    @Test
    fun `introspect should return multiple audiences as array of strings`() {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
                "aud" to listOf("audience1", "audience2"),
            )
        val token = tokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes { introspect(tokenProvider) }.invoke(request).asClue {
            it.status shouldBe 200
            val response = it.parse<Map<String, Any>>()
            response shouldContainAll claims
            response shouldContain ("active" to true)
        }
    }

    @Test
    fun `introspect should return active false when token is missing`() {
        val url = "http://localhost/default$INTROSPECT"

        routes {
            introspect(OAuth2TokenProvider())
        }.invoke(request(url, null)).asClue {
            it.status shouldBe 200
            it.parse<Map<String, Any>>() shouldContainExactly mapOf("active" to false)
        }
    }

    @Test
    fun `introspect should return active false when token is invalid`() {
        val url = "http://localhost/default$INTROSPECT"

        routes {
            introspect(OAuth2TokenProvider())
        }.invoke(request(url, "invalid")).asClue {
            it.status shouldBe 200
            it.parse<Map<String, Any>>() shouldContainExactly mapOf("active" to false)
        }
    }

    @Test
    fun `introspect should return active false when token was signed with a different algorithm than token provider`() {
        val issuerUrl = "http://localhost/default"
        val claims =
            mapOf(
                "iss" to issuerUrl,
                "client_id" to "yolo",
                "token_type" to "token",
                "sub" to "foo",
            )
        val token = rs384TokenProvider.jwt(claims)
        val request = request("$issuerUrl$INTROSPECT", token.serialize())

        routes {
            introspect(OAuth2TokenProvider())
        }.invoke(request).asClue {
            it.status shouldBe 200
            it.parse<Map<String, Any>>() shouldContainExactly mapOf("active" to false)
        }
    }

    @ParameterizedTest
    @CsvSource(
        "Basic dXNlcjpwYXNzd29yZA==",
        "basic dXNlcjpwYXNzd29yZA==",
        "BASIC dXNlcjpwYXNzd29yZA==",
        "Bearer some-token",
        "bearer some-token",
        "BEARER some-token",
    )
    fun `introspect should accept the authorization scheme in any case`(auth: String) {
        val issuerUrl = "http://localhost/default"
        val tokenProvider = OAuth2TokenProvider()
        val token = tokenProvider.jwt(mapOf("iss" to issuerUrl, "sub" to "foo"))

        routes { introspect(tokenProvider) }.invoke(request("$issuerUrl$INTROSPECT", token.serialize(), auth)).asClue {
            it.status shouldBe 200
            it.parse<Map<String, Any>>() shouldContain ("active" to true)
        }
    }

    @ParameterizedTest
    @CsvSource(
        "Basic",
        "Bearer",
        "Digest dXNlcjpwYXNzd29yZA==",
        "Basicuser=password",
    )
    fun `introspect should return 401 when the Authorization header has no supported credentials`(auth: String) {
        val url = "http://localhost/default$INTROSPECT"

        shouldThrow<OAuth2Exception> {
            routes {
                introspect(OAuth2TokenProvider())
            }.invoke(request(url, "invalid", auth))
        }.asClue {
            it.errorObject?.code shouldBe "invalid_client"
            it.errorObject?.httpStatusCode shouldBe 401
        }
    }

    @Test
    fun `introspect should return 401 when no Authorization header is provided`() {
        val url = "http://localhost/default$INTROSPECT"

        shouldThrow<OAuth2Exception> {
            routes {
                introspect(OAuth2TokenProvider())
            }.invoke(request(url, "invalid", "no auth"))
        }.asClue {
            it.errorObject?.code shouldBe "invalid_client"
            it.errorObject?.httpStatusCode shouldBe 401
            it.errorObject?.description shouldBe "The client authentication was invalid"
        }
    }

    private inline fun <reified T> OAuth2HttpResponse.parse(): T = jacksonObjectMapper().readValue(checkNotNull(body))

    private fun request(
        url: String,
        token: String?,
        auth: String = "Basic user=password",
    ): OAuth2HttpRequest =
        OAuth2HttpRequest(
            Headers.headersOf(
                "Authorization",
                auth,
                "Accept",
                "application/json",
                "Content-Type",
                "application/x-www-form-urlencoded",
            ),
            method = "POST",
            url.toHttpUrl(),
            body = token?.let { "token=$it&token_type_hint=access_token" },
        )
}

private fun Route.Builder.introspect(tokenProvider: OAuth2TokenProvider) = introspect(tokenProvider, RevokedAccessTokens(tokenProvider::now))
