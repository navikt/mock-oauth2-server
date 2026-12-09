package no.nav.security.mock.oauth2.e2e

import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.authenticationRequest
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class OAuth2AuthorizationCodeGrantIntegrationTest {
    private val client = client()

    @ParameterizedTest
    @ValueSource(strings = ["api", "api openid"])
    fun `only authorization with openid returns an id token at exchange and refresh`(scope: String) {
        withMockOAuth2Server(OAuth2Config(rotateRefreshToken = true)) {
            val code =
                client.get(authorizationEndpointUrl("default").authenticationRequest(scope = scope.split(' '))).use {
                    checkNotNull(checkNotNull(it.header("Location")).toHttpUrl().queryParameter("code"))
                }
            val tokenUrl = tokenEndpointUrl("default")
            val tokens =
                client
                    .tokenRequest(
                        tokenUrl,
                        mapOf(
                            "grant_type" to "authorization_code",
                            "client_id" to "client1",
                            "code" to code,
                            "redirect_uri" to "http://mycallback",
                        ),
                    ).parse<Map<String, Any>>()
            val openIdRequested = "openid" in scope
            tokens.containsKey("id_token") shouldBe openIdRequested

            val refreshed =
                client
                    .tokenRequest(
                        tokenUrl,
                        mapOf("grant_type" to "refresh_token", "client_id" to "client1", "refresh_token" to tokens.getValue("refresh_token").toString()),
                    ).parse<Map<String, Any>>()
            refreshed.containsKey("id_token") shouldBe openIdRequested
        }
    }

    @Test
    fun `missing scope is processed as an OAuth2 request`() {
        withMockOAuth2Server {
            val authorizeUrl =
                authorizationEndpointUrl("default")
                    .authenticationRequest()
                    .newBuilder()
                    .removeAllQueryParameters("scope")
                    .build()
            client.get(authorizeUrl).use {
                it.code shouldBe 302
                checkNotNull(it.header("Location")).toHttpUrl().queryParameter("code") shouldNotBe null
            }
        }
    }

    @Test
    fun `prompt=login without openid should not show the login page`() {
        withMockOAuth2Server {
            client.get(oauth2AuthorizationUrl("prompt" to "login")).use {
                it.code shouldBe 302
                checkNotNull(it.header("Location")).toHttpUrl().queryParameter("code") shouldNotBe null
            }
        }
    }

    @Test
    fun `prompt=none without openid should show the login page with interactive login`() {
        withMockOAuth2Server(OAuth2Config(interactiveLogin = true)) {
            client.get(oauth2AuthorizationUrl("prompt" to "none")).use {
                it.code shouldBe 200
                it.header("Location") shouldBe null
            }
        }
    }

    private fun MockOAuth2Server.oauth2AuthorizationUrl(parameter: Pair<String, String>) =
        authorizationEndpointUrl("default")
            .authenticationRequest(scope = listOf("api"))
            .newBuilder()
            .addQueryParameter(parameter.first, parameter.second)
            .build()
}
