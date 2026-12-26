package no.nav.security.mock.oauth2.e2e

import io.kotest.assertions.asClue
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldStartWith
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.http.WellKnown
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.token.KeyProvider
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.Headers
import org.junit.jupiter.api.Test
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue

class WellKnownIntegrationTest {
    private val client = client()

    @Test
    fun `get to well-known url should return oauth2 server metadata`() {
        withMockOAuth2Server {
            val response = client.get(this.wellKnownUrl("default"))
            val body = response.body.string()
            response.code shouldBe 200
            body shouldNotBe null
            jacksonObjectMapper().readValue<Map<String, Any>>(body).keys.asClue {
                it shouldContainExactlyInAnyOrder
                    listOf(
                        "issuer",
                        "authorization_endpoint",
                        "end_session_endpoint",
                        "revocation_endpoint",
                        "token_endpoint",
                        "userinfo_endpoint",
                        "jwks_uri",
                        "introspection_endpoint",
                        "response_modes_supported",
                        "response_types_supported",
                        "subject_types_supported",
                        "id_token_signing_alg_values_supported",
                        "code_challenge_methods_supported",
                        "request_uri_parameter_supported",
                        "scopes_supported",
                        "claims_supported",
                    )
            }
        }
    }

    @Test
    fun `both discovery documents should advertise the openid scope and the claims the server issues`() {
        withMockOAuth2Server {
            listOf(wellKnownUrl("default"), oauth2AuthorizationServerMetadataUrl("default")).forEach { url ->
                val metadata = jacksonObjectMapper().readValue<Map<String, Any>>(client.get(url).body.string())
                url.asClue {
                    metadata["scopes_supported"] shouldBe listOf("openid")
                    metadata["claims_supported"] shouldBe listOf("sub", "iss", "aud", "exp", "iat", "nbf", "jti", "nonce", "auth_time", "azp", "tid")
                }
            }
        }
    }

    @Test
    fun `well-known should not advertise support for request_uri`() {
        withMockOAuth2Server {
            client.get(this.wellKnownUrl("default")).parse<Map<String, Any>>()["request_uri_parameter_supported"] shouldBe false
        }
    }

    @Test
    fun `well-known should only advertise the default signing algorithm`() {
        withMockOAuth2Server {
            client.get(this.wellKnownUrl("default")).parse<WellKnown>().asClue {
                it.idTokenSigningAlgValuesSupported shouldContainExactly listOf("RS256")
            }
        }
    }

    @Test
    fun `well-known should advertise the configured signing algorithm used for issued tokens`() {
        val config =
            OAuth2Config(
                tokenProvider = OAuth2TokenProvider(KeyProvider(initialKeys = emptyList(), algorithm = "ES256")),
            )
        withMockOAuth2Server(config) {
            client.get(this.wellKnownUrl("default")).parse<WellKnown>().asClue {
                it.idTokenSigningAlgValuesSupported shouldContainExactly listOf("ES256")
            }
            this
                .issueToken("default")
                .header.algorithm.name shouldBe "ES256"
        }
    }

    @Test
    fun `well-known should advertise private_key_jwt when client assertions are validated`() {
        withMockOAuth2Server(OAuth2Config(clientAssertionKeys = emptyMap())) {
            client.get(this.wellKnownUrl("default")).parse<Map<String, Any>>().asClue {
                it["token_endpoint_auth_methods_supported"] shouldBe listOf("client_secret_basic", "client_secret_post", "private_key_jwt", "none")
                it["token_endpoint_auth_signing_alg_values_supported"] shouldBe
                    listOf("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
            }
        }
    }

    @Test
    fun `well-known should not mention client authentication methods unless client assertions are validated`() {
        withMockOAuth2Server {
            client.get(this.wellKnownUrl("default")).parse<Map<String, Any>>().asClue {
                it.containsKey("token_endpoint_auth_methods_supported") shouldBe false
                it.containsKey("token_endpoint_auth_signing_alg_values_supported") shouldBe false
            }
        }
    }

    @Test
    fun `get to well-known url with IPv6 host header should not crash and reflect the proxy-aware issuer`() {
        withMockOAuth2Server {
            val port = this.wellKnownUrl("default").port
            val response =
                client.get(
                    this.wellKnownUrl("default"),
                    headers = Headers.headersOf("host", "[::1]:$port"),
                )
            val body = response.body.string()
            response.code shouldBe 200
            jacksonObjectMapper().readValue<Map<String, Any>>(body).asClue { metadata ->
                metadata["issuer"] shouldBe "http://[::1]:$port/default"
                listOf(
                    "authorization_endpoint",
                    "end_session_endpoint",
                    "revocation_endpoint",
                    "token_endpoint",
                    "userinfo_endpoint",
                    "jwks_uri",
                    "introspection_endpoint",
                ).forEach { (metadata[it] as String) shouldStartWith "http://[::1]:$port/default/" }
            }
        }
    }
}
