package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.jwk.ECKey
import io.kotest.assertions.asClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.ParsedTokenResponse
import no.nav.security.mock.oauth2.testutils.authenticationRequest
import no.nav.security.mock.oauth2.testutils.authorizationCode
import no.nav.security.mock.oauth2.testutils.basicAuthHeaders
import no.nav.security.mock.oauth2.testutils.claims
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.dpopKey
import no.nav.security.mock.oauth2.testutils.dpopProof
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.thumbprint
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.Response
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class DPoPIntegrationTest {
    private val client = client()
    private val issuerId = "default"
    private val key = dpopKey()
    private val config = OAuth2Config(dpop = true)

    @Test
    fun `token request with a proof should return a key-bound access token`() {
        withMockOAuth2Server(config = config) {
            val response = clientCredentials(key).toTokenResponse()

            response.status shouldBe 200
            response.tokenType shouldBe "DPoP"
            response.confirmation() shouldBe mapOf("jkt" to key.thumbprint)
        }
    }

    @Test
    fun `token request without a proof should return a bearer token`() {
        withMockOAuth2Server(config = config) {
            val response = clientCredentials(key = null).toTokenResponse()

            response.tokenType shouldBe "Bearer"
            response.confirmation() shouldBe null
        }
    }

    @Test
    fun `DPoP proofs should be ignored unless enabled`() {
        withMockOAuth2Server {
            val response = clientCredentials(key).toTokenResponse()

            response.tokenType shouldBe "Bearer"
            response.confirmation() shouldBe null
        }
    }

    @Test
    fun `token request with an invalid proof should be refused`() {
        withMockOAuth2Server(config = config) {
            client
                .tokenRequest(
                    tokenEndpointUrl(issuerId),
                    Headers.headersOf("DPoP", "foo"),
                    mapOf("grant_type" to "client_credentials", "client_id" to "client1", "client_secret" to "secret"),
                ).asClue {
                    it.code shouldBe 400
                    it.body.string() shouldContain "invalid_dpop_proof"
                }
        }
    }

    @Test
    fun `token exchange should bind the new token to the key of the proof only`() {
        withMockOAuth2Server(config = config) {
            val boundSubjectToken = checkNotNull(clientCredentials(key).toTokenResponse().accessToken).serialize()

            listOf(null, dpopKey()).forEach { newKey ->
                val response =
                    client
                        .tokenRequest(
                            tokenEndpointUrl(issuerId),
                            proofHeaders(newKey, tokenEndpointUrl(issuerId)),
                            mapOf(
                                "grant_type" to "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                "assertion" to boundSubjectToken,
                                "scope" to "a",
                                "client_id" to "client1",
                                "client_secret" to "secret",
                            ),
                        ).toTokenResponse()

                response.confirmation() shouldBe newKey?.let { mapOf("jkt" to it.thumbprint) }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = [true, false])
    fun `refresh token of a public client should be bound to its key`(rotate: Boolean) {
        withMockOAuth2Server(config = config.copy(rotateRefreshToken = rotate)) {
            val tokens = codeExchange(authorize(), key).toTokenResponse()
            tokens.tokenType shouldBe "DPoP"

            refresh(tokens.refreshToken, dpopKey()).asClue {
                it.code shouldBe 400
                it.body.string() shouldContain "invalid_grant"
            }
            refresh(tokens.refreshToken, key = null).code shouldBe 400
            val refreshed = refresh(tokens.refreshToken, key).toTokenResponse()
            refreshed.confirmation() shouldBe mapOf("jkt" to key.thumbprint)
            refresh(refreshed.refreshToken, key = null).code shouldBe 400
        }
    }

    @Test
    fun `refresh token of a confidential client should not be bound`() {
        withMockOAuth2Server(config = config) {
            val secret = basicAuthHeaders("client1", "secret")
            val tokens = codeExchange(authorize(), key, secret).toTokenResponse()
            val otherKey = dpopKey()

            refresh(tokens.refreshToken, otherKey, secret).toTokenResponse().confirmation() shouldBe mapOf("jkt" to otherKey.thumbprint)
        }
    }

    @Test
    fun `authorization code bound with dpop_jkt should need a proof for that key`() {
        withMockOAuth2Server(config = config) {
            listOf(null, dpopKey()).forEach {
                codeExchange(authorize(key.thumbprint), it).asClue { response ->
                    response.code shouldBe 400
                    response.body.string() shouldContain "invalid_grant"
                }
            }
            codeExchange(authorize(key.thumbprint), key).code shouldBe 200
        }
    }

    @Test
    fun `malformed dpop_jkt should be refused at the authorization endpoint`() {
        withMockOAuth2Server(config = config) {
            client.get(authorizationUrl("foo")).headers["Location"].orEmpty() shouldContain "error=invalid_request"
        }
    }

    @Test
    fun `nonce should be required when configured`() {
        withMockOAuth2Server(config = config.copy(dpopRequireNonce = true)) {
            val challenge = clientCredentials(key)
            challenge.code shouldBe 400
            challenge.body.string() shouldContain "use_dpop_nonce"
            val nonce = challenge.header("DPoP-Nonce")
            nonce shouldNotBe null

            val response = clientCredentials(key, nonce).toTokenResponse()
            response.tokenType shouldBe "DPoP"

            val token = checkNotNull(response.accessToken).serialize()
            val userInfoChallenge = userInfo("DPoP $token", key, token)
            userInfoChallenge.code shouldBe 401
            userInfoChallenge.header("WWW-Authenticate").orEmpty() shouldContain "DPoP error=\"use_dpop_nonce\""
            userInfo("DPoP $token", key, token, userInfoChallenge.header("DPoP-Nonce")).code shouldBe 200
        }
    }

    @Test
    fun `userinfo should accept a bound token with a proof for its key`() {
        withMockOAuth2Server(config = config) {
            val token = boundToken()

            userInfo("DPoP $token", key, token).asClue {
                it.code shouldBe 200
                it.parse<Map<String, Any>>()["cnf"] shouldBe mapOf("jkt" to key.thumbprint)
            }
        }
    }

    @Test
    fun `userinfo should refuse a bound token without a proof for its key`() {
        withMockOAuth2Server(config = config) {
            val token = boundToken()

            userInfo("Bearer $token").asClue {
                it.code shouldBe 401
                it.header("WWW-Authenticate").orEmpty() shouldContain "Bearer error=\"invalid_token\", DPoP algs="
            }
            userInfo("DPoP $token").header("WWW-Authenticate").orEmpty() shouldContain "DPoP error=\"invalid_dpop_proof\""
            userInfo("DPoP $token", dpopKey(), token).header("WWW-Authenticate").orEmpty() shouldContain "DPoP error=\"invalid_token\""
        }
    }

    @Test
    fun `userinfo should offer both schemes when the token is missing`() {
        withMockOAuth2Server(config = config) {
            client.get(userInfoUrl(issuerId)).header("WWW-Authenticate").orEmpty() shouldContain "Bearer, DPoP algs=\"RS256 "
        }
    }

    @Test
    fun `userinfo should refuse an unbound token presented with the DPoP scheme`() {
        withMockOAuth2Server(config = config) {
            val token = checkNotNull(clientCredentials(key = null).toTokenResponse().accessToken).serialize()

            userInfo("DPoP $token", key, token).code shouldBe 401
            userInfo("Bearer $token").code shouldBe 200
        }
    }

    @Test
    fun `userinfo should refuse a DPoP token it cannot verify`() {
        withMockOAuth2Server(config = config) {
            userInfo("DPoP garbage", key, "garbage").asClue {
                it.code shouldBe 401
                it.header("WWW-Authenticate").orEmpty() shouldContain "DPoP error=\"invalid_token\""
            }
        }
    }

    @Test
    fun `introspection should report the key binding`() {
        withMockOAuth2Server(config = config) {
            val response =
                client
                    .tokenRequest(
                        url("/$issuerId/introspect"),
                        basicAuthHeaders("client1", "secret"),
                        mapOf("token" to boundToken()),
                    ).parse<Map<String, Any>>()

            response["token_type"] shouldBe "DPoP"
            response["cnf"] shouldBe mapOf("jkt" to key.thumbprint)
        }
    }

    @Test
    fun `discovery document should announce DPoP only when enabled`() {
        withMockOAuth2Server(config = config) {
            client.get(wellKnownUrl(issuerId)).body.string() shouldContain "\"dpop_signing_alg_values_supported\""
        }
        withMockOAuth2Server {
            client
                .get(wellKnownUrl(issuerId))
                .body
                .string()
                .contains("dpop") shouldBe false
        }
    }

    private fun ParsedTokenResponse.confirmation() = checkNotNull(accessToken).claims["cnf"]

    private fun proofHeaders(
        key: ECKey?,
        url: HttpUrl,
        nonce: String? = null,
    ) = key?.let { Headers.headersOf("DPoP", dpopProof(it, url, nonce = nonce)) } ?: Headers.headersOf()

    private fun MockOAuth2Server.clientCredentials(
        key: ECKey?,
        nonce: String? = null,
    ): Response =
        client.tokenRequest(
            tokenEndpointUrl(issuerId),
            proofHeaders(key, tokenEndpointUrl(issuerId), nonce),
            mapOf("grant_type" to "client_credentials", "client_id" to "client1", "client_secret" to "secret"),
        )

    private fun MockOAuth2Server.boundToken(): String = checkNotNull(clientCredentials(key).toTokenResponse().accessToken).serialize()

    private fun MockOAuth2Server.authorizationUrl(dpopJkt: String?): HttpUrl =
        authorizationEndpointUrl(issuerId)
            .authenticationRequest()
            .newBuilder()
            .apply { dpopJkt?.let { addQueryParameter("dpop_jkt", it) } }
            .build()

    private fun MockOAuth2Server.authorize(dpopJkt: String? = null): String = checkNotNull(client.get(authorizationUrl(dpopJkt)).authorizationCode)

    private fun MockOAuth2Server.codeExchange(
        code: String,
        key: ECKey?,
        authentication: Headers = Headers.headersOf(),
    ): Response =
        client.tokenRequest(
            tokenEndpointUrl(issuerId),
            authentication.newBuilder().addAll(proofHeaders(key, tokenEndpointUrl(issuerId))).build(),
            mapOf("grant_type" to "authorization_code", "code" to code, "client_id" to "client1", "redirect_uri" to "http://mycallback"),
        )

    private fun MockOAuth2Server.refresh(
        refreshToken: String?,
        key: ECKey?,
        authentication: Headers = Headers.headersOf(),
    ): Response =
        client.tokenRequest(
            tokenEndpointUrl(issuerId),
            authentication.newBuilder().addAll(proofHeaders(key, tokenEndpointUrl(issuerId))).build(),
            mapOf("grant_type" to "refresh_token", "refresh_token" to checkNotNull(refreshToken), "client_id" to "client1"),
        )

    private fun MockOAuth2Server.userInfo(
        authorization: String,
        key: ECKey? = null,
        accessToken: String? = null,
        nonce: String? = null,
    ): Response {
        val headers = Headers.Builder().add("Authorization", authorization)
        key?.let { headers.add("DPoP", dpopProof(it, userInfoUrl(issuerId), method = "GET", accessToken = accessToken, nonce = nonce)) }
        return client.get(userInfoUrl(issuerId), headers.build())
    }
}
