package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod
import io.kotest.assertions.asClue
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.ints.shouldBeGreaterThan
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.string.shouldStartWith
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.Pkce
import no.nav.security.mock.oauth2.testutils.audience
import no.nav.security.mock.oauth2.testutils.authenticationRequest
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.post
import no.nav.security.mock.oauth2.testutils.subject
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Response
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource

class OidcAuthorizationCodeGrantIntegrationTest {
    private val server = MockOAuth2Server().apply { start() }
    private val client = client()

    @AfterEach
    fun shutdown() {
        server.shutdown()
    }

    private val authenticationRequestForm =
        mapOf(
            "client_id" to "client1",
            "response_type" to "code",
            "redirect_uri" to "http://mycallback",
            "scope" to "openid",
            "state" to "mystate",
            "nonce" to "n1",
        )

    @Test
    fun `authentication request should return 302 with redirectUri as location and query params state and code`() {
        client
            .get(
                server.authorizationEndpointUrl("default").authenticationRequest(redirectUri = "http://mycallback", state = "mystate"),
            ).asClue { response ->
                response.code shouldBe 302
                response.headers["location"]?.toHttpUrl().asClue {
                    it.toString() shouldStartWith "http://mycallback"
                    it?.queryParameterNames shouldContainExactly setOf("code", "state")
                    it?.queryParameter("state") shouldBe "mystate"
                }
            }
    }

    @Test
    fun `authentication request sent with post should return 302 with redirectUri as location and query params state and code`() {
        client.post(server.authorizationEndpointUrl("default"), authenticationRequestForm).asClue { response ->
            response.code shouldBe 302
            response.headers["location"]?.toHttpUrl().asClue {
                it.toString() shouldStartWith "http://mycallback"
                it?.queryParameterNames shouldContainExactly setOf("code", "state")
                it?.queryParameter("state") shouldBe "mystate"
            }
        }
    }

    @ParameterizedTest
    @CsvSource(
        "response_type, token, unsupported_response_type",
        "request, eyJhbGciOiJub25lIn0.e30., request_not_supported",
        "request_uri, urn:example:request, request_uri_not_supported",
    )
    fun `authentication request sent with post should send errors to redirectUri with state`(
        name: String,
        value: String,
        error: String,
    ) {
        client.post(server.authorizationEndpointUrl("default"), authenticationRequestForm + (name to value)).asClue { response ->
            response.code shouldBe 302
            val location = checkNotNull(response.headers["location"])
            location shouldStartWith "http://mycallback"
            val parameters = "http://mycallback/?${location.substringAfter('#').substringAfter('?')}".toHttpUrl()
            parameters.queryParameter("error") shouldBe error
            parameters.queryParameter("state") shouldBe "mystate"
            parameters.queryParameter("code") shouldBe null
        }
    }

    @Test
    fun `authentication request sent with post should redirect with 303 to the same request as get when the login page is shown`() {
        withMockOAuth2Server(OAuth2Config(interactiveLogin = true)) {
            client.post(authorizationEndpointUrl("default"), authenticationRequestForm).asClue { response ->
                response.code shouldBe 303
                val location = checkNotNull(response.headers["location"]).toHttpUrl()
                location.encodedPath shouldBe authorizationEndpointUrl("default").encodedPath
                authenticationRequestForm.forEach { (name, value) -> location.queryParameter(name) shouldBe value }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "javascript:alert(document.domain)",
            "customapp://callback.example/finish",
        ],
    )
    fun `form post rejects non HTTP redirect URIs`(redirectUri: String) {
        client.get(server.authorizationEndpointUrl("default").authenticationRequest(redirectUri = redirectUri, responseMode = "form_post")).use {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_request"
        }
    }

    @Test
    fun `form post rejects non HTTP redirect URIs before showing the interactive login page`() {
        val interactiveServer = MockOAuth2Server(OAuth2Config(interactiveLogin = true)).apply { start() }

        try {
            client
                .get(
                    interactiveServer
                        .authorizationEndpointUrl("default")
                        .authenticationRequest(redirectUri = "customapp://callback.example/finish", responseMode = "form_post"),
                ).use {
                    it.code shouldBe 400
                    it.body.string() shouldContain "invalid_request"
                }
        } finally {
            interactiveServer.shutdown()
        }
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "http://callback.example/finish",
            "https://callback.example/finish",
            "http://callback_service:8080/finish",
        ],
    )
    fun `form post sends authorization code to HTTP callback`(redirectUri: String) {
        client.get(server.authorizationEndpointUrl("default").authenticationRequest(redirectUri = redirectUri, responseMode = "form_post")).use {
            it.code shouldBe 200
            it.body.string() shouldContain "action=\"$redirectUri\""
        }
    }

    @Test
    fun `authentication request should return state with reserved characters unchanged`() {
        client
            .get(
                server.authorizationEndpointUrl("default").authenticationRequest(redirectUri = "http://mycallback", state = "a&b=c"),
            ).asClue { response ->
                response.code shouldBe 302
                val location = checkNotNull(response.headers["location"]).toHttpUrl()
                location.queryParameter("state") shouldBe "a&b=c"
                location.queryParameterNames shouldContainExactly setOf("code", "state")
            }
    }

    @Test
    fun `complete authorization code flow should return tokens according to spec`() {
        val code =
            client.get(server.authorizationEndpointUrl("default").authenticationRequest()).let { authResponse ->
                authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
            }

        code.shouldNotBeNull()

        client
            .tokenRequest(
                server.tokenEndpointUrl("default"),
                mapOf(
                    "client_id" to "client1",
                    "client_secret" to "secret",
                    "grant_type" to "authorization_code",
                    "redirect_uri" to "http://mycallback",
                    "code" to code,
                ),
            ).toTokenResponse()
            .asClue {
                it.accessToken shouldNotBe null
                it.idToken shouldNotBe null
                it.expiresIn shouldBeGreaterThan 0
                it.idToken?.audience shouldContainExactly listOf("client1")
                it.accessToken?.audience shouldContainExactly listOf("default")
            }
    }

    @Test
    fun `complete authorization code flow with interactivelogin enabled should return tokens with sub=username posted to login`() {
        val server = MockOAuth2Server(OAuth2Config(interactiveLogin = true)).apply { start() }
        // simulate user interaction by doing the auth request as a post (instead of get with user punching username/pwd and submitting form)
        val code =
            client
                .post(
                    server.authorizationEndpointUrl("default").authenticationRequest(),
                    mapOf("username" to "foo"),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        client
            .tokenRequest(
                server.tokenEndpointUrl("default"),
                mapOf(
                    "client_id" to "client1",
                    "client_secret" to "secret",
                    "grant_type" to "authorization_code",
                    "redirect_uri" to "http://mycallback",
                    "code" to code,
                ),
            ).toTokenResponse()
            .asClue {
                it.accessToken shouldNotBe null
                it.idToken shouldNotBe null
                it.expiresIn shouldBeGreaterThan 0
                it.idToken?.audience shouldContainExactly listOf("client1")
                it.accessToken?.audience shouldContainExactly listOf("default")
                it.idToken?.subject shouldBe "foo"
            }
        server.shutdown()
    }

    @Test
    fun `authorization code flow should return tokens on token request when valid PKCE code_verifier is used`() {
        val pkce = Pkce()
        val code =
            client
                .get(
                    server.authorizationEndpointUrl("default").authenticationRequest(pkce = pkce),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        client.tokenRequest(code, pkce).asClue {
            it.code shouldBe 200
            it.body.string() shouldContain "id_token"
        }
    }

    @Test
    fun `authorization code flow should reject token request when PKCE code_verifier is omitted`() {
        val pkce = Pkce()
        val code =
            client
                .get(
                    server.authorizationEndpointUrl("default").authenticationRequest(pkce = pkce),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        client.tokenRequest(code).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should return 400 bad request on token request when invalid PKCE code_verifier is used`() {
        val pkce = Pkce()
        val code =
            client
                .get(
                    server.authorizationEndpointUrl("default").authenticationRequest(pkce = pkce),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        val invalidPkce = Pkce()
        client.tokenRequest(code, invalidPkce).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "code_verifier does not compute to code_challenge from request"
        }
    }

    @Test
    fun `authorization code flow should not accept the same code after a failed PKCE verification`() {
        val pkce = Pkce()
        val code =
            client
                .get(
                    server.authorizationEndpointUrl("default").authenticationRequest(
                        clientId = "client1",
                        redirectUri = "http://mycallback",
                        pkce = pkce,
                    ),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        val invalidPkce = Pkce()
        client.tokenRequest(code, invalidPkce).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "code_verifier does not compute to code_challenge from request"
        }

        client.tokenRequest(code, pkce).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should default to plain PKCE when code_challenge_method is omitted`() {
        val verifier = Pkce().verifier
        val code =
            client
                .get(
                    server
                        .authorizationEndpointUrl("default")
                        .authenticationRequest()
                        .newBuilder()
                        .addQueryParameter("code_challenge", verifier.value)
                        .build(),
                ).let { authResponse ->
                    authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
                }

        code.shouldNotBeNull()

        client.tokenRequest(code, Pkce(verifier = verifier)).asClue {
            it.code shouldBe 200
            it.toTokenResponse().accessToken shouldNotBe null
        }
    }

    @Test
    fun `authorization code flow should return tokens when code_challenge_method is plain`() {
        val pkce = Pkce(method = CodeChallengeMethod.PLAIN)
        val code =
            client.get(server.authorizationEndpointUrl("default").authenticationRequest(pkce = pkce)).let { authResponse ->
                authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
            }

        code.shouldNotBeNull()

        client.tokenRequest(code, pkce).asClue {
            it.code shouldBe 200
            it.toTokenResponse().accessToken shouldNotBe null
        }
    }

    @Test
    fun `authentication request should redirect invalid_request to the client when code_challenge_method is not supported`() {
        client.get(server.authorizationEndpointUrl("default").withUnsupportedCodeChallengeMethod()).asClue {
            it.shouldRedirectInvalidRequest()
        }
    }

    @Test
    fun `authentication request with interactivelogin enabled should redirect invalid_request to the client when code_challenge_method is not supported`() {
        val server = MockOAuth2Server(OAuth2Config(interactiveLogin = true)).apply { start() }
        val authorizationUrl = server.authorizationEndpointUrl("default").withUnsupportedCodeChallengeMethod()

        client.get(authorizationUrl).asClue {
            it.shouldRedirectInvalidRequest()
        }
        client.post(authorizationUrl, mapOf("username" to "foo")).asClue {
            it.shouldRedirectInvalidRequest()
        }
        server.shutdown()
    }

    @Test
    fun `authorization code flow should reject code_verifier when authorization request had no code_challenge`() {
        val code =
            client.get(server.authorizationEndpointUrl("default").authenticationRequest()).let { authResponse ->
                authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
            }

        code.shouldNotBeNull()

        client.tokenRequest(code, Pkce()).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `form_post authentication response without state should return form without state`() {
        client
            .get(
                server
                    .authorizationEndpointUrl("default")
                    .newBuilder()
                    .addQueryParameter("client_id", "client1")
                    .addQueryParameter("response_type", "code")
                    .addQueryParameter("redirect_uri", "http://mycallback")
                    .addQueryParameter("response_mode", "form_post")
                    .addQueryParameter("scope", "openid")
                    .build(),
            ).asClue { response ->
                response.code shouldBe 200
                val body = response.body.string()
                body shouldContain "name=\"code\""
                body shouldNotContain "name=\"state\""
            }
    }

    @Test
    fun `authorization code flow should return invalid_grant for unknown or bogus authorization code`() {
        client.tokenRequest("bogus-code-that-was-never-issued").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should use the enqueued token callback`() {
        val code = authorizationCode()
        server.enqueueCallback(DefaultOAuth2TokenCallback(claims = mapOf("source" to "enqueued")))

        client
            .tokenRequest(code)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .source() shouldBe "enqueued"
    }

    @Test
    fun `unknown authorization code should not use up the enqueued token callback`() {
        server.enqueueCallback(DefaultOAuth2TokenCallback(claims = mapOf("source" to "enqueued")))

        client.tokenRequest("bogus-code-that-was-never-issued").asClue {
            it.code shouldBe 400
            it.parse<Map<String, Any>>()["error"] shouldBe "invalid_grant"
        }

        clientCredentialsToken().source() shouldBe "enqueued"
    }

    @Test
    fun `failed PKCE verification should not use up the enqueued token callback`() {
        val code = authorizationCode(pkce = Pkce())
        server.enqueueCallback(DefaultOAuth2TokenCallback(claims = mapOf("source" to "enqueued")))

        client.tokenRequest(code, Pkce()).asClue {
            it.code shouldBe 400
            it.parse<Map<String, Any>>()["error"] shouldBe "invalid_grant"
        }

        clientCredentialsToken().source() shouldBe "enqueued"
    }

    @Test
    fun `rejected authorization codes should keep the order of the enqueued token callbacks`() {
        server.enqueueCallback(DefaultOAuth2TokenCallback(claims = mapOf("source" to "first")))
        server.enqueueCallback(DefaultOAuth2TokenCallback(claims = mapOf("source" to "second")))

        repeat(2) {
            client.tokenRequest("bogus-code-that-was-never-issued").asClue {
                it.code shouldBe 400
                it.parse<Map<String, Any>>()["error"] shouldBe "invalid_grant"
            }
        }

        clientCredentialsToken().source() shouldBe "first"
        clientCredentialsToken().source() shouldBe "second"
    }

    private fun authorizationCode(pkce: Pkce? = null): String =
        client
            .get(server.authorizationEndpointUrl("default").authenticationRequest(redirectUri = "http://mycallback", pkce = pkce))
            .headers["location"]
            ?.toHttpUrl()
            ?.queryParameter("code")
            .shouldNotBeNull()

    @Test
    fun `authorization code flow should reject token request from a different client than the one the code was issued to`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code, clientId = "client2").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should reject token request without client_id`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code, clientId = null).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_request"
        }
    }

    @Test
    fun `authorization code flow should reject token request with redirect_uri differing only in case`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://MyCallback")

        client.boundTokenRequest(code, redirectUri = "http://mycallback").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should return tokens when client_id and redirect_uri match`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code).code shouldBe 200
    }

    @Test
    fun `authorization code flow should reject token request with a redirect_uri different from the authorization request`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code, redirectUri = "http://evil").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should reject token request without redirect_uri when authorization request had one`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code, redirectUri = null).asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    @Test
    fun `authorization code flow should not accept the same code after a failed client or redirect_uri check`() {
        val code = issueCode(clientId = "client1", redirectUri = "http://mycallback")

        client.boundTokenRequest(code, clientId = "client2").code shouldBe 400
        client.boundTokenRequest(code).code shouldBe 400
    }

    private fun issueCode(
        clientId: String,
        redirectUri: String,
    ): String =
        client
            .get(server.authorizationEndpointUrl("default").authenticationRequest(clientId = clientId, redirectUri = redirectUri))
            .headers["location"]
            ?.toHttpUrl()
            ?.queryParameter("code")
            .shouldNotBeNull()

    private fun clientCredentialsToken(): SignedJWT =
        client
            .tokenRequest(
                server.tokenEndpointUrl("default"),
                "client1" to "secret",
                mapOf("grant_type" to "client_credentials", "scope" to "scope1"),
            ).toTokenResponse()
            .accessToken
            .shouldNotBeNull()

    private fun SignedJWT.source(): String? = jwtClaimsSet.getStringClaim("source")

    @Test
    fun `authorization code flow should reject a code redeemed at a different issuer`() {
        val code =
            client.get(server.authorizationEndpointUrl("issuer1").authenticationRequest()).let { authResponse ->
                authResponse.headers["location"]?.toHttpUrl()?.queryParameter("code")
            }

        code.shouldNotBeNull()

        client.tokenRequest(code, issuerId = "issuer2").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }

        client.tokenRequest(code, issuerId = "issuer1").asClue {
            it.code shouldBe 400
            it.body.string() shouldContain "invalid_grant"
        }
    }

    private fun OkHttpClient.tokenRequest(
        code: String,
        pkce: Pkce? = null,
        issuerId: String = "default",
        clientId: String = "client1",
        redirectUri: String? = "http://mycallback",
    ) = tokenRequest(
        server.tokenEndpointUrl(issuerId),
        mutableMapOf(
            "client_id" to clientId,
            "client_secret" to "secret",
            "grant_type" to "authorization_code",
            "code" to code,
        ).apply {
            if (redirectUri != null) {
                put("redirect_uri", redirectUri)
            }
            if (pkce != null) {
                put("code_verifier", pkce.verifier.value)
            }
        },
    )

    private fun HttpUrl.withUnsupportedCodeChallengeMethod(): HttpUrl =
        authenticationRequest()
            .newBuilder()
            .addQueryParameter("code_challenge", Pkce().challenge.value)
            .addQueryParameter("code_challenge_method", "S512")
            .build()

    private fun Response.shouldRedirectInvalidRequest() {
        code shouldBe 302
        val location = checkNotNull(headers["location"]).toHttpUrl()
        location.host shouldBe "mycallback"
        location.queryParameter("error") shouldBe "invalid_request"
        location.queryParameter("state") shouldBe "1234"
        location.queryParameter("code") shouldBe null
    }

    private fun OkHttpClient.boundTokenRequest(
        code: String,
        clientId: String? = "client1",
        redirectUri: String? = "http://mycallback",
    ) = tokenRequest(
        server.tokenEndpointUrl("default"),
        mutableMapOf(
            "grant_type" to "authorization_code",
            "code" to code,
        ).apply {
            if (clientId != null) {
                put("client_id", clientId)
                put("client_secret", "secret")
            }
            if (redirectUri != null) {
                put("redirect_uri", redirectUri)
            }
        },
    )
}
