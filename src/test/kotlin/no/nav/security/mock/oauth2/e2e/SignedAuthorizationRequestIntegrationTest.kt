package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.authorizationCode
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.post
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Response
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class SignedAuthorizationRequestIntegrationTest {
    private val client = client()
    private val key = RSAKeyGenerator(2048).keyID("k1").generate()
    private val keys = mapOf("client1" to JWKSet(key.toPublicJWK()))
    private val enabled = OAuth2Config(requestObjectKeys = keys)
    private val interactive = OAuth2Config(requestObjectKeys = keys, interactiveLogin = true)

    @Test
    fun `authorization should use the signed parameters and ignore those in the query`() {
        withMockOAuth2Server(enabled) {
            val url =
                authorizeUrl(
                    requestObject("scope" to "openid", "nonce" to "n1", "aud" to issuerUrl("default").toString()),
                    "redirect_uri" to "http://attacker",
                    "state" to "other",
                )

            val location = client.get(url).use { checkNotNull(it.header("Location")).toHttpUrl() }

            location.host shouldBe "mycallback"
            location.queryParameter("state") shouldBe "s1"
            client
                .tokenRequest(
                    tokenEndpointUrl("default"),
                    mapOf(
                        "grant_type" to "authorization_code",
                        "client_id" to "client1",
                        "code" to checkNotNull(location.queryParameter("code")),
                        "redirect_uri" to "http://mycallback",
                    ),
                ).toTokenResponse()
                .idToken
                ?.jwtClaimsSet
                ?.getStringClaim("nonce") shouldBe "n1"
        }
    }

    @Test
    fun `parameters only present in the query should not be used`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(requestObject("response_type" to null), "response_type" to "code")).use {
                val location = checkNotNull(it.header("Location")).toHttpUrl()
                location.host shouldBe "mycallback"
                location.queryParameter("error") shouldBe "invalid_request"
                location.queryParameter("state") shouldBe "s1"
            }
        }
    }

    @Test
    fun `invalid request object should be redirected to the redirect_uri of the query`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl("nonsense", "redirect_uri" to "http://mycallback", "state" to "q1")).use {
                val location = checkNotNull(it.header("Location")).toHttpUrl()
                location.queryParameter("error") shouldBe "invalid_request_object"
                location.queryParameter("state") shouldBe "q1"
            }
        }
    }

    @Test
    fun `invalid request object without a redirect_uri in the query should return a JSON error`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl("nonsense")).use { it.shouldBeJsonError("invalid_request_object") }
        }
    }

    @Test
    fun `request object without a client_id in the query should return a JSON error`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(requestObject(), "client_id" to null)).use { it.shouldBeJsonError("invalid_request") }
        }
    }

    @Test
    fun `request together with request_uri should return request_uri_not_supported`() {
        withMockOAuth2Server(enabled) {
            client.get(authorizeUrl(requestObject(), "request_uri" to "urn:example:request")).use {
                it.shouldBeJsonError("request_uri_not_supported")
            }
        }
    }

    @Test
    fun `interactive login should show the login page and accept the submit`() {
        withMockOAuth2Server(interactive) {
            val url = authorizeUrl(requestObject())

            client.get(url).use { it.body.string() shouldContain "<form" }
            client.post(url, mapOf("username" to "foo")).use { it.authorizationCode shouldNotBe null }
        }
    }

    @Test
    fun `login error should be redirected to the signed redirect_uri with the signed state`() {
        withMockOAuth2Server(interactive) {
            client.post(authorizeUrl(requestObject()), emptyMap()).use {
                val location = checkNotNull(it.header("Location")).toHttpUrl()
                location.host shouldBe "mycallback"
                location.queryParameter("error") shouldBe "invalid_request"
                location.queryParameter("state") shouldBe "s1"
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = [true, false])
    fun `authorization request with a request object sent with post should be accepted`(interactiveLogin: Boolean) {
        withMockOAuth2Server(OAuth2Config(requestObjectKeys = keys, interactiveLogin = interactiveLogin)) {
            val parameters = mapOf("client_id" to "client1", "request" to requestObject())

            client.post(authorizationEndpointUrl("default"), parameters).use {
                if (interactiveLogin) {
                    it.code shouldBe 303
                    checkNotNull(it.header("Location")).toHttpUrl().queryParameter("request") shouldBe parameters["request"]
                } else {
                    it.authorizationCode shouldNotBe null
                }
            }
        }
    }

    private fun requestObject(vararg overrides: Pair<String, String?>): String {
        val claims = JWTClaimsSet.Builder()
        linkedMapOf<String, String?>(
            "client_id" to "client1",
            "response_type" to "code",
            "redirect_uri" to "http://mycallback",
            "state" to "s1",
        ).apply { putAll(overrides) }
            .forEach { (name, value) -> claims.claim(name, value) }
        return SignedJWT(JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.keyID).build(), claims.build())
            .apply { sign(RSASSASigner(key)) }
            .serialize()
    }

    private fun MockOAuth2Server.authorizeUrl(
        requestObject: String,
        vararg overrides: Pair<String, String?>,
    ): HttpUrl =
        authorizationEndpointUrl("default")
            .newBuilder()
            .apply {
                linkedMapOf<String, String?>("client_id" to "client1", "request" to requestObject)
                    .apply { putAll(overrides) }
                    .forEach { (name, value) -> if (value != null) addQueryParameter(name, value) }
            }.build()

    private fun Response.shouldBeJsonError(error: String) {
        header("Location") shouldBe null
        code shouldBe 400
        parse<Map<String, Any>>()["error"] shouldBe error
    }
}
