package no.nav.security.mock.oauth2.http

import io.kotest.assertions.asClue
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.AUTHORIZATION
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.DEBUGGER
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.END_SESSION
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.JWKS
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.OAUTH2_WELL_KNOWN
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.OIDC_WELL_KNOWN
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.REVOKE
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.TOKEN
import no.nav.security.mock.oauth2.extensions.OAuth2Endpoints.USER_INFO
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import java.util.stream.Stream

internal class OAuth2HttpRequestHandlerTest {
    @ParameterizedTest
    @MethodSource("testRequests")
    fun `supported routes in authorization server should return expected response`(
        request: OAuth2HttpRequest,
        expectedResponse: OAuth2HttpResponse,
    ) {
        authServer.invoke(request).asClue {
            it.status shouldBe expectedResponse.status
        }
    }

    @Test
    fun `GET to the token endpoint should return 405 with the supported methods in the Allow header`() {
        authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", "http://localhost/issuer1$TOKEN".toHttpUrl())).asClue {
            it.status shouldBe 405
            it.headers["Allow"] shouldBe "OPTIONS, POST"
        }
    }

    @Test
    fun `DELETE to the debugger should return 405 with the debugger methods in the Allow header`() {
        authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "DELETE", "http://localhost/issuer1$DEBUGGER".toHttpUrl())).asClue {
            it.status shouldBe 405
            it.headers["Allow"] shouldBe "GET, HEAD, OPTIONS, POST"
        }
    }

    @Test
    fun `HEAD to the discovery endpoint should return the GET headers without a body`() {
        val url = "http://localhost/issuer1$OIDC_WELL_KNOWN".toHttpUrl()
        val getResponse = authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url))
        val getContentLength = checkNotNull(getResponse.body).toByteArray().size

        authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "HEAD", url)).asClue {
            it.status shouldBe 200
            it.headers["Content-Type"] shouldBe getResponse.headers["Content-Type"]
            it.headers["Content-Length"] shouldBe getContentLength.toString()
            it.body shouldBe null
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "&prompt=none"])
    fun `authorization response redirect should identify the issuer`(extraParams: String) {
        val server = OAuth2HttpRequestHandler(OAuth2Config(interactiveLogin = extraParams.isNotEmpty(), authorizationResponseIssuer = true)).authorizationServer
        val url = "http://localhost/issuer1$AUTHORIZATION_WITH_PARAMS$extraParams".toHttpUrl()

        server.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            val location = checkNotNull(it.headers["Location"]).toHttpUrl()
            location.queryParameter("iss") shouldBe "http://localhost/issuer1"
        }
    }

    @Test
    fun `form_post authorization response should identify the issuer`() {
        val url = "http://localhost/issuer1$AUTHORIZATION_WITH_PARAMS&response_mode=form_post".toHttpUrl()

        issuerServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            it.body shouldContain """name="iss" value="http://localhost/issuer1""""
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["query", "form_post"])
    fun `authorization error response should identify the issuer`(responseMode: String) {
        val url = "http://localhost/issuer1$AUTHORIZATION_WITH_PARAMS&response_mode=$responseMode&request=unsupported".toHttpUrl()

        issuerServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            if (responseMode == "form_post") {
                it.body shouldContain """name="iss" value="http://localhost/issuer1""""
            } else {
                checkNotNull(it.headers["Location"]).toHttpUrl().queryParameter("iss") shouldBe "http://localhost/issuer1"
            }
        }
    }

    @Test
    fun `login submit response should identify the issuer`() {
        val url = "http://localhost/issuer1$AUTHORIZATION_WITH_PARAMS".toHttpUrl()
        val headers = Headers.headersOf("Content-Type", "application/x-www-form-urlencoded")

        issuerServer.invoke(OAuth2HttpRequest(headers, "POST", url, "username=foo")).asClue {
            checkNotNull(it.headers["Location"]).toHttpUrl().queryParameter("iss") shouldBe "http://localhost/issuer1"
        }
    }

    @Test
    fun `discovery document should announce the issuer in authorization responses`() {
        val url = "http://localhost/issuer1$OIDC_WELL_KNOWN".toHttpUrl()

        issuerServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            it.body shouldContain "\"authorization_response_iss_parameter_supported\" : true"
        }
    }

    @Test
    fun `authorization responses should not identify the issuer unless configured`() {
        val url = "http://localhost/issuer1$AUTHORIZATION_WITH_PARAMS".toHttpUrl()

        authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            checkNotNull(it.headers["Location"]).toHttpUrl().queryParameter("iss") shouldBe null
        }
    }

    @Test
    fun `discovery document should not announce the issuer in authorization responses unless configured`() {
        val url = "http://localhost/issuer1$OIDC_WELL_KNOWN".toHttpUrl()

        authServer.invoke(OAuth2HttpRequest(Headers.headersOf(), "GET", url)).asClue {
            it.body shouldNotContain "authorization_response_iss_parameter_supported"
        }
    }

    companion object {
        private val issuerServer = OAuth2HttpRequestHandler(OAuth2Config(authorizationResponseIssuer = true)).authorizationServer
        private val tokenProvider = OAuth2TokenProvider()
        private val authServer = OAuth2HttpRequestHandler(OAuth2Config(tokenProvider = tokenProvider)).authorizationServer
        private const val AUTHORIZATION_WITH_PARAMS = "$AUTHORIZATION?client_id=client&response_type=code&redirect_uri=http://foo&scope=openid"

        @JvmStatic
        fun testRequests(): Stream<Arguments> =
            Stream.of(
                request(path = "/issuer1$OIDC_WELL_KNOWN", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(path = "/issuer1$OAUTH2_WELL_KNOWN", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(path = "/issuer1$JWKS", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(path = "/issuer1$AUTHORIZATION_WITH_PARAMS", method = "GET", expectedResponse = OAuth2HttpResponse(status = 302)),
                request(
                    path = "/issuer1$AUTHORIZATION_WITH_PARAMS",
                    method = "POST",
                    body = "username=foo",
                    expectedResponse = OAuth2HttpResponse(status = 302),
                ),
                request(
                    path = "/issuer1$TOKEN",
                    method = "POST",
                    headers = Headers.headersOf("Content-Type", "application/x-www-form-urlencoded"),
                    body = "grant_type=client_credentials&client_id=client&client_secret=secret",
                    expectedResponse = OAuth2HttpResponse(status = 200),
                ),
                request(path = "/issuer1$END_SESSION", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(
                    path = "/issuer1$REVOKE",
                    method = "POST",
                    headers = Headers.headersOf("Content-Type", "application/x-www-form-urlencoded"),
                    body = "client_id=client&client_secret=secret&token=token&token_type_hint=refresh_token",
                    expectedResponse = OAuth2HttpResponse(status = 200),
                ),
                request(
                    path = "/issuer1$USER_INFO",
                    method = "GET",
                    headers = bearerTokenHeader("issuer1"),
                    expectedResponse = OAuth2HttpResponse(status = 200),
                ),
                request(path = "/issuer1$DEBUGGER", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(
                    path = "/issuer1$DEBUGGER",
                    method = "POST",
                    headers = Headers.headersOf("Content-Type", "application/x-www-form-urlencoded"),
                    body = "authorize_url=http://url",
                    expectedResponse = OAuth2HttpResponse(status = 302),
                ),
                request(path = "/favicon.ico", method = "GET", expectedResponse = OAuth2HttpResponse(status = 200)),
                request(path = "/issuer1/unknown", method = "GET", expectedResponse = OAuth2HttpResponse(status = 404)),
                request(path = "/issuer1/unknown", method = "OPTIONS", expectedResponse = OAuth2HttpResponse(status = 204)),
                request(path = "/issuer1$TOKEN", method = "GET", expectedResponse = OAuth2HttpResponse(status = 405)),
            )

        private fun request(
            path: String,
            method: String,
            headers: Headers = Headers.headersOf(),
            body: String? = null,
            expectedResponse: OAuth2HttpResponse,
        ) = Arguments.of(
            OAuth2HttpRequest(
                headers,
                method,
                "http://localhost$path".toHttpUrl(),
                body,
            ),
            expectedResponse,
        )

        private fun bearerTokenHeader(issuerId: String): Headers {
            val claims =
                mapOf(
                    "iss" to "http://localhost/$issuerId",
                    "sub" to "foo",
                    "extra" to "bar",
                )
            val bearerToken = tokenProvider.jwt(claims = claims, issuerId = issuerId).serialize()
            return Headers.headersOf("Authorization", "Bearer $bearerToken")
        }
    }
}
