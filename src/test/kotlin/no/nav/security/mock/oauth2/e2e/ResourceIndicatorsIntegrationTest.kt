package no.nav.security.mock.oauth2.e2e

import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.audience
import no.nav.security.mock.oauth2.testutils.authorizationCode
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.clientAssertion
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.issueSubjectToken
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.token.RequestMapping
import no.nav.security.mock.oauth2.token.RequestMappingTokenCallback
import okhttp3.FormBody
import okhttp3.HttpUrl
import okhttp3.Request
import okhttp3.Response
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue

private const val CALENDAR = "https://cal.example.com/"
private const val CONTACTS = "https://contacts.example.com/?tenant=a"
private const val REDIRECT_URI = "http://app.example.com/callback"

class ResourceIndicatorsIntegrationTest {
    private val client = client()
    private val servers = mutableListOf<MockOAuth2Server>()
    private val server = start()

    private fun start(config: OAuth2Config = OAuth2Config()) =
        MockOAuth2Server(config).apply {
            start()
            servers.add(this)
        }

    @AfterEach
    fun shutdown() = servers.forEach { it.shutdown() }

    @Test
    fun `client credentials token should have the requested resources as audience`() {
        token("grant_type" to "client_credentials", "resource" to CALENDAR, "scope" to "read")
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR)

        token("grant_type" to "client_credentials", "resource" to CALENDAR, "resource" to "urn:example:api")
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR, "urn:example:api")
    }

    @Test
    fun `password, jwt bearer and token exchange tokens should have the requested resource as audience`() {
        val subjectToken = server.issueSubjectToken("alice").serialize()
        val requests =
            listOf(
                arrayOf("grant_type" to "password", "username" to "alice", "password" to "x"),
                arrayOf("grant_type" to "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion" to subjectToken, "scope" to "read"),
            )

        requests.forEach {
            token(*it, "resource" to CALENDAR)
                .toTokenResponse()
                .accessToken
                .shouldNotBeNull()
                .audience shouldBe listOf(CALENDAR)
        }
        token(
            "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token_type" to "urn:ietf:params:oauth:token-type:jwt",
            "subject_token" to subjectToken,
            "client_assertion_type" to "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion" to
                clientAssertion("app", server.tokenEndpointUrl("default").toString())
                    .serialize(),
            "resource" to CALENDAR,
            clientId = null,
        ).toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR)
    }

    @Test
    fun `a resource that is not an absolute URI without fragment should be refused`() {
        listOf("api", "https://api.example.com/#part").forEach {
            token("grant_type" to "client_credentials", "resource" to it).error() shouldBe (400 to "invalid_target")

            val location = authorize(it).header("Location").shouldNotBeNull()
            location shouldContain "$REDIRECT_URI?"
            location shouldContain "error=invalid_target"
            location shouldContain "state=xyz"
        }
    }

    @Test
    fun `resources from the authorization request should apply to the code and the refresh token`() {
        val response = redeem(authorize(CALENDAR, CONTACTS)).toTokenResponse()

        response.accessToken.shouldNotBeNull().audience shouldBe listOf(CALENDAR, CONTACTS)
        response.idToken.shouldNotBeNull().audience shouldBe listOf("app")
        refresh(response.refreshToken!!)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR, CONTACTS)
    }

    @Test
    fun `token requests should be able to narrow the granted resources without narrowing the grant`() {
        val response = redeem(authorize(CALENDAR, CONTACTS), "resource" to CALENDAR).toTokenResponse()
        response.accessToken.shouldNotBeNull().audience shouldBe listOf(CALENDAR)

        val refreshed = refresh(response.refreshToken!!, "resource" to CONTACTS).toTokenResponse()

        refreshed.accessToken.shouldNotBeNull().audience shouldBe listOf(CONTACTS)
        refresh(refreshed.refreshToken!!)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR, CONTACTS)
    }

    @Test
    fun `redeeming a code for a resource that was not granted should be refused`() {
        redeem(authorize(CALENDAR), "resource" to CONTACTS).error() shouldBe (400 to "invalid_target")
    }

    @Test
    fun `a refused refresh should keep the refresh token and the enqueued callback`() {
        val rotating = start(OAuth2Config(rotateRefreshToken = true))
        val refreshToken = redeem(authorize(CALENDAR, server = rotating), server = rotating).toTokenResponse().refreshToken!!
        rotating.enqueueCallback(DefaultOAuth2TokenCallback(subject = "enqueued"))

        refresh(refreshToken, "resource" to CONTACTS, server = rotating).error() shouldBe (400 to "invalid_target")

        val response = refresh(refreshToken, server = rotating).toTokenResponse()
        response.accessToken
            .shouldNotBeNull()
            .jwtClaimsSet.subject shouldBe "enqueued"
    }

    @Test
    fun `resources named only on the code exchange should bind the refresh token`() {
        val response = redeem(authorize(), "resource" to CALENDAR).toTokenResponse()
        response.accessToken.shouldNotBeNull().audience shouldBe listOf(CALENDAR)

        refresh(response.refreshToken!!, "resource" to CONTACTS).error() shouldBe (400 to "invalid_target")
        refresh(response.refreshToken!!)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf(CALENDAR)
    }

    @Test
    fun `an explicitly configured audience should win over the requested resource`() {
        server.enqueueCallback(DefaultOAuth2TokenCallback(audience = listOf("configured")))
        token("grant_type" to "client_credentials", "resource" to CALENDAR)
            .toTokenResponse()
            .accessToken
            .shouldNotBeNull()
            .audience shouldBe listOf("configured")

        val mapped = RequestMapping("client_id", "app", mapOf("aud" to "mapped"))
        val unmapped = RequestMapping("client_id", "other", mapOf("sub" to "other"))
        val mapping = start(OAuth2Config(tokenCallbacks = setOf(RequestMappingTokenCallback("default", listOf(mapped, unmapped)))))
        mapOf("app" to "mapped", "other" to CALENDAR).forEach { (clientId, audience) ->
            token("grant_type" to "client_credentials", "resource" to CALENDAR, server = mapping, clientId = clientId)
                .toTokenResponse()
                .accessToken
                .shouldNotBeNull()
                .audience shouldBe listOf(audience)
        }
    }

    @Test
    fun `a mapping on a resource from the authorization request should apply to both tokens`() {
        val mapping = RequestMapping("resource", CALENDAR, mapOf("sub" to "calendar-user"))
        val mapped = start(OAuth2Config(tokenCallbacks = setOf(RequestMappingTokenCallback("default", listOf(mapping)))))

        val response = redeem(authorize(CALENDAR, server = mapped), server = mapped).toTokenResponse()
        val refreshed = refresh(response.refreshToken!!, server = mapped).toTokenResponse()

        listOf(response, refreshed).forEach {
            it.accessToken
                .shouldNotBeNull()
                .jwtClaimsSet.subject shouldBe "calendar-user"
            it.idToken
                .shouldNotBeNull()
                .jwtClaimsSet.subject shouldBe "calendar-user"
        }
    }

    private fun post(
        url: HttpUrl,
        parameters: List<Pair<String, String>>,
    ): Response {
        val form = FormBody.Builder().apply { parameters.forEach { add(it.first, it.second) } }.build()
        return client
            .newCall(
                Request
                    .Builder()
                    .url(url)
                    .post(form)
                    .build(),
            ).execute()
    }

    private fun token(
        vararg parameters: Pair<String, String>,
        server: MockOAuth2Server = this.server,
        clientId: String? = "app",
    ): Response {
        val clientParameters = clientId?.let { listOf("client_id" to it, "client_secret" to "secret") }.orEmpty()
        return post(server.tokenEndpointUrl("default"), parameters.toList() + clientParameters)
    }

    private fun authorize(
        vararg resources: String,
        server: MockOAuth2Server = this.server,
    ): Response {
        val url =
            server
                .authorizationEndpointUrl("default")
                .newBuilder()
                .addQueryParameter("client_id", "app")
                .addQueryParameter("response_type", "code")
                .addQueryParameter("redirect_uri", REDIRECT_URI)
                .addQueryParameter("scope", "openid")
                .addQueryParameter("state", "xyz")
                .apply { resources.forEach { addQueryParameter("resource", it) } }
                .build()
        return client.get(url)
    }

    private fun redeem(
        authorization: Response,
        vararg parameters: Pair<String, String>,
        server: MockOAuth2Server = this.server,
    ) = token(
        "grant_type" to "authorization_code",
        "code" to authorization.authorizationCode.shouldNotBeNull(),
        "redirect_uri" to REDIRECT_URI,
        *parameters,
        server = server,
    )

    private fun refresh(
        refreshToken: String,
        vararg parameters: Pair<String, String>,
        server: MockOAuth2Server = this.server,
    ) = token("grant_type" to "refresh_token", "refresh_token" to refreshToken, *parameters, server = server)

    private fun Response.error(): Pair<Int, Any?> = code to jacksonObjectMapper().readValue<Map<String, Any>>(body.string())["error"]
}
