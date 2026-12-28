package no.nav.security.mock.oauth2.e2e

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.GrantType
import io.kotest.assertions.asClue
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import no.nav.security.mock.oauth2.IdentityAssertionGrantConfig
import no.nav.security.mock.oauth2.MockOAuth2Server
import no.nav.security.mock.oauth2.OAuth2Config
import no.nav.security.mock.oauth2.testutils.audience
import no.nav.security.mock.oauth2.testutils.claims
import no.nav.security.mock.oauth2.testutils.client
import no.nav.security.mock.oauth2.testutils.generateRsaKey
import no.nav.security.mock.oauth2.testutils.get
import no.nav.security.mock.oauth2.testutils.parse
import no.nav.security.mock.oauth2.testutils.subject
import no.nav.security.mock.oauth2.testutils.toTokenResponse
import no.nav.security.mock.oauth2.testutils.tokenRequest
import no.nav.security.mock.oauth2.token.DefaultOAuth2TokenCallback
import no.nav.security.mock.oauth2.withMockOAuth2Server
import okhttp3.FormBody
import okhttp3.Request
import okhttp3.Response
import org.junit.jupiter.api.Test
import java.time.Instant
import java.util.Date

private const val ID_JAG = "urn:ietf:params:oauth:token-type:id-jag"
private const val ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
private const val RESOURCE = "https://api.example/"

class IdentityAssertionGrantIntegrationTest {
    private val client = client()
    private val externalKey = generateRsaKey()
    private val config =
        OAuth2Config(
            identityAssertionGrant =
                IdentityAssertionGrantConfig(trustedIssuers = mapOf("https://idp.example" to JWKSet(externalKey.toPublicJWK()))),
        )

    @Test
    fun `an ID token is exchanged for an ID-JAG which is redeemed for an access token`() {
        withMockOAuth2Server(config) {
            val exchange = exchange().toTokenResponse()

            exchange.status shouldBe 200
            exchange.tokenType shouldBe "N_A"
            exchange.issuedTokenType shouldBe ID_JAG
            exchange.scope shouldBe "chat.read chat.history"
            exchange.expiresIn shouldBe 300
            exchange.refreshToken shouldBe null
            val idJag = exchange.accessToken!!
            idJag.header.type shouldBe JOSEObjectType("oauth-id-jag+jwt")
            idJag.subject shouldBe "alice"
            idJag.audience shouldContainExactly listOf(issuerUrl("api").toString())
            idJag.claims["client_id"] shouldBe "my-client"
            idJag.claims["resource"] shouldBe RESOURCE
            idJag.claims["email"] shouldBe "alice@example.com"

            val redeemed = redeem(idJag.serialize()).toTokenResponse()

            redeemed.status shouldBe 200
            redeemed.tokenType shouldBe "Bearer"
            redeemed.scope shouldBe "chat.read chat.history"
            redeemed.refreshToken shouldBe null
            val accessToken = redeemed.accessToken!!
            accessToken.header.type shouldBe JOSEObjectType.JWT
            accessToken.subject shouldBe "alice"
            accessToken.audience shouldContainExactly listOf(RESOURCE)
            accessToken.claims["scope"] shouldBe "chat.read chat.history"
            accessToken.claims["client_id"] shouldBe "my-client"
            accessToken.claims["resource"] shouldBe null
        }
    }

    @Test
    fun `an ID-JAG can be requested with fewer scopes and from a trusted external issuer without scope or resource`() {
        withMockOAuth2Server(config) {
            redeem(exchange().toTokenResponse().accessToken!!.serialize(), "scope" to "chat.read")
                .toTokenResponse()
                .scope shouldBe "chat.read"

            val external = redeem(idJag { claim("scope", null) }).toTokenResponse()

            external.status shouldBe 200
            external.scope shouldBe null
            external.accessToken!!.audience shouldContainExactly listOf("default")
        }
    }

    @Test
    fun `the exchange refuses a bad subject token, target or client`() {
        withMockOAuth2Server(config) {
            val accessToken = tokenProviderToken("at+jwt")
            listOf(
                "invalid_client" to exchange(secret = null),
                "invalid_request" to exchange("subject_token" to "garbage"),
                "invalid_request" to exchange("subject_token" to idTokenWithoutSubject()),
                "invalid_request" to exchange("subject_token" to accessToken),
                "invalid_request" to exchange("subject_token" to idToken(issuer = "other")),
                "invalid_request" to exchange("subject_token" to idToken(audience = "other-client")),
                "invalid_request" to exchange("subject_token_type" to "urn:ietf:params:oauth:token-type:refresh_token"),
                "invalid_request" to exchange("authorization_details" to "[]"),
                "invalid_request" to exchange("audience" to ""),
                "invalid_target" to exchange("resource" to "not-absolute"),
                "invalid_target" to exchange("resource" to "https://api.example/#fragment"),
            ).forEach { (error, response) -> response.shouldFailWith(error) }
        }
    }

    @Test
    fun `the exchange refuses a request without a subject token`() {
        withMockOAuth2Server(config) {
            postExchange("audience" to issuerUrl("api").toString(), subjectToken = null).shouldFailWith("invalid_request")
        }
    }

    @Test
    fun `the exchange refuses an access token of this server as subject token`() {
        withMockOAuth2Server(config) {
            val accessToken = tokenProviderToken("JWT")

            exchange("subject_token" to accessToken).shouldFailWith("invalid_request")
        }
    }

    @Test
    fun `the exchange takes several resources but only one audience`() {
        withMockOAuth2Server(config) {
            postExchange("audience" to issuerUrl("api").toString(), "audience" to "https://other.example").shouldFailWith("invalid_request")

            val resources = listOf(RESOURCE, "https://other.example/api")
            val idJag =
                postExchange("audience" to issuerUrl("api").toString(), *resources.map { "resource" to it }.toTypedArray())
                    .toTokenResponse()
                    .accessToken!!

            idJag.claims["resource"] shouldBe resources
            redeem(idJag.serialize()).toTokenResponse().accessToken!!.audience shouldContainExactly resources
        }
    }

    @Test
    fun `the exchange refuses an expired ID token and an ID-JAG as subject token`() {
        withMockOAuth2Server(config) {
            val expired = idToken(expiry = -120)
            val idJag = exchange().toTokenResponse().accessToken!!.serialize()

            exchange("subject_token" to expired).shouldFailWith("invalid_request")
            exchange("subject_token" to idJag).shouldFailWith("invalid_request")
        }
    }

    @Test
    fun `a token callback maps the client_id to the one the resource authorization server knows`() {
        withMockOAuth2Server(config) {
            val subjectToken = idToken()
            enqueueCallback(DefaultOAuth2TokenCallback(issuerId = "idp", claims = mapOf("client_id" to "mapped-client")))
            val idJag = exchange("subject_token" to subjectToken).toTokenResponse().accessToken!!

            idJag.claims["client_id"] shouldBe "mapped-client"
            redeem(idJag.serialize()).shouldFailWith("invalid_grant")
            redeem(idJag.serialize(), "client_id" to "mapped-client").code shouldBe 200
        }
    }

    @Test
    fun `the exchange refuses an audience that is not allowed`() {
        val restricted = OAuth2Config(identityAssertionGrant = IdentityAssertionGrantConfig(allowedAudiences = setOf("https://other.example")))

        withMockOAuth2Server(restricted) {
            exchange().shouldFailWith("invalid_target")
        }
    }

    @Test
    fun `redeeming refuses an invalid ID-JAG, client or scope`() {
        withMockOAuth2Server(config) {
            redeem(idJag(), secret = null).shouldFailWith("invalid_client")
            redeem(idJag(), "scope" to "admin").shouldFailWith("invalid_scope")
            mapOf(
                "unknown issuer" to idJag { issuer("https://unknown.example") },
                "wrong key" to idJag(key = generateRsaKey(externalKey.keyID)),
                "audience is the token endpoint" to idJag { audience(tokenEndpointUrl("api").toString()) },
                "two audiences" to idJag { audience(listOf(issuerUrl("api").toString(), "https://other.example")) },
                "another client" to idJag { claim("client_id", "other-client") },
                "expired" to idJag { expirationTime(Date.from(Instant.now().minusSeconds(120))) },
                "no jti" to idJag { jwtID(null) },
                "no issuer" to idJag { issuer(null) },
                "no subject" to idJag { subject(null) },
                "no issue time" to idJag { issueTime(null) },
                "no expiry" to idJag { expirationTime(null) },
                "scope is not a string" to idJag { claim("scope", listOf("chat.read")) },
                "bound to a key" to idJag { claim("cnf", mapOf("jkt" to "thumbprint")) },
                "bad resource" to idJag { claim("resource", "relative") },
                "authorization details" to idJag { claim("authorization_details", listOf(mapOf("type" to "payment"))) },
                "issued by the redeeming issuer" to exchange("audience" to issuerUrl("idp").toString()).toTokenResponse().accessToken!!.serialize(),
            ).forEach { (case, assertion) ->
                val issuerId = if (case == "issued by the redeeming issuer") "idp" else "api"
                case.asClue { redeem(assertion, issuerId = issuerId).shouldFailWith("invalid_grant") }
            }
            // unsigned assertions are already refused when the request is parsed
            redeem(unsigned()).shouldFailWith("invalid_request")
        }
    }

    @Test
    fun `nothing changes when the grant is not configured`() {
        withMockOAuth2Server {
            val exchange = exchange().toTokenResponse()

            exchange.tokenType shouldBe "Bearer"
            exchange.issuedTokenType shouldBe "urn:ietf:params:oauth:token-type:access_token"
            redeem(idJag { audience("anything") }, "scope" to "admin").code shouldBe 200
            val metadata = client.get(wellKnownUrl("api")).parse<Map<String, Any>>()
            listOf(
                "grant_types_supported",
                "identity_chaining_requested_token_types_supported",
                "authorization_grant_profiles_supported",
            ).forEach { metadata.containsKey(it) shouldBe false }
        }
    }

    @Test
    fun `discovery advertises the grant when configured`() {
        withMockOAuth2Server(config) {
            val metadata = client.get(wellKnownUrl("api")).parse<Map<String, Any>>()

            metadata["identity_chaining_requested_token_types_supported"] shouldBe listOf(ID_JAG)
            metadata["authorization_grant_profiles_supported"] shouldBe listOf("urn:ietf:params:oauth:grant-profile:id-jag")
            (metadata["grant_types_supported"] as List<*>).contains(GrantType.JWT_BEARER.value) shouldBe true
        }
    }

    private fun Response.shouldFailWith(error: String) {
        code shouldNotBe 200
        parse<Map<String, String>>()["error"] shouldBe error
    }

    private fun MockOAuth2Server.idToken(
        issuer: String = "idp",
        audience: String = "my-client",
        expiry: Long = 3600,
    ): String {
        enqueueCallback(
            DefaultOAuth2TokenCallback(
                issuerId = issuer,
                subject = "alice",
                claims = mapOf("email" to "alice@example.com"),
                expiry = expiry,
            ),
        )
        return client
            .tokenRequest(
                url = tokenEndpointUrl(issuer),
                parameters =
                    mapOf(
                        "grant_type" to GrantType.PASSWORD.value,
                        "username" to "alice",
                        "password" to "secret",
                        "scope" to "openid",
                        "client_id" to audience,
                        "client_secret" to "secret",
                    ),
            ).toTokenResponse()
            .idToken!!
            .serialize()
    }

    private fun MockOAuth2Server.tokenProviderToken(type: String) =
        issueToken(
            issuerId = "idp",
            clientId = "my-client",
            tokenCallback = DefaultOAuth2TokenCallback(issuerId = "idp", typeHeader = type, audience = listOf("my-client")),
        ).serialize()

    private fun MockOAuth2Server.exchange(
        vararg overrides: Pair<String, String>,
        secret: String? = "secret",
    ): Response =
        client.tokenRequest(
            url = tokenEndpointUrl("idp"),
            parameters =
                mapOf(
                    "grant_type" to GrantType.TOKEN_EXCHANGE.value,
                    "requested_token_type" to ID_JAG,
                    "subject_token_type" to ID_TOKEN,
                    "subject_token" to (overrides.toMap()["subject_token"] ?: idToken()),
                    "audience" to issuerUrl("api").toString(),
                    "resource" to RESOURCE,
                    "scope" to "chat.read chat.history",
                    "client_id" to "my-client",
                ) + listOfNotNull(secret?.let { "client_secret" to it }) + overrides,
        )

    private fun MockOAuth2Server.idTokenWithoutSubject() =
        config.tokenProvider
            .jwt(mapOf("iss" to issuerUrl("idp").toString(), "aud" to "my-client"), issuerId = "idp")
            .serialize()

    private fun MockOAuth2Server.postExchange(
        vararg repeatable: Pair<String, String>,
        subjectToken: String? = idToken(),
    ): Response {
        val form =
            FormBody
                .Builder()
                .add("grant_type", GrantType.TOKEN_EXCHANGE.value)
                .add("requested_token_type", ID_JAG)
                .add("subject_token_type", ID_TOKEN)
                .apply { subjectToken?.let { add("subject_token", it) } }
                .add("client_id", "my-client")
                .add("client_secret", "secret")
                .apply { repeatable.forEach { add(it.first, it.second) } }
                .build()
        return client
            .newCall(
                Request
                    .Builder()
                    .url(tokenEndpointUrl("idp"))
                    .post(form)
                    .build(),
            ).execute()
    }

    private fun MockOAuth2Server.redeem(
        assertion: String,
        vararg overrides: Pair<String, String>,
        secret: String? = "secret",
        issuerId: String = "api",
    ): Response =
        client.tokenRequest(
            url = tokenEndpointUrl(issuerId),
            parameters =
                mapOf(
                    "grant_type" to GrantType.JWT_BEARER.value,
                    "assertion" to assertion,
                    "client_id" to "my-client",
                ) + listOfNotNull(secret?.let { "client_secret" to it }) + overrides,
        )

    private fun MockOAuth2Server.idJag(
        key: RSAKey = externalKey,
        customize: JWTClaimsSet.Builder.() -> Unit = {},
    ): String =
        SignedJWT(
            JWSHeader
                .Builder(JWSAlgorithm.RS256)
                .keyID(key.keyID)
                .type(JOSEObjectType("oauth-id-jag+jwt"))
                .build(),
            JWTClaimsSet
                .Builder()
                .issuer("https://idp.example")
                .subject("alice")
                .audience(issuerUrl("api").toString())
                .claim("client_id", "my-client")
                .claim("scope", "chat.read")
                .jwtID("id")
                .issueTime(Date())
                .expirationTime(Date.from(Instant.now().plusSeconds(60)))
                .apply(customize)
                .build(),
        ).apply { sign(RSASSASigner(key)) }.serialize()

    private fun MockOAuth2Server.unsigned(): String {
        val signed = SignedJWT.parse(idJag())
        val header = """{"alg":"none","typ":"oauth-id-jag+jwt"}"""
        return "${Base64URL.encode(header)}.${signed.payload.toBase64URL()}."
    }
}
