package no.nav.security.mock.oauth2

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSet
import no.nav.security.mock.oauth2.http.MockWebServerWrapper
import no.nav.security.mock.oauth2.http.NettyWrapper
import no.nav.security.mock.oauth2.http.OAuth2HttpServer
import no.nav.security.mock.oauth2.http.Ssl
import no.nav.security.mock.oauth2.http.SslKeystore
import no.nav.security.mock.oauth2.token.KeyProvider
import no.nav.security.mock.oauth2.token.OAuth2TokenCallback
import no.nav.security.mock.oauth2.token.OAuth2TokenProvider
import no.nav.security.mock.oauth2.token.RequestMappingTokenCallback
import tools.jackson.core.JsonParser
import tools.jackson.databind.DeserializationContext
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ValueDeserializer
import tools.jackson.databind.annotation.JsonDeserialize
import tools.jackson.module.kotlin.jacksonObjectMapper
import tools.jackson.module.kotlin.readValue
import java.io.File
import java.time.Instant

/** Settings for the Identity Assertion JWT Authorization Grant (ID-JAG). */
data class IdentityAssertionGrantConfig
    @JvmOverloads
    constructor(
        /** Keys of identity providers outside this server, per issuer identifier. Issuers of this server are always trusted. */
        @JsonDeserialize(contentUsing = OAuth2Config.JwkSetDeserializer::class)
        val trustedIssuers: Map<String, JWKSet> = emptyMap(),
        /** The audiences an ID-JAG can be requested for. Any audience when not set. */
        val allowedAudiences: Set<String>? = null,
    )

data class OAuth2Config
    @JvmOverloads
    constructor(
        val interactiveLogin: Boolean = false,
        val loginPagePath: String? = null,
        val staticAssetsPath: String? = null,
        val rotateRefreshToken: Boolean = false,
        @JsonDeserialize(using = OAuth2TokenProviderDeserializer::class)
        val tokenProvider: OAuth2TokenProvider = OAuth2TokenProvider(),
        @JsonDeserialize(contentAs = RequestMappingTokenCallback::class)
        val tokenCallbacks: Set<OAuth2TokenCallback> = emptySet(),
        @JsonDeserialize(using = OAuth2HttpServerDeserializer::class)
        val httpServer: OAuth2HttpServer = MockWebServerWrapper(),
        val refreshTokenExpiry: Long = DEFAULT_REFRESH_TOKEN_EXPIRY,
        val refreshTokenLimit: Int = DEFAULT_REFRESH_TOKEN_LIMIT,
        val authorizationCodeLimit: Int = DEFAULT_AUTHORIZATION_CODE_LIMIT,
        /** When set, ID-JAGs are issued through Token Exchange and redeemed through the JWT Bearer grant. */
        val identityAssertionGrant: IdentityAssertionGrantConfig? = null,
    ) {
        init {
            require(refreshTokenExpiry >= 0) { "refreshTokenExpiry must be 0 (no expiry) or a number of seconds, was $refreshTokenExpiry" }
            require(refreshTokenLimit >= 0) { "refreshTokenLimit must be 0 (no limit) or a positive number, was $refreshTokenLimit" }
            require(authorizationCodeLimit >= 0) {
                "authorizationCodeLimit must be 0 (no limit) or a positive number, was $authorizationCodeLimit"
            }
        }

        internal class OAuth2TokenProviderDeserializer : ValueDeserializer<OAuth2TokenProvider>() {
            data class ProviderConfig(
                val keyProvider: KeyProviderConfig?,
                val systemTime: String?,
            )

            data class KeyProviderConfig(
                val initialKeys: String?,
                val algorithm: String,
            )

            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): OAuth2TokenProvider {
                val node: JsonNode = p.readValueAsTree()
                val config: ProviderConfig =
                    if (!node.isObject) {
                        return OAuth2TokenProvider()
                    } else {
                        ctxt.readTreeAsValue(node, ProviderConfig::class.java)
                    }
                val jwks =
                    config.keyProvider?.initialKeys?.let {
                        listOf(JWK.parse(it))
                    } ?: emptyList()

                val systemTime =
                    config.systemTime?.let {
                        Instant.parse(it)
                    }

                return OAuth2TokenProvider(
                    KeyProvider(
                        jwks,
                        config.keyProvider?.algorithm ?: JWSAlgorithm.RS256.name,
                    ),
                    systemTime,
                )
            }
        }

        internal class JwkSetDeserializer : ValueDeserializer<JWKSet>() {
            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): JWKSet = JWKSet.parse(p.readValueAsTree<JsonNode>().toString())
        }

        internal class OAuth2HttpServerDeserializer : ValueDeserializer<OAuth2HttpServer>() {
            enum class ServerType {
                MockWebServerWrapper,
                NettyWrapper,
            }

            data class ServerConfig(
                val type: ServerType,
                val ssl: SslConfig? = null,
            )

            data class SslConfig(
                val keyPassword: String = "",
                val keystoreFile: File? = null,
                val keystoreType: SslKeystore.KeyStoreType = SslKeystore.KeyStoreType.PKCS12,
                val keystorePassword: String = "",
            ) {
                fun ssl() = Ssl(sslKeyStore())

                private fun sslKeyStore() = if (keystoreFile == null) SslKeystore() else SslKeystore(keyPassword, keystoreFile, keystoreType, keystorePassword)
            }

            override fun deserialize(
                p: JsonParser,
                ctxt: DeserializationContext,
            ): OAuth2HttpServer {
                val node: JsonNode = p.readValueAsTree()
                val serverConfig: ServerConfig =
                    if (node.isObject) {
                        ctxt.readTreeAsValue(node, ServerConfig::class.java)
                    } else {
                        ServerConfig(ServerType.valueOf(node.asString()))
                    }
                val ssl: Ssl? = serverConfig.ssl?.ssl()
                return when (serverConfig.type) {
                    ServerType.NettyWrapper -> NettyWrapper(ssl)
                    ServerType.MockWebServerWrapper -> MockWebServerWrapper(ssl)
                }
            }
        }

        companion object {
            const val DEFAULT_REFRESH_TOKEN_EXPIRY: Long = 24 * 60 * 60
            const val DEFAULT_REFRESH_TOKEN_LIMIT: Int = 10_000
            const val DEFAULT_AUTHORIZATION_CODE_LIMIT: Int = 10_000

            fun fromJson(json: String): OAuth2Config = jacksonObjectMapper().readValue(json)
        }
    }
