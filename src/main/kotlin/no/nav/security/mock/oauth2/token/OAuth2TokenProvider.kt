package no.nav.security.mock.oauth2.token

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyType
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.oauth2.sdk.TokenRequest
import no.nav.security.mock.oauth2.OAuth2Exception
import no.nav.security.mock.oauth2.extensions.ACCEPTED_JWT_TYPES
import no.nav.security.mock.oauth2.extensions.clientIdAsString
import no.nav.security.mock.oauth2.extensions.issuerId
import okhttp3.HttpUrl
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID

typealias TimeProvider = () -> Instant?

class OAuth2TokenProvider
    @JvmOverloads
    constructor(
        private val keyProvider: KeyProvider = KeyProvider(),
        private val timeProvider: TimeProvider,
    ) {
        val systemTime
            get() = timeProvider()

        internal fun now(): Instant = systemTime.orNow()

        @JvmOverloads
        constructor(
            keyProvider: KeyProvider = KeyProvider(),
            systemTime: Instant? = null,
        ) : this(keyProvider, { systemTime })

        // ID tokens and access tokens look alike, so the only way to tell them apart is to remember which is which
        private val idTokenSignaturesOldestFirst = LinkedHashSet<String>()

        internal fun isIdToken(token: SignedJWT): Boolean =
            synchronized(idTokenSignaturesOldestFirst) { token.signature.toString() in idTokenSignaturesOldestFirst }

        private fun SignedJWT.rememberAsIdToken() =
            apply {
                synchronized(idTokenSignaturesOldestFirst) {
                    idTokenSignaturesOldestFirst.add(signature.toString())
                    if (idTokenSignaturesOldestFirst.size > MAX_REMEMBERED_ID_TOKENS) {
                        idTokenSignaturesOldestFirst.remove(idTokenSignaturesOldestFirst.first())
                    }
                }
            }

        @JvmOverloads
        fun publicJwkSet(issuerId: String = "default"): JWKSet = JWKSet(keyProvider.signingKey(issuerId)).toPublicJWKSet()

        fun getAlgorithm(): JWSAlgorithm = keyProvider.algorithm()

        fun idToken(
            tokenRequest: TokenRequest,
            issuerUrl: HttpUrl,
            oAuth2TokenCallback: OAuth2TokenCallback,
            nonce: String? = null,
        ) = idToken(tokenRequest, issuerUrl, oAuth2TokenCallback, nonce, null, null)

        internal fun idToken(
            tokenRequest: TokenRequest,
            issuerUrl: HttpUrl,
            oAuth2TokenCallback: OAuth2TokenCallback,
            nonce: String?,
            fallbackSubject: String?,
            authTime: Instant?,
        ) = defaultClaims(
            issuerUrl,
            oAuth2TokenCallback.subject(tokenRequest) ?: fallbackSubject ?: UUID.randomUUID().toString(),
            listOf(tokenRequest.clientIdAsString()),
            nonce,
            authTime?.let { mapOf("auth_time" to it.epochSecond) }.orEmpty() + oAuth2TokenCallback.addClaims(tokenRequest),
            oAuth2TokenCallback.tokenExpiry(),
        ).sign(issuerUrl.issuerId(), oAuth2TokenCallback.typeHeader(tokenRequest))
            .rememberAsIdToken()

        fun accessToken(
            tokenRequest: TokenRequest,
            issuerUrl: HttpUrl,
            oAuth2TokenCallback: OAuth2TokenCallback,
            nonce: String? = null,
        ) = defaultClaims(
            issuerUrl,
            oAuth2TokenCallback.subject(tokenRequest),
            oAuth2TokenCallback.audience(tokenRequest),
            nonce,
            oAuth2TokenCallback.addClaims(tokenRequest),
            oAuth2TokenCallback.tokenExpiry(),
        ).sign(issuerUrl.issuerId(), oAuth2TokenCallback.typeHeader(tokenRequest))

        fun exchangeAccessToken(
            tokenRequest: TokenRequest,
            issuerUrl: HttpUrl,
            claimsSet: JWTClaimsSet,
            oAuth2TokenCallback: OAuth2TokenCallback,
        ) = systemTime.orNow().let { now ->
            JWTClaimsSet
                .Builder(claimsSet)
                .issuer(issuerUrl.toString())
                .expirationTime(Date.from(now.plusSeconds(oAuth2TokenCallback.tokenExpiry())))
                .notBeforeTime(Date.from(now))
                .issueTime(Date.from(now))
                .jwtID(UUID.randomUUID().toString())
                .audience(oAuth2TokenCallback.audience(tokenRequest))
                .addClaims(oAuth2TokenCallback.addClaims(tokenRequest))
                .build()
                .sign(issuerUrl.issuerId(), oAuth2TokenCallback.typeHeader(tokenRequest))
        }

        internal fun identityAssertionGrant(
            claims: Map<String, Any>,
            issuerUrl: HttpUrl,
            expiry: Long,
            type: String,
        ): SignedJWT {
            val now = systemTime.orNow()
            return JWTClaimsSet
                .Builder()
                .addClaims(claims)
                .issuer(issuerUrl.toString())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(expiry)))
                .jwtID(UUID.randomUUID().toString())
                .build()
                .sign(issuerUrl.issuerId(), type)
        }

        @JvmOverloads
        fun jwt(
            claims: Map<String, Any>,
            expiry: Duration = Duration.ofHours(1),
            issuerId: String = "default",
        ): SignedJWT =
            JWTClaimsSet
                .Builder()
                .let { builder ->
                    val now = systemTime.orNow()
                    builder
                        .issueTime(Date.from(now))
                        .notBeforeTime(Date.from(now))
                        .expirationTime(Date.from(now.plusSeconds(expiry.toSeconds())))
                    builder.addClaims(claims)
                    builder.build()
                }.sign(issuerId, JOSEObjectType.JWT.type)

        fun verify(
            issuerUrl: HttpUrl,
            token: String,
        ): JWTClaimsSet = SignedJWT.parse(token).verify(issuerUrl)

        private fun JWTClaimsSet.sign(
            issuerId: String,
            type: String,
        ): SignedJWT {
            val key = keyProvider.signingKey(issuerId)
            val algorithm = keyProvider.algorithm()
            val keyType = keyProvider.keyType()
            val supported = KeyGenerator.isSupported(algorithm)

            return when {
                supported && keyType == KeyType.RSA.value -> {
                    SignedJWT(
                        jwsHeader(key.keyID, type, algorithm),
                        this,
                    ).apply {
                        sign(RSASSASigner(key.toRSAKey().toPrivateKey()))
                    }
                }

                supported && keyType == KeyType.EC.value -> {
                    SignedJWT(
                        jwsHeader(key.keyID, type, algorithm),
                        this,
                    ).apply {
                        sign(ECDSASigner(key.toECKey().toECPrivateKey()))
                    }
                }

                else -> {
                    throw OAuth2Exception("Unsupported algorithm: ${algorithm.name}")
                }
            }
        }

        private fun jwsHeader(
            keyId: String,
            type: String,
            algorithm: JWSAlgorithm,
        ): JWSHeader =
            JWSHeader
                .Builder(algorithm)
                .keyID(keyId)
                .type(JOSEObjectType(type))
                .build()

        private fun JWTClaimsSet.Builder.addClaims(claims: Map<String, Any> = emptyMap()) =
            apply {
                claims.forEach { this.claim(it.key, it.value) }
            }

        private fun defaultClaims(
            issuerUrl: HttpUrl,
            subject: String?,
            audience: List<String>,
            nonce: String?,
            additionalClaims: Map<String, Any>,
            expiry: Long,
        ) = JWTClaimsSet.Builder().let { builder ->
            val now = systemTime.orNow()
            builder
                .subject(subject)
                .audience(audience)
                .issuer(issuerUrl.toString())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(expiry)))
                .jwtID(UUID.randomUUID().toString())

            nonce?.also { builder.claim("nonce", it) }
            builder.addClaims(additionalClaims)
            builder.build()
        }

        private fun Instant?.orNow(): Instant = this ?: Instant.now()

        private fun SignedJWT.verify(issuerUrl: HttpUrl): JWTClaimsSet {
            val jwtProcessor =
                DefaultJWTProcessor<SecurityContext?>().apply {
                    jwsTypeVerifier = DefaultJOSEObjectTypeVerifier(ACCEPTED_JWT_TYPES)
                    jwsKeySelector = JWSVerificationKeySelector(keyProvider.algorithm(), keyProvider)
                    jwtClaimsSetVerifier =
                        object : DefaultJWTClaimsVerifier<SecurityContext?>(
                            JWTClaimsSet.Builder().issuer(issuerUrl.toString()).build(),
                            HashSet(listOf("iat", "exp")),
                        ) {
                            override fun currentTime(): Date = Date.from(timeProvider().orNow())
                        }
                }
            return jwtProcessor.process(this, null)
        }

        private companion object {
            const val MAX_REMEMBERED_ID_TOKENS = 10_000
        }
    }
