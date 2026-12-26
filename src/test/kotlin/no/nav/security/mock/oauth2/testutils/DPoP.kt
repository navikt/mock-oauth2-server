package no.nav.security.mock.oauth2.testutils

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import okhttp3.HttpUrl
import java.security.MessageDigest
import java.time.Instant
import java.util.Date
import java.util.UUID

fun dpopKey(): ECKey = ECKeyGenerator(Curve.P_256).generate()

val ECKey.thumbprint: String get() = computeThumbprint().toString()

fun dpopProof(
    key: ECKey,
    url: HttpUrl,
    method: String = "POST",
    accessToken: String? = null,
    nonce: String? = null,
    issuedAt: Instant? = Instant.now(),
    jti: String? = UUID.randomUUID().toString(),
    type: String = "dpop+jwt",
    signingKey: ECKey = key,
): String {
    val claims =
        JWTClaimsSet
            .Builder()
            .jwtID(jti)
            .claim("htm", method)
            .claim("htu", url.toString())
            .issueTime(issuedAt?.let(Date::from))
            .claim("nonce", nonce)
            .claim("ath", accessToken?.let { Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(it.toByteArray())).toString() })
            .build()
    val header =
        JWSHeader
            .Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType(type))
            .jwk(key.toPublicJWK())
            .build()
    return SignedJWT(header, claims).apply { sign(ECDSASigner(signingKey)) }.serialize()
}
