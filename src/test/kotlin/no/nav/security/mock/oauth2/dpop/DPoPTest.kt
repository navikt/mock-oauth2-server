package no.nav.security.mock.oauth2.dpop

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.PlainJWT
import com.nimbusds.jwt.SignedJWT
import io.kotest.assertions.asClue
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import no.nav.security.mock.oauth2.testutils.dpopKey
import no.nav.security.mock.oauth2.testutils.dpopProof
import no.nav.security.mock.oauth2.testutils.thumbprint
import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.jupiter.api.Test
import java.time.Instant
import java.util.Date

internal class DPoPTest {
    private val key = dpopKey()
    private val url = "http://localhost/issuer1/token".toHttpUrl()
    private val dpop = DPoP()

    private fun request(vararg proofs: String) =
        OAuth2HttpRequest(
            Headers.Builder().apply { proofs.forEach { add("DPoP", it) } }.build(),
            "POST",
            url,
        )

    private fun rejected(
        vararg proofs: String,
        by: DPoP = dpop,
    ) = shouldThrow<DPoPException> { by.verifyTokenRequest(request(*proofs)) }

    @Test
    fun `should return the thumbprint of the key for a valid proof`() {
        dpop.verifyTokenRequest(request(dpopProof(key, url))) shouldBe key.thumbprint
    }

    @Test
    fun `should return null when there is no proof`() {
        dpop.verifyTokenRequest(request()) shouldBe null
    }

    @Test
    fun `should ignore query and fragment and normalise the htu`() {
        val htu = "HTTP://LOCALHOST:80/issuer1/token?a=b#c"
        val proof = dpopProof(key, htu.toHttpUrl())

        dpop.verifyTokenRequest(request(proof)) shouldBe key.thumbprint
    }

    @Test
    fun `should reject proofs that break a rule of RFC 9449 section 4_3`() {
        val unsigned = PlainJWT(JWTClaimsSet.Builder().jwtID("1").build()).serialize()
        val hmac =
            listOf("""{"alg":"HS256","typ":"dpop+jwt"}""", """{"jti":"1"}""")
                .joinToString(".") { Base64URL.encode(it).toString() } + ".c2ln"

        mapOf(
            "not a JWT" to "foo",
            "unsigned" to unsigned,
            "symmetric algorithm" to hmac,
            "wrong typ" to dpopProof(key, url, type = "JWT"),
            "signed by another key" to dpopProof(key, url, signingKey = dpopKey()),
            "wrong htm" to dpopProof(key, url, method = "GET"),
            "wrong path" to dpopProof(key, "http://localhost/issuer2/token".toHttpUrl()),
            "wrong host" to dpopProof(key, "http://example.com/issuer1/token".toHttpUrl()),
            "missing jti" to dpopProof(key, url, jti = null),
            "missing iat" to dpopProof(key, url, issuedAt = null),
            "too old" to dpopProof(key, url, issuedAt = Instant.now().minusSeconds(360)),
            "from the future" to dpopProof(key, url, issuedAt = Instant.now().plusSeconds(120)),
        ).forEach { (reason, proof) ->
            reason.asClue {
                rejected(proof).errorObject.code shouldBe "invalid_dpop_proof"
            }
        }
    }

    @Test
    fun `should reject a proof without a public jwk or a required claim`() {
        val claims =
            JWTClaimsSet
                .Builder()
                .jwtID("1")
                .claim("htm", "POST")
                .claim("htu", url.toString())
                .issueTime(Date())
                .build()
        val withoutHtm = JWTClaimsSet.Builder(claims).claim("htm", null).build()
        val withoutHtu = JWTClaimsSet.Builder(claims).claim("htu", null).build()
        val privateJwk = """{"alg":"ES256","typ":"dpop+jwt","jwk":${key.toJSONString()}}"""
        val withPrivateKey = listOf(privateJwk, claims.toString()).joinToString(".") { Base64URL.encode(it).toString() } + ".c2ln"

        mapOf(
            "DPoP proof header is missing jwk" to signed(claims, jwk = false),
            // already refused when the header is parsed
            "DPoP proof is not a signed JWT" to withPrivateKey,
            "DPoP proof is missing the htm claim" to signed(withoutHtm),
            "DPoP proof is missing the htu claim" to signed(withoutHtu),
            "htu is not an HTTP URL" to signed(JWTClaimsSet.Builder(claims).claim("htu", "urn:example").build()),
        ).forEach { (description, proof) ->
            description.asClue { rejected(proof).errorObject.description shouldBe description }
        }
    }

    private fun signed(
        claims: JWTClaimsSet,
        jwk: Boolean = true,
    ): String {
        val header = JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType("dpop+jwt"))
        if (jwk) header.jwk(key.toPublicJWK())
        return SignedJWT(header.build(), claims).apply { sign(ECDSASigner(key)) }.serialize()
    }

    @Test
    fun `should reject more than one DPoP header`() {
        rejected(dpopProof(key, url), dpopProof(key, url)).errorObject.code shouldBe "invalid_dpop_proof"
    }

    @Test
    fun `should reject a replayed proof`() {
        val proof = dpopProof(key, url)
        dpop.verifyTokenRequest(request(proof))

        rejected(proof).errorObject.description shouldBe "DPoP proof has already been used"
    }

    @Test
    fun `should require a nonce it has issued when configured to`() {
        val strict = DPoP(requireNonce = true)
        val challenge = rejected(dpopProof(key, url), by = strict)

        challenge.errorObject.code shouldBe "use_dpop_nonce"
        challenge.headers["Access-Control-Expose-Headers"].orEmpty() shouldContain "DPoP-Nonce"
        val nonce = checkNotNull(challenge.headers["DPoP-Nonce"])
        nonce shouldNotBe ""
        strict.verifyTokenRequest(request(dpopProof(key, url, nonce = nonce))) shouldBe key.thumbprint
        rejected(dpopProof(key, url, nonce = "9999999999.forged"), by = strict).errorObject.code shouldBe "use_dpop_nonce"
    }

    @Test
    fun `should reject an expired nonce`() {
        var now = Instant.now()
        val strict = DPoP(requireNonce = true) { now }
        val nonce = rejected(dpopProof(key, url), by = strict).headers["DPoP-Nonce"]
        now = now.plus(DPoP.NONCE_LIFETIME)

        rejected(dpopProof(key, url, nonce = nonce, issuedAt = now), by = strict).errorObject.code shouldBe "use_dpop_nonce"
    }

    @Test
    fun `should require the ath of the presented access token at a resource`() {
        dpop.verifyResourceRequest(request(dpopProof(key, url, accessToken = "token")), "token", key.thumbprint)

        listOf(dpopProof(key, url), dpopProof(key, url, accessToken = "other")).forEach {
            shouldThrow<DPoPException> { dpop.verifyResourceRequest(request(it), "token", key.thumbprint) }
                .errorObject.code shouldBe "invalid_dpop_proof"
        }
    }

    @Test
    fun `should remove only a key binding from claims that are reused`() {
        val bound = JWTClaimsSet.Builder().claim("cnf", mapOf("jkt" to "thumbprint")).build()
        val certificateBound = JWTClaimsSet.Builder().claim("cnf", mapOf("x5t#S256" to "thumbprint")).build()

        bound.withoutKeyBinding().toJSONObject()["cnf"] shouldBe null
        certificateBound.withoutKeyBinding().getClaim("cnf") shouldNotBe null
    }
}
