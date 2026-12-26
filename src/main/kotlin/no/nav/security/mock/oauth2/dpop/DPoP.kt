package no.nav.security.mock.oauth2.dpop

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.factories.DefaultJWSVerifierFactory
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.oauth2.sdk.ErrorObject
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal const val DPOP = "DPoP"

private const val DPOP_NONCE = "DPoP-Nonce"
private const val INVALID_DPOP_PROOF = "invalid_dpop_proof"
private const val USE_DPOP_NONCE = "use_dpop_nonce"
private const val INVALID_TOKEN = "invalid_token"

/** An error response carrying the headers RFC 9449 asks for. */
internal class DPoPException(
    val errorObject: ErrorObject,
    val headers: Headers,
) : RuntimeException(errorObject.description)

private class ProofRejected(
    val code: String,
    val description: String,
) : RuntimeException(description)

/** Demonstrating Proof of Possession, see https://www.rfc-editor.org/rfc/rfc9449 */
internal class DPoP(
    private val requireNonce: Boolean = false,
    private val now: () -> Instant = Instant::now,
) {
    private val nonceKey = SecretKeySpec(ByteArray(32).also { SecureRandom().nextBytes(it) }, HMAC)
    private val seenProofsOldestFirst = LinkedHashMap<String, Instant>()

    /** Verifies the proof sent to the token endpoint, if any, and returns the thumbprint of its key. */
    fun verifyTokenRequest(request: OAuth2HttpRequest): String? {
        if (request.headers.values(DPOP).isEmpty()) return null
        return try {
            verify(request, accessToken = null)
        } catch (e: ProofRejected) {
            throw DPoPException(ErrorObject(e.code, e.description, 400), errorHeaders(request, e.code))
        }
    }

    /** The thumbprint of the key in a proof that [verifyTokenRequest] has already accepted. */
    fun proofKey(request: OAuth2HttpRequest): String? =
        request.headers[DPOP]?.let {
            SignedJWT
                .parse(it)
                .header.jwk
                .thumbprint()
        }

    fun verifyResourceRequest(
        request: OAuth2HttpRequest,
        accessToken: String,
        boundKey: String,
    ) {
        try {
            if (verify(request, accessToken) != boundKey) {
                throw ProofRejected(INVALID_TOKEN, "access token is bound to another DPoP key")
            }
        } catch (e: ProofRejected) {
            throw resourceError(request, e.code, e.description)
        }
    }

    fun resourceError(
        request: OAuth2HttpRequest,
        code: String,
        description: String,
    ): DPoPException =
        DPoPException(
            ErrorObject(code, ErrorObject.removeIllegalChars(description), 401),
            errorHeaders(request, code, """$DPOP error="$code", algs="$ALGORITHM_LIST""""),
        )

    /** A DPoP-bound token must not be accepted with the Bearer scheme (RFC 9449 section 7.2). */
    fun bearerDowngradeError(request: OAuth2HttpRequest): DPoPException {
        val description = "a DPoP-bound access token cannot be used as a bearer token"
        return DPoPException(
            ErrorObject(INVALID_TOKEN, description, 401),
            errorHeaders(request, INVALID_TOKEN, """Bearer error="$INVALID_TOKEN", $DPOP algs="$ALGORITHM_LIST""""),
        )
    }

    fun missingTokenError(request: OAuth2HttpRequest): DPoPException =
        DPoPException(
            ErrorObject(INVALID_TOKEN, "missing access token", 401),
            errorHeaders(request, INVALID_TOKEN, """Bearer, $DPOP algs="$ALGORITHM_LIST""""),
        )

    private fun errorHeaders(
        request: OAuth2HttpRequest,
        code: String,
        challenge: String? = null,
    ): Headers =
        Headers
            .Builder()
            .apply {
                challenge?.let { add("WWW-Authenticate", it) }
                if (code == USE_DPOP_NONCE) add(DPOP_NONCE, nonce(request.url, now().plus(NONCE_LIFETIME).epochSecond))
                add("Cache-Control", "no-store")
                add("Access-Control-Expose-Headers", "WWW-Authenticate, $DPOP_NONCE")
            }.build()

    private fun verify(
        request: OAuth2HttpRequest,
        accessToken: String?,
    ): String {
        val proofs = request.headers.values(DPOP)
        if (proofs.size != 1) reject("exactly one DPoP header is required")
        val proof = runCatching { SignedJWT.parse(proofs.single()) }.getOrElse { reject("DPoP proof is not a signed JWT") }
        val key = proof.verifiedKey()
        val claims = runCatching { proof.jwtClaimsSet }.getOrElse { reject("DPoP proof claims are malformed") }

        val jti = claims.requiredString("jti")
        if (claims.requiredString("htm") != request.method) reject("htm does not match the request method")
        val htu = claims.requiredString("htu").toHttpUrlOrNull() ?: reject("htu is not an HTTP URL")
        if (!htu.matches(request.url)) reject("htu does not match the request URL")
        val issuedAt = claims.issueTime?.toInstant() ?: reject("DPoP proof is missing the iat claim")
        val at = now()
        if (issuedAt.isBefore(at.minus(MAX_PROOF_AGE)) || issuedAt.isAfter(at.plus(MAX_CLOCK_SKEW))) {
            reject("iat is outside the accepted time window")
        }
        if (accessToken != null && claims.getClaim("ath") != sha256(accessToken)) {
            reject("ath does not match the access token")
        }
        if (requireNonce && !isValidNonce(claims.getClaim("nonce"), request.url, at)) {
            throw ProofRejected(USE_DPOP_NONCE, "a valid server-provided nonce is required in the DPoP proof")
        }
        rememberOrRejectReplay(sha256("$jti ${request.url.withoutQueryAndFragment()}"), issuedAt.plus(MAX_PROOF_AGE), at)
        return key.thumbprint()
    }

    private fun SignedJWT.verifiedKey(): JWK {
        if (header.type != PROOF_TYPE) reject("typ must be ${PROOF_TYPE.type}")
        if (header.algorithm !in SIGNING_ALGORITHMS) reject("unsupported DPoP signing algorithm")
        val jwk = header.jwk ?: reject("DPoP proof header is missing jwk")
        if (jwk.isPrivate) reject("jwk must not contain a private key")
        val signatureIsValid =
            runCatching {
                val publicKey =
                    when (jwk) {
                        is RSAKey -> jwk.toRSAPublicKey()
                        is ECKey -> jwk.toECPublicKey()
                        else -> reject("unsupported jwk key type")
                    }
                verify(DefaultJWSVerifierFactory().createJWSVerifier(header, publicKey))
            }.getOrDefault(false)
        if (!signatureIsValid) reject("DPoP proof signature could not be verified")
        return jwk
    }

    private fun JWTClaimsSet.requiredString(name: String): String =
        (getClaim(name) as? String)?.takeIf { it.isNotBlank() } ?: reject("DPoP proof is missing the $name claim")

    private fun HttpUrl.matches(other: HttpUrl): Boolean =
        scheme == other.scheme && host == other.host && port == other.port && pathSegments == other.pathSegments

    private fun HttpUrl.withoutQueryAndFragment(): String =
        newBuilder()
            .query(null)
            .fragment(null)
            .build()
            .toString()

    // the nonce is self-contained: an expiry and a MAC binding it to the endpoint it was issued by
    private fun nonce(
        url: HttpUrl,
        expiresAt: Long,
    ): String {
        val mac = Mac.getInstance(HMAC).apply { init(nonceKey) }
        return "$expiresAt.${Base64URL.encode(mac.doFinal("$expiresAt ${url.withoutQueryAndFragment()}".toByteArray()))}"
    }

    private fun isValidNonce(
        value: Any?,
        url: HttpUrl,
        at: Instant,
    ): Boolean {
        val expiresAt = (value as? String)?.substringBefore(".")?.toLongOrNull() ?: return false
        return expiresAt > at.epochSecond && MessageDigest.isEqual(value.toString().toByteArray(), nonce(url, expiresAt).toByteArray())
    }

    private fun rememberOrRejectReplay(
        proofId: String,
        expiresAt: Instant,
        at: Instant,
    ) {
        synchronized(seenProofsOldestFirst) {
            seenProofsOldestFirst.values.removeIf { it.isBefore(at) }
            if (seenProofsOldestFirst.putIfAbsent(proofId, expiresAt) != null) reject("DPoP proof has already been used")
            if (seenProofsOldestFirst.size > MAX_REMEMBERED_PROOFS) {
                seenProofsOldestFirst.keys.remove(seenProofsOldestFirst.keys.first())
            }
        }
    }

    private fun sha256(value: String): String = Base64URL.encode(MessageDigest.getInstance("SHA-256").digest(value.toByteArray())).toString()

    private fun JWK.thumbprint(): String = computeThumbprint().toString()

    private fun reject(description: String): Nothing = throw ProofRejected(INVALID_DPOP_PROOF, description)

    companion object {
        val SIGNING_ALGORITHMS: List<JWSAlgorithm> =
            listOf(
                JWSAlgorithm.RS256,
                JWSAlgorithm.RS384,
                JWSAlgorithm.RS512,
                JWSAlgorithm.PS256,
                JWSAlgorithm.PS384,
                JWSAlgorithm.PS512,
                JWSAlgorithm.ES256,
                JWSAlgorithm.ES384,
                JWSAlgorithm.ES512,
            )
        val MAX_PROOF_AGE: Duration = Duration.ofMinutes(5)
        val MAX_CLOCK_SKEW: Duration = Duration.ofMinutes(1)
        val NONCE_LIFETIME: Duration = Duration.ofMinutes(5)
        private const val MAX_REMEMBERED_PROOFS = 10_000
        private const val HMAC = "HmacSHA256"
        private val PROOF_TYPE = JOSEObjectType("dpop+jwt")
        private val ALGORITHM_LIST = SIGNING_ALGORITHMS.joinToString(" ") { it.name }
    }
}

/** A new token must not inherit the key binding of the token it was derived from. */
internal fun JWTClaimsSet.withoutKeyBinding(): JWTClaimsSet = if (dpopKey() == null) this else JWTClaimsSet.Builder(this).claim("cnf", null).build()

/** The thumbprint in the `cnf.jkt` claim of a DPoP-bound token. */
internal fun JWTClaimsSet.dpopKey(): String? = (getClaim("cnf") as? Map<*, *>)?.get("jkt") as? String
