package no.nav.security.mock.oauth2.http

import com.fasterxml.jackson.annotation.JsonInclude
import com.fasterxml.jackson.annotation.JsonProperty
import com.nimbusds.oauth2.sdk.ErrorObject
import com.nimbusds.oauth2.sdk.ResponseMode
import com.nimbusds.openid.connect.sdk.AuthenticationErrorResponse
import com.nimbusds.openid.connect.sdk.AuthenticationSuccessResponse
import io.netty.handler.codec.http.HttpHeaderNames
import no.nav.security.mock.oauth2.templates.TemplateMapper
import no.nav.security.mock.oauth2.token.KeyGenerator
import okhttp3.Headers
import tools.jackson.databind.ObjectMapper
import tools.jackson.module.kotlin.jacksonObjectMapper

internal val objectMapper: ObjectMapper = jacksonObjectMapper()
private val prettyWriter = objectMapper.writerWithDefaultPrettyPrinter()
val templateMapper: TemplateMapper = TemplateMapper.create {}

data class OAuth2HttpResponse(
    val headers: Headers = Headers.headersOf(),
    val status: Int,
    val body: String? = null,
    val bytesBody: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as OAuth2HttpResponse

        if (headers != other.headers) return false
        if (status != other.status) return false
        if (body != other.body) return false
        if (bytesBody != null) {
            if (other.bytesBody == null) return false
            if (!bytesBody.contentEquals(other.bytesBody)) return false
        } else if (other.bytesBody != null) {
            return false
        }

        return true
    }

    override fun hashCode(): Int {
        var result = headers.hashCode()
        result = 31 * result + status
        result = 31 * result + (body?.hashCode() ?: 0)
        result = 31 * result + (bytesBody?.contentHashCode() ?: 0)
        return result
    }
}

data class WellKnown(
    val issuer: String,
    @JsonProperty("authorization_endpoint")
    val authorizationEndpoint: String,
    @JsonProperty("end_session_endpoint")
    val endSessionEndpoint: String,
    @JsonProperty("revocation_endpoint")
    val revocationEndpoint: String,
    @JsonProperty("token_endpoint")
    val tokenEndpoint: String,
    @JsonProperty("userinfo_endpoint")
    val userInfoEndpoint: String,
    @JsonProperty("jwks_uri")
    val jwksUri: String,
    @JsonProperty("introspection_endpoint")
    val introspectionEndpoint: String,
    @JsonProperty("response_types_supported")
    val responseTypesSupported: List<String> = listOf("code"),
    @JsonProperty("response_modes_supported")
    val responseModesSupported: List<String> = listOf("query", "fragment", "form_post"),
    @JsonProperty("subject_types_supported")
    val subjectTypesSupported: List<String> = listOf("public"),
    @JsonProperty("id_token_signing_alg_values_supported")
    val idTokenSigningAlgValuesSupported: List<String> = (KeyGenerator.ecAlgorithmFamily + KeyGenerator.rsaAlgorithmFamily).map { it.name }.toList(),
    @JsonProperty("code_challenge_methods_supported")
    val codeChallengeMethodsSupported: List<String> = listOf("plain", "S256"),
    @JsonProperty("request_uri_parameter_supported")
    val requestUriParameterSupported: Boolean = false,
    @JsonProperty("scopes_supported")
    val scopesSupported: List<String> = listOf("openid"),
    @JsonProperty("claims_supported")
    val claimsSupported: List<String> = listOf("sub", "iss", "aud", "exp", "iat", "nbf", "jti", "nonce", "auth_time", "azp", "tid"),
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonProperty("grant_types_supported")
    val grantTypesSupported: List<String>? = null,
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonProperty("identity_chaining_requested_token_types_supported")
    val identityChainingRequestedTokenTypesSupported: List<String>? = null,
    @JsonInclude(JsonInclude.Include.NON_NULL)
    @JsonProperty("authorization_grant_profiles_supported")
    val authorizationGrantProfilesSupported: List<String>? = null,
)

@JsonInclude(JsonInclude.Include.NON_NULL)
data class OAuth2TokenResponse(
    @JsonProperty("token_type")
    val tokenType: String,
    @JsonProperty("issued_token_type")
    val issuedTokenType: String? = null,
    @JsonProperty("id_token")
    val idToken: String? = null,
    @JsonProperty("access_token")
    val accessToken: String?,
    @JsonProperty("refresh_token")
    val refreshToken: String? = null,
    @JsonProperty("expires_in")
    val expiresIn: Int = 0,
    @JsonProperty("scope")
    val scope: String? = null,
)

fun json(anyObject: Any): OAuth2HttpResponse =
    OAuth2HttpResponse(
        headers =
            Headers.headersOf(
                HttpHeaderNames.CONTENT_TYPE.toString(),
                "application/json;charset=UTF-8",
            ),
        status = 200,
        body =
            when (anyObject) {
                is String -> {
                    anyObject
                }

                else -> {
                    prettyWriter.writeValueAsString(anyObject)
                }
            },
    )

fun OAuth2HttpResponse.withNoStore(): OAuth2HttpResponse =
    copy(
        headers =
            headers
                .newBuilder()
                .set(HttpHeaderNames.CACHE_CONTROL.toString(), "no-store")
                .set(HttpHeaderNames.PRAGMA.toString(), "no-cache")
                .build(),
    )

fun OAuth2HttpResponse.withHeader(
    name: String,
    value: String,
): OAuth2HttpResponse = copy(headers = headers.newBuilder().set(name, value).build())

fun html(content: String): OAuth2HttpResponse =
    OAuth2HttpResponse(
        headers =
            Headers.headersOf(
                HttpHeaderNames.CONTENT_TYPE.toString(),
                "text/html;charset=UTF-8",
            ),
        status = 200,
        body = content,
    )

fun redirect(
    location: String,
    headers: Headers = Headers.headersOf(),
): OAuth2HttpResponse =
    OAuth2HttpResponse(
        headers =
            Headers
                .headersOf(HttpHeaderNames.LOCATION.toString(), location)
                .newBuilder()
                .addAll(headers)
                .build(),
        status = 302,
    )

internal fun seeOther(location: String): OAuth2HttpResponse = redirect(location).copy(status = 303)

fun notFound(body: String? = null): OAuth2HttpResponse = OAuth2HttpResponse(status = 404, body = body)

fun methodNotAllowed(): OAuth2HttpResponse = OAuth2HttpResponse(status = 405, body = "method not allowed")

internal fun methodNotAllowed(allowedMethods: Set<String>): OAuth2HttpResponse = methodNotAllowed().withAllowHeader(allowedMethods)

internal fun OAuth2HttpResponse.withAllowHeader(allowedMethods: Set<String>): OAuth2HttpResponse =
    withHeader(HttpHeaderNames.ALLOW.toString(), allowedMethods.withHeadForGet().sorted().joinToString(", "))

private fun Set<String>.withHeadForGet(): Set<String> = if ("GET" in this) this + "HEAD" else this

internal fun OAuth2HttpResponse.withoutBody(): OAuth2HttpResponse {
    val contentLength = body?.toByteArray()?.size ?: bytesBody?.size ?: return this
    return copy(body = null, bytesBody = null).withHeader(HttpHeaderNames.CONTENT_LENGTH.toString(), contentLength.toString())
}

fun authenticationSuccess(authenticationSuccessResponse: AuthenticationSuccessResponse): OAuth2HttpResponse =
    when (authenticationSuccessResponse.responseMode) {
        ResponseMode.FORM_POST -> {
            OAuth2HttpResponse(
                status = 200,
                body =
                    templateMapper.authorizationCodeResponseHtml(
                        authenticationSuccessResponse.redirectionURI.toString(),
                        authenticationSuccessResponse.authorizationCode.value,
                        authenticationSuccessResponse.state?.value,
                    ),
            ).withNoStore()
        }

        else -> {
            OAuth2HttpResponse(
                headers = Headers.headersOf(HttpHeaderNames.LOCATION.toString(), authenticationSuccessResponse.toURI().toString()),
                status = 302,
            )
        }
    }

fun authenticationError(authenticationErrorResponse: AuthenticationErrorResponse): OAuth2HttpResponse =
    when (authenticationErrorResponse.responseMode) {
        ResponseMode.FORM_POST -> {
            html(
                templateMapper.formPostResponseHtml(
                    authenticationErrorResponse.redirectionURI.toString(),
                    authenticationErrorResponse.toParameters().mapValues { it.value.first() },
                ),
            ).withNoStore()
        }

        else -> {
            OAuth2HttpResponse(
                headers = Headers.headersOf(HttpHeaderNames.LOCATION.toString(), authenticationErrorResponse.toURI().toString()),
                status = 302,
            )
        }
    }

fun oauth2Error(error: ErrorObject): OAuth2HttpResponse {
    val responseCode = error.httpStatusCode.takeUnless { it == 302 } ?: 400
    return OAuth2HttpResponse(
        headers =
            Headers.headersOf(
                HttpHeaderNames.CONTENT_TYPE.toString(),
                "application/json;charset=UTF-8",
            ),
        status = responseCode,
        body = prettyWriter.writeValueAsString(error.toJSONObject()),
    )
}
