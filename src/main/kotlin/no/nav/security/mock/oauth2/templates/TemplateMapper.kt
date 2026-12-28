package no.nav.security.mock.oauth2.templates

import freemarker.cache.ClassTemplateLoader
import freemarker.core.HTMLOutputFormat
import freemarker.template.Configuration
import no.nav.security.mock.oauth2.extensions.toTokenEndpointUrl
import no.nav.security.mock.oauth2.http.OAuth2HttpRequest
import okhttp3.HttpUrl
import java.io.StringWriter

data class HtmlContent(
    val template: String,
    val model: Any?,
)

class TemplateMapper(
    private val config: Configuration,
) {
    fun loginHtml(oAuth2HttpRequest: OAuth2HttpRequest): String =
        asString(
            HtmlContent(
                "login.ftl",
                mapOf(
                    "request_url" to
                        oAuth2HttpRequest.url
                            .newBuilder()
                            .query(null)
                            .build()
                            .toString(),
                    "query" to OAuth2HttpRequest.Parameters(oAuth2HttpRequest.url.query).map,
                ),
            ),
        )

    fun debuggerCallbackHtml(
        tokenRequest: String,
        tokenResponse: String,
    ): String =
        asString(
            HtmlContent(
                "debugger_callback.ftl",
                mapOf(
                    "token_request" to tokenRequest,
                    "token_response" to tokenResponse,
                ),
            ),
        )

    fun debuggerErrorHtml(
        debuggerUrl: HttpUrl,
        stacktrace: String,
        errorParameters: Map<String, String> = emptyMap(),
    ) = asString(
        HtmlContent(
            "error.ftl",
            mapOf(
                "debugger_url" to debuggerUrl,
                "stacktrace" to stacktrace,
                "error_parameters" to errorParameters,
            ),
        ),
    )

    fun debuggerFormHtml(
        url: HttpUrl,
        clientAuthMethod: String,
    ): String {
        val urlWithoutQuery = url.newBuilder().query(null)
        return asString(
            HtmlContent(
                "debugger.ftl",
                mapOf(
                    "url" to urlWithoutQuery,
                    "token_url" to url.toTokenEndpointUrl(),
                    "query" to OAuth2HttpRequest.Parameters(url.query).map,
                    "client_auth_method" to clientAuthMethod,
                ),
            ),
        )
    }

    fun authorizationCodeResponseHtml(
        redirectUri: String,
        code: String,
        state: String?,
        issuer: String? = null,
    ): String =
        asString(
            HtmlContent(
                "authorization_code_response.ftl",
                mapOf(
                    "redirect_uri" to redirectUri,
                    "code" to code,
                    "state" to state,
                    "iss" to issuer,
                ),
            ),
        )

    fun formPostResponseHtml(
        redirectUri: String,
        params: Map<String, String>,
    ): String =
        asString(
            HtmlContent(
                "form_post_response.ftl",
                mapOf(
                    "redirect_uri" to redirectUri,
                    "params" to params,
                ),
            ),
        )

    private fun asString(htmlContent: HtmlContent): String =
        StringWriter()
            .apply {
                config.getTemplate(htmlContent.template).process(htmlContent.model, this)
            }.toString()

    companion object {
        fun create(configure: Configuration.() -> Unit): TemplateMapper {
            val config =
                Configuration(Configuration.DEFAULT_INCOMPATIBLE_IMPROVEMENTS)
                    .apply {
                        templateLoader = ClassTemplateLoader(this::class.java.classLoader, "templates")
                        outputFormat = HTMLOutputFormat.INSTANCE
                    }.apply(configure)
            return TemplateMapper(config)
        }
    }
}
