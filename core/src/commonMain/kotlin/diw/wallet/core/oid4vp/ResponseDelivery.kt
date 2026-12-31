package diw.wallet.core.oid4vp

import diw.wallet.core.util.ProtocolException
import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.onUpload
import io.ktor.client.request.forms.submitForm
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.parameters
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A posted response the Verifier did not answer. With [mayHaveArrived] it went out completely, so the Verifier may have
 * accepted it and the presentation must not be called failed; otherwise nothing usable reached the Verifier.
 */
class ResponseDeliveryException(val mayHaveArrived: Boolean, cause: Throwable? = null) : ProtocolException(
    if (mayHaveArrived) "no_verifier_reply" else "response_not_sent",
    (if (mayHaveArrived) "The response went out but the Verifier did not answer" else "The response could not be sent") +
        (cause?.message?.let { ": $it" } ?: ""),
    cause,
)

/** The Verifier's answer to a posted response. */
internal class DeliveryReply(val status: Int, val body: String, val location: String?)

/**
 * Posts Authorization Responses (direct_post and direct_post.jwt). Verifiers check the presentation before they answer,
 * which can take longer than an HTTP engine waits by default (10 seconds in OkHttp), so this sets its own time limits.
 *
 * A response is posted once. OpenID4VP defines no repeat: the response answers a one-time nonce, and a Verifier may
 * treat a second one as a replay or as an error that ends the session the first one completed.
 */
internal class ResponseDelivery(private val httpClient: HttpClient) {
    suspend fun post(url: String, form: Map<String, String>, timeout: Duration = REPLY_TIMEOUT): DeliveryReply {
        var uploaded = false
        val reply = try {
            httpClient.config {
                install(HttpTimeout) {
                    connectTimeoutMillis = minOf(CONNECT_TIMEOUT, timeout).inWholeMilliseconds
                    socketTimeoutMillis = timeout.inWholeMilliseconds
                    requestTimeoutMillis = timeout.inWholeMilliseconds
                }
            }.use { client ->
                val response = client.submitForm(url, parameters { form.forEach { (k, v) -> append(k, v) } }) {
                    onUpload { sent, total -> if (total != null && sent >= total) uploaded = true }
                }
                DeliveryReply(response.status.value, response.bodyAsText(), response.headers[HttpHeaders.Location])
            }
        } catch (e: Exception) {
            // A timeout may surface as a cancellation; only the caller's own cancellation goes on as one.
            currentCoroutineContext().ensureActive()
            throw ResponseDeliveryException(uploaded, e)
        }
        // A proxy in front of the Verifier stopped waiting for its checks.
        if (reply.status == HttpStatusCode.GatewayTimeout.value) throw ResponseDeliveryException(true)
        return reply
    }

    companion object {
        /** Leaves room for a Verifier that has a proof checked elsewhere (75 seconds on the DIW server). */
        val REPLY_TIMEOUT = 90.seconds

        /** For an error response: nothing waits for its outcome. */
        val ERROR_TIMEOUT = 10.seconds
        private val CONNECT_TIMEOUT = 20.seconds
    }
}
