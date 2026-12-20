package io.github.ishiikanade.unireq.kmp

/** Supported HTTP methods for [UnireqClient]. */
enum class HttpMethod {
    GET,
    POST,
    PUT,
    DELETE,
    PATCH,
    HEAD,
    OPTIONS,
}

/** Negotiated wire HTTP protocol version for a response. */
enum class HttpProtocol {
    HTTP_1_1,
    HTTP_2,
    HTTP_3,
}

/** Protocol selection and fallback policy for [UnireqClient]. */
enum class HttpVersionPolicy {
    AUTO,
    HTTP_3_PREFERRED,
    HTTP_3_ONLY,
    HTTP_2_ONLY,
    HTTP_1_ONLY,
}

/** Raw HTTP header key/value entry preserving repeated headers (such as multiple `Set-Cookie`). */
data class HttpHeader(
    val name: String,
    val value: String,
)

/** Single parsed WHATWG Server-Sent Event (`text/event-stream`). */
data class SseEvent(
    val event: String,
    val data: String,
    val id: String? = null,
    val retryMs: Long? = null,
)

/** Outgoing HTTPS request transferred as raw bytes across the native Rust core. */
data class HttpRequest(
    val url: String,
    val method: HttpMethod = HttpMethod.GET,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray? = null,
    val timeoutMs: Long? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpRequest) return false
        return url == other.url &&
            method == other.method &&
            headers == other.headers &&
            ((body == null && other.body == null) || (body != null && other.body != null && body.contentEquals(other.body))) &&
            timeoutMs == other.timeoutMs
    }

    override fun hashCode(): Int {
        var result = url.hashCode()
        result = 31 * result + method.hashCode()
        result = 31 * result + headers.hashCode()
        result = 31 * result + (body?.contentHashCode() ?: 0)
        result = 31 * result + (timeoutMs?.hashCode() ?: 0)
        return result
    }
}

/** Incoming HTTPS response returned by [UnireqClient.send]. */
data class HttpResponse(
    val status: Int,
    val headers: Map<String, String>,
    val headerEntries: List<HttpHeader>,
    val body: ByteArray,
    val httpVersion: HttpProtocol = HttpProtocol.HTTP_1_1,
) {
    /** Convenience helper returning all `Set-Cookie` header values without lossy comma-joining. */
    fun setCookies(): List<String> =
        headerEntries.filter { it.name.equals("set-cookie", ignoreCase = true) }.map { it.value }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpResponse) return false
        return status == other.status &&
            headers == other.headers &&
            headerEntries == other.headerEntries &&
            body.contentEquals(other.body) &&
            httpVersion == other.httpVersion
    }

    override fun hashCode(): Int {
        var result = status
        result = 31 * result + headers.hashCode()
        result = 31 * result + headerEntries.hashCode()
        result = 31 * result + body.contentHashCode()
        result = 31 * result + httpVersion.hashCode()
        return result
    }
}

/** Configurable options for constructing a [UnireqClient]. */
data class ClientOptions(
    val timeoutMs: Long? = null,
    val connectTimeoutMs: Long? = null,
    val readTimeoutMs: Long? = null,
    val maxRedirects: Int? = null,
    val maxResponseBodyBytes: Long? = null,
    val userAgent: String? = null,
    val httpVersionPolicy: HttpVersionPolicy? = null,
)

/** Typed exception hierarchy thrown by [UnireqClient] identically on Android and iOS. */
sealed class UnireqException(val reason: String) : Exception(reason) {
    class InsecureUrl(reason: String) : UnireqException(reason)
    class InvalidUrl(reason: String) : UnireqException(reason)
    class InvalidHeader(reason: String) : UnireqException(reason)
    class Timeout(reason: String) : UnireqException(reason)
    class Tls(reason: String) : UnireqException(reason)
    class Network(reason: String) : UnireqException(reason)
    class ResponseTooLarge(val limitBytes: Long, reason: String) : UnireqException(reason)
    class Cancelled(reason: String) : UnireqException(reason)
}
