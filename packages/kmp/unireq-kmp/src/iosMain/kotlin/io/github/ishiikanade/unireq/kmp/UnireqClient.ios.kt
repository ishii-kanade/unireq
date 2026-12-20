@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.github.ishiikanade.unireq.kmp

import io.github.ishiikanade.unireq.kmp.cinterop.UnireqKmpClient
import io.github.ishiikanade.unireq.kmp.cinterop.UnireqKmpClientConfig
import io.github.ishiikanade.unireq.kmp.cinterop.UnireqKmpRequest
import io.github.ishiikanade.unireq.kmp.cinterop.UnireqKmpSseEvent
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_cancel_token_cancel
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_cancel_token_free
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_cancel_token_new
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_create
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_default_timeout_ms
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_free
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_result_free
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_send
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_client_stream_sse
import io.github.ishiikanade.unireq.kmp.cinterop.unireq_kmp_response_free
import kotlinx.cinterop.COpaquePointer
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.Pinned
import kotlinx.cinterop.StableRef
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.asStableRef
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pin
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.staticCFunction
import kotlinx.cinterop.usePinned
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.SendChannel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import platform.posix.memcpy
import kotlin.concurrent.AtomicReference

actual class UnireqClient internal constructor(
    handle: CPointer<UnireqKmpClient>,
) : AutoCloseable {
    private val handleRef = AtomicReference<CPointer<UnireqKmpClient>?>(handle)

    actual constructor() : this(createHandle(ClientOptions(), verifierMode = 0u))

    private fun requireHandle(): CPointer<UnireqKmpClient> =
        handleRef.value ?: throw UnireqException.Network("UnireqClient has been closed")

    actual val defaultTimeoutMs: Long
        get() = unireq_kmp_client_default_timeout_ms(requireHandle()).toLong()

    actual suspend fun send(request: HttpRequest): HttpResponse = withContext(Dispatchers.IO) {
        val clientPtr = requireHandle()
        val token = unireq_kmp_cancel_token_new()
            ?: throw UnireqException.Network("failed to allocate cancellation token")
        val registration = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause is CancellationException) {
                unireq_kmp_cancel_token_cancel(token)
            }
        }

        try {
            if (!coroutineContext.isActive) {
                unireq_kmp_cancel_token_cancel(token)
                throw CancellationException("Coroutine was cancelled before request execution")
            }

            val urlBytes = request.url.encodeToByteArray()
            val headersBlob = encodeHeadersBlob(request.headers)
            val bodyBytes = request.body

            val respPtr = memScoped {
                val cReq = alloc<UnireqKmpRequest>()
                val pins = mutableListOf<Pinned<ByteArray>>()
                try {
                    val (urlPtr, urlLen) = pinBytes(urlBytes, pins)
                    val (hdrPtr, hdrLen) = pinBytes(headersBlob, pins)
                    val (bodyPtr, bodyLen) = pinBytes(bodyBytes, pins)

                    cReq.url_ptr = urlPtr
                    cReq.url_len = urlLen
                    cReq.method = request.method.toCode()
                    cReq.headers_blob_ptr = hdrPtr
                    cReq.headers_blob_len = hdrLen
                    cReq.body_ptr = bodyPtr
                    cReq.body_len = bodyLen
                    cReq.has_body = bodyBytes != null
                    cReq.timeout_ms = request.timeoutMs ?: -1L

                    unireq_kmp_client_send(clientPtr, cReq.ptr, token)
                } finally {
                    pins.forEach { it.unpin() }
                }
            } ?: throw UnireqException.Network("null response from unireq native core")

            try {
                val resp = respPtr.pointed
                if (resp.error_kind != 0u.toUByte()) {
                    val reason = copyBytes(resp.error_reason_ptr, resp.error_reason_len).decodeToString()
                    throw mapError(resp.error_kind, resp.limit_bytes.toLong(), reason)
                }

                val entries = decodeHeadersBlob(copyBytes(resp.headers_blob_ptr, resp.headers_blob_len))
                val headerMap = LinkedHashMap<String, String>(entries.size)
                for (entry in entries) {
                    val prev = headerMap[entry.name]
                    headerMap[entry.name] = if (prev == null) entry.value else "$prev, ${entry.value}"
                }
                val body = copyBytes(resp.body_ptr, resp.body_len)

                HttpResponse(
                    status = resp.status.toInt(),
                    headers = headerMap,
                    headerEntries = entries,
                    body = body,
                    httpVersion = protocolFromCode(resp.http_version),
                )
            } finally {
                unireq_kmp_response_free(respPtr)
            }
        } finally {
            registration?.dispose()
            unireq_kmp_cancel_token_free(token)
        }
    }

    actual fun streamSse(
        request: HttpRequest,
        idleTimeoutMs: Long?,
    ): Flow<SseEvent> = channelFlow {
        val clientPtr = requireHandle()
        val token = unireq_kmp_cancel_token_new()
            ?: throw UnireqException.Network("failed to allocate cancellation token")
        val registration = coroutineContext[Job]?.invokeOnCompletion {
            unireq_kmp_cancel_token_cancel(token)
        }
        val bridgeRef = StableRef.create(SseSendBridge(channel))

        try {
            if (!coroutineContext.isActive) {
                unireq_kmp_cancel_token_cancel(token)
                throw CancellationException("Coroutine was cancelled before SSE stream execution")
            }

            val urlBytes = request.url.encodeToByteArray()
            val headersBlob = encodeHeadersBlob(request.headers)
            val bodyBytes = request.body

            val respPtr = memScoped {
                val cReq = alloc<UnireqKmpRequest>()
                val pins = mutableListOf<Pinned<ByteArray>>()
                try {
                    val (urlPtr, urlLen) = pinBytes(urlBytes, pins)
                    val (hdrPtr, hdrLen) = pinBytes(headersBlob, pins)
                    val (bodyPtr, bodyLen) = pinBytes(bodyBytes, pins)

                    cReq.url_ptr = urlPtr
                    cReq.url_len = urlLen
                    cReq.method = request.method.toCode()
                    cReq.headers_blob_ptr = hdrPtr
                    cReq.headers_blob_len = hdrLen
                    cReq.body_ptr = bodyPtr
                    cReq.body_len = bodyLen
                    cReq.has_body = bodyBytes != null
                    cReq.timeout_ms = request.timeoutMs ?: -1L

                    unireq_kmp_client_stream_sse(
                        clientPtr,
                        cReq.ptr,
                        idleTimeoutMs ?: -1L,
                        token,
                        staticCFunction { userData: COpaquePointer?, evtPtr: CPointer<UnireqKmpSseEvent>? ->
                            onKmpSseEventBridge(userData, evtPtr)
                        },
                        bridgeRef.asCPointer(),
                    )
                } finally {
                    pins.forEach { it.unpin() }
                }
            } ?: throw UnireqException.Network("null SSE response from unireq native core")

            try {
                val resp = respPtr.pointed
                if (resp.error_kind != 0u.toUByte()) {
                    if (resp.error_kind == 8u.toUByte() && !coroutineContext.isActive) {
                        throw CancellationException("SSE stream cancelled")
                    }
                    val reason = copyBytes(resp.error_reason_ptr, resp.error_reason_len).decodeToString()
                    throw mapError(resp.error_kind, resp.limit_bytes.toLong(), reason)
                }

                val status = resp.status.toInt()
                if (status !in 200..299) {
                    val bodyBytesOut = copyBytes(resp.body_ptr, resp.body_len)
                    val preview = if (bodyBytesOut.isNotEmpty()) {
                        bodyBytesOut.decodeToString().take(512)
                    } else {
                        "empty body"
                    }
                    throw UnireqException.Network("SSE HTTP $status: $preview")
                }
            } finally {
                unireq_kmp_response_free(respPtr)
            }
        } finally {
            bridgeRef.dispose()
            registration?.dispose()
            unireq_kmp_cancel_token_free(token)
        }
    }.flowOn(Dispatchers.IO)

    actual override fun close() {
        val prev = handleRef.getAndSet(null)
        if (prev != null) {
            unireq_kmp_client_free(prev)
        }
    }

    actual companion object {
        actual fun withTimeout(defaultTimeoutMs: Long): UnireqClient =
            UnireqClient(createHandle(ClientOptions(timeoutMs = defaultTimeoutMs), verifierMode = 0u))

        actual fun withOptions(options: ClientOptions): UnireqClient =
            UnireqClient(createHandle(options, verifierMode = 0u))

        actual fun withCustomRootPem(rootCaPem: ByteArray, defaultTimeoutMs: Long): UnireqClient =
            UnireqClient(
                createHandle(
                    ClientOptions(timeoutMs = defaultTimeoutMs),
                    verifierMode = 1u,
                    rootCaPem = rootCaPem,
                ),
            )

        actual fun withCustomRootPemAndOptions(
            rootCaPem: ByteArray,
            options: ClientOptions,
        ): UnireqClient = UnireqClient(
            createHandle(options, verifierMode = 1u, rootCaPem = rootCaPem),
        )

        actual fun withPlatformVerifier(defaultTimeoutMs: Long): UnireqClient =
            UnireqClient(
                createHandle(ClientOptions(timeoutMs = defaultTimeoutMs), verifierMode = 2u),
            )

        actual fun withPlatformVerifierAndOptions(options: ClientOptions): UnireqClient =
            UnireqClient(createHandle(options, verifierMode = 2u))

        actual fun withSpkiPins(
            spkiSha256Pins: List<String>,
            defaultTimeoutMs: Long,
        ): UnireqClient = UnireqClient(
            createHandle(
                ClientOptions(timeoutMs = defaultTimeoutMs),
                verifierMode = 0u,
                spkiPins = spkiSha256Pins,
            ),
        )

        actual fun withCustomRootAndSpkiPins(
            rootCaPem: ByteArray,
            spkiSha256Pins: List<String>,
            defaultTimeoutMs: Long,
        ): UnireqClient = UnireqClient(
            createHandle(
                ClientOptions(timeoutMs = defaultTimeoutMs),
                verifierMode = 1u,
                rootCaPem = rootCaPem,
                spkiPins = spkiSha256Pins,
            ),
        )

        actual fun withClientIdentity(
            certChainPem: ByteArray,
            privateKeyPem: ByteArray,
            rootCaPem: ByteArray?,
            defaultTimeoutMs: Long,
        ): UnireqClient = UnireqClient(
            createHandle(
                ClientOptions(timeoutMs = defaultTimeoutMs),
                verifierMode = if (rootCaPem != null) 1u else 0u,
                rootCaPem = rootCaPem,
                clientCertPem = certChainPem,
                clientKeyPem = privateKeyPem,
            ),
        )
    }
}

private fun createHandle(
    options: ClientOptions,
    verifierMode: UByte,
    rootCaPem: ByteArray? = null,
    spkiPins: List<String>? = null,
    clientCertPem: ByteArray? = null,
    clientKeyPem: ByteArray? = null,
): CPointer<UnireqKmpClient> {
    val uaBytes = options.userAgent?.encodeToByteArray()
    val pinsBlob = spkiPins?.let { encodeStringListBlob(it) }

    val resultPtr = memScoped {
        val cfg = alloc<UnireqKmpClientConfig>()
        val pins = mutableListOf<Pinned<ByteArray>>()
        try {
            val (uaPtr, uaLen) = pinBytes(uaBytes, pins)
            val (caPtr, caLen) = pinBytes(rootCaPem, pins)
            val (spkiPtr, spkiLen) = pinBytes(pinsBlob, pins)
            val (certPtr, certLen) = pinBytes(clientCertPem, pins)
            val (keyPtr, keyLen) = pinBytes(clientKeyPem, pins)

            cfg.timeout_ms = (options.timeoutMs ?: 0L).toULong()
            cfg.connect_timeout_ms = options.connectTimeoutMs ?: -1L
            cfg.read_timeout_ms = options.readTimeoutMs ?: -1L
            cfg.max_redirects = options.maxRedirects?.toLong() ?: -1L
            cfg.max_response_body_bytes = (options.maxResponseBodyBytes ?: 0L).toULong()
            cfg.user_agent_ptr = uaPtr
            cfg.user_agent_len = uaLen
            cfg.verifier_mode = verifierMode
            cfg.root_ca_pem_ptr = caPtr
            cfg.root_ca_pem_len = caLen
            cfg.spki_pins_blob_ptr = spkiPtr
            cfg.spki_pins_blob_len = spkiLen
            cfg.client_cert_pem_ptr = certPtr
            cfg.client_cert_pem_len = certLen
            cfg.client_key_pem_ptr = keyPtr
            cfg.client_key_pem_len = keyLen
            cfg.http_version_policy = (options.httpVersionPolicy ?: HttpVersionPolicy.AUTO).toCode()

            unireq_kmp_client_create(cfg.ptr)
        } finally {
            pins.forEach { it.unpin() }
        }
    } ?: throw UnireqException.Network("null result from unireq_kmp_client_create")

    try {
        val res = resultPtr.pointed
        if (res.error_kind != 0u.toUByte() || res.client == null) {
            val reason = copyBytes(res.error_reason_ptr, res.error_reason_len).decodeToString()
            throw mapError(res.error_kind, 0L, reason)
        }
        return res.client!!
    } finally {
        unireq_kmp_client_result_free(resultPtr)
    }
}

private class SseSendBridge(
    val channel: SendChannel<SseEvent>,
)

private fun onKmpSseEventBridge(
    userData: COpaquePointer?,
    evtPtr: CPointer<UnireqKmpSseEvent>?,
): Boolean {
    if (userData == null || evtPtr == null) return false
    val bridge = userData.asStableRef<SseSendBridge>().get()
    val raw = evtPtr.pointed
    val eventName = copyBytes(raw.event_ptr, raw.event_len).decodeToString()
    val data = copyBytes(raw.data_ptr, raw.data_len).decodeToString()
    val id = if (raw.has_id) copyBytes(raw.id_ptr, raw.id_len).decodeToString() else null
    val retryMs = if (raw.retry_ms >= 0L) raw.retry_ms else null
    val sseEvent = SseEvent(event = eventName, data = data, id = id, retryMs = retryMs)
    return try {
        runBlocking {
            bridge.channel.send(sseEvent)
        }
        true
    } catch (_: Throwable) {
        false
    }
}

private fun pinBytes(
    bytes: ByteArray?,
    pins: MutableList<Pinned<ByteArray>>,
): Pair<CPointer<UByteVar>?, ULong> {
    if (bytes == null || bytes.isEmpty()) {
        return null to 0uL
    }
    val pinned = bytes.pin()
    pins.add(pinned)
    return pinned.addressOf(0).reinterpret<UByteVar>() to bytes.size.toULong()
}

private fun copyBytes(ptr: CPointer<UByteVar>?, len: ULong): ByteArray {
    if (ptr == null || len == 0uL) {
        return ByteArray(0)
    }
    val out = ByteArray(len.toInt())
    out.usePinned { dst ->
        memcpy(dst.addressOf(0), ptr, len)
    }
    return out
}

private fun HttpMethod.toCode(): UByte = when (this) {
    HttpMethod.GET -> 0u
    HttpMethod.POST -> 1u
    HttpMethod.PUT -> 2u
    HttpMethod.DELETE -> 3u
    HttpMethod.PATCH -> 4u
    HttpMethod.HEAD -> 5u
    HttpMethod.OPTIONS -> 6u
}

private fun HttpVersionPolicy.toCode(): UByte = when (this) {
    HttpVersionPolicy.AUTO -> 0u
    HttpVersionPolicy.HTTP_3_PREFERRED -> 1u
    HttpVersionPolicy.HTTP_3_ONLY -> 2u
    HttpVersionPolicy.HTTP_2_ONLY -> 3u
    HttpVersionPolicy.HTTP_1_ONLY -> 4u
}

private fun protocolFromCode(code: UByte): HttpProtocol = when (code.toInt()) {
    1 -> HttpProtocol.HTTP_2
    2 -> HttpProtocol.HTTP_3
    else -> HttpProtocol.HTTP_1_1
}

private fun mapError(kind: UByte, limitBytes: Long, reason: String): UnireqException = when (kind.toInt()) {
    1 -> UnireqException.InsecureUrl(reason)
    2 -> UnireqException.InvalidUrl(reason)
    3 -> UnireqException.InvalidHeader(reason)
    4 -> UnireqException.Timeout(reason)
    5 -> UnireqException.Tls(reason)
    7 -> UnireqException.ResponseTooLarge(limitBytes, reason)
    8 -> UnireqException.Cancelled(reason)
    else -> UnireqException.Network(reason)
}

private fun writeU32Be(dst: ByteArray, offset: Int, value: Int) {
    dst[offset] = (value ushr 24).toByte()
    dst[offset + 1] = (value ushr 16).toByte()
    dst[offset + 2] = (value ushr 8).toByte()
    dst[offset + 3] = value.toByte()
}

private fun readU32Be(src: ByteArray, offset: Int): Int =
    ((src[offset].toInt() and 0xFF) shl 24) or
        ((src[offset + 1].toInt() and 0xFF) shl 16) or
        ((src[offset + 2].toInt() and 0xFF) shl 8) or
        (src[offset + 3].toInt() and 0xFF)

private fun encodeStringListBlob(items: List<String>): ByteArray {
    val encoded = items.map { it.encodeToByteArray() }
    val total = 4 + encoded.sumOf { 4 + it.size }
    val out = ByteArray(total)
    writeU32Be(out, 0, encoded.size)
    var pos = 4
    for (bytes in encoded) {
        writeU32Be(out, pos, bytes.size)
        pos += 4
        bytes.copyInto(out, pos)
        pos += bytes.size
    }
    return out
}

private fun encodeHeadersBlob(headers: Map<String, String>): ByteArray {
    if (headers.isEmpty()) return ByteArray(0)
    val pairs = headers.entries.map { it.key.encodeToByteArray() to it.value.encodeToByteArray() }
    val total = 4 + pairs.sumOf { (k, v) -> 8 + k.size + v.size }
    val out = ByteArray(total)
    writeU32Be(out, 0, pairs.size)
    var pos = 4
    for ((k, v) in pairs) {
        writeU32Be(out, pos, k.size)
        pos += 4
        k.copyInto(out, pos)
        pos += k.size
        writeU32Be(out, pos, v.size)
        pos += 4
        v.copyInto(out, pos)
        pos += v.size
    }
    return out
}

private fun decodeHeadersBlob(blob: ByteArray): List<HttpHeader> {
    if (blob.size < 4) return emptyList()
    val count = readU32Be(blob, 0)
    var pos = 4
    val result = ArrayList<HttpHeader>(count)
    repeat(count) {
        if (pos + 4 > blob.size) return result
        val kLen = readU32Be(blob, pos)
        pos += 4
        if (pos + kLen > blob.size) return result
        val name = blob.decodeToString(pos, pos + kLen)
        pos += kLen

        if (pos + 4 > blob.size) return result
        val vLen = readU32Be(blob, pos)
        pos += 4
        if (pos + vLen > blob.size) return result
        val value = blob.decodeToString(pos, pos + vLen)
        pos += vLen

        result.add(HttpHeader(name, value))
    }
    return result
}
