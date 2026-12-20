package io.github.ishiikanade.unireq.kmp

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.isActive
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import uniffi.unireq.CancellationToken
import uniffi.unireq.Client
import uniffi.unireq.ClientOptions as UniClientOptions
import uniffi.unireq.HttpException
import uniffi.unireq.HttpMethod as UniHttpMethod
import uniffi.unireq.HttpProtocol as UniHttpProtocol
import uniffi.unireq.HttpRequest as UniHttpRequest
import uniffi.unireq.HttpVersionPolicy as UniHttpVersionPolicy
import uniffi.unireq.SseEvent as UniSseEvent
import uniffi.unireq.SseListener

actual class UnireqClient internal constructor(
    private val delegate: Client,
) : AutoCloseable {
    actual constructor() : this(Client())

    actual val defaultTimeoutMs: Long
        get() = delegate.defaultTimeoutMs().toLong()

    actual suspend fun send(request: HttpRequest): HttpResponse = withContext(Dispatchers.IO) {
        val token = CancellationToken()
        val registration = coroutineContext[Job]?.invokeOnCompletion { cause ->
            if (cause is CancellationException) {
                token.cancel()
            }
        }
        try {
            if (!coroutineContext.isActive) {
                token.cancel()
                throw CancellationException("Coroutine was cancelled before request execution")
            }
            val response = try {
                delegate.sendCancellable(request.toUniFfi(), token)
            } catch (e: HttpException) {
                throw e.toKmpException()
            }
            HttpResponse(
                status = response.status.toInt(),
                headers = response.headers,
                headerEntries = response.headerEntries.map { HttpHeader(it.name, it.value) },
                body = response.body,
                httpVersion = response.httpVersion.toKmpProtocol(),
            )
        } finally {
            registration?.dispose()
            token.close()
        }
    }

    actual fun streamSse(
        request: HttpRequest,
        idleTimeoutMs: Long?,
    ): Flow<SseEvent> = channelFlow {
        val token = CancellationToken()
        val registration = coroutineContext[Job]?.invokeOnCompletion {
            token.cancel()
        }
        try {
            if (!coroutineContext.isActive) {
                token.cancel()
                throw CancellationException("Coroutine was cancelled before SSE stream execution")
            }

            val listener = object : SseListener {
                override fun onOpen(
                    status: UShort,
                    headers: Map<String, String>,
                    httpVersion: UniHttpProtocol,
                ) {}

                override fun onEvent(event: UniSseEvent): Boolean {
                    val mapped = SseEvent(
                        event = event.event,
                        data = event.data,
                        id = event.id,
                        retryMs = event.retryMs?.toLong(),
                    )
                    return try {
                        runBlocking {
                            send(mapped)
                        }
                        true
                    } catch (_: Throwable) {
                        false
                    }
                }
            }

            val result = try {
                delegate.streamSseEvents(
                    request = request.toUniFfi(),
                    listener = listener,
                    idleTimeoutMs = idleTimeoutMs?.toULong(),
                    token = token,
                )
            } catch (e: HttpException.Cancelled) {
                if (!coroutineContext.isActive) {
                    throw CancellationException("SSE stream cancelled")
                }
                throw e.toKmpException()
            } catch (e: HttpException) {
                throw e.toKmpException()
            }

            val status = result.status.toInt()
            if (status !in 200..299) {
                val preview = result.nonSseBody?.decodeToString()?.take(512) ?: "empty body"
                throw UnireqException.Network("SSE HTTP $status: $preview")
            }
        } finally {
            registration?.dispose()
            token.close()
        }
    }.flowOn(Dispatchers.IO)

    actual override fun close() {
        delegate.close()
    }

    actual companion object {
        actual fun withTimeout(defaultTimeoutMs: Long): UnireqClient =
            UnireqClient(Client.withTimeout(defaultTimeoutMs.toULong()))

        actual fun withOptions(options: ClientOptions): UnireqClient =
            UnireqClient(Client.withOptions(options.toUniFfi()))

        actual fun withCustomRootPem(rootCaPem: ByteArray, defaultTimeoutMs: Long): UnireqClient =
            wrapCreate {
                UnireqClient(Client.withCustomRootPem(rootCaPem, defaultTimeoutMs.toULong()))
            }

        actual fun withCustomRootPemAndOptions(
            rootCaPem: ByteArray,
            options: ClientOptions,
        ): UnireqClient = wrapCreate {
            UnireqClient(Client.withCustomRootPemAndOptions(rootCaPem, options.toUniFfi()))
        }

        actual fun withPlatformVerifier(defaultTimeoutMs: Long): UnireqClient = wrapCreate {
            UnireqClient(Client.withPlatformVerifier(defaultTimeoutMs.toULong()))
        }

        actual fun withPlatformVerifierAndOptions(options: ClientOptions): UnireqClient =
            wrapCreate {
                UnireqClient(Client.withPlatformVerifierAndOptions(options.toUniFfi()))
            }

        actual fun withSpkiPins(
            spkiSha256Pins: List<String>,
            defaultTimeoutMs: Long,
        ): UnireqClient = wrapCreate {
            UnireqClient(Client.withSpkiPins(spkiSha256Pins, defaultTimeoutMs.toULong()))
        }

        actual fun withCustomRootAndSpkiPins(
            rootCaPem: ByteArray,
            spkiSha256Pins: List<String>,
            defaultTimeoutMs: Long,
        ): UnireqClient = wrapCreate {
            UnireqClient(
                Client.withCustomRootAndSpkiPins(
                    rootCaPem,
                    spkiSha256Pins,
                    defaultTimeoutMs.toULong(),
                ),
            )
        }

        actual fun withClientIdentity(
            certChainPem: ByteArray,
            privateKeyPem: ByteArray,
            rootCaPem: ByteArray?,
            defaultTimeoutMs: Long,
        ): UnireqClient = wrapCreate {
            UnireqClient(
                Client.withClientIdentity(
                    certChainPem,
                    privateKeyPem,
                    rootCaPem,
                    defaultTimeoutMs.toULong(),
                ),
            )
        }
    }
}

private inline fun <T> wrapCreate(block: () -> T): T =
    try {
        block()
    } catch (e: HttpException) {
        throw e.toKmpException()
    }

private fun HttpMethod.toUniFfi(): UniHttpMethod = when (this) {
    HttpMethod.GET -> UniHttpMethod.GET
    HttpMethod.POST -> UniHttpMethod.POST
    HttpMethod.PUT -> UniHttpMethod.PUT
    HttpMethod.DELETE -> UniHttpMethod.DELETE
    HttpMethod.PATCH -> UniHttpMethod.PATCH
    HttpMethod.HEAD -> UniHttpMethod.HEAD
    HttpMethod.OPTIONS -> UniHttpMethod.OPTIONS
}

private fun HttpRequest.toUniFfi(): UniHttpRequest = UniHttpRequest(
    url = url,
    method = method.toUniFfi(),
    headers = headers,
    body = body,
    timeoutMs = timeoutMs?.toULong(),
)

private fun ClientOptions.toUniFfi(): UniClientOptions = UniClientOptions(
    timeoutMs = timeoutMs?.toULong(),
    connectTimeoutMs = connectTimeoutMs?.toULong(),
    readTimeoutMs = readTimeoutMs?.toULong(),
    maxRedirects = maxRedirects?.toUInt(),
    maxResponseBodyBytes = maxResponseBodyBytes?.toULong(),
    userAgent = userAgent,
    httpVersionPolicy = httpVersionPolicy?.toUniFfi(),
)

private fun HttpVersionPolicy.toUniFfi(): UniHttpVersionPolicy = when (this) {
    HttpVersionPolicy.AUTO -> UniHttpVersionPolicy.AUTO
    HttpVersionPolicy.HTTP_3_PREFERRED -> UniHttpVersionPolicy.HTTP3_PREFERRED
    HttpVersionPolicy.HTTP_3_ONLY -> UniHttpVersionPolicy.HTTP3_ONLY
    HttpVersionPolicy.HTTP_2_ONLY -> UniHttpVersionPolicy.HTTP2_ONLY
    HttpVersionPolicy.HTTP_1_ONLY -> UniHttpVersionPolicy.HTTP1_ONLY
}

private fun UniHttpProtocol.toKmpProtocol(): HttpProtocol = when (this) {
    UniHttpProtocol.HTTP11 -> HttpProtocol.HTTP_1_1
    UniHttpProtocol.HTTP2 -> HttpProtocol.HTTP_2
    UniHttpProtocol.HTTP3 -> HttpProtocol.HTTP_3
}

private fun HttpException.toKmpException(): UnireqException = when (this) {
    is HttpException.InsecureUrl -> UnireqException.InsecureUrl(reason)
    is HttpException.InvalidUrl -> UnireqException.InvalidUrl(reason)
    is HttpException.InvalidHeader -> UnireqException.InvalidHeader(reason)
    is HttpException.Timeout -> UnireqException.Timeout(reason)
    is HttpException.TlsException -> UnireqException.Tls(reason)
    is HttpException.NetworkException -> UnireqException.Network(reason)
    is HttpException.ResponseTooLarge -> UnireqException.ResponseTooLarge(limitBytes.toLong(), reason)
    is HttpException.Cancelled -> UnireqException.Cancelled(reason)
}
