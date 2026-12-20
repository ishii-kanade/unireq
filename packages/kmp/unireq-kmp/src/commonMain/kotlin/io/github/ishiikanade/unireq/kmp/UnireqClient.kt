package io.github.ishiikanade.unireq.kmp

import kotlinx.coroutines.flow.Flow

/**
 * First-party Kotlin Multiplatform (`commonMain`) client backed by the single Rust TLS 1.3
 * `unireq` core on both Android (UniFFI AAR) and iOS (Kotlin/Native `cinterop` static library).
 *
 * Every [send] and [streamSse] call executes off the main thread on `Dispatchers.IO` and wires
 * Kotlin coroutine cancellation directly to the native Rust `CancellationToken`.
 */
expect class UnireqClient() : AutoCloseable {
    val defaultTimeoutMs: Long

    suspend fun send(request: HttpRequest): HttpResponse

    /**
     * Streams WHATWG Server-Sent Events (`text/event-stream`) over HTTP/1.1, HTTP/2, or HTTP/3 (QUIC).
     *
     * Cancelling collection (e.g. via `.take(n)` or cancelling the collecting coroutine) aborts
     * only the individual stream (`RST_STREAM` / `STOP_SENDING`) while preserving pooled connections.
     */
    fun streamSse(request: HttpRequest, idleTimeoutMs: Long? = null): Flow<SseEvent>

    override fun close()

    companion object {
        fun withTimeout(defaultTimeoutMs: Long): UnireqClient
        fun withOptions(options: ClientOptions): UnireqClient
        fun withCustomRootPem(rootCaPem: ByteArray, defaultTimeoutMs: Long = 30_000L): UnireqClient
        fun withCustomRootPemAndOptions(rootCaPem: ByteArray, options: ClientOptions): UnireqClient
        fun withPlatformVerifier(defaultTimeoutMs: Long = 30_000L): UnireqClient
        fun withPlatformVerifierAndOptions(options: ClientOptions): UnireqClient
        fun withSpkiPins(spkiSha256Pins: List<String>, defaultTimeoutMs: Long = 30_000L): UnireqClient
        fun withCustomRootAndSpkiPins(
            rootCaPem: ByteArray,
            spkiSha256Pins: List<String>,
            defaultTimeoutMs: Long = 30_000L,
        ): UnireqClient
        fun withClientIdentity(
            certChainPem: ByteArray,
            privateKeyPem: ByteArray,
            rootCaPem: ByteArray? = null,
            defaultTimeoutMs: Long = 30_000L,
        ): UnireqClient
    }
}
