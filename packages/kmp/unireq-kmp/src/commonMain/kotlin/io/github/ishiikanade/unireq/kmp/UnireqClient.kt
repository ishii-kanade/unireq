package io.github.ishiikanade.unireq.kmp

/**
 * First-party Kotlin Multiplatform (`commonMain`) client backed by the single Rust TLS 1.3
 * `unireq` core on both Android (UniFFI AAR) and iOS (Kotlin/Native `cinterop` static library).
 *
 * Every [send] call executes off the main thread on `Dispatchers.IO` and wires Kotlin coroutine
 * cancellation directly to the native Rust `CancellationToken` for prompt socket abort.
 */
expect class UnireqClient() : AutoCloseable {
    val defaultTimeoutMs: Long

    suspend fun send(request: HttpRequest): HttpResponse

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
