package io.github.ishiikanade.unireq.kmp

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class UnireqKmpCommonTest {

    @Test
    fun defaultClientHas30sTimeoutAndRejectsPlaintextHttp() = runTest {
        UnireqClient().use { client ->
            assertEquals(30_000L, client.defaultTimeoutMs)
            val err = assertFailsWith<UnireqException.InsecureUrl> {
                client.send(HttpRequest(url = "http://example.com/graphql", method = HttpMethod.GET))
            }
            assertTrue(err.reason.contains("https://"), "Expected https:// reason, got: ${err.reason}")
        }
    }

    @Test
    fun invalidPemAndSpkiPinsThrowTypedTlsException() {
        assertFailsWith<UnireqException.Tls> {
            UnireqClient.withCustomRootPem("not-a-pem".encodeToByteArray())
        }
        assertFailsWith<UnireqException.Tls> {
            UnireqClient.withSpkiPins(emptyList())
        }
        assertFailsWith<UnireqException.Tls> {
            UnireqClient.withSpkiPins(listOf("invalid-pin"))
        }
    }

    @Test
    fun preCancelledCoroutineAbortsBeforeNetworkIo() = runTest {
        UnireqClient.withTimeout(5_000L).use { client ->
            val cancelledJob = Job().apply { cancel() }
            assertFailsWith<CancellationException> {
                withContext(cancelledJob) {
                    client.send(HttpRequest(url = "https://localhost:1/never"))
                }
            }
        }
    }

    @Test
    fun platformVerifierClientInitializesCleanly() {
        UnireqClient.withPlatformVerifier(5_000L).use { client ->
            assertEquals(5_000L, client.defaultTimeoutMs)
        }
    }
}
