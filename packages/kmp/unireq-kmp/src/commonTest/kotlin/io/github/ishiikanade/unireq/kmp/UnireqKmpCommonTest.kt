package io.github.ishiikanade.unireq.kmp

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collect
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

    @Test
    fun httpVersionPolicyOptionsAreAcceptedOnAllTargets() = runTest {
        for (policy in listOf(
            HttpVersionPolicy.AUTO,
            HttpVersionPolicy.HTTP_3_PREFERRED,
            HttpVersionPolicy.HTTP_3_ONLY,
            HttpVersionPolicy.HTTP_2_ONLY,
            HttpVersionPolicy.HTTP_1_ONLY,
        )) {
            UnireqClient.withOptions(
                ClientOptions(
                    timeoutMs = 4_000L,
                    httpVersionPolicy = policy,
                ),
            ).use { client ->
                assertEquals(4_000L, client.defaultTimeoutMs)
                assertFailsWith<UnireqException.InsecureUrl> {
                    client.send(HttpRequest(url = "http://example.com/policy-check"))
                }
            }
        }
    }

    @Test
    fun sseFlowRejectsPlaintextHttpAndHandlesPreCancelledCoroutine() = runTest {
        UnireqClient.withTimeout(5_000L).use { client ->
            val err = assertFailsWith<UnireqException.InsecureUrl> {
                client.streamSse(HttpRequest(url = "http://example.com/sse")).collect()
            }
            assertTrue(err.reason.contains("https://"), "Expected https:// reason, got: ${err.reason}")

            val cancelledJob = Job().apply { cancel() }
            assertFailsWith<CancellationException> {
                withContext(cancelledJob) {
                    client.streamSse(HttpRequest(url = "https://localhost:1/sse")).collect()
                }
            }
        }
    }
}
