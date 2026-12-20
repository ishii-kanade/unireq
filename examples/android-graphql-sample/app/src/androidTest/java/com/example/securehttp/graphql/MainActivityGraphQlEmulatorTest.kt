package com.example.securehttp.graphql

import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withTagValue
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.hamcrest.Matchers.allOf
import org.hamcrest.Matchers.containsString
import org.hamcrest.Matchers.equalTo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.unireq.Client
import uniffi.unireq.ClientOptions
import uniffi.unireq.HttpException
import uniffi.unireq.HttpMethod
import uniffi.unireq.HttpProtocol
import uniffi.unireq.HttpRequest
import uniffi.unireq.HttpVersionPolicy
import uniffi.unireq.SseEvent
import uniffi.unireq.SseListener

@RunWith(AndroidJUnit4::class)
class MainActivityGraphQlEmulatorTest {

    @Test
    fun fetchesAndParsesGraphQlOverTls13AndRendersUi() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val deadlineMs = System.currentTimeMillis() + 15_000L
            var latestStatus = MainActivity.STATUS_LOADING

            while (System.currentTimeMillis() < deadlineMs) {
                scenario.onActivity { activity ->
                    latestStatus = activity.currentStatusText()
                }
                if (latestStatus != MainActivity.STATUS_LOADING) {
                    break
                }
                Thread.sleep(100)
            }

            assertTrue(
                "Expected successful GraphQL load on emulator, got status: '$latestStatus'",
                latestStatus.contains("HTTP 200") && latestStatus.contains("TLSv1.3"),
            )

            onView(withTagValue(equalTo(MainActivity.TAG_STATUS)))
                .check(matches(allOf(isDisplayed(), withText(containsString("HTTP 200")))))

            onView(withTagValue(equalTo(MainActivity.TAG_SUMMARY)))
                .check(
                    matches(
                        allOf(
                            isDisplayed(),
                            withText(containsString("ishii-kanade")),
                            withText(containsString("TLSv1.3")),
                            withText(containsString("rustls + ring")),
                        ),
                    ),
                )

            onView(withTagValue(equalTo(MainActivity.TAG_PROJECTS)))
                .check(
                    matches(
                        allOf(
                            isDisplayed(),
                            withText(containsString("unireq")),
                            withText(containsString("graphql-mobile-gateway")),
                        ),
                    ),
                )
        }
    }

    @Test
    fun rejectsPlaintextHttpViaUniFfiOnEmulator() {
        Client().use { client ->
            try {
                client.send(
                    HttpRequest(
                        url = "http://10.0.2.2:8443/graphql",
                        method = HttpMethod.POST,
                    ),
                )
                fail("Plaintext http:// request must be rejected with HttpException.InsecureUrl")
            } catch (e: HttpException.InsecureUrl) {
                assertTrue(
                    "Expected https:// explanation, got: ${e.reason}",
                    e.reason.contains("https://"),
                )
            }
        }
    }

    @Test
    fun rejectsUntrustedCertWithDefaultWebPkiClientOnEmulator() {
        Client.withTimeout(5_000UL).use { client ->
            try {
                client.send(
                    HttpRequest(
                        url = MainActivity.DEFAULT_EMULATOR_ENDPOINT,
                        method = HttpMethod.POST,
                        headers = mapOf("Content-Type" to "application/json"),
                        body = """{"query":"{ viewer { handle } }"}""".encodeToByteArray(),
                    ),
                )
                fail("Default webpki-roots Client must reject self-signed mock CA certificate")
            } catch (_: HttpException.TlsException) {
                // Expected: strict X.509 certificate chain verification rejected the mock CA.
            }
        }
    }

    @Test
    fun rejectsUntrustedCertWithAndroidPlatformVerifierOnEmulator() {
        Client.withPlatformVerifier(5_000UL).use { client ->
            try {
                client.send(
                    HttpRequest(
                        url = MainActivity.DEFAULT_EMULATOR_ENDPOINT,
                        method = HttpMethod.POST,
                        headers = mapOf("Content-Type" to "application/json"),
                        body = """{"query":"{ viewer { handle } }"}""".encodeToByteArray(),
                    ),
                )
                fail("Android platform verifier Client must reject untrusted mock CA certificate")
            } catch (_: HttpException.TlsException) {
                // Expected: Android native X509TrustManager rejected the untrusted mock CA.
            }
        }
    }

    @Test
    fun http3PreferredFallsBackToTcpTls13OnEmulator() {
        val caPem = InstrumentationRegistry.getInstrumentation()
            .targetContext
            .assets
            .open(MainActivity.MOCK_ROOT_CA_ASSET)
            .use { it.readBytes() }

        Client.withCustomRootPemAndOptions(
            caPem,
            ClientOptions(
                timeoutMs = 10_000UL,
                connectTimeoutMs = 400UL,
                httpVersionPolicy = HttpVersionPolicy.HTTP3_PREFERRED,
            ),
        ).use { client ->
            val response = client.send(
                HttpRequest(
                    url = MainActivity.DEFAULT_EMULATOR_ENDPOINT,
                    method = HttpMethod.POST,
                    headers = mapOf("Content-Type" to "application/json"),
                    body = """{"query":"{ viewer { handle } }"}""".encodeToByteArray(),
                ),
            )
            assertEquals(200, response.status.toInt())
            assertEquals(HttpProtocol.HTTP11, response.httpVersion)
        }
    }

    @Test
    fun streamsSseWithSplitMultibyteUtf8OverTls13OnEmulator() {
        val caPem = InstrumentationRegistry.getInstrumentation()
            .targetContext
            .assets
            .open(MainActivity.MOCK_ROOT_CA_ASSET)
            .use { it.readBytes() }

        Client.withCustomRootPem(caPem, 10_000UL).use { client ->
            val events = mutableListOf<SseEvent>()
            val result = client.streamSseEvents(
                request = HttpRequest(
                    url = MainActivity.DEFAULT_EMULATOR_ENDPOINT.replace("/graphql", "/sse"),
                    method = HttpMethod.POST,
                    body = """{"stream":true}""".encodeToByteArray(),
                ),
                listener = object : SseListener {
                    override fun onOpen(
                        status: UShort,
                        headers: Map<String, String>,
                        httpVersion: HttpProtocol,
                    ) {}

                    override fun onEvent(event: SseEvent): Boolean {
                        events.add(event)
                        return true
                    }
                },
                idleTimeoutMs = 5_000UL,
                token = null,
            )

            assertEquals(200, result.status.toInt())
            assertEquals(HttpProtocol.HTTP11, result.httpVersion)
            assertEquals(3UL, result.eventsDelivered)
            assertEquals(3, events.size)
            assertEquals("delta", events[0].event)
            assertEquals("こんにちは🚀unireq", events[0].data)
            assertEquals("sse-1", events[0].id)
            assertEquals(1500UL, events[0].retryMs)
            assertEquals("line-1\nline-2", events[1].data)
            assertEquals("done", events[2].event)
            assertEquals("[DONE]", events[2].data)
        }
    }
}
