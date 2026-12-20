import XCTest
@testable import UnireqGraphQlSample

final class UnireqGraphQlSampleTests: XCTestCase {

    func testFetchesAndDecodesGraphQlOverTls13OnSimulator() async throws {
        guard let certUrl = Bundle.main.url(forResource: "mock_root_ca", withExtension: "pem") else {
            XCTFail("mock_root_ca.pem was not bundled into UnireqGraphQlSample.app")
            return
        }
        let caPem = try Data(contentsOf: certUrl)
        let client = try Client.withCustomRootPem(rootCaPem: caPem, defaultTimeoutMs: 10_000)
        let repository = GraphQlRepository(client: client)

        let dashboard = try await repository.fetchSecurityDashboard(limit: 2)

        XCTAssertEqual(dashboard.httpStatus, 200)
        XCTAssertEqual(dashboard.serverTlsHeader, "TLSv1.3")
        XCTAssertEqual(dashboard.viewer.handle, "ishii-kanade")
        XCTAssertEqual(dashboard.securityRuntime.tlsProtocol, "TLSv1.3")
        XCTAssertEqual(dashboard.securityRuntime.cryptoProvider, "rustls + ring")
        XCTAssertEqual(dashboard.projects.count, 2)
        XCTAssertEqual(dashboard.projects[0].name, "unireq")
        XCTAssertEqual(dashboard.projects[1].name, "graphql-mobile-gateway")
    }

    func testRejectsPlaintextHttpViaUniFfiOnSimulator() {
        let client = Client()
        let insecureUrl = GraphQlRepository.defaultSimulatorEndpoint
            .replacingOccurrences(of: "https://", with: "http://")
        do {
            _ = try client.send(
                request: HttpRequest(
                    url: insecureUrl,
                    method: .post
                )
            )
            XCTFail("Expected HttpError.InsecureUrl for plaintext http:// URL")
        } catch HttpError.InsecureUrl(let reason) {
            XCTAssertTrue(
                reason.contains("https://"),
                "Expected https:// explanation, got: \(reason)"
            )
        } catch {
            XCTFail("Expected HttpError.InsecureUrl, got: \(error)")
        }
    }

    func testRejectsUntrustedCertWithDefaultWebPkiClientOnSimulator() {
        let client = Client.withTimeout(defaultTimeoutMs: 5_000)
        do {
            _ = try client.send(
                request: HttpRequest(
                    url: GraphQlRepository.defaultSimulatorEndpoint,
                    method: .post,
                    headers: ["Content-Type": "application/json"],
                    body: Data("{\"query\":\"{ viewer { handle } }\"}".utf8)
                )
            )
            XCTFail("Default webpki-roots Client must reject untrusted mock CA certificate")
        } catch HttpError.TlsError {
            // Expected: strict X.509 chain verification rejected the mock CA.
        } catch {
            XCTFail("Expected HttpError.TlsError, got: \(error)")
        }
    }

    func testRejectsUntrustedCertWithApplePlatformVerifierOnSimulator() throws {
        let client = try Client.withPlatformVerifier(defaultTimeoutMs: 5_000)
        do {
            _ = try client.send(
                request: HttpRequest(
                    url: GraphQlRepository.defaultSimulatorEndpoint,
                    method: .post,
                    headers: ["Content-Type": "application/json"],
                    body: Data("{\"query\":\"{ viewer { handle } }\"}".utf8)
                )
            )
            XCTFail("Apple SecTrust platform verifier Client must reject untrusted mock CA certificate")
        } catch HttpError.TlsError {
            // Expected: native Apple SecTrust rejected the untrusted mock CA.
        } catch {
            XCTFail("Expected HttpError.TlsError, got: \(error)")
        }
    }

    func testHttp3PreferredFallsBackToTcpTls13OnSimulator() throws {
        guard let certUrl = Bundle.main.url(forResource: "mock_root_ca", withExtension: "pem") else {
            XCTFail("mock_root_ca.pem was not bundled into UnireqGraphQlSample.app")
            return
        }
        let caPem = try Data(contentsOf: certUrl)
        let client = try Client.withCustomRootPemAndOptions(
            rootCaPem: caPem,
            options: ClientOptions(
                timeoutMs: 10_000,
                connectTimeoutMs: 400,
                httpVersionPolicy: .http3Preferred
            )
        )
        let response = try client.send(
            request: HttpRequest(
                url: GraphQlRepository.defaultSimulatorEndpoint,
                method: .post,
                headers: ["Content-Type": "application/json"],
                body: Data("{\"query\":\"{ viewer { handle } }\"}".utf8)
            )
        )
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(response.httpVersion, .http11)
    }

    func testStreamsSseAsyncSequenceWithSplitUtf8OnSimulator() async throws {
        guard let certUrl = Bundle.main.url(forResource: "mock_root_ca", withExtension: "pem") else {
            XCTFail("mock_root_ca.pem was not bundled into UnireqGraphQlSample.app")
            return
        }
        let caPem = try Data(contentsOf: certUrl)
        let client = try Client.withCustomRootPem(rootCaPem: caPem, defaultTimeoutMs: 10_000)
        let sseUrl = GraphQlRepository.defaultSimulatorEndpoint
            .replacingOccurrences(of: "/graphql", with: "/sse")

        var events: [SseEvent] = []
        for try await event in client.streamSse(
            request: HttpRequest(url: sseUrl, method: .post, body: Data("{\"stream\":true}".utf8))
        ) {
            events.append(event)
        }

        XCTAssertEqual(events.count, 3)
        XCTAssertEqual(events[0].event, "delta")
        XCTAssertEqual(events[0].data, "こんにちは🚀unireq")
        XCTAssertEqual(events[0].id, "sse-1")
        XCTAssertEqual(events[0].retryMs, 1500)
        XCTAssertEqual(events[1].event, "message")
        XCTAssertEqual(events[1].data, "line-1\nline-2")
        XCTAssertEqual(events[2].event, "done")
        XCTAssertEqual(events[2].data, "[DONE]")
    }
}
