import Foundation

private final class AsyncStreamSseBridge: SseListener, @unchecked Sendable {
    private let continuation: AsyncThrowingStream<SseEvent, Error>.Continuation

    init(continuation: AsyncThrowingStream<SseEvent, Error>.Continuation) {
        self.continuation = continuation
    }

    func onOpen(status: UInt16, headers: [String: String], httpVersion: HttpProtocol) {}

    func onEvent(event: SseEvent) -> Bool {
        switch continuation.yield(event) {
        case .terminated:
            return false
        default:
            return true
        }
    }
}

public extension Client {
    /// Streams WHATWG Server-Sent Events (`text/event-stream`) over HTTP/1.1, HTTP/2, or HTTP/3 (QUIC).
    ///
    /// Cancelling the consuming Swift `Task` or breaking out of `for try await` automatically signals
    /// `CancellationToken`, cleanly aborting only the cancelled stream (`RST_STREAM` / `STOP_SENDING`)
    /// while preserving the underlying pooled TLS 1.3 / QUIC connection.
    func streamSse(
        request: HttpRequest,
        idleTimeoutMs: UInt64? = nil
    ) -> AsyncThrowingStream<SseEvent, Error> {
        let client = self
        return AsyncThrowingStream { continuation in
            let token = CancellationToken()
            continuation.onTermination = { @Sendable _ in
                token.cancel()
            }

            let bridge = AsyncStreamSseBridge(continuation: continuation)
            Task.detached {
                do {
                    let result = try client.streamSseEvents(
                        request: request,
                        listener: bridge,
                        idleTimeoutMs: idleTimeoutMs,
                        token: token
                    )
                    if result.status < 200 || result.status >= 300 {
                        let preview: String
                        if let body = result.nonSseBody, !body.isEmpty {
                            preview = String(data: body, encoding: .utf8) ?? "<binary \(body.count) bytes>"
                        } else {
                            preview = "empty body"
                        }
                        continuation.finish(
                            throwing: HttpError.NetworkError(
                                reason: "SSE HTTP \(result.status): \(preview)"
                            )
                        )
                    } else {
                        continuation.finish()
                    }
                } catch {
                    continuation.finish(throwing: error)
                }
            }
        }
    }
}
