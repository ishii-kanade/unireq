import Foundation

enum GraphQlRepositoryError: LocalizedError {
    case httpStatus(Int, String)
    case graphQlErrors(String)
    case emptyData

    var errorDescription: String? {
        switch self {
        case .httpStatus(let code, let body):
            return "GraphQL HTTP \(code): \(body)"
        case .graphQlErrors(let message):
            return "GraphQL errors: \(message)"
        case .emptyData:
            return "GraphQL response had no data payload"
        }
    }
}

/// Demonstrates the `unireq` design split on iOS:
/// - Swift owns async scheduling (`Task.detached`) and JSON serialization/parsing (`Codable`).
/// - Rust (`unireq`) owns strict HTTPS + TLS 1.3 transport of raw `Data` byte payloads.
final class GraphQlRepository: Sendable {
    static var defaultSimulatorEndpoint: String {
        ProcessInfo.processInfo.environment["UNIREQ_GRAPHQL_ENDPOINT"]
            ?? "https://127.0.0.1:18443/graphql"
    }

    private let client: Client
    private let endpointUrl: String

    init(client: Client, endpointUrl: String = GraphQlRepository.defaultSimulatorEndpoint) {
        self.client = client
        self.endpointUrl = endpointUrl
    }

    func fetchSecurityDashboard(limit: Int = 3) async throws -> SecurityDashboard {
        let client = self.client
        let endpointUrl = self.endpointUrl

        return try await Task.detached(priority: .userInitiated) {
            let payload = GraphQlRequestPayload(
                query: Self.dashboardQuery,
                variables: .init(limit: limit)
            )
            let requestBytes = try JSONEncoder().encode(payload)

            let response = try client.send(
                request: HttpRequest(
                    url: endpointUrl,
                    method: .post,
                    headers: [
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "X-Client-Platform": "ios-uniffi",
                    ],
                    body: requestBytes,
                    timeoutMs: 10_000
                )
            )

            let status = Int(response.status)
            if status != 200 {
                let text = String(data: response.body, encoding: .utf8) ?? "<binary>"
                throw GraphQlRepositoryError.httpStatus(status, text)
            }

            let envelope = try JSONDecoder().decode(GraphQlEnvelope.self, from: response.body)
            if let errors = envelope.errors, !errors.isEmpty {
                let joined = errors.map(\.message).joined(separator: "; ")
                throw GraphQlRepositoryError.graphQlErrors(joined)
            }
            guard let data = envelope.data else {
                throw GraphQlRepositoryError.emptyData
            }

            let tlsHeader = response.headers["x-mock-tls-version"] ?? data.securityRuntime.tlsProtocol
            return SecurityDashboard(
                httpStatus: status,
                serverTlsHeader: tlsHeader,
                viewer: data.viewer,
                securityRuntime: data.securityRuntime,
                projects: data.projects
            )
        }.value
    }

    private static let dashboardQuery = """
        query GetSecurityDashboard($limit: Int!) {
          viewer {
            handle
            role
          }
          securityRuntime {
            tlsProtocol
            cryptoProvider
            asyncRuntime
          }
          projects(limit: $limit) {
            id
            name
            stars
            secureByDefault
          }
        }
        """
}
