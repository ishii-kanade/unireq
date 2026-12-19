import Foundation

struct GraphQlRequestPayload: Encodable, Sendable {
    struct Variables: Encodable, Sendable {
        let limit: Int
    }

    let query: String
    let variables: Variables
}

struct GraphQlErrorItem: Decodable, Sendable {
    let message: String
}

struct GraphQlEnvelope: Decodable, Sendable {
    let data: DashboardDataPayload?
    let errors: [GraphQlErrorItem]?
}

struct DashboardDataPayload: Decodable, Sendable {
    let viewer: ViewerProfile
    let securityRuntime: SecurityRuntimeInfo
    let projects: [ProjectNode]
}

struct ViewerProfile: Decodable, Equatable, Sendable {
    let handle: String
    let role: String
}

struct SecurityRuntimeInfo: Decodable, Equatable, Sendable {
    let tlsProtocol: String
    let cryptoProvider: String
    let asyncRuntime: String
}

struct ProjectNode: Decodable, Equatable, Identifiable, Sendable {
    let id: String
    let name: String
    let stars: Int
    let secureByDefault: Bool
}

struct SecurityDashboard: Equatable, Sendable {
    let httpStatus: Int
    let serverTlsHeader: String
    let viewer: ViewerProfile
    let securityRuntime: SecurityRuntimeInfo
    let projects: [ProjectNode]
}
