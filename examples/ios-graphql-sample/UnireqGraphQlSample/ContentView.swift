import SwiftUI

@MainActor
final class DashboardViewModel: ObservableObject {
    @Published var statusText: String = "Loading..."
    @Published var summaryText: String = ""
    @Published var projectsText: String = ""

    let endpointUrl: String
    private var repository: GraphQlRepository?

    init(endpointUrl: String = GraphQlRepository.defaultSimulatorEndpoint) {
        self.endpointUrl = endpointUrl
        setupClient()
    }

    private func setupClient() {
        guard let certUrl = Bundle.main.url(forResource: "mock_root_ca", withExtension: "pem") else {
            statusText = "Missing mock_root_ca.pem (run examples/mock-graphql-server/gen_certs.sh)"
            return
        }
        do {
            let caPem = try Data(contentsOf: certUrl)
            let client = try Client.withCustomRootPem(rootCaPem: caPem, defaultTimeoutMs: 10_000)
            self.repository = GraphQlRepository(client: client, endpointUrl: endpointUrl)
        } catch {
            statusText = "Init error: \(error.localizedDescription)"
        }
    }

    func loadDashboard() async {
        guard let repository else { return }
        statusText = "Loading..."
        do {
            let dashboard = try await repository.fetchSecurityDashboard(limit: 3)
            statusText = "Loaded (HTTP \(dashboard.httpStatus) · \(dashboard.serverTlsHeader))"
            summaryText = [
                "Viewer: \(dashboard.viewer.handle) (\(dashboard.viewer.role))",
                "TLS Protocol: \(dashboard.securityRuntime.tlsProtocol)",
                "Crypto Provider: \(dashboard.securityRuntime.cryptoProvider)",
                "Async Runtime: \(dashboard.securityRuntime.asyncRuntime)",
            ].joined(separator: "\n")
            projectsText = dashboard.projects.map { project in
                let badge = project.secureByDefault ? "Secure-by-Default" : "Standard"
                return "• \(project.name) (★\(project.stars)) [\(badge)]"
            }.joined(separator: "\n")
        } catch {
            statusText = "Error: \(error.localizedDescription)"
            summaryText = ""
            projectsText = ""
        }
    }
}

struct ContentView: View {
    @StateObject private var viewModel = DashboardViewModel()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("Endpoint: \(viewModel.endpointUrl)")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .accessibilityIdentifier("endpoint_text")

                    Button("Fetch GraphQL (TLS 1.3)") {
                        Task { await viewModel.loadDashboard() }
                    }
                    .buttonStyle(.borderedProminent)
                    .accessibilityIdentifier("fetch_button")

                    Text(viewModel.statusText)
                        .font(.headline)
                        .accessibilityIdentifier("status_text")

                    if !viewModel.summaryText.isEmpty {
                        Text(viewModel.summaryText)
                            .font(.subheadline)
                            .accessibilityIdentifier("summary_text")
                    }

                    if !viewModel.projectsText.isEmpty {
                        Text(viewModel.projectsText)
                            .font(.body)
                            .accessibilityIdentifier("projects_text")
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            }
            .navigationTitle("unireq GraphQL Demo")
            .task {
                await viewModel.loadDashboard()
            }
        }
    }
}
