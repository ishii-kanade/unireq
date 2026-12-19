package com.example.securehttp.graphql

data class ViewerProfile(
    val handle: String,
    val role: String,
)

data class SecurityRuntimeInfo(
    val tlsProtocol: String,
    val cryptoProvider: String,
    val asyncRuntime: String,
)

data class ProjectNode(
    val id: String,
    val name: String,
    val stars: Int,
    val secureByDefault: Boolean,
)

data class SecurityDashboard(
    val httpStatus: Int,
    val serverTlsHeader: String,
    val viewer: ViewerProfile,
    val securityRuntime: SecurityRuntimeInfo,
    val projects: List<ProjectNode>,
)
