package com.example.securehttp.graphql

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.secure_http.Client
import uniffi.secure_http.HttpMethod
import uniffi.secure_http.HttpRequest

/**
 * Demonstrates the `secure_http` design split:
 * - Kotlin owns async scheduling (`Dispatchers.IO`) and GraphQL JSON serialization/parsing.
 * - Rust (`secure_http`) owns strict HTTPS + TLS 1.3 transport of raw `ByteArray` payloads.
 */
class GraphQlRepository(
    private val client: Client,
    private val endpointUrl: String,
) {
    suspend fun fetchSecurityDashboard(limit: Int = 3): SecurityDashboard =
        withContext(Dispatchers.IO) {
            val payload = JSONObject().apply {
                put("query", DASHBOARD_QUERY)
                put("variables", JSONObject().apply { put("limit", limit) })
            }
            val requestBytes = payload.toString().encodeToByteArray()

            val response = client.send(
                HttpRequest(
                    url = endpointUrl,
                    method = HttpMethod.POST,
                    headers = mapOf(
                        "Content-Type" to "application/json",
                        "Accept" to "application/json",
                        "X-Client-Platform" to "android-uniffi",
                    ),
                    body = requestBytes,
                    timeoutMs = 10_000UL,
                ),
            )

            val status = response.status.toInt()
            val rawJson = response.body.decodeToString()
            if (status != 200) {
                throw IllegalStateException("GraphQL HTTP $status: $rawJson")
            }

            val root = JSONObject(rawJson)
            if (root.has("errors")) {
                throw IllegalStateException("GraphQL errors: ${root.getJSONArray("errors")}")
            }

            val data = root.getJSONObject("data")
            val viewerJson = data.getJSONObject("viewer")
            val runtimeJson = data.getJSONObject("securityRuntime")
            val projectsArray = data.getJSONArray("projects")

            val projects = buildList(projectsArray.length()) {
                for (i in 0 until projectsArray.length()) {
                    val item = projectsArray.getJSONObject(i)
                    add(
                        ProjectNode(
                            id = item.getString("id"),
                            name = item.getString("name"),
                            stars = item.getInt("stars"),
                            secureByDefault = item.getBoolean("secureByDefault"),
                        ),
                    )
                }
            }

            SecurityDashboard(
                httpStatus = status,
                serverTlsHeader = response.headers["x-mock-tls-version"] ?: runtimeJson.getString("tlsProtocol"),
                viewer = ViewerProfile(
                    handle = viewerJson.getString("handle"),
                    role = viewerJson.getString("role"),
                ),
                securityRuntime = SecurityRuntimeInfo(
                    tlsProtocol = runtimeJson.getString("tlsProtocol"),
                    cryptoProvider = runtimeJson.getString("cryptoProvider"),
                    asyncRuntime = runtimeJson.getString("asyncRuntime"),
                ),
                projects = projects,
            )
        }

    companion object {
        private const val DASHBOARD_QUERY = """
            query GetSecurityDashboard(${"$"}limit: Int!) {
              viewer {
                handle
                role
              }
              securityRuntime {
                tlsProtocol
                cryptoProvider
                asyncRuntime
              }
              projects(limit: ${"$"}limit) {
                id
                name
                stars
                secureByDefault
              }
            }
        """
    }
}
