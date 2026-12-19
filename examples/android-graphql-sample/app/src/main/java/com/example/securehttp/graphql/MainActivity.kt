package com.example.securehttp.graphql

import android.graphics.Typeface
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import uniffi.secure_http.Client
import java.io.FileNotFoundException

class MainActivity : AppCompatActivity() {

    private var secureClient: Client? = null
    private var repository: GraphQlRepository? = null

    private lateinit var endpointView: TextView
    private lateinit var fetchButton: Button
    private lateinit var statusView: TextView
    private lateinit var summaryView: TextView
    private lateinit var projectsView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val endpointUrl = intent.getStringExtra(EXTRA_ENDPOINT_URL) ?: DEFAULT_EMULATOR_ENDPOINT

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = (20 * resources.displayMetrics.density).toInt()
            setPadding(pad, pad, pad, pad)
        }

        val titleView = TextView(this).apply {
            text = "secure_http GraphQL Demo"
            textSize = 22f
            setTypeface(typeface, Typeface.BOLD)
        }

        endpointView = TextView(this).apply {
            tag = TAG_ENDPOINT
            text = "Endpoint: $endpointUrl"
            textSize = 13f
        }

        fetchButton = Button(this).apply {
            tag = TAG_FETCH_BUTTON
            text = "Fetch GraphQL (TLS 1.3)"
            setOnClickListener { loadDashboard() }
        }

        statusView = TextView(this).apply {
            tag = TAG_STATUS
            text = STATUS_LOADING
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
        }

        summaryView = TextView(this).apply {
            tag = TAG_SUMMARY
            text = ""
            textSize = 14f
        }

        projectsView = TextView(this).apply {
            tag = TAG_PROJECTS
            text = ""
            textSize = 14f
        }

        container.addView(titleView)
        container.addView(endpointView)
        container.addView(fetchButton)
        container.addView(statusView)
        container.addView(summaryView)
        container.addView(projectsView)

        setContentView(
            ScrollView(this).apply {
                addView(container)
            },
        )

        initClient(endpointUrl)
        loadDashboard()
    }

    private fun initClient(endpointUrl: String) {
        try {
            val caPemBytes = assets.open(MOCK_ROOT_CA_ASSET).use { it.readBytes() }
            val client = Client.withCustomRootPem(caPemBytes, 10_000UL)
            secureClient = client
            repository = GraphQlRepository(client, endpointUrl)
        } catch (_: FileNotFoundException) {
            statusView.text = "Missing assets/$MOCK_ROOT_CA_ASSET (run examples/mock-graphql-server/gen_certs.sh)"
        } catch (t: Throwable) {
            statusView.text = "Init error: ${t.message}"
        }
    }

    private fun loadDashboard() {
        val repo = repository ?: return
        statusView.text = STATUS_LOADING
        lifecycleScope.launch {
            try {
                val dashboard = repo.fetchSecurityDashboard(limit = 3)
                statusView.text = "Loaded (HTTP ${dashboard.httpStatus} · ${dashboard.serverTlsHeader})"
                summaryView.text = buildString {
                    appendLine("Viewer: ${dashboard.viewer.handle} (${dashboard.viewer.role})")
                    appendLine("TLS Protocol: ${dashboard.securityRuntime.tlsProtocol}")
                    appendLine("Crypto Provider: ${dashboard.securityRuntime.cryptoProvider}")
                    append("Async Runtime: ${dashboard.securityRuntime.asyncRuntime}")
                }
                projectsView.text = dashboard.projects.joinToString("\n") { p ->
                    val badge = if (p.secureByDefault) "Secure-by-Default" else "Standard"
                    "• ${p.name} (★${p.stars}) [$badge]"
                }
            } catch (t: Throwable) {
                statusView.text = "Error: ${t.javaClass.simpleName}: ${t.message}"
                summaryView.text = ""
                projectsView.text = ""
            }
        }
    }

    internal fun currentStatusText(): String = statusView.text.toString()

    override fun onDestroy() {
        super.onDestroy()
        secureClient?.close()
        secureClient = null
        repository = null
    }

    companion object {
        const val DEFAULT_EMULATOR_ENDPOINT = "https://10.0.2.2:8443/graphql"
        const val EXTRA_ENDPOINT_URL = "extra_endpoint_url"
        const val MOCK_ROOT_CA_ASSET = "mock_root_ca.pem"

        const val STATUS_LOADING = "Loading..."
        const val TAG_ENDPOINT = "endpoint_text"
        const val TAG_FETCH_BUTTON = "fetch_button"
        const val TAG_STATUS = "status_text"
        const val TAG_SUMMARY = "summary_text"
        const val TAG_PROJECTS = "projects_text"
    }
}
