# unireq

[![CI](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml/badge.svg)](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ishii-kanade/unireq?label=release&color=blue)](https://github.com/ishii-kanade/unireq/releases)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-iOS%2016%2B%20%7C%20macOS%2013%2B-F05138?logo=swift&logoColor=white)](https://github.com/ishii-kanade/unireq/releases)
[![KMP](https://img.shields.io/badge/KMP-commonMain%20(Android%20%2B%20iOS)-7F52FF?logo=kotlin&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![Android](https://img.shields.io/badge/Android-API%2026%2B%20%7C%2016KB%20Aligned-3DDC84?logo=android&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![HTTP/1.1 · HTTP/2 · HTTP/3](https://img.shields.io/badge/HTTP-1.1%20%7C%202%20%7C%203%20(QUIC)-0A7EA4)](src/h3_client.rs)
[![TLS 1.3 Only](https://img.shields.io/badge/TLS-1.3%20Enforced-success)](src/tls.rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**English** | [日本語](README.ja.md)

**A compact, TLS 1.3-only unified HTTP/1.1, HTTP/2, HTTP/3 (QUIC) & Server-Sent Events (SSE) client core for iOS (Swift), macOS, Android (Kotlin), and Kotlin Multiplatform (KMP) — built with Rust + UniFFI.**

> **Why `unireq`?** **Uni**fied **Req**uest — one auditable Rust networking & TLS 1.3 core across iOS, Android, and KMP.

---

## Highlights

- **HTTP/1.1, HTTP/2, HTTP/3 (QUIC) & SSE Streaming in One Unified Mobile Core (~2.36 MiB)**:
  - **HTTP/2 multiplexing (`hyper` + ALPN `"h2"`)** and **HTTP/3 over QUIC (`quinn` + `h3` + ALPN `"h3"`)** driven internally on a shared lightweight `tokio` reactor while keeping Swift `Task.detached` / Kotlin `Dispatchers.IO` / KMP `suspend` call sites **100% simple and unchanged**.
  - **Zero-Dependency WHATWG Server-Sent Events (`text/event-stream`) Parser**: Incremental byte-level Rust framing handles split multi-byte UTF-8 / CRLF / BOM boundaries, heartbeat idle-timeout resets, and clean per-stream cancellation over HTTP/1.1, HTTP/2, and HTTP/3 — exposed directly as Swift `AsyncThrowingStream<SseEvent, Error>` and KMP `Flow<SseEvent>`.
  - **RFC 7838 `Alt-Svc` Auto-Upgrade & Fast UDP → TCP Fallback**: `HttpVersionPolicy::Auto` automatically upgrades HTTP/2 origins to HTTP/3 when `Alt-Svc: h3=":port"` is advertised; `HttpVersionPolicy::Http3Preferred` probes QUIC proactively with Happy Eyeballs (IPv6/IPv4) racing and automatically falls back to TCP (HTTP/2 / HTTP/1.1) with a 60-second cooldown when UDP 443 is blocked on corporate/mobile networks.
  - **Identical Behavior Across Android & iOS**: Eliminate subtle divergences between Android `OkHttp` and iOS `NSURLSession` in TLS enforcement, pinning, mTLS, redirects, timeouts, and error types.
- **First-Party KMP `commonMain` Artifact (`unireq-kmp`)**: Add a single Gradle dependency in `commonMain` — Android uses the UniFFI AAR (`Dispatchers.IO`), while iOS embeds precompiled `libunireq.a` directly inside `.klib` via Kotlin/Native `cinterop` with **zero Swift glue code**.
- **Raw-Bytes FFI (`serde`-Free) + 64 KiB Streaming + Per-Stream Cancellation**:
  - Transfers raw bytes (`Vec<u8>` / `Data` / `ByteArray`) so JSON / Protobuf / GraphQL models stay native in Swift & Kotlin.
  - `CancellationToken` cleanly aborts only the cancelled HTTP/2 (`RST_STREAM`) or HTTP/3 (`STOP_SENDING`) stream without disrupting sibling multiplexed requests.
  - File-backed `download_to_file` & `upload_from_file` stream in fixed 64 KiB chunks across HTTP/1.1, HTTP/2, and HTTP/3.
- **Uncompromising TLS 1.3-Only Security**:
  - Plaintext `http://` and non-HTTPS schemes rejected **before any network I/O** (`HttpError::InsecureUrl`).
  - HTTPS → HTTP redirect downgrades blocked, and `Authorization` / `Cookie` / `Proxy-Authorization` stripped on cross-origin redirects.
  - TLS 1.2 **compiled out** of `rustls` (`ring` provider, zero `aws-lc-rs`) and **TLS 1.3 enforced at runtime** on both TCP and QUIC.
  - Identical security API across HTTP/1.1, HTTP/2, and HTTP/3: **`webpki-roots`** (default), **OS-native trust verification** (`rustls-platform-verifier`: Apple `SecTrust` / zero-config Android `X509TrustManager`), **Root CA PEM pinning**, **SPKI SHA-256 public key pinning with backup pins**, and **mutual TLS (mTLS)**. TLS verification failures over QUIC **never** silently fall back to TCP.
- **Production Supply-Chain & Platform Readiness**: 16 KB ELF page-aligned Android `.so` binaries (Android 15+ Play Store requirement), CI bloat/size & `tls12`-exclusion guards, SLSA build provenance attestations, and real Android Emulator + iOS Simulator E2E CI.

---

## Why `unireq`?

| Capability | Ktor (`OkHttp` + `Darwin`) | `reqwest` + UniFFI | **`unireq` (v0.4.0)** |
| --- | --- | --- | --- |
| Underlying Engine | Two separate OS engines | Single Rust core | **Single Rust core (`hyper` + `quinn` + `h3` + `rustls`)** |
| Wire Protocols | OS-dependent H1/H2/H3 | H1/H2 (H3 unstable) | **HTTP/1.1 + HTTP/2 + HTTP/3 (QUIC) + WHATWG SSE (`Alt-Svc` & TCP fallback)** |
| TLS 1.3 Enforcement | OS / engine-specific config | Opt-in (TLS 1.2 compiled in) | **TLS 1.3 only (compile-time & runtime across TCP & QUIC)** |
| Pinning & mTLS | Implemented separately per OS | Unified in Rust | **Identical API across H1/H2/H3: Root CA, SPKI SHA-256 + backup pins, mTLS, OS Verifier** |
| Serialization Bloat | Native | Often bundles `serde` | **Zero (`serde`-free raw bytes + WHATWG SSE + 64 KiB file streaming)** |
| Native Binary Footprint | — | ~5–10+ MiB per ABI | **~2.36 MiB stripped (`libunireq.dylib`), 16 KB aligned Android `.so`** |

---

## Architecture

```mermaid
flowchart TD
    KMP["KMP commonMain (unireq-kmp: suspend + Coroutine Cancellation)"]
    IOS["iOS / macOS App (SwiftPM Unireq + Codable + Task.detached)"]
    AND["Android App (UniFFI AAR + Dispatchers.IO)"]
    FFI["UniFFI / Kotlin Native cinterop (Raw bytes + CancellationToken + 64 KiB File Stream)"]
    GUARD["URL & Redirect Guard (Reject http://, block downgrades, strip cross-origin auth)"]
    ROUTER["Protocol Router (Auto / Http3Preferred / Http3Only / Http2Only / Http1Only + Alt-Svc & UDP Cooldown)"]
    H3["HTTP/3 over QUIC (quinn + h3 + Happy Eyeballs IPv6/IPv4 + Multiplexed Pool)"]
    H2["HTTP/2 & HTTP/1.1 over TCP (hyper + hyper-rustls + ALPN h2 / http/1.1)"]
    TLS["rustls (TLS 1.3 Only, TLS 1.2 compiled out) + ring + SPKI Pinning + mTLS + OS PlatformVerifier"]

    KMP --> FFI
    IOS --> FFI
    AND --> FFI
    FFI --> GUARD
    GUARD --> ROUTER
    ROUTER --> H3
    ROUTER --> H2
    H3 --> TLS
    H2 --> TLS
```

---

## Quick Start

### Kotlin Multiplatform (`commonMain` — Android + iOS in 1 Dependency)

Zero Swift glue code required — iOS targets embed `libunireq.a` directly inside `.klib` (`iosArm64`, `iosSimulatorArm64`, `iosX64`), and Android uses the 4-ABI 16 KB-aligned AAR:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://raw.githubusercontent.com/ishii-kanade/unireq/maven-repo")
    }
}

// shared/build.gradle.kts
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("io.github.ishiikanade:unireq-kmp:0.4.0")
        }
    }
}
```

```kotlin
import io.github.ishiikanade.unireq.kmp.ClientOptions
import io.github.ishiikanade.unireq.kmp.HttpMethod
import io.github.ishiikanade.unireq.kmp.HttpRequest
import io.github.ishiikanade.unireq.kmp.HttpVersionPolicy
import io.github.ishiikanade.unireq.kmp.UnireqClient

// Proactively prefers HTTP/3 (QUIC) and falls back automatically to HTTP/2 / HTTP/1.1 over TCP!
val client = UnireqClient.withOptions(
    ClientOptions(
        timeoutMs = 15_000L,
        httpVersionPolicy = HttpVersionPolicy.HTTP_3_PREFERRED, // or AUTO (default: H2 + Alt-Svc -> H3)
    )
)

val response = client.send(
    HttpRequest(
        url = "https://api.example.com/graphql",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
    )
)
println("Negotiated protocol: ${response.httpVersion}") // HTTP_3, HTTP_2, or HTTP_1_1
val cookies = response.setCookies() // lossless multi-value Set-Cookie preservation
```

### iOS / macOS (Swift Package Manager)

Add `unireq` in Xcode (**Add Package Dependencies**) or `Package.swift` (fetches the prebuilt Universal XCFramework for `ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`):

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.4.0")
]
```

```swift
import Foundation
import Unireq

let client = try Client.withPlatformVerifierAndOptions(
    options: ClientOptions(
        timeoutMs: 15_000,
        httpVersionPolicy: .http3Preferred
    )
)
let token = CancellationToken()

let response = try await withTaskCancellationHandler {
    try await Task.detached {
        try client.sendCancellable(
            request: HttpRequest(
                url: "https://api.example.com/graphql",
                method: .post,
                headers: ["Content-Type": "application/json"],
                body: Data("{\"query\":\"{ viewer { id } }\"}".utf8)
            ),
            token: token
        )
    }.value
} onCancel: {
    token.cancel()
}
print("Protocol: \(response.httpVersion)") // .http3, .http2, or .http11
```

**SPKI SHA-256 Pinning (with backup pin) & mTLS (enforced identically on HTTP/1.1, HTTP/2 & HTTP/3):**

```swift
let pinned = try Client.withSpkiPins(
    spkiSha256Pins: ["sha256/<primary-base64>", "sha256/<backup-base64>"],
    defaultTimeoutMs: 15_000
)

let mtls = try Client.withClientIdentity(
    certChainPem: clientCertPemData,
    privateKeyPem: clientKeyPemData,
    rootCaPem: nil,
    defaultTimeoutMs: 15_000
)
```

### Android (Direct AAR via Gradle)

```kotlin
// app/build.gradle.kts
dependencies {
    implementation("io.github.ishiikanade:unireq:0.4.0")
}
```

The AAR bundles all 4 Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, 16 KB page-aligned for Android 15+), UniFFI Kotlin bindings, transitive `net.java.dev.jna:jna:5.17.0@aar`, zero-config `UnireqInitProvider` for `rustls-platform-verifier`, and R8/ProGuard consumer rules.

> Prebuilt `unireqFFI.xcframework.zip` and `unireq-0.4.0.aar` are attached to [GitHub Releases](https://github.com/ishii-kanade/unireq/releases) with **SLSA build provenance attestations** (`gh attestation verify`), and Maven artifacts are mirrored to GitHub Packages (`https://maven.pkg.github.com/ishii-kanade/unireq`).

### Server-Sent Events (SSE / LLM Token Streaming)

Stream `text/event-stream` responses over HTTP/1.1, HTTP/2, or HTTP/3 (QUIC) with identical WHATWG byte-level UTF-8 / CRLF reassembly, per-chunk idle-timeout resets, and automatic per-stream cancellation on `break` / coroutine cancellation:

**Swift (`AsyncThrowingStream<SseEvent, Error>`):**

```swift
for try await event in client.streamSse(
    request: HttpRequest(
        url: "https://api.example.com/v1/chat/completions",
        method: .post,
        headers: ["Content-Type": "application/json"],
        body: payloadData
    ),
    idleTimeoutMs: 30_000
) {
    if event.data == "[DONE]" { break }
    print("[\(event.event)] \(event.data)")
}
```

**KMP `commonMain` (`Flow<SseEvent>`):**

```kotlin
client.streamSse(
    request = HttpRequest(
        url = "https://api.example.com/v1/chat/completions",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = payloadBytes,
    ),
    idleTimeoutMs = 30_000L,
).collect { event ->
    println("[${event.event}] ${event.data}")
}
```

---

## Exported API (UniFFI)

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`, `Head`, `Options`
- **`HttpProtocol`**: `Http11`, `Http2`, `Http3` (reported on `HttpResponse.http_version` & `DownloadResult.http_version`)
- **`HttpVersionPolicy`**: `Auto` (default: H2/H1 + `Alt-Svc` H3 upgrade), `Http3Preferred` (proactive QUIC + fast TCP fallback), `Http3Only`, `Http2Only`, `Http1Only`
- **`HttpHeader`**: `{ name: String, value: String }`
- **`HttpRequest`**: `{ url, method, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, header_entries: Vec<HttpHeader>, body: Vec<u8>, http_version: HttpProtocol }`
- **`ClientOptions`**: `{ timeout_ms, connect_timeout_ms, read_timeout_ms, max_redirects, max_response_body_bytes, user_agent, http_version_policy }`
- **`DownloadResult`** & **`TransferProgress`**: File streaming result (including `http_version`) & 64 KiB chunk progress callback interface
- **`SseEvent`**, **`SseStreamResult`** & **`SseListener`**: Byte-level WHATWG Server-Sent Events streaming (`stream_sse_events`, plus Swift `client.streamSse(...) -> AsyncThrowingStream<SseEvent, Error>` and KMP `client.streamSse(...) -> Flow<SseEvent>`)
- **`CancellationToken`**: Cooperative per-stream cancellation (`new()`, `cancel()`, `is_cancelled()`)
- **`HttpError`**: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`, `ResponseTooLarge { limit_bytes, reason }`, `Cancelled`
- **`Client`**:
  - `new()` / `with_timeout(ms)` / `with_options(options)`
  - `with_platform_verifier(ms)` / `with_platform_verifier_and_options(options)` — OS `SecTrust` / Android `X509TrustManager`
  - `with_custom_root_pem(pem, ms)` / `with_custom_root_pem_and_options(pem, options)` — Root CA pinning
  - `with_spki_pins(pins, ms)` / `with_custom_root_and_spki_pins(pem, pins, ms)` — SPKI SHA-256 public key pinning + backup pins
  - `with_client_identity(cert_chain_pem, private_key_pem, root_ca_pem, ms)` — Mutual TLS (mTLS)
  - `send(request)` / `send_cancellable(request, token)`
  - `stream_sse_events(request, listener, idle_timeout_ms, token)`
  - `download_to_file(request, destination_path, progress)` / `upload_from_file(request, source_path, progress)`

---

## Automated Real Emulator, Simulator & KMP E2E Tests (CI)

Every pull request and push to `main` passes a 3-job verification suite in [.github/workflows/ci.yml](.github/workflows/ci.yml):

1. **Rust Unit Tests, Clippy & Security/Size Guard (`ubuntu-latest`)**: 30 offline tests covering HTTP/1.1, 8-way multiplexed HTTP/2 over a single TLS 1.3 connection, 8-way multiplexed HTTP/3 (QUIC) + file streaming over a single QUIC connection, WHATWG SSE parsing (1-byte split UTF-8/CRLF/BOM, event size cap, live H2/H3 streaming, heartbeat idle-timeout reset, early-stop stream isolation, non-2xx error body preservation), `Alt-Svc` H2 → H3 auto-upgrade, UDP-unreachable H3 → H2 TCP fallback, Happy Eyeballs IPv6/IPv4 QUIC racing, TLS 1.3 enforcement & TLS 1.2 rejection, plaintext & redirect downgrade blocking, cross-origin `Authorization`/`Cookie` stripping, SPKI pinning & mTLS over both TCP and QUIC, `ClientOptions`, `ResponseTooLarge`, multi-value `Set-Cookie`, `HEAD`/`OPTIONS`, mid-flight `CancellationToken`, OS platform verifier, and `kmp_ffi` — plus `scripts/check-bloat-and-size.sh` verifying zero `serde`/`reqwest`/`aws-lc-rs`, no `tls12` feature, and stripped binary budget.
2. **Android Emulator TLS 1.3 GraphQL & SSE E2E & KMP Android Build (`ubuntu-latest` + KVM)**: Cross-compiles `libunireq.so` via `cargo-ndk`, verifies **16 KB ELF page alignment** (`scripts/check-elf-16kb.py`), runs 6 Espresso/UniFFI tests on [`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner) (`API 34`, including live TLS 1.3 GraphQL fetch/UI rendering, split multi-byte UTF-8 SSE streaming, `http://` rejection, `webpki-roots` & Android `X509TrustManager` verification, and `HTTP3_PREFERRED` → TCP TLS 1.3 fallback), and verifies `packages/android` AAR + `packages/kmp` `androidMain` compilation.
3. **iOS Simulator TLS 1.3 GraphQL & SSE E2E & KMP `iosSimulatorArm64Test` (`macos-15`)**: Builds `unireqFFI.xcframework` via [scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh), runs 6 XCTests (including Swift `AsyncThrowingStream` split-UTF-8 SSE, Apple `SecTrust`, and `.http3Preferred` → TCP fallback) + 1 XCUITest for [examples/ios-graphql-sample](examples/ios-graphql-sample/), and executes `unireq-kmp` `commonTest` (`UnireqKmpCommonTest`, including `Flow<SseEvent>`) live on the iOS Simulator via Kotlin/Native `cinterop` + embedded `libunireq.a`.

---

## Local Development, Branching & Releases

```bash
# Unit tests, lint & security/size guard
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release && ./scripts/check-bloat-and-size.sh
```

Automated multi-platform publishing is handled by [.github/workflows/release.yml](.github/workflows/release.yml) (`gh workflow run release.yml -f version=0.4.0`), building and publishing SwiftPM Universal XCFramework, 4-ABI 16 KB-aligned Android AAR, KMP `commonMain` (`unireq-kmp`) artifacts, SLSA build provenance attestations, and external consumer verification.

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
