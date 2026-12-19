# unireq

[![CI](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml/badge.svg)](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ishii-kanade/unireq?label=release&color=blue)](https://github.com/ishii-kanade/unireq/releases)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-iOS%2016%2B%20%7C%20macOS%2013%2B-F05138?logo=swift&logoColor=white)](https://github.com/ishii-kanade/unireq/releases)
[![Android](https://img.shields.io/badge/Android%20%2F%20KMP-API%2026%2B-3DDC84?logo=android&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![TLS 1.3 Only](https://img.shields.io/badge/TLS-1.3%20Enforced-success)](src/tls.rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**English** | [日本語](README.ja.md)

**An ultra-small, TLS 1.3-only unified synchronous HTTPS client core for iOS (Swift), macOS, Android (Kotlin), and Kotlin Multiplatform (KMP) — built with Rust + UniFFI.**

> **Why `unireq`?** **Uni**fied **Req**uest (one mobile networking core across iOS & Android) × **Uni**FFI + **u**req.

---

## Highlights

- **One Unified Networking Core Across iOS, Android & KMP**: Stop maintaining divergent HTTP engines (`OkHttp` on Android vs. `NSURLSession` on iOS) with subtle differences in TLS enforcement, certificate pinning, timeouts, redirects, and error classification.
- **Zero `tokio`, Zero `serde` (~1.2–1.6 MiB)**: Rust stays purely synchronous (`ureq` with keep-alive connection pooling) and moves raw bytes (`Vec<u8>` / `Data` / `ByteArray`) across FFI. Concurrency (`Task.detached` / `Dispatchers.IO`) and serialization (`Codable` / `kotlinx.serialization` / GraphQL / Protobuf) stay native on the mobile OS.
- **Strict TLS 1.3-Only & Secure-by-Default**:
  - Plaintext `http://` and non-HTTPS schemes are rejected **before any network I/O** (`HttpError::InsecureUrl`).
  - HTTPS → HTTP redirect downgrades are blocked (`https_only(true)`).
  - TLS 1.2 is **compiled out** of `rustls` (`ring` provider) and **TLS 1.3 is enforced at runtime**.
  - Ships with `webpki-roots` by default (abstracted via `CertVerifierSource` for easy drop-in of `rustls-platform-verifier`), plus built-in Root CA pinning (`Client::with_custom_root_pem`).
- **Prebuilt Artifacts & Real Emulator/Simulator CI**: Drop-in SwiftPM Universal XCFramework + 4-ABI Android AAR, continuously E2E-tested on real Android Emulators and iOS Simulators in GitHub Actions.

---

## Why `unireq`?

In Kotlin Multiplatform (KMP) and dual-native mobile projects, teams typically face a trade-off between split platform engines and heavy async Rust wrappers:

| Capability | Ktor (`OkHttp` + `Darwin`) | `reqwest` + `tokio` + UniFFI | **`unireq`** |
| --- | --- | --- | --- |
| Underlying Engine | Two separate OS engines | Single Rust core | **Single Rust core (`ureq` + `rustls`)** |
| TLS 1.3 Enforcement | OS / engine-specific config | Opt-in (TLS 1.2 compiled in) | **TLS 1.3 only (compile-time & runtime)** |
| Root CA Pinning | Implemented separately per OS | Unified in Rust | **Identical API on iOS & Android** |
| Async Runtime Overhead | OS-managed | Bundles `tokio` + FFI bridge | **Zero (`Task.detached` / `Dispatchers.IO`)** |
| Serialization Overhead | Native | Often bundles `serde` | **Zero (raw bytes across FFI)** |
| Native Binary Footprint | — | ~5–10+ MiB per ABI | **~1.23 MiB (macOS) / ~1.6 MiB (Android `arm64-v8a`)** |

---

## Architecture

```mermaid
flowchart TD
    IOS["iOS / macOS App (Swift Codable + Task.detached)"]
    AND["Android / KMP App (Kotlin Serialization / org.json + Dispatchers.IO)"]
    FFI["UniFFI Boundary (Raw bytes: Data / ByteArray)"]
    CORE["unireq Rust Core (Sync ureq Agent + Keep-Alive Pool)"]
    SEC["URL Guard (Reject http:// & HTTPS->HTTP downgrade)"]
    TLS["rustls (TLS 1.3 Only, TLS 1.2 compiled out) + ring"]
    CA["CertVerifierSource (webpki-roots default / Custom Root CA PEM)"]

    IOS --> FFI
    AND --> FFI
    FFI --> CORE
    CORE --> SEC
    SEC --> TLS
    TLS --> CA
```

---

## Quick Start

### iOS / macOS (Swift Package Manager)

Add `unireq` in Xcode (**Add Package Dependencies**) or `Package.swift`. SwiftPM automatically fetches the prebuilt Universal XCFramework (`ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`):

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.1.0")
]
```

```swift
import Foundation
import Unireq

let client = Client()

let response = try await Task.detached {
    try client.send(
        request: HttpRequest(
            url: "https://api.example.com/graphql",
            method: .post,
            headers: ["Content-Type": "application/json"],
            body: Data("{\"query\":\"{ viewer { id } }\"}".utf8)
        )
    )
}.value

print("HTTP \(response.status), \(response.body.count) bytes")
```

**Root CA Pinning (PEM):**

```swift
let pinnedClient = try Client.withCustomRootPem(
    rootCaPem: caCertPemData,
    defaultTimeoutMs: 15_000
)
```

### Android / KMP (Gradle Kotlin DSL)

Install directly from the zero-auth public Maven repository. The AAR bundles `libunireq.so` for all 4 Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`), generated UniFFI Kotlin bindings, transitive `net.java.dev.jna:jna:5.17.0@aar`, and consumer R8/ProGuard rules:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://raw.githubusercontent.com/ishii-kanade/unireq/maven-repo")
    }
}

// app/build.gradle.kts (or KMP androidMain)
dependencies {
    implementation("io.github.ishiikanade:unireq:0.1.0")
}
```

```kotlin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.unireq.Client
import uniffi.unireq.HttpMethod
import uniffi.unireq.HttpRequest

val client = Client()

val response = withContext(Dispatchers.IO) {
    client.send(
        HttpRequest(
            url = "https://api.example.com/graphql",
            method = HttpMethod.POST,
            headers = mapOf("Content-Type" to "application/json"),
            body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
        )
    )
}
```

### Kotlin Multiplatform (`commonMain`) Pattern

Wrap `unireq` behind a thin `expect`/`actual` or DI interface so both Android and iOS execute identical Rust TLS 1.3 transport logic while keeping serialization in `commonMain`:

```kotlin
// commonMain
interface SecureTransport {
    suspend fun postJson(url: String, payload: ByteArray): Pair<Int, ByteArray>
}

// androidMain
class AndroidUnireqTransport(
    private val client: uniffi.unireq.Client = uniffi.unireq.Client(),
) : SecureTransport {
    override suspend fun postJson(url: String, payload: ByteArray) = withContext(Dispatchers.IO) {
        val res = client.send(
            HttpRequest(
                url = url,
                method = HttpMethod.POST,
                headers = mapOf("Content-Type" to "application/json"),
                body = payload,
            )
        )
        res.status.toInt() to res.body
    }
}
// On iOS, inject an implementation backed by SwiftPM's `Unireq.Client` (`Task.detached`).
```

> Prebuilt `unireqFFI.xcframework.zip` and `unireq-0.1.0.aar` are also attached to [GitHub Releases](https://github.com/ishii-kanade/unireq/releases), and the Maven artifact is mirrored to GitHub Packages (`https://maven.pkg.github.com/ishii-kanade/unireq`).

---

## Exported API (UniFFI)

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`
- **`HttpRequest`**: `{ url: String, method: HttpMethod, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, body: Vec<u8> }`
- **`HttpError`**: Typed enum carrying `reason: String`:
  - `InsecureUrl` — plaintext `http://`, non-HTTPS scheme, or HTTPS → HTTP redirect downgrade
  - `InvalidUrl` — malformed URL or missing host
  - `InvalidHeader` — invalid header name or CRLF injection attempt
  - `Timeout` — connect or read/write timeout exceeded
  - `TlsError` — TLS 1.3 handshake, protocol downgrade, or certificate/SAN verification failure
  - `NetworkError` — DNS, socket, or HTTP protocol error
- **`Client`**:
  - `Client::new()` — 30 s default timeout with `webpki-roots`
  - `Client::with_timeout(default_timeout_ms)` — custom default timeout with `webpki-roots`
  - `Client::with_custom_root_pem(root_ca_pem, default_timeout_ms)` — PEM Root CA pinning with full TLS 1.3 + X.509/SAN verification intact
  - `Client::default_timeout_ms() -> u64`
  - `Client::send(request: HttpRequest) -> Result<HttpResponse, HttpError>`

---

## Security & Footprint Specifications

| Dimension | Implementation |
| --- | --- |
| HTTP Client | `ureq` (`default-features = false`, reusable Keep-Alive `Agent` pool) |
| TLS Backend | `rustls` (`default-features = false, features = ["ring", "std"]`) — **TLS 1.2 excluded at compile time** and `&[&rustls::version::TLS13]` enforced at runtime |
| Cryptography | `ring` (compact size and reliable Android/iOS cross-compilation) |
| Certificate Trust | `webpki-roots` behind `src/tls.rs::CertVerifierSource` (ready for future `rustls-platform-verifier`) + `Client::with_custom_root_pem` |
| FFI Layer | `uniffi` proc-macro mode (`#[uniffi::export]`, `uniffi::setup_scaffolding!()`, no `.udl`, no `build.rs`) |
| Release Profile | `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true` |
| Measured Binary Size | **~1.23 MiB** (`libunireq.dylib` macOS arm64) / **~1.6 MiB** (`libunireq.so` Android `arm64-v8a` stripped) |

---

## Automated Real Emulator & Simulator E2E Tests (CI)

Every push and pull request runs a 3-job verification suite in [.github/workflows/ci.yml](.github/workflows/ci.yml) against an ephemeral TLS 1.3-only mock GraphQL server (`examples/mock-graphql-server/`, generating fresh ECDSA P-256 Root CA & SAN server certificates per run):

1. **Rust Unit Tests & Clippy (`ubuntu-latest`)**: 11 offline tests + `cargo clippy --all-targets -- -D warnings` verifying plaintext/scheme rejection (`http://`, `HTTP://`, `ftp://`, `ws://`), CRLF header injection rejection, binary payload round-trips, Keep-Alive connection reuse, TLS 1.3-only ClientHello `supported_versions`, TLS 1.2 ServerHello rejection, HTTPS → HTTP redirect downgrade blocking, untrusted certificate rejection, custom Root CA PEM validation, and timeouts.
2. **Android Emulator TLS 1.3 GraphQL E2E (`ubuntu-latest` + KVM)**: Cross-compiles `libunireq.so` via `cargo-ndk` and runs Espresso instrumented tests for [examples/android-graphql-sample](examples/android-graphql-sample/) on [`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner) (`API 34`, `aosp_atd`, `x86_64`), validating live TLS 1.3 GraphQL fetch + JSON parsing + UI rendering, plaintext `http://` rejection across UniFFI, and untrusted CA rejection with the default `webpki-roots` client.
3. **iOS Simulator TLS 1.3 GraphQL E2E (`macos-15`)**: Builds `unireqFFI.xcframework` via [scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh) and runs XCTest + XCUITest for [examples/ios-graphql-sample](examples/ios-graphql-sample/) on a real iOS Simulator (`xcodebuild test`), validating live TLS 1.3 GraphQL fetch + `JSONDecoder` decoding, SwiftUI dashboard rendering, plaintext `http://` rejection, and untrusted CA rejection.

---

## Local Development & Releases

```bash
# Unit tests & lint
cargo test
cargo clippy --all-targets -- -D warnings

# Inspect runtime dependency tree (zero tokio, zero serde)
cargo tree -e no-proc-macro

# Size-optimized release build
cargo build --release

# Build iOS XCFramework + Swift bindings (macOS with Xcode)
./scripts/build-ios-xcframework.sh
```

Automated multi-platform publishing is handled by [.github/workflows/release.yml](.github/workflows/release.yml) (`gh workflow run release.yml -f version=0.1.0`), which builds and publishes the Universal Apple XCFramework (SwiftPM + GitHub Release), the 4-ABI Android AAR (`maven-repo` branch + GitHub Packages + GitHub Release), runs `cargo publish` (or `--dry-run`), and executes an external consumer installation & runtime verification job.

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

Dual-licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
