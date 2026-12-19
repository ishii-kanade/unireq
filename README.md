# unireq

[![CI](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml/badge.svg)](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ishii-kanade/unireq?label=release&color=blue)](https://github.com/ishii-kanade/unireq/releases)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-iOS%2016%2B%20%7C%20macOS%2013%2B-F05138?logo=swift&logoColor=white)](https://github.com/ishii-kanade/unireq/releases)
[![KMP](https://img.shields.io/badge/KMP-commonMain%20(Android%20%2B%20iOS)-7F52FF?logo=kotlin&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![Android](https://img.shields.io/badge/Android-API%2026%2B%20%7C%2016KB%20Aligned-3DDC84?logo=android&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![TLS 1.3 Only](https://img.shields.io/badge/TLS-1.3%20Enforced-success)](src/tls.rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**English** | [日本語](README.ja.md)

**An ultra-small, TLS 1.3-only unified synchronous HTTPS client core for iOS (Swift), macOS, Android (Kotlin), and Kotlin Multiplatform (KMP) — built with Rust + UniFFI.**

> **Why `unireq`?** **Uni**fied **Req**uest (one mobile networking core across iOS & Android) × **Uni**FFI + **u**req.

---

## Highlights

- **One Unified Networking Core Across iOS, Android & KMP**: Stop maintaining divergent HTTP engines (`OkHttp` on Android vs. `NSURLSession` on iOS) with subtle differences in TLS enforcement, certificate pinning, mTLS, timeouts, redirects, and error classification.
- **First-Party KMP `commonMain` Artifact (`unireq-kmp`)**: Add a single Gradle dependency in `commonMain` — Android uses the UniFFI AAR (`Dispatchers.IO`), while iOS links precompiled `libunireq.a` directly inside `.klib` via Kotlin/Native `cinterop` with **zero Swift glue code**.
- **Zero `tokio`, Zero `serde` (~1.35 MiB)**: Rust stays purely synchronous (`ureq` with keep-alive connection pooling) and moves raw bytes (`Vec<u8>` / `Data` / `ByteArray`) across FFI — with cooperative `CancellationToken` socket abort for Swift `Task` and Kotlin Coroutine cancellation, plus 64 KiB file-backed streaming transfers.
- **Uncompromising TLS 1.3-Only Security**:
  - Plaintext `http://` and non-HTTPS schemes rejected **before any network I/O** (`HttpError::InsecureUrl`).
  - HTTPS → HTTP redirect downgrades blocked (`https_only(true)`), and `Authorization` / `Cookie` stripped on cross-origin redirects.
  - TLS 1.2 **compiled out** of `rustls` (`ring` provider) and **TLS 1.3 enforced at runtime**.
  - Choose between bundled **`webpki-roots`** (default), **OS-native trust verification** (`rustls-platform-verifier`: Apple `SecTrust` / zero-config Android `X509TrustManager`), **Root CA PEM pinning**, **SPKI SHA-256 public key pinning with backup pins**, and **mutual TLS (mTLS)**.
- **Production Supply-Chain & Platform Readiness**: 16 KB ELF page-aligned Android `.so` binaries (Android 15+ Play Store requirement), CI zero-bloat & binary-size guards, SLSA build provenance attestations, and real Android Emulator + iOS Simulator TLS 1.3 E2E CI.

---

## Why `unireq`?

| Capability | Ktor (`OkHttp` + `Darwin`) | `reqwest` + `tokio` + UniFFI | **`unireq`** |
| --- | --- | --- | --- |
| Underlying Engine | Two separate OS engines | Single Rust core | **Single Rust core (`ureq` + `rustls`)** |
| TLS 1.3 Enforcement | OS / engine-specific config | Opt-in (TLS 1.2 compiled in) | **TLS 1.3 only (compile-time & runtime)** |
| Pinning & mTLS | Implemented separately per OS | Unified in Rust | **Identical API: Root CA, SPKI SHA-256 + backup pins, mTLS, OS Verifier** |
| Async Runtime Overhead | OS-managed | Bundles `tokio` + FFI bridge | **Zero (`Task.detached` / `Dispatchers.IO` + `CancellationToken`)** |
| Serialization Overhead | Native | Often bundles `serde` | **Zero (raw bytes across FFI + 64 KiB file streaming)** |
| Native Binary Footprint | — | ~5–10+ MiB per ABI | **~1.35 MiB (macOS) / ~1.6 MiB (Android `arm64-v8a`, 16 KB aligned)** |

---

## Architecture

```mermaid
flowchart TD
    KMP["KMP commonMain (unireq-kmp: suspend + Coroutine Cancellation)"]
    IOS["iOS / macOS App (SwiftPM Unireq + Codable + Task.detached)"]
    AND["Android App (UniFFI AAR + Dispatchers.IO)"]
    FFI["UniFFI / Kotlin Native cinterop (Raw bytes + CancellationToken + 64 KiB File Stream)"]
    CORE["unireq Rust Core (Sync ureq Agent + Keep-Alive Pool + ClientOptions)"]
    SEC["URL & Redirect Guard (Reject http://, block downgrades, strip cross-origin auth)"]
    TLS["rustls (TLS 1.3 Only, TLS 1.2 compiled out) + ring + mTLS"]
    CA["CertVerifierSource (webpki-roots / OS PlatformVerifier / Custom Root CA / SPKI Pins)"]

    KMP --> FFI
    IOS --> FFI
    AND --> FFI
    FFI --> CORE
    CORE --> SEC
    SEC --> TLS
    TLS --> CA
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
            implementation("io.github.ishiikanade:unireq-kmp:0.2.0")
        }
    }
}
```

```kotlin
import io.github.ishiikanade.unireq.kmp.HttpMethod
import io.github.ishiikanade.unireq.kmp.HttpRequest
import io.github.ishiikanade.unireq.kmp.UnireqClient

// Runs on Dispatchers.IO and automatically aborts the Rust socket if the coroutine is cancelled!
val client = UnireqClient() // or UnireqClient.withPlatformVerifier(), withSpkiPins(...), withClientIdentity(...)

val response = client.send(
    HttpRequest(
        url = "https://api.example.com/graphql",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
    )
)
val cookies = response.setCookies() // lossless multi-value Set-Cookie preservation
```

### iOS / macOS (Swift Package Manager)

Add `unireq` in Xcode (**Add Package Dependencies**) or `Package.swift` (fetches the prebuilt Universal XCFramework for `ios-arm64`, `ios-arm64_x86_64-simulator`, `macos-arm64_x86_64`):

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.2.0")
]
```

```swift
import Foundation
import Unireq

let client = try Client.withPlatformVerifier(defaultTimeoutMs: 15_000)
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
```

**SPKI SHA-256 Pinning (with backup pin) & mTLS:**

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
    implementation("io.github.ishiikanade:unireq:0.2.0")
}
```

The AAR bundles all 4 Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`, 16 KB page-aligned for Android 15+), UniFFI Kotlin bindings, transitive `net.java.dev.jna:jna:5.17.0@aar`, zero-config `UnireqInitProvider` for `rustls-platform-verifier`, and R8/ProGuard consumer rules.

> Prebuilt `unireqFFI.xcframework.zip` and `unireq-0.2.0.aar` are also attached to [GitHub Releases](https://github.com/ishii-kanade/unireq/releases) with **SLSA build provenance attestations** (`gh attestation verify`), and Maven artifacts are mirrored to GitHub Packages (`https://maven.pkg.github.com/ishii-kanade/unireq`).

---

## Exported API (UniFFI)

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`, `Head`, `Options`
- **`HttpHeader`**: `{ name: String, value: String }`
- **`HttpRequest`**: `{ url, method, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, header_entries: Vec<HttpHeader>, body: Vec<u8> }`
- **`ClientOptions`**: `{ timeout_ms, connect_timeout_ms, read_timeout_ms, max_redirects, max_response_body_bytes, user_agent }`
- **`DownloadResult`** & **`TransferProgress`**: File streaming result & chunk progress callback interface
- **`CancellationToken`**: Cooperative in-flight socket abort (`new()`, `cancel()`, `is_cancelled()`)
- **`HttpError`**: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`, `ResponseTooLarge { limit_bytes, reason }`, `Cancelled`
- **`Client`**:
  - `new()` / `with_timeout(ms)` / `with_options(options)`
  - `with_platform_verifier(ms)` / `with_platform_verifier_and_options(options)` — OS `SecTrust` / Android `X509TrustManager`
  - `with_custom_root_pem(pem, ms)` / `with_custom_root_pem_and_options(pem, options)` — Root CA pinning
  - `with_spki_pins(pins, ms)` / `with_custom_root_and_spki_pins(pem, pins, ms)` — SPKI SHA-256 public key pinning + backup pins
  - `with_client_identity(cert_chain_pem, private_key_pem, root_ca_pem, ms)` — Mutual TLS (mTLS)
  - `send(request)` / `send_cancellable(request, token)`
  - `download_to_file(request, destination_path, progress)` / `upload_from_file(request, source_path, progress)`

---

## Automated Real Emulator, Simulator & KMP E2E Tests (CI)

Every pull request and push to `main` passes a 3-job verification suite in [.github/workflows/ci.yml](.github/workflows/ci.yml):

1. **Rust Unit Tests, Clippy & Zero-Bloat / Size Guard (`ubuntu-latest`)**: 20 offline tests covering TLS 1.3 enforcement, TLS 1.2 rejection, plaintext & redirect downgrade blocking, cross-origin `Authorization`/`Cookie` header stripping, SPKI pinning, mTLS, `ClientOptions`, `ResponseTooLarge`, multi-value `Set-Cookie`, `HEAD`/`OPTIONS`, mid-flight `CancellationToken`, 64 KiB file streaming, OS platform verifier, and `kmp_ffi` — plus `scripts/check-bloat-and-size.sh` verifying zero `tokio`/`serde`, no `tls12` feature, and strict stripped release size ceiling.
2. **Android Emulator TLS 1.3 GraphQL E2E & KMP Android Build (`ubuntu-latest` + KVM)**: Cross-compiles `libunireq.so` via `cargo-ndk`, verifies **16 KB ELF page alignment** (`scripts/check-elf-16kb.py`), runs 4 Espresso/UniFFI tests on [`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner) (`API 34`, including live TLS 1.3 GraphQL fetch/UI rendering, `http://` rejection, `webpki-roots` & Android `X509TrustManager` platform verifier verification), and verifies `packages/android` AAR + `packages/kmp` `androidMain` compilation.
3. **iOS Simulator TLS 1.3 GraphQL E2E & KMP `iosSimulatorArm64Test` (`macos-15`)**: Builds `unireqFFI.xcframework` via [scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh), runs 4 XCTests + 1 XCUITest for [examples/ios-graphql-sample](examples/ios-graphql-sample/) (including Apple `SecTrust` platform verifier), and executes `unireq-kmp` `commonTest` (`UnireqKmpCommonTest`) live on the iOS Simulator via Kotlin/Native `cinterop` + embedded `libunireq.a`.

---

## Local Development, Branching & Releases

```bash
# Unit tests, lint & zero-bloat/size guard
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release && ./scripts/check-bloat-and-size.sh
```

Automated multi-platform publishing is handled by [.github/workflows/release.yml](.github/workflows/release.yml) (`gh workflow run release.yml -f version=0.2.0`), building and publishing SwiftPM Universal XCFramework, 4-ABI 16 KB-aligned Android AAR, KMP `commonMain` (`unireq-kmp`) artifacts, SLSA build provenance attestations, and external consumer verification.

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

Dual-licensed under either of [MIT License](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
