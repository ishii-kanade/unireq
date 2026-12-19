# secure_http

Ultra-small, secure-by-default synchronous HTTPS client library written in Rust and exposed to iOS (Swift) and Android (Kotlin) via UniFFI proc-macros.

## Design Philosophy

- **No async runtime (`tokio`-free)**: Pure synchronous execution (`ureq` with connection pooling). Async scheduling is delegated to the host mobile OS (`Task` / actors on iOS, `Dispatchers.IO` on Android).
- **Minimal dependencies (`serde`-free runtime)**: Transfers raw byte payloads (`Vec<u8>`) across FFI so JSON/domain serialization stays on the Swift/Kotlin side.
- **Secure-by-Default**:
  - Plaintext `http://` and non-HTTPS schemes are rejected before any DNS/network call (`HttpError::InsecureUrl`), and HTTPS → HTTP redirect downgrades are blocked.
  - **TLS 1.3 only**: Enforced both at compile time (`rustls` with `default-features = false, features = ["ring", "std"]`, excluding `tls12`) and at runtime (`with_protocol_versions(&[&TLS13])`).
  - Uses `ring` for compact binary size and reliable mobile cross-compilation.
  - Uses `webpki-roots` isolated behind `CertVerifierSource` in `src/tls.rs` for easy future migration to `rustls-platform-verifier`, plus `Client::with_custom_root_pem` for Root CA pinning / private PKI.
- **No `.udl` files**: Uses UniFFI proc-macros (`#[uniffi::export]`, `uniffi::setup_scaffolding!()`).

## Exported API (UniFFI)

- `HttpMethod`: `Get`, `Post`, `Put`, `Delete`, `Patch`
- `HttpRequest`: `{ url, method, headers, body, timeout_ms }`
- `HttpResponse`: `{ status, headers, body }`
- `HttpError`: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError` (each carries `reason: String`)
- `Client`:
  - `Client::new()` (30s default timeout, `webpki-roots`)
  - `Client::with_timeout(default_timeout_ms)`
  - `Client::with_custom_root_pem(root_ca_pem, default_timeout_ms)` (Root CA pinning with full TLS 1.3 + X.509/SAN verification)
  - `Client::default_timeout_ms()`
  - `Client::send(request)`

## Android GraphQL Sample & CI Emulator E2E

This repository includes an end-to-end Android sample and GitHub Actions workflow (`.github/workflows/ci.yml`) that runs on a real `x86_64` Android Emulator (`API 34`, `aosp_atd`):

- `examples/mock-graphql-server/`: Zero-dependency Python TLS 1.3-only mock GraphQL server (`server.py`) and ephemeral certificate generator (`gen_certs.sh`, SAN: `DNS:localhost, IP:127.0.0.1, IP:10.0.2.2`).
- `examples/android-graphql-sample/`: Kotlin Android app that sends a GraphQL `POST /graphql` query over TLS 1.3 via `secure_http` on `Dispatchers.IO`, parses the JSON response (`viewer`, `securityRuntime`, `projects`) in Kotlin, and displays it in `MainActivity`.
- `MainActivityGraphQlEmulatorTest.kt`: Espresso instrumented tests verifying:
  1. Live TLS 1.3 GraphQL fetch, Kotlin JSON parsing, and UI rendering on the Android Emulator (`https://10.0.2.2:8443/graphql`).
  2. Immediate rejection of `http://` plaintext requests across UniFFI (`HttpException.InsecureUrl`).
  3. Rejection of untrusted certificates by the default `webpki-roots` `Client` (`HttpException.TlsException`).

## Development

```bash
# Run offline Rust unit tests (TLS 1.3 round-trip, pool reuse, plaintext/TLS 1.2/redirect rejection, timeout)
cargo test

# Lint
cargo clippy --all-targets -- -D warnings

# Size-optimized release build (cdylib, staticlib, rlib)
cargo build --release

# Generate Kotlin bindings locally via standalone tool crate
# (use an unstripped debug cdylib since [profile.release] enables strip = true)
cargo build --lib
cargo run --manifest-path tools/uniffi-bindgen/Cargo.toml -- generate \
  --library target/debug/libsecure_http.dylib \
  --language kotlin \
  --out-dir examples/android-graphql-sample/app/src/main/java \
  --no-format
```

## License

Dual-licensed under MIT OR Apache-2.0.
