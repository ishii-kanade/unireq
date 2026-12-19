# secure_http

Ultra-small, secure-by-default synchronous HTTPS client library written in Rust and exposed to iOS (Swift) and Android (Kotlin) via UniFFI proc-macros.

## Design Philosophy

- **No async runtime (`tokio`-free)**: Pure synchronous execution (`ureq` with connection pooling). Async scheduling is delegated to the host mobile OS (`Task` / actors on iOS, `Dispatchers.IO` on Android).
- **Minimal dependencies (`serde`-free runtime)**: Transfers raw byte payloads (`Vec<u8>`) across FFI so JSON/domain serialization stays on the Swift/Kotlin side.
- **Secure-by-Default**:
  - Plaintext `http://` and non-HTTPS schemes are rejected before any DNS/network call (`HttpError::InsecureUrl`), and HTTPS → HTTP redirect downgrades are blocked.
  - **TLS 1.3 only**: Enforced both at compile time (`rustls` with `default-features = false, features = ["ring", "std"]`, excluding `tls12`) and at runtime (`with_protocol_versions(&[&TLS13])`).
  - Uses `ring` for compact binary size and reliable mobile cross-compilation.
  - Uses `webpki-roots` isolated behind `CertVerifierSource` in `src/tls.rs` for easy future migration to `rustls-platform-verifier`.
- **No `.udl` files**: Uses UniFFI proc-macros (`#[uniffi::export]`, `uniffi::setup_scaffolding!()`).

## Exported API (UniFFI)

- `HttpMethod`: `Get`, `Post`, `Put`, `Delete`, `Patch`
- `HttpRequest`: `{ url, method, headers, body, timeout_ms }`
- `HttpResponse`: `{ status, headers, body }`
- `HttpError`: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`
- `Client`:
  - `Client::new()` (30s default timeout)
  - `Client::with_timeout(default_timeout_ms)`
  - `Client::default_timeout_ms()`
  - `Client::send(request)`

## Development

```bash
# Run offline unit tests (TLS 1.3 round-trip, pool reuse, plaintext/TLS 1.2/redirect rejection, timeout)
cargo test

# Lint
cargo clippy --all-targets -- -D warnings

# Size-optimized release build (cdylib, staticlib, rlib)
cargo build --release
```

## License

Dual-licensed under MIT OR Apache-2.0.
