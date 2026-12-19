# Contributing to `unireq`

Thank you for considering contributing to **`unireq`**!

## Core Architectural Invariants

To keep `unireq` ultra-small, auditable, and predictable across iOS, macOS, Android, and Kotlin Multiplatform (KMP), all pull requests must preserve these core design constraints:

1. **Zero async runtime (`tokio`-free)**: Rust code stays strictly synchronous (`ureq`). Concurrency is delegated to the host OS (`Task.detached` on Apple platforms, `Dispatchers.IO` on Android/KMP).
2. **Minimal runtime dependencies (`serde`-free)**: Keep raw bytes (`Vec<u8>`) across the FFI boundary. Never add `serde` or `serde_json` to the runtime dependency graph (`cargo tree -e no-proc-macro`).
3. **Secure-by-Default & TLS 1.3 Only**:
   - Plaintext `http://` and non-HTTPS schemes must be rejected before any network I/O (`HttpError::InsecureUrl`).
   - HTTPS → HTTP redirect downgrades must remain blocked (`https_only(true)`).
   - TLS 1.2 must remain excluded at compile time and TLS 1.3 enforced at runtime in `src/tls.rs`.
   - Never add options that disable certificate verification or hostname/SAN checking.
4. **Proc-macro UniFFI only**: Export types using `#[uniffi::export]` and `uniffi::setup_scaffolding!()` without `.udl` files or `build.rs`.
5. **Release size profile**: Keep `[profile.release]` optimization settings (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`) intact.

## Local Verification

You do **not** need local Android emulators or iOS simulators to contribute — GitHub Actions CI automatically runs both Android Emulator (API 34) and iOS Simulator (`macos-15`) TLS 1.3 E2E suites on every pull request.

Before opening a PR, please run:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo tree -e no-proc-macro
```

If you change exported UniFFI signatures in `src/`, note that `uniffi-bindgen` requires an unstripped debug host library (`cargo build --lib`) because `[profile.release]` enables `strip = true`.

## Reporting Bugs & Suggesting Features

Please use the GitHub Issue Forms for [bug reports](.github/ISSUE_TEMPLATE/bug_report.yml) and [feature requests](.github/ISSUE_TEMPLATE/feature_request.yml), including the target platform (`iOS`, `macOS`, `Android`, `KMP`, or `Rust Core`) and version.

## License

By contributing, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**, matching the project's license.
