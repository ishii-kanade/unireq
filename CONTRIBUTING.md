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

## Branching, Pull Request & Release Workflow

`unireq` follows **Trunk-Based GitHub Flow** with a protected `main` branch and linear history (**Squash Merge only**).

### Branch Model

| Branch | Purpose |
| --- | --- |
| `main` | Protected trunk — always releasable and green on all 3 CI jobs. Direct pushes and force-pushes are blocked by GitHub Rulesets. |
| `maven-repo` | Automated orphan artifact branch managed exclusively by `.github/workflows/release.yml` for public Android/KMP Maven hosting. Never edit manually. |
| `<type>/<topic>` | Short-lived working branch cut from `main` and deleted automatically after Squash Merge. |

### Branch Naming Convention

Use `<type>/<short-kebab-topic>`:

- `feat/<topic>` — New features or API additions (e.g. `feat/platform-cert-verifier`)
- `fix/<topic>` — Bug fixes (e.g. `fix/redirect-header-strip`)
- `security/<topic>` — TLS 1.3, certificate verification, or FFI safety hardening
- `perf/<topic>` — Binary size or connection-pool optimizations
- `refactor/<topic>` — Internal refactoring without public API changes
- `test/<topic>` — Rust unit tests or Android Emulator / iOS Simulator E2E additions
- `ci/<topic>` — GitHub Actions workflow updates
- `docs/<topic>` — Documentation updates
- `chore/release-<X.Y.Z>` — Version bumps (`Cargo.toml`) or automated post-release SwiftPM manifest sync

### Pull Requests & Conventional Commits

Because `main` uses **Squash and merge** with `PR_TITLE` as the default commit title, every PR title must follow **Conventional Commits**:

```text
<type>(<optional-scope>): <imperative summary>
```

Common scopes: `core`, `tls`, `ffi`, `ios`, `android`, `kmp`, `ci`, `release`, `docs`, `workflow`.
For breaking FFI/API changes prior to `1.0.0`, add `!` (e.g. `feat(ffi)!: ...`) and bump the minor version.

All 3 CI status checks must pass before merging into `main`:
1. `Rust Unit Tests & Clippy`
2. `Android Emulator TLS 1.3 GraphQL E2E`
3. `iOS Simulator TLS 1.3 GraphQL E2E`

### Release Flow

1. Open a `chore/release-<X.Y.Z>` PR updating `version` in `Cargo.toml`, wait for CI, and Squash Merge into `main`.
2. Trigger `.github/workflows/release.yml` via `gh workflow run release.yml -f version=<X.Y.Z>`.
3. The workflow builds and publishes the Universal Apple XCFramework, 4-ABI Android AAR (`maven-repo` + GitHub Packages + GitHub Release), pushes bare SemVer tag `<X.Y.Z>`, verifies external SwiftPM & Maven installation, and opens a `chore/release-<X.Y.Z>-manifest` PR to sync `Package.swift` and `Sources/Unireq/unireq.swift` back into `main`.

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
