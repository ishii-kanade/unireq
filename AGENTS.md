# Repository Guidelines for Coding Agents (`unireq`)

## Mandatory Branch & Pull Request Workflow

1. **NEVER commit or push directly to `main`** (blocked by the `main-branch-protection` GitHub Ruleset).
2. **NEVER edit or push manually to `maven-repo`** (managed exclusively by `.github/workflows/release.yml`).
3. **Always work on a dedicated branch cut from up-to-date `origin/main`**:
   - Naming format: `<type>/<short-kebab-topic>`
   - Allowed prefixes:
     - `feat/<topic>` — New features / API additions
     - `fix/<topic>` — Bug fixes
     - `security/<topic>` — TLS 1.3, certificate verification, or FFI safety hardening
     - `perf/<topic>` — Binary size or connection-pool optimizations
     - `refactor/<topic>` — Internal refactoring without public API changes
     - `test/<topic>` — Rust unit tests or Android Emulator / iOS Simulator E2E tests
     - `ci/<topic>` — GitHub Actions workflow changes
     - `docs/<topic>` — Documentation updates
     - `chore/release-<X.Y.Z>` — Version bumps (`Cargo.toml`) or automated post-release manifest sync
4. **Pull Request & Merge Convention**:
   - Use Conventional Commits for PR titles (`<type>(<optional-scope>): <summary>`), because Squash Merge uses the PR title as the commit title on `main`.
   - Common scopes: `core`, `tls`, `ffi`, `ios`, `android`, `kmp`, `ci`, `release`, `docs`, `workflow`.
   - Before opening a PR, run local verification:
     ```bash
     cargo test
     cargo clippy --all-targets -- -D warnings
     cargo tree -e no-proc-macro
     ```
   - Open a PR targeting `main` and wait for all 3 required CI checks to pass (`Rust Unit Tests & Clippy`, `Android Emulator TLS 1.3 GraphQL E2E`, `iOS Simulator TLS 1.3 GraphQL E2E`), then merge via **Squash and merge** (remote head branches are deleted automatically).

## Strict Architectural & Security Invariants

Never weaken or violate any of the following constraints:

- **Internal Tokio multiplexing behind synchronous FFI**: Rust uses a shared internal `tokio` runtime to drive multiplexed HTTP/1.1, HTTP/2 (`hyper`), and HTTP/3 (`quinn` + `h3`) connections while exposing a backward-compatible blocking FFI facade for Swift (`Task.detached`) and Kotlin (`Dispatchers.IO` / `unireq-kmp`).
- **Raw-bytes FFI (`serde`-free & `ring`-only)**: Never add `serde`, `serde_json`, `reqwest`, or `aws-lc-rs` to target runtime dependencies (`cargo tree -e no-proc-macro`). Transfer raw bytes (`Vec<u8>`) across UniFFI.
- **Secure-by-Default & TLS 1.3 Only**:
  - Plaintext `http://` and non-HTTPS schemes must be rejected before network I/O (`HttpError::InsecureUrl`).
  - HTTPS → HTTP redirect downgrades must remain blocked (`HttpError::InsecureUrl`), and cross-origin redirects must strip `Authorization`, `Cookie`, and `Proxy-Authorization`.
  - TLS 1.2 must remain excluded at compile time and TLS 1.3 enforced at runtime in `src/tls.rs` across both TCP and QUIC.
  - Never expose flags that disable certificate chain or hostname/SAN verification.
- **Proc-macro UniFFI only**: Use `#[uniffi::export]` and `uniffi::setup_scaffolding!()` without `.udl` files or `build.rs`. When running `uniffi-bindgen`, always pass an unstripped debug host library (`cargo build --lib`).
- **Release size profile**: Preserve `[profile.release]` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`).
