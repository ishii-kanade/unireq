## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- e.g. Closes #12 -->

## Change Type

- [ ] `feat` — New feature or API addition
- [ ] `fix` — Bug fix
- [ ] `security` — TLS 1.3 / certificate verification / FFI safety hardening
- [ ] `perf` — Binary size or performance optimization
- [ ] `refactor` — Internal restructuring (no public API change)
- [ ] `test` — Unit tests or Android Emulator / iOS Simulator E2E tests
- [ ] `ci` / `docs` / `chore` — Workflow, documentation, or release maintenance

## Architectural Invariants Checklist

- [ ] PR title follows Conventional Commits (`<type>(<scope>): <summary>`)
- [ ] No async runtime (`tokio`) added to runtime dependencies
- [ ] No `serde` / `serde_json` added to runtime dependencies (`cargo tree -e no-proc-macro`)
- [ ] Plaintext `http://` rejection and TLS 1.3-only enforcement remain intact
- [ ] UniFFI remains proc-macro only (no `.udl` or `build.rs`) and `[profile.release]` size settings are untouched
- [ ] `cargo test` and `cargo clippy --all-targets -- -D warnings` pass locally
