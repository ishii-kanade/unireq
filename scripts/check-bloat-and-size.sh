#!/usr/bin/env bash
set -euo pipefail

# 1. Verify zero async runtimes / serialization bloat in target runtime dependencies
TREE="$(cargo tree -e no-proc-macro)"
for forbidden in "tokio " "serde " "serde_json " "async-std " "reqwest "; do
  if echo "$TREE" | grep -q "$forbidden"; then
    echo "ERROR: Forbidden runtime dependency detected in cargo tree: $forbidden" >&2
    echo "$TREE" | grep "$forbidden" >&2
    exit 1
  fi
done
echo "OK: Zero tokio / serde / reqwest runtime dependencies."

# 2. Verify rustls tls12 feature is excluded at compile time
RUSTLS_LINE="$(cargo tree -e no-proc-macro -f '{p} {f}' | grep 'rustls v' | head -n 1)"
echo "rustls features: $RUSTLS_LINE"
if echo "$RUSTLS_LINE" | grep -q "tls12"; then
  echo "ERROR: rustls 'tls12' feature must remain compiled out!" >&2
  exit 1
fi
echo "OK: rustls TLS 1.2 feature is compiled out."

# 3. Verify stripped release shared library size stays within budget (<= 2.5 MiB)
MAX_BYTES="${UNIREQ_MAX_CDYLIB_BYTES:-2621440}"
LIB_PATH=""
for candidate in target/release/libunireq.so target/release/libunireq.dylib; do
  if [ -f "$candidate" ]; then
    LIB_PATH="$candidate"
    break
  fi
done

if [ -z "$LIB_PATH" ]; then
  echo "ERROR: release cdylib not found; run 'cargo build --release' first" >&2
  exit 1
fi

SIZE_BYTES="$(wc -c < "$LIB_PATH" | tr -d '[:space:]')"
echo "Release binary size: ${LIB_PATH} = ${SIZE_BYTES} bytes (limit: ${MAX_BYTES} bytes)"
if [ "$SIZE_BYTES" -gt "$MAX_BYTES" ]; then
  echo "ERROR: release binary size (${SIZE_BYTES} B) exceeded budget (${MAX_BYTES} B)" >&2
  exit 1
fi
echo "OK: Binary size within budget."
