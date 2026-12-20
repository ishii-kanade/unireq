#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IOS_SAMPLE_DIR="$REPO_ROOT/examples/ios-graphql-sample"
OUT_SWIFT_DIR="${1:-$IOS_SAMPLE_DIR/Generated}"
OUT_XCFRAMEWORK="${2:-$IOS_SAMPLE_DIR/Frameworks/unireqFFI.xcframework}"

cd "$REPO_ROOT"

# 1. Build unstripped host library so `uniffi-bindgen` can read `.symtab` metadata
cargo build --lib

# 2. Cross-compile release static libraries for iOS device (arm64) and Apple Silicon Simulator (arm64)
cargo build --release --target aarch64-apple-ios
cargo build --release --target aarch64-apple-ios-sim

ls -lh target/aarch64-apple-ios/release/libunireq.a target/aarch64-apple-ios-sim/release/libunireq.a

# 3. Generate Swift bindings, C header, and Clang modulemap
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cargo run --manifest-path tools/uniffi-bindgen/Cargo.toml -- generate \
  --library target/debug/libunireq.dylib \
  --language swift \
  --out-dir "$STAGE_DIR/swift" \
  --no-format

mkdir -p "$OUT_SWIFT_DIR" "$(dirname "$OUT_XCFRAMEWORK")" "$STAGE_DIR/headers"
cp "$STAGE_DIR/swift/unireq.swift" "$OUT_SWIFT_DIR/unireq.swift"
if [ -f "$REPO_ROOT/Sources/Unireq/UnireqSseExtensions.swift" ]; then
  cp "$REPO_ROOT/Sources/Unireq/UnireqSseExtensions.swift" "$OUT_SWIFT_DIR/UnireqSseExtensions.swift"
fi
cp "$STAGE_DIR/swift/unireqFFI.h" "$STAGE_DIR/headers/unireqFFI.h"
cp "$STAGE_DIR/swift/unireqFFI.modulemap" "$STAGE_DIR/headers/module.modulemap"

# 4. Package static libraries + headers into an XCFramework
rm -rf "$OUT_XCFRAMEWORK"
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libunireq.a \
  -headers "$STAGE_DIR/headers" \
  -library target/aarch64-apple-ios-sim/release/libunireq.a \
  -headers "$STAGE_DIR/headers" \
  -output "$OUT_XCFRAMEWORK"

echo "Built Swift bindings at: $OUT_SWIFT_DIR/unireq.swift"
echo "Built XCFramework at:    $OUT_XCFRAMEWORK"
