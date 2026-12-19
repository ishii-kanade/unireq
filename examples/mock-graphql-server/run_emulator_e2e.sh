#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CERT_DIR="${1:-$SCRIPT_DIR/.certs}"
LOG_FILE="/tmp/mock-graphql.log"
SERVER_PID=""

cleanup() {
  local exit_code=$?
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  echo "=== Mock GraphQL Server Logs ==="
  cat "$LOG_FILE" || true
  if [ "$exit_code" -ne 0 ]; then
    echo "=== Android Emulator Logcat (last 200 lines) ==="
    adb logcat -d -t 200 || true
  fi
  exit "$exit_code"
}
trap cleanup EXIT

python3 "$SCRIPT_DIR/server.py" \
  --host 0.0.0.0 \
  --port 8443 \
  --cert "$CERT_DIR/server.crt" \
  --key "$CERT_DIR/server.key" \
  >"$LOG_FILE" 2>&1 &
SERVER_PID=$!

python3 - "$CERT_DIR/ca.crt" <<'PY'
import json
import ssl
import sys
import time
import urllib.request

ca_path = sys.argv[1]
ctx = ssl.create_default_context(cafile=ca_path)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3

for _ in range(50):
    try:
        with urllib.request.urlopen("https://127.0.0.1:8443/health", context=ctx, timeout=2) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            print(f"Mock GraphQL server ready: {body}", flush=True)
            assert body["status"] == "ok" and body["tls"] == "TLSv1.3"
            break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("Mock GraphQL server did not become ready in time")
PY

gradle -p "$REPO_ROOT/examples/android-graphql-sample" connectedDebugAndroidTest --no-daemon --stacktrace
