#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CERT_DIR="${1:-$REPO_ROOT/examples/mock-graphql-server/.certs}"
LOG_FILE="/tmp/mock-graphql-ios.log"
SERVER_PID=""

cleanup() {
  local exit_code=$?
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  echo "=== Mock GraphQL Server Logs (iOS E2E) ==="
  cat "$LOG_FILE" || true
  exit "$exit_code"
}
trap cleanup EXIT

PORT="$(python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
)"
ENDPOINT="https://127.0.0.1:${PORT}/graphql"
echo "Starting mock TLS 1.3 GraphQL server on ephemeral port $PORT ($ENDPOINT)"

python3 "$REPO_ROOT/examples/mock-graphql-server/server.py" \
  --host 127.0.0.1 \
  --port "$PORT" \
  --cert "$CERT_DIR/server.crt" \
  --key "$CERT_DIR/server.key" \
  >"$LOG_FILE" 2>&1 &
SERVER_PID=$!

python3 - "$CERT_DIR/ca.crt" "$PORT" <<'PY'
import json
import ssl
import sys
import time
import urllib.request

ca_path = sys.argv[1]
port = sys.argv[2]
ctx = ssl.create_default_context(cafile=ca_path)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.maximum_version = ssl.TLSVersion.TLSv1_3

last_err = None
for _ in range(50):
    try:
        with urllib.request.urlopen(f"https://127.0.0.1:{port}/health", context=ctx, timeout=2) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            print(f"Mock GraphQL server ready: {body}", flush=True)
            assert body["status"] == "ok" and body["tls"] == "TLSv1.3"
            break
    except Exception as exc:
        last_err = exc
        time.sleep(0.1)
else:
    raise SystemExit(f"Mock GraphQL server did not become ready in time: {last_err!r}")
PY

SIMULATOR_UDID="$(python3 - <<'PY'
import json, subprocess, sys
data = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "--json"]))
candidates = []
for runtime, devices in sorted(data.get("devices", {}).items(), reverse=True):
    if "iOS-" in runtime:
        for d in devices:
            if d.get("isAvailable") and d.get("name", "").startswith("iPhone"):
                candidates.append((runtime, d["name"], d["udid"]))
assert candidates, "No available iPhone iOS Simulator found"
runtime, name, udid = candidates[0]
print(f"Selected simulator: {name} ({runtime}) [{udid}]", file=sys.stderr)
print(udid)
PY
)"

export SIMCTL_CHILD_UNIREQ_GRAPHQL_ENDPOINT="$ENDPOINT"
export TEST_RUNNER_UNIREQ_GRAPHQL_ENDPOINT="$ENDPOINT"

xcodebuild test \
  -project "$SCRIPT_DIR/UnireqGraphQlSample.xcodeproj" \
  -scheme UnireqGraphQlSample \
  -destination "platform=iOS Simulator,id=$SIMULATOR_UDID" \
  -parallel-testing-enabled NO \
  CODE_SIGNING_ALLOWED=NO
