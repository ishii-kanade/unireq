#!/usr/bin/env python3
"""Minimal TLS 1.3-only mock GraphQL HTTPS server (Python stdlib only)."""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MOCK_PROJECTS = [
    {
        "id": "proj-1",
        "name": "unireq",
        "stars": 128,
        "secureByDefault": True,
    },
    {
        "id": "proj-2",
        "name": "graphql-mobile-gateway",
        "stars": 64,
        "secureByDefault": True,
    },
    {
        "id": "proj-3",
        "name": "zero-serde-bridge",
        "stars": 42,
        "secureByDefault": True,
    },
]


class GraphQlHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Mock-Tls-Version", self.connection.version() or "unknown")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)

    def _write_chunk(self, data: bytes) -> None:
        if not data:
            return
        self.wfile.write(f"{len(data):x}\r\n".encode("ascii"))
        self.wfile.write(data)
        self.wfile.write(b"\r\n")
        self.wfile.flush()

    def _send_sse_stream(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("X-Mock-Tls-Version", self.connection.version() or "unknown")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        # 1. Keep-alive comment (ignored by WHATWG parser, resets client idle timeout)
        self._write_chunk(b": keep-alive\r\n\r\n")

        # 2. Split multi-byte Japanese & 4-byte emoji UTF-8 across two separate chunked TLS records
        full_evt = "event: delta\r\nid: sse-1\r\nretry: 1500\r\ndata: こんにちは🚀unireq\r\n\r\n".encode("utf-8")
        split_idx = len(b"event: delta\r\nid: sse-1\r\nretry: 1500\r\ndata: ") + 2
        self._write_chunk(full_evt[:split_idx])
        time.sleep(0.02)
        self._write_chunk(full_evt[split_idx:])

        # 3. Multi-line data event + terminal done event
        self._write_chunk(b"data: line-1\ndata: line-2\n\n")
        self._write_chunk(b"event: done\ndata: [DONE]\n\n")

        # 4. Standard RFC 9112 terminal zero-length chunk so HTTP/1.1 ends cleanly without EOF
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "tls": self.connection.version() or "unknown",
                },
            )
            return
        if self.path == "/sse":
            self._send_sse_stream()
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/sse":
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length > 0:
                _ = self.rfile.read(content_length)
            self._send_sse_stream()
            return
        if self.path != "/graphql":
            self._send_json(404, {"error": "not found"})
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_length) if content_length > 0 else b""

        try:
            req = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400,
                {"errors": [{"message": f"invalid JSON GraphQL request: {exc}"}]},
            )
            return

        query = req.get("query", "")
        if not isinstance(query, str) or not query.strip():
            self._send_json(
                400,
                {"errors": [{"message": "missing GraphQL 'query' string"}]},
            )
            return

        variables = req.get("variables") or {}
        limit = variables.get("limit", len(MOCK_PROJECTS))
        try:
            limit = max(0, min(int(limit), len(MOCK_PROJECTS)))
        except (TypeError, ValueError):
            limit = len(MOCK_PROJECTS)

        tls_version = self.connection.version() or "TLSv1.3"
        client_platform = self.headers.get("X-Client-Platform", "unknown")
        async_runtime = (
            f"Swift Task.detached ({client_platform})"
            if client_platform.startswith("ios")
            else f"Kotlin Dispatchers.IO ({client_platform})"
        )

        self._send_json(
            200,
            {
                "data": {
                    "viewer": {
                        "handle": "ishii-kanade",
                        "role": "Mobile Security Engineer",
                    },
                    "securityRuntime": {
                        "tlsProtocol": tls_version,
                        "cryptoProvider": "rustls + ring",
                        "asyncRuntime": async_runtime,
                    },
                    "projects": MOCK_PROJECTS[:limit],
                }
            },
        )

    def log_message(self, fmt: str, *args: object) -> None:
        sys.stdout.write(f"[mock-graphql] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()


class ExclusiveThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS 1.3 Mock GraphQL Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--cert", required=True, help="Path to server certificate PEM")
    parser.add_argument("--key", required=True, help="Path to server private key PEM")
    args = parser.parse_args()

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ssl_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ssl_ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)

    server = ExclusiveThreadingHTTPServer((args.host, args.port), GraphQlHandler)
    server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)

    print(
        f"[mock-graphql] Listening on https://{args.host}:{args.port}/graphql (TLS 1.3 only)",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
