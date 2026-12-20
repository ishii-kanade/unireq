mod cancel;
mod client;
mod h3_client;
mod kmp_ffi;
mod runtime;
mod sse;
mod tls;
mod types;

pub use cancel::CancellationToken;
pub use client::{Client, DEFAULT_MAX_RESPONSE_BODY_BYTES, DEFAULT_TIMEOUT_MS};
pub use types::{
    ClientOptions, DownloadResult, HttpError, HttpHeader, HttpMethod, HttpProtocol, HttpRequest,
    HttpResponse, HttpVersionPolicy, SseEvent, SseListener, SseStreamResult, TransferProgress,
};

uniffi::setup_scaffolding!();

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

    use crate::tls::{CertVerifierSource, ring_crypto_provider};
    use crate::{Client, DEFAULT_TIMEOUT_MS, HttpError, HttpMethod, HttpRequest};

    // Offline ECDSA P-256 test certificates (valid 2026-12-19 to 2051-08-10, SAN: DNS:localhost, IP:127.0.0.1).
    const TEST_CA_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBrTCCAVOgAwIBAgIUUqPDl00ExbYVP61M8DupN6dXXMIwCgYIKoZIzj0EAwIw\n\
IzEhMB8GA1UEAwwYc2VjdXJlX2h0dHAgVGVzdCBSb290IENBMCAXDTI2MTIxOTE0\n\
NDk1MloYDzIwNTEwODEwMTQ0OTUyWjAjMSEwHwYDVQQDDBhzZWN1cmVfaHR0cCBU\n\
ZXN0IFJvb3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQQNKp0aDnTrNz6\n\
8/jlW9Z+VtrGRcGcvwc4+BFs+WLx9JjTX37tBtNsq9NM5sthBY2mtB4+xzF9ctvH\n\
33a3ypHMo2MwYTAdBgNVHQ4EFgQUfUPGRbfLxyv4kE6m3crqbpvf7IAwHwYDVR0j\n\
BBgwFoAUfUPGRbfLxyv4kE6m3crqbpvf7IAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV\n\
HQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgZfKJLyvGpJd9V1kqdTcaOogr\n\
YD/KoBU1xdvrZWoLBsECIQCeG2nGadsfDDMRglnpzy6umGVJp5aUN4RhCdnV/Wx/\n\
uw==\n\
-----END CERTIFICATE-----\n";

    const TEST_SERVER_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBzzCCAXSgAwIBAgIUQYJezgWvde+mugsn/0qB15SowQUwCgYIKoZIzj0EAwIw\n\
IzEhMB8GA1UEAwwYc2VjdXJlX2h0dHAgVGVzdCBSb290IENBMCAXDTI2MTIxOTE0\n\
NDk1MloYDzIwNTEwODEwMTQ0OTUyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTAT\n\
BgcqhkjOPQIBBggqhkjOPQMBBwNCAARBcKr1ROZh1IEig0GhzYzWKqKC80e2vlQa\n\
Ae5/9WJ/bUqa+f42ArSp/ikAq8wvpC1a6brarJhv2lWNmbjPn7bBo4GSMIGPMAwG\n\
A1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMB\n\
MBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQUOeRluHLOgm2g\n\
FdiWseyaHlLPvRowHwYDVR0jBBgwFoAUfUPGRbfLxyv4kE6m3crqbpvf7IAwCgYI\n\
KoZIzj0EAwIDSQAwRgIhAJtKe5h1V1yZNeyg3P2kdQ+R8eY3Dyu77yYn6VOlyRIf\n\
AiEAuqpfDqhYeB4fUovH//oN5nxbLbijJfHCVKWpHn3Vj+I=\n\
-----END CERTIFICATE-----\n";

    const TEST_SERVER_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQguWzhia1WZB6rM12d\n\
2SWmR7nYomVo/OeTaXQiN9DxMJOhRANCAARBcKr1ROZh1IEig0GhzYzWKqKC80e2\n\
vlQaAe5/9WJ/bUqa+f42ArSp/ikAq8wvpC1a6brarJhv2lWNmbjPn7bB\n\
-----END PRIVATE KEY-----\n";

    fn test_root_store() -> RootCertStore {
        let ca = CertificateDer::from_pem_slice(TEST_CA_CERT_PEM).expect("valid test CA PEM");
        let mut store = RootCertStore::empty();
        store.add(ca).expect("add test CA to root store");
        store
    }

    fn test_server_config() -> Arc<ServerConfig> {
        let cert =
            CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("valid server cert PEM");
        let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("valid server key PEM");
        let provider = ring_crypto_provider();
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("ring supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("valid server cert/key pair");
        Arc::new(config)
    }

    fn test_client(timeout_ms: u64) -> Client {
        Client::build_with_verifier(timeout_ms, CertVerifierSource::CustomRootStore(test_root_store()))
    }

    #[derive(Debug)]
    struct ParsedRequest {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn read_http_request<R: Read>(reader: &mut R, leftover: &mut Vec<u8>) -> Option<ParsedRequest> {
        let mut buf = std::mem::take(leftover);
        let mut chunk = [0u8; 4096];

        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match reader.read(&mut chunk) {
                Ok(0) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => return None,
            }
        };

        let header_text = String::from_utf8_lossy(&buf[..header_end - 4]);
        let mut lines = header_text.split("\r\n");
        let request_line = lines.next()?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        let mut body = buf.split_off(header_end);
        while body.len() < content_len {
            let n = reader.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        if body.len() > content_len {
            *leftover = body.split_off(content_len);
        }

        Some(ParsedRequest {
            method,
            path,
            headers,
            body,
        })
    }

    fn write_http_response<W: Write>(
        writer: &mut W,
        status: u16,
        headers: &[(&str, &str)],
        body: &[u8],
    ) {
        let mut head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        writer.write_all(head.as_bytes()).expect("write response head");
        writer.write_all(body).expect("write response body");
        writer.flush().expect("flush response");
    }

    #[test]
    fn default_client_uses_30s_timeout() {
        let client = Client::new();
        assert_eq!(client.default_timeout_ms(), DEFAULT_TIMEOUT_MS);
        assert_eq!(client.default_timeout_ms(), 30_000);

        let custom = Client::with_timeout(5_000);
        assert_eq!(custom.default_timeout_ms(), 5_000);
    }

    #[test]
    fn rejects_plaintext_http_immediately() {
        let client = Client::new();
        let insecure_urls = [
            "http://example.com/api",
            "HTTP://EXAMPLE.COM/login",
            "http://127.0.0.1:8080/health",
            "http:example.com",
            "ftp://example.com/file.bin",
            "ws://example.com/socket",
        ];

        for url in insecure_urls {
            let err = client
                .send(HttpRequest {
                    url: url.to_string(),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                })
                .expect_err(&format!("expected InsecureUrl for {url}"));

            assert!(
                matches!(err, HttpError::InsecureUrl { .. }),
                "expected HttpError::InsecureUrl for {url}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_urls_and_headers() {
        let client = Client::new();

        for bad_url in ["", "example.com/no-scheme", "https://", "https:///no-host"] {
            let err = client
                .send(HttpRequest {
                    url: bad_url.to_string(),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                })
                .expect_err(&format!("expected InvalidUrl for {bad_url}"));

            assert!(
                matches!(err, HttpError::InvalidUrl { .. }),
                "expected HttpError::InvalidUrl for {bad_url}, got {err:?}"
            );
        }

        // Invalid header name
        let mut bad_name_headers = HashMap::new();
        bad_name_headers.insert("Bad Header".to_string(), "value".to_string());
        let err = client
            .send(HttpRequest {
                url: "https://localhost:443/test".to_string(),
                method: HttpMethod::Get,
                headers: bad_name_headers,
                body: None,
                timeout_ms: None,
            })
            .expect_err("expected InvalidHeader for space in header name");
        assert!(matches!(err, HttpError::InvalidHeader { .. }));

        // CRLF header injection attempt
        let mut crlf_headers = HashMap::new();
        crlf_headers.insert(
            "X-Test".to_string(),
            "ok\r\nX-Injected: evil".to_string(),
        );
        let err = client
            .send(HttpRequest {
                url: "https://localhost:443/test".to_string(),
                method: HttpMethod::Get,
                headers: crlf_headers,
                body: None,
                timeout_ms: None,
            })
            .expect_err("expected InvalidHeader for CRLF injection");
        assert!(matches!(err, HttpError::InvalidHeader { .. }));
    }

    #[test]
    fn https_tls13_methods_headers_and_binary_body_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let server_cfg = test_server_config();

        // Expect 6 requests: GET, POST, PUT, DELETE, PATCH, and 404 status pass-through
        let server_handle = thread::spawn(move || {
            let mut handled = 0usize;
            while handled < 6 {
                let (tcp, _) = listener.accept().expect("accept TCP");
                let conn = ServerConnection::new(server_cfg.clone()).expect("server conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();

                while handled < 6 {
                    let Some(req) = read_http_request(&mut tls, &mut leftover) else {
                        break;
                    };
                    handled += 1;

                    assert_eq!(
                        tls.conn.protocol_version(),
                        Some(rustls::ProtocolVersion::TLSv1_3),
                        "server negotiated non-TLS 1.3 version"
                    );

                    match (req.method.as_str(), req.path.as_str()) {
                        ("GET", "/ping") => {
                            assert_eq!(req.headers.get("x-client-id").map(String::as_str), Some("ios-1"));
                            assert!(req.body.is_empty());
                            write_http_response(
                                &mut tls,
                                200,
                                &[("X-Server-Reply", "pong")],
                                b"hello-tls13",
                            );
                        }
                        ("POST", "/binary") => {
                            assert_eq!(req.body, vec![0x00, 0xff, 0xfe, 0x13, 0x37]);
                            write_http_response(
                                &mut tls,
                                201,
                                &[("Content-Type", "application/octet-stream")],
                                &[0xde, 0xad, 0xbe, 0xef],
                            );
                        }
                        ("PUT", "/item") => {
                            assert_eq!(req.body, b"put-payload");
                            write_http_response(&mut tls, 200, &[], b"updated");
                        }
                        ("DELETE", "/item") => {
                            assert!(req.body.is_empty());
                            write_http_response(&mut tls, 204, &[], &[]);
                        }
                        ("PATCH", "/item") => {
                            assert!(req.body.is_empty());
                            write_http_response(&mut tls, 200, &[], b"patched");
                        }
                        ("GET", "/missing") => {
                            write_http_response(
                                &mut tls,
                                404,
                                &[("X-Error-Code", "NOT_FOUND")],
                                b"resource missing",
                            );
                        }
                        other => panic!("unexpected request: {other:?}"),
                    }
                }
            }
        });

        let client = test_client(5_000);

        // 1. GET with custom header
        let mut get_headers = HashMap::new();
        get_headers.insert("X-Client-Id".to_string(), "ios-1".to_string());
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/ping"),
                method: HttpMethod::Get,
                headers: get_headers,
                body: None,
                timeout_ms: None,
            })
            .expect("GET /ping should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(res.headers.get("x-server-reply").map(String::as_str), Some("pong"));
        assert_eq!(res.body, b"hello-tls13");

        // 2. POST with non-UTF8 raw binary payload
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/binary"),
                method: HttpMethod::Post,
                headers: HashMap::new(),
                body: Some(vec![0x00, 0xff, 0xfe, 0x13, 0x37]),
                timeout_ms: Some(3_000),
            })
            .expect("POST /binary should succeed");
        assert_eq!(res.status, 201);
        assert_eq!(res.body, vec![0xde, 0xad, 0xbe, 0xef]);

        // 3. PUT
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/item"),
                method: HttpMethod::Put,
                headers: HashMap::new(),
                body: Some(b"put-payload".to_vec()),
                timeout_ms: None,
            })
            .expect("PUT /item should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"updated");

        // 4. DELETE (no body)
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/item"),
                method: HttpMethod::Delete,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("DELETE /item should succeed");
        assert_eq!(res.status, 204);
        assert!(res.body.is_empty());

        // 5. PATCH (body: None -> empty body)
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/item"),
                method: HttpMethod::Patch,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("PATCH /item should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"patched");

        // 6. Non-2xx status (404) returned as Ok(HttpResponse) with headers & body preserved
        let res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/missing"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("404 response should be returned as Ok(HttpResponse)");
        assert_eq!(res.status, 404);
        assert_eq!(
            res.headers.get("x-error-code").map(String::as_str),
            Some("NOT_FOUND")
        );
        assert_eq!(res.body, b"resource missing");

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn reuses_pooled_tls13_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let server_cfg = test_server_config();
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let accepted_clone = accepted_connections.clone();

        // Accept exactly ONE TCP connection and serve TWO HTTP/1.1 requests over it.
        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept single pooled TCP conn");
            accepted_clone.fetch_add(1, Ordering::SeqCst);

            let conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();

            for expected_path in ["/first", "/second"] {
                let req = read_http_request(&mut tls, &mut leftover)
                    .expect("expected request on reused connection");
                assert_eq!(req.path, expected_path);
                write_http_response(&mut tls, 200, &[], expected_path.as_bytes());
            }
        });

        let client = test_client(5_000);

        let r1 = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/first"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("first pooled request should succeed");
        assert_eq!(r1.body, b"/first");

        let r2 = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/second"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("second pooled request should reuse connection");
        assert_eq!(r2.body, b"/second");

        server_handle.join().expect("server thread panicked");
        assert_eq!(accepted_connections.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_untrusted_certificate_with_tls_error() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            if let Ok((mut tcp, _)) = listener.accept() {
                let mut conn = ServerConnection::new(server_cfg).expect("server conn");
                let _ = conn.complete_io(&mut tcp);
            }
        });

        // Default Client uses Mozilla's `webpki-roots`, which does NOT trust our test CA.
        let prod_client = Client::with_timeout(5_000);
        let err = prod_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/untrusted"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("untrusted certificate must fail");

        assert!(
            matches!(err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError, got {err:?}"
        );

        let _ = server_handle.join();
    }

    #[test]
    fn enforces_tls13_and_rejects_tls12_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();

        let server_handle = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept TCP");
            let mut client_hello = [0u8; 2048];
            let n = tcp.read(&mut client_hello).expect("read ClientHello");
            assert!(n > 5, "expected TLS ClientHello bytes");
            assert_eq!(client_hello[0], 0x16, "expected TLS Handshake record");
            assert_eq!(client_hello[5], 0x01, "expected ClientHello message");

            // Verify the `supported_versions` extension (0x002b) offers ONLY TLS 1.3 (0x0304).
            let offered_tls13_only = client_hello[..n]
                .windows(7)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
            assert!(
                offered_tls13_only,
                "ClientHello must advertise only TLS 1.3 (0x0304) in supported_versions"
            );

            // Reply with a synthetic TLS 1.2 ServerHello (ProtocolVersion 0x0303, no TLS 1.3 ext).
            let mut tls12_server_hello = Vec::with_capacity(47);
            tls12_server_hello.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x2a]);
            tls12_server_hello.extend_from_slice(&[0x02, 0x00, 0x00, 0x26]);
            tls12_server_hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
            tls12_server_hello.extend_from_slice(&[0u8; 32]); // Random
            tls12_server_hello.push(0x00); // Session ID len = 0
            tls12_server_hello.extend_from_slice(&[0xc0, 0x2b]); // TLS 1.2 cipher suite
            tls12_server_hello.push(0x00); // Compression method = null
            let _ = tcp.write_all(&tls12_server_hello);
            let _ = tcp.flush();
        });

        let client = test_client(5_000);
        let err = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/tls12"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("TLS 1.2 ServerHello must be rejected");

        assert!(
            matches!(err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError for TLS 1.2 server, got {err:?}"
        );

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn rejects_https_to_http_redirect_downgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept TCP");
            let conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let _ = read_http_request(&mut tls, &mut leftover);
            write_http_response(
                &mut tls,
                302,
                &[("Location", "http://127.0.0.1:9/downgraded")],
                &[],
            );
        });

        let client = test_client(5_000);
        let err = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/start"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("HTTPS -> HTTP redirect downgrade must be rejected");

        assert!(
            matches!(err, HttpError::InsecureUrl { .. }),
            "expected HttpError::InsecureUrl on redirect downgrade, got {err:?}"
        );

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn enforces_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();

        let server_handle = thread::spawn(move || {
            if let Ok((_tcp, _)) = listener.accept() {
                // Hold the TCP socket open without answering the TLS handshake.
                thread::sleep(Duration::from_millis(500));
            }
        });

        let client = test_client(5_000);
        let err = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/slow"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: Some(80),
            })
            .expect_err("stalled connection should time out");

        assert!(
            matches!(err, HttpError::Timeout { .. }),
            "expected HttpError::Timeout, got {err:?}"
        );

        let _ = server_handle.join();
    }

    #[test]
    fn with_custom_root_pem_rejects_invalid_or_empty_pem() {
        for bad_pem in [&b""[..], &b"not-a-valid-pem"[..]] {
            let err = match Client::with_custom_root_pem(bad_pem.to_vec(), 5_000) {
                Ok(_) => panic!("expected TlsError for invalid PEM"),
                Err(err) => err,
            };
            assert!(
                matches!(err, HttpError::TlsError { .. }),
                "expected HttpError::TlsError, got {err:?}"
            );
        }
    }

    #[test]
    fn with_custom_root_pem_supports_ip_literal_san() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
        let port = listener.local_addr().expect("local addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept TCP");
            let conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let req = read_http_request(&mut tls, &mut leftover).expect("read request");
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/graphql");
            assert_eq!(
                tls.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            write_http_response(
                &mut tls,
                200,
                &[("Content-Type", "application/json")],
                br#"{"data":{"ok":true}}"#,
            );
        });

        let client = Client::with_custom_root_pem(TEST_CA_CERT_PEM.to_vec(), 5_000)
            .expect("custom root CA PEM should parse");
        let res = client
            .send(HttpRequest {
                url: format!("https://127.0.0.1:{port}/graphql"),
                method: HttpMethod::Post,
                headers: HashMap::from([(
                    "Content-Type".to_string(),
                    "application/json".to_string(),
                )]),
                body: Some(br#"{"query":"{ ok }"}"#.to_vec()),
                timeout_ms: None,
            })
            .expect("IP-literal TLS 1.3 request should succeed");

        assert_eq!(res.status, 200);
        assert_eq!(res.body, br#"{"data":{"ok":true}}"#);
        server_handle.join().expect("server thread panicked");
    }

    // Offline ECDSA P-256 test mTLS client CA + client identity (valid 2026-12-19 to 2051-08-10).
    const TEST_CLIENT_CA_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBsTCCAVegAwIBAgIUEmJFpmCDmypXkPibAh7p4iruj9EwCgYIKoZIzj0EAwIw\n\
JTEjMCEGA1UEAwwadW5pcmVxIFRlc3QgQ2xpZW50IFJvb3QgQ0EwIBcNMjYxMjE5\n\
MTY0NzEzWhgPMjA1MTA4MTAxNjQ3MTNaMCUxIzAhBgNVBAMMGnVuaXJlcSBUZXN0\n\
IENsaWVudCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEodRYCdTF\n\
5qCb7DNkuBNjpq8fwNSFhMD92cq/sSf3ArRe/E8BI5ACqTvuFwJG4SlOLBBuS18p\n\
uESiI4HXrArIp6NjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYw\n\
HQYDVR0OBBYEFAVb0wL0PTQ9tqRV8GGvRMeSlIglMB8GA1UdIwQYMBaAFAVb0wL0\n\
PTQ9tqRV8GGvRMeSlIglMAoGCCqGSM49BAMCA0gAMEUCIH22OIq5QfJv9NkZXETK\n\
WOZ6vOlRGi/Uvb+K9MUueQoOAiEAyyx/uij7hU1lWJ2BXmeQWJAwAVTcxgTNF/4u\n\
XewaRlw=\n\
-----END CERTIFICATE-----\n";

    const TEST_CLIENT_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIBwjCCAWigAwIBAgIUQYOHIPc1Apux5e2ejEX/caM3HccwCgYIKoZIzj0EAwIw\n\
JTEjMCEGA1UEAwwadW5pcmVxIFRlc3QgQ2xpZW50IFJvb3QgQ0EwIBcNMjYxMjE5\n\
MTY0NzEzWhgPMjA1MTA4MTAxNjQ3MTNaMCQxIjAgBgNVBAMMGXVuaXJlcS10ZXN0\n\
LW1vYmlsZS1jbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAT617u4iHnF\n\
USjZR2o55Dim9C5X0os8rrXJmGGmsjTGKCJFzR2e3n8Egh/YlK3t6tM+abgnUPN9\n\
9MZRKxtO0ZGto3UwczAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNV\n\
HSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQU3MvMjJjQcGzIilfDoQa9aYLRibIw\n\
HwYDVR0jBBgwFoAUBVvTAvQ9ND22pFXwYa9Ex5KUiCUwCgYIKoZIzj0EAwIDSAAw\n\
RQIhAMnuvmNuK9E6FSfEelEG+TKzelirEbl08KY+IRkSBBLRAiAXXkdZMw8lw9nm\n\
TE0YHW4i8P2Cmwr3L1KqfO57AmZHjA==\n\
-----END CERTIFICATE-----\n";

    const TEST_CLIENT_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgj1PEVPeloSpukj/o\n\
D/FmqtEyngdN48kkZW5F0gekvHKhRANCAAT617u4iHnFUSjZR2o55Dim9C5X0os8\n\
rrXJmGGmsjTGKCJFzR2e3n8Egh/YlK3t6tM+abgnUPN99MZRKxtO0ZGt\n\
-----END PRIVATE KEY-----\n";

    fn test_server_spki_pin() -> String {
        use base64::Engine;
        let cert = CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("server cert");
        let hash = crate::tls::cert_spki_sha256(&cert).expect("server SPKI SHA-256");
        format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode(hash)
        )
    }

    #[test]
    fn spki_pinning_accepts_primary_and_backup_pin_and_rejects_mismatch() {
        use base64::Engine;
        let valid_pin = test_server_spki_pin();
        let wrong_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
        );

        // Construction validation: empty or malformed pins must fail cleanly.
        assert!(matches!(
            Client::with_spki_pins(vec![], 5_000),
            Err(HttpError::TlsError { .. })
        ));
        assert!(matches!(
            Client::with_spki_pins(vec!["invalid-prefix".to_string()], 5_000),
            Err(HttpError::TlsError { .. })
        ));
        assert!(matches!(
            Client::with_spki_pins(vec!["sha256/AAAA".to_string()], 5_000),
            Err(HttpError::TlsError { .. })
        ));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            // Serve 2 successful pinned requests (primary pin, backup pin) + 1 rejected mismatch.
            for idx in 0..3 {
                let (tcp, _) = listener.accept().expect("accept");
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("server conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                if let Some(_req) = read_http_request(&mut tls, &mut leftover) {
                    write_http_response(&mut tls, 200, &[], format!("ok-{idx}").as_bytes());
                }
            }
        });

        // 1. Primary pin matches.
        let primary_client = Client::with_custom_root_and_spki_pins(
            TEST_CA_CERT_PEM.to_vec(),
            vec![valid_pin.clone()],
            5_000,
        )
        .expect("primary pin client");
        let res1 = primary_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/pin1"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("matching primary SPKI pin should succeed");
        assert_eq!(res1.status, 200);

        // 2. Backup pin matches (wrong primary + valid backup).
        let backup_client = Client::with_custom_root_and_spki_pins(
            TEST_CA_CERT_PEM.to_vec(),
            vec![wrong_pin.clone(), valid_pin],
            5_000,
        )
        .expect("backup pin client");
        let res2 = backup_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/pin2"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("matching backup SPKI pin should succeed");
        assert_eq!(res2.status, 200);

        // 3. Mismatched pin must fail with HttpError::TlsError.
        let bad_client = Client::with_custom_root_and_spki_pins(
            TEST_CA_CERT_PEM.to_vec(),
            vec![wrong_pin],
            5_000,
        )
        .expect("wrong pin client");
        let err = bad_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/pin3"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("mismatched SPKI pin must be rejected");
        assert!(
            matches!(err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError for SPKI mismatch, got {err:?}"
        );

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn mtls_client_identity_authenticates_over_tls13_and_rejects_missing_cert() {
        // Invalid client PEM inputs fail cleanly at construction.
        assert!(matches!(
            Client::with_client_identity(b"bad".to_vec(), TEST_CLIENT_KEY_PEM.to_vec(), None, 5_000),
            Err(HttpError::TlsError { .. })
        ));
        assert!(matches!(
            Client::with_client_identity(TEST_CLIENT_CERT_PEM.to_vec(), b"bad".to_vec(), None, 5_000),
            Err(HttpError::TlsError { .. })
        ));

        let mut client_ca_store = RootCertStore::empty();
        client_ca_store
            .add(CertificateDer::from_pem_slice(TEST_CLIENT_CA_CERT_PEM).expect("client CA"))
            .expect("add client CA");
        let provider = ring_crypto_provider();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_ca_store),
            Arc::clone(&provider),
        )
        .build()
        .expect("build client verifier");

        let server_cert =
            CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("server cert");
        let server_key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("server key");
        let mtls_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(vec![server_cert], server_key)
                .expect("mTLS server config"),
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();

        let server_handle = thread::spawn(move || {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().expect("accept");
                let conn = ServerConnection::new(Arc::clone(&mtls_server_cfg)).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                if let Some(req) = read_http_request(&mut tls, &mut leftover) {
                    assert_eq!(req.path, "/mtls");
                    assert!(
                        tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()),
                        "expected verified client certificate"
                    );
                    write_http_response(&mut tls, 200, &[], b"mtls-ok");
                }
            }
        });

        // 1. Client with valid mTLS identity succeeds.
        let mtls_client = Client::with_client_identity(
            TEST_CLIENT_CERT_PEM.to_vec(),
            TEST_CLIENT_KEY_PEM.to_vec(),
            Some(TEST_CA_CERT_PEM.to_vec()),
            5_000,
        )
        .expect("mTLS client");
        let res = mtls_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/mtls"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("mTLS request should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"mtls-ok");

        // 2. Client without client certificate is rejected by the mTLS server.
        let no_cert_client = test_client(5_000);
        let err = no_cert_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/mtls"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("missing client cert must fail against mTLS server");
        assert!(
            matches!(err, HttpError::TlsError { .. } | HttpError::NetworkError { .. }),
            "expected TLS/transport failure on mTLS rejection, got {err:?}"
        );

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn preserves_multiple_set_cookie_headers_and_supports_head_and_options() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();

            // 1. GET with two Set-Cookie headers containing commas in Expires.
            let r1 = read_http_request(&mut tls, &mut leftover).expect("req1");
            assert_eq!(r1.method, "GET");
            let raw_resp1 = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Set-Cookie: sid=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly\r\n",
                "Set-Cookie: theme=dark; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Path=/\r\n",
                "Content-Length: 2\r\n",
                "\r\n",
                "ok"
            );
            tls.write_all(raw_resp1.as_bytes()).expect("write resp1");
            tls.flush().expect("flush");

            // 2. HEAD
            let r2 = read_http_request(&mut tls, &mut leftover).expect("req2");
            assert_eq!(r2.method, "HEAD");
            let raw_resp2 = "HTTP/1.1 200 OK\r\nX-Head-Check: yes\r\nContent-Length: 100\r\n\r\n";
            tls.write_all(raw_resp2.as_bytes()).expect("write resp2");
            tls.flush().expect("flush");

            // 3. OPTIONS
            let r3 = read_http_request(&mut tls, &mut leftover).expect("req3");
            assert_eq!(r3.method, "OPTIONS");
            write_http_response(
                &mut tls,
                204,
                &[("Allow", "GET, POST, HEAD, OPTIONS")],
                b"",
            );
        });

        let client = test_client(5_000);

        let r1 = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/cookies"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("GET cookies");
        let cookies: Vec<&str> = r1
            .header_entries
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(
            cookies,
            vec![
                "sid=abc123; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly",
                "theme=dark; Expires=Thu, 22 Oct 2026 07:28:00 GMT; Path=/",
            ]
        );

        let r2 = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/head"),
                method: HttpMethod::Head,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("HEAD");
        assert_eq!(r2.status, 200);
        assert_eq!(r2.headers.get("x-head-check").map(String::as_str), Some("yes"));
        assert!(r2.body.is_empty());

        let r3 = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/opts"),
                method: HttpMethod::Options,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("OPTIONS");
        assert_eq!(r3.status, 204);
        assert_eq!(
            r3.headers.get("allow").map(String::as_str),
            Some("GET, POST, HEAD, OPTIONS")
        );

        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn client_options_enforces_response_size_limit_redirect_policy_and_strips_sensitive_redirect_headers() {
        let listener_a = TcpListener::bind("127.0.0.1:0").expect("bind A");
        let port_a = listener_a.local_addr().expect("addr A").port();
        let listener_b = TcpListener::bind("127.0.0.1:0").expect("bind B");
        let port_b = listener_b.local_addr().expect("addr B").port();
        let server_cfg = test_server_config();

        let cfg_a = Arc::clone(&server_cfg);
        let handle_a = thread::spawn(move || {
            // 1. Oversized body (128 bytes)
            {
                let (tcp, _) = listener_a.accept().expect("accept A1");
                let conn = ServerConnection::new(Arc::clone(&cfg_a)).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                let req = read_http_request(&mut tls, &mut leftover).expect("req A1");
                assert_eq!(req.headers.get("user-agent").map(String::as_str), Some("unireq-test/0.2"));
                write_http_response(&mut tls, 200, &[], &[b'X'; 128]);
            }
            // 2. 302 redirect (client has max_redirects = 0 -> returns 302 directly)
            {
                let (tcp, _) = listener_a.accept().expect("accept A2");
                let conn = ServerConnection::new(Arc::clone(&cfg_a)).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                let _ = read_http_request(&mut tls, &mut leftover).expect("req A2");
                let loc = format!("https://127.0.0.1:{port_b}/target");
                write_http_response(&mut tls, 302, &[("Location", loc.as_str())], b"");
            }
            // 3. 302 cross-origin redirect https://localhost:A -> https://127.0.0.1:B
            {
                let (tcp, _) = listener_a.accept().expect("accept A3");
                let conn = ServerConnection::new(Arc::clone(&cfg_a)).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                let req = read_http_request(&mut tls, &mut leftover).expect("req A3");
                assert_eq!(
                    req.headers.get("authorization").map(String::as_str),
                    Some("Bearer secret-token")
                );
                assert_eq!(
                    req.headers.get("cookie").map(String::as_str),
                    Some("session=topsecret")
                );
                let loc = format!("https://127.0.0.1:{port_b}/target");
                write_http_response(&mut tls, 302, &[("Location", loc.as_str())], b"");
            }
        });

        let cfg_b = Arc::clone(&server_cfg);
        let handle_b = thread::spawn(move || {
            let (tcp, _) = listener_b.accept().expect("accept B");
            let conn = ServerConnection::new(cfg_b).expect("conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let req = read_http_request(&mut tls, &mut leftover).expect("req B");
            assert_eq!(req.path, "/target");
            assert!(
                !req.headers.contains_key("authorization"),
                "Authorization header MUST be stripped on cross-origin redirect"
            );
            assert!(
                !req.headers.contains_key("cookie"),
                "Cookie header MUST be stripped on cross-origin redirect"
            );
            write_http_response(&mut tls, 200, &[], b"redirected-clean");
        });

        // 1. ResponseTooLarge + custom User-Agent + max_redirects = 0
        let strict_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                connect_timeout_ms: Some(2_000),
                read_timeout_ms: Some(2_000),
                max_redirects: Some(0),
                max_response_body_bytes: Some(32),
                user_agent: Some("unireq-test/0.2".to_string()),
                ..Default::default()
            },
        )
        .expect("strict client");

        let err = strict_client
            .send(HttpRequest {
                url: format!("https://localhost:{port_a}/big"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("128-byte body must exceed 32-byte limit");
        assert!(
            matches!(err, HttpError::ResponseTooLarge { limit_bytes: 32, .. }),
            "expected ResponseTooLarge(32), got {err:?}"
        );

        let r302 = strict_client
            .send(HttpRequest {
                url: format!("https://localhost:{port_a}/redirect-disabled"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("max_redirects=0 returns 302 directly");
        assert_eq!(r302.status, 302);

        // 2. Cross-origin redirect strips Authorization and Cookie headers
        let redirect_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                max_redirects: Some(5),
                ..Default::default()
            },
        )
        .expect("redirect client");

        let res = redirect_client
            .send(HttpRequest {
                url: format!("https://localhost:{port_a}/cross-origin"),
                method: HttpMethod::Get,
                headers: HashMap::from([
                    ("Authorization".to_string(), "Bearer secret-token".to_string()),
                    ("Cookie".to_string(), "session=topsecret".to_string()),
                ]),
                body: None,
                timeout_ms: None,
            })
            .expect("cross-origin HTTPS redirect should succeed");
        assert_eq!(res.status, 200);
        assert_eq!(res.body, b"redirected-clean");

        handle_a.join().expect("server A panicked");
        handle_b.join().expect("server B panicked");
    }

    #[test]
    fn cancellation_token_aborts_pre_cancelled_and_in_flight_requests() {
        let client = test_client(10_000);

        // 1. Pre-cancelled token rejects immediately before network I/O.
        let pre = crate::CancellationToken::new();
        assert!(!pre.is_cancelled());
        pre.cancel();
        assert!(pre.is_cancelled());
        let err = client
            .send_cancellable(
                HttpRequest {
                    url: "https://localhost:1/never-called".to_string(),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                },
                Arc::clone(&pre),
            )
            .expect_err("pre-cancelled token must abort immediately");
        assert!(matches!(err, HttpError::Cancelled { .. }), "got {err:?}");

        // 2. Mid-flight cancellation wakes blocked socket well before 10s timeout.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let _req = read_http_request(&mut tls, &mut leftover);
            // Stall intentionally so the client's CancellationToken triggers first.
            thread::sleep(Duration::from_secs(3));
        });

        let token = crate::CancellationToken::new();
        let token_canceller = Arc::clone(&token);
        let cancel_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            token_canceller.cancel();
        });

        let started = std::time::Instant::now();
        let err = client
            .send_cancellable(
                HttpRequest {
                    url: format!("https://localhost:{port}/slow"),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: Some(10_000),
                },
                token,
            )
            .expect_err("in-flight request must be cancelled");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, HttpError::Cancelled { .. }),
            "expected HttpError::Cancelled, got {err:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "expected prompt cancellation (<2s), took {elapsed:?}"
        );

        cancel_thread.join().expect("cancel thread panicked");
        server_handle.join().expect("server thread panicked");
    }

    #[test]
    fn file_streaming_download_and_upload_report_progress_and_preserve_bytes() {
        use std::sync::Mutex;

        type ProgressEvents = Arc<Mutex<Vec<(u64, Option<u64>)>>>;

        struct RecordingProgress {
            events: ProgressEvents,
        }
        impl crate::TransferProgress for RecordingProgress {
            fn on_progress(&self, bytes_transferred: u64, total_bytes: Option<u64>) {
                self.events
                    .lock()
                    .unwrap()
                    .push((bytes_transferred, total_bytes));
            }
        }

        // 200 KiB deterministic payload (> 3 chunks of 64 KiB).
        let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_download = payload.clone();
        let expected_upload = payload.clone();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            // 1. Download endpoint
            {
                let (tcp, _) = listener.accept().expect("accept download");
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                let req = read_http_request(&mut tls, &mut leftover).expect("download req");
                assert_eq!(req.method, "GET");
                assert_eq!(req.path, "/blob.bin");
                write_http_response(
                    &mut tls,
                    200,
                    &[("Content-Type", "application/octet-stream")],
                    &expected_download,
                );
            }
            // 2. Upload endpoint
            {
                let (tcp, _) = listener.accept().expect("accept upload");
                let conn = ServerConnection::new(server_cfg).expect("conn");
                let mut tls = StreamOwned::new(conn, tcp);
                let mut leftover = Vec::new();
                let req = read_http_request(&mut tls, &mut leftover).expect("upload req");
                assert_eq!(req.method, "PUT");
                assert_eq!(req.path, "/upload.bin");
                assert_eq!(req.body, expected_upload);
                write_http_response(&mut tls, 201, &[], b"uploaded");
            }
        });

        let client = test_client(10_000);
        let temp_dir = std::env::temp_dir().join(format!(
            "unireq_stream_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let dl_path = temp_dir.join("downloaded.bin");

        // Download to file
        let dl_events = Arc::new(Mutex::new(Vec::new()));
        let dl_res = client
            .download_to_file(
                HttpRequest {
                    url: format!("https://localhost:{port}/blob.bin"),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                },
                dl_path.to_string_lossy().into_owned(),
                Some(Box::new(RecordingProgress {
                    events: Arc::clone(&dl_events),
                })),
            )
            .expect("download_to_file should succeed");

        assert_eq!(dl_res.status, 200);
        assert_eq!(dl_res.bytes_written, payload.len() as u64);
        assert_eq!(std::fs::read(&dl_path).expect("read downloaded"), payload);
        let dl_recorded = dl_events.lock().unwrap();
        assert!(dl_recorded.len() >= 3, "expected multiple chunk callbacks");
        assert_eq!(
            dl_recorded.last().copied(),
            Some((payload.len() as u64, Some(payload.len() as u64)))
        );

        // Upload that same file back
        let ul_events = Arc::new(Mutex::new(Vec::new()));
        let ul_res = client
            .upload_from_file(
                HttpRequest {
                    url: format!("https://localhost:{port}/upload.bin"),
                    method: HttpMethod::Put,
                    headers: HashMap::from([(
                        "Content-Type".to_string(),
                        "application/octet-stream".to_string(),
                    )]),
                    body: None,
                    timeout_ms: None,
                },
                dl_path.to_string_lossy().into_owned(),
                Some(Box::new(RecordingProgress {
                    events: Arc::clone(&ul_events),
                })),
            )
            .expect("upload_from_file should succeed");

        assert_eq!(ul_res.status, 201);
        assert_eq!(ul_res.body, b"uploaded");
        let ul_recorded = ul_events.lock().unwrap();
        assert!(ul_recorded.len() >= 3, "expected multiple upload callbacks");
        assert_eq!(
            ul_recorded.last().copied(),
            Some((payload.len() as u64, Some(payload.len() as u64)))
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
        server_handle.join().expect("server thread panicked");
    }

    #[cfg(feature = "platform-verifier")]
    #[test]
    fn platform_verifier_client_builds_and_rejects_untrusted_local_ca() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let _ = read_http_request(&mut tls, &mut leftover);
        });

        let client = Client::with_platform_verifier(5_000)
            .expect("OS platform verifier client should initialize on host");
        let err = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("OS platform verifier must reject untrusted test CA");

        assert!(
            matches!(err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError from platform verifier, got {err:?}"
        );
        server_handle.join().expect("server thread panicked");
    }

    #[cfg(not(feature = "platform-verifier"))]
    #[test]
    fn platform_verifier_returns_tls_error_when_feature_disabled() {
        assert!(matches!(
            Client::with_platform_verifier(5_000),
            Err(HttpError::TlsError { .. })
        ));
    }

    fn test_alpn_server_config(alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
        let cert =
            CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("valid server cert PEM");
        let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("valid server key PEM");
        let provider = ring_crypto_provider();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("ring supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("valid server cert/key pair");
        config.alpn_protocols = alpn;
        Arc::new(config)
    }

    fn spawn_dual_h2_h1_server(
        alpn: Vec<Vec<u8>>,
        expected_conns: usize,
        delay_ms: u64,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio_rustls::TlsAcceptor;

        let std_listener = TcpListener::bind("127.0.0.1:0").expect("bind H2/H1 listener");
        std_listener
            .set_nonblocking(true)
            .expect("set nonblocking");
        let port = std_listener.local_addr().expect("addr").port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);
        let acceptor = TlsAcceptor::from(test_alpn_server_config(alpn));

        let handle = crate::runtime::shared_runtime().spawn(async move {
            let listener =
                tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
            for _ in 0..expected_conns {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                accepted_clone.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let (_, server_conn) = tls.get_ref();
                    assert_eq!(
                        server_conn.protocol_version(),
                        Some(rustls::ProtocolVersion::TLSv1_3)
                    );
                    let is_h2 = server_conn.alpn_protocol() == Some(b"h2".as_slice());
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| async move {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        let path = req.uri().path().to_string();
                        let body = format!("ok:{path}");
                        Ok::<_, std::convert::Infallible>(
                            http::Response::builder()
                                .status(200)
                                .header("x-proto", if is_h2 { "h2" } else { "http/1.1" })
                                .body(Full::new(Bytes::from(body)))
                                .expect("build response"),
                        )
                    });
                    if is_h2 {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await;
                    }
                });
            }
        });

        (port, accepted, handle)
    }

    #[test]
    fn http2_alpn_multiplexes_concurrent_requests_over_single_tls13_connection() {
        let (port, accepted, _server) =
            spawn_dual_h2_h1_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 4, 15);

        let client = Client::with_custom_root_pem(TEST_CA_CERT_PEM.to_vec(), 5_000)
            .expect("custom root client");

        // Warm up the pooled HTTP/2 connection with 1 request first.
        let warm = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/h2/warm"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("H2 warm-up request should succeed");
        assert_eq!(warm.status, 200);
        assert_eq!(warm.http_version, crate::HttpProtocol::Http2);
        assert_eq!(warm.body, b"ok:/h2/warm");

        // Fire 8 concurrent overlapping requests and verify they multiplex over the single connection.
        let mut workers = Vec::new();
        for idx in 0..8usize {
            let c = Arc::clone(&client);
            workers.push(thread::spawn(move || {
                let res = c
                    .send(HttpRequest {
                        url: format!("https://localhost:{port}/h2/req-{idx}"),
                        method: HttpMethod::Get,
                        headers: HashMap::new(),
                        body: None,
                        timeout_ms: None,
                    })
                    .expect("multiplexed H2 request should succeed");
                assert_eq!(res.status, 200);
                assert_eq!(res.http_version, crate::HttpProtocol::Http2);
                assert_eq!(res.headers.get("x-proto").map(String::as_str), Some("h2"));
                assert_eq!(res.body, format!("ok:/h2/req-{idx}").into_bytes());
            }));
        }
        for w in workers {
            w.join().expect("worker thread panicked");
        }

        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "all 9 requests must multiplex over a single TLS 1.3 HTTP/2 connection"
        );
    }

    #[test]
    fn http_version_policy_enforces_http1_only_and_http2_only() {
        // 1. Dual H2 + H1 server: Http1Only negotiates HTTP/1.1, Http2Only negotiates HTTP/2.
        let (dual_port, _, _dual_server) =
            spawn_dual_h2_h1_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 4, 0);

        let h1_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Http1Only),
                ..Default::default()
            },
        )
        .expect("Http1Only client");
        let h1_res = h1_client
            .send(HttpRequest {
                url: format!("https://localhost:{dual_port}/only-h1"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("Http1Only should succeed");
        assert_eq!(h1_res.status, 200);
        assert_eq!(h1_res.http_version, crate::HttpProtocol::Http11);
        assert_eq!(
            h1_res.headers.get("x-proto").map(String::as_str),
            Some("http/1.1")
        );

        let h2_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Http2Only),
                ..Default::default()
            },
        )
        .expect("Http2Only client");
        let h2_res = h2_client
            .send(HttpRequest {
                url: format!("https://localhost:{dual_port}/only-h2"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("Http2Only should succeed against H2 server");
        assert_eq!(h2_res.status, 200);
        assert_eq!(h2_res.http_version, crate::HttpProtocol::Http2);
        assert_eq!(h2_res.headers.get("x-proto").map(String::as_str), Some("h2"));

        // 2. HTTP/1.1-only TLS 1.3 server must be rejected by Http2Only client.
        let (h1_only_port, _, _h1_only_server) =
            spawn_dual_h2_h1_server(vec![b"http/1.1".to_vec()], 2, 0);
        let err = h2_client
            .send(HttpRequest {
                url: format!("https://localhost:{h1_only_port}/must-fail"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("Http2Only must fail against HTTP/1.1-only server");
        assert!(
            matches!(err, HttpError::TlsError { .. } | HttpError::NetworkError { .. }),
            "expected TlsError or NetworkError when server lacks h2, got {err:?}"
        );
    }

    fn spawn_h3_server(
        mut server_tls: ServerConfig,
        expected_conns: usize,
        blob_payload: Vec<u8>,
    ) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        use bytes::{Buf, Bytes};

        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls))
            .expect("valid QUIC TLS 1.3 server config");
        let quinn_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_clone = Arc::clone(&accepted);
        let blob_arc = Arc::new(blob_payload);
        let (port_tx, port_rx) = std::sync::mpsc::channel();

        let handle = crate::runtime::shared_runtime().spawn(async move {
            let endpoint = quinn::Endpoint::server(
                quinn_server_cfg,
                "127.0.0.1:0".parse().expect("valid loopback addr"),
            )
            .expect("bind QUIC server endpoint");
            let port = endpoint.local_addr().expect("local addr").port();
            let _ = port_tx.send(port);

            for _ in 0..expected_conns {
                let Some(incoming) = endpoint.accept().await else {
                    break;
                };
                let accepted_inner = Arc::clone(&accepted_clone);
                let blob_conn = Arc::clone(&blob_arc);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    accepted_inner.fetch_add(1, Ordering::SeqCst);
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };

                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let blob_req = Arc::clone(&blob_conn);
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let mut req_body = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                let bytes = chunk.copy_to_bytes(chunk.remaining());
                                req_body.extend_from_slice(&bytes);
                            }

                            let path = req.uri().path().to_string();
                            let method = req.method().as_str().to_string();

                            if path.starts_with("/h3/req-") {
                                tokio::time::sleep(Duration::from_millis(15)).await;
                            }

                            let (resp, body_bytes) = match (method.as_str(), path.as_str()) {
                                ("GET", "/cookies") => {
                                    let r = http::Response::builder()
                                        .status(200)
                                        .header("set-cookie", "a=1; Path=/")
                                        .header("set-cookie", "b=2; Path=/")
                                        .body(())
                                        .expect("cookies resp");
                                    (r, b"h3-cookies".to_vec())
                                }
                                ("POST", "/binary") => {
                                    let r = http::Response::builder()
                                        .status(201)
                                        .header("content-type", "application/octet-stream")
                                        .body(())
                                        .expect("binary resp");
                                    (r, req_body)
                                }
                                ("GET", "/blob.bin") => {
                                    let r = http::Response::builder()
                                        .status(200)
                                        .header("content-length", blob_req.len().to_string())
                                        .body(())
                                        .expect("blob resp");
                                    (r, (*blob_req).clone())
                                }
                                ("PUT", "/upload.bin") => {
                                    assert_eq!(req_body, *blob_req);
                                    let r = http::Response::builder()
                                        .status(201)
                                        .body(())
                                        .expect("upload resp");
                                    (r, b"h3-uploaded".to_vec())
                                }
                                _ => {
                                    let r = http::Response::builder()
                                        .status(200)
                                        .header("x-proto", "h3")
                                        .body(())
                                        .expect("ok resp");
                                    (r, format!("h3:{path}").into_bytes())
                                }
                            };

                            if stream.send_response(resp).await.is_err() {
                                return;
                            }
                            if !body_bytes.is_empty()
                                && stream.send_data(Bytes::from(body_bytes)).await.is_err()
                            {
                                return;
                            }
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        });

        let port = port_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("QUIC server port");
        (port, accepted, handle)
    }

    fn test_server_config_owned() -> ServerConfig {
        let cert =
            CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("valid server cert PEM");
        let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("valid server key PEM");
        let provider = ring_crypto_provider();
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("ring supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("valid server cert/key pair")
    }

    #[test]
    fn http3_tls13_multiplexes_concurrent_requests_and_supports_file_streaming() {
        use std::sync::Mutex;

        type ProgressEvents = Arc<Mutex<Vec<(u64, Option<u64>)>>>;
        struct RecordingProgress {
            events: ProgressEvents,
        }
        impl crate::TransferProgress for RecordingProgress {
            fn on_progress(&self, bytes_transferred: u64, total_bytes: Option<u64>) {
                self.events
                    .lock()
                    .unwrap()
                    .push((bytes_transferred, total_bytes));
            }
        }

        let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        let (port, accepted, _server) =
            spawn_h3_server(test_server_config_owned(), 4, payload.clone());

        let client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(10_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Http3Only),
                ..Default::default()
            },
        )
        .expect("Http3Only client");

        // 1. Warm up a single QUIC connection.
        let warm = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/h3/warm"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("HTTP/3 warm-up should succeed");
        assert_eq!(warm.status, 200);
        assert_eq!(warm.http_version, crate::HttpProtocol::Http3);
        assert_eq!(warm.body, b"h3:/h3/warm");

        // 2. 8 concurrent multiplexed HTTP/3 requests over the single QUIC connection.
        let mut workers = Vec::new();
        for idx in 0..8usize {
            let c = Arc::clone(&client);
            workers.push(thread::spawn(move || {
                let res = c
                    .send(HttpRequest {
                        url: format!("https://localhost:{port}/h3/req-{idx}"),
                        method: HttpMethod::Get,
                        headers: HashMap::new(),
                        body: None,
                        timeout_ms: None,
                    })
                    .expect("multiplexed H3 request should succeed");
                assert_eq!(res.status, 200);
                assert_eq!(res.http_version, crate::HttpProtocol::Http3);
                assert_eq!(res.body, format!("h3:/h3/req-{idx}").into_bytes());
            }));
        }
        for w in workers {
            w.join().expect("H3 worker panicked");
        }

        // 3. Binary POST and repeated Set-Cookie over HTTP/3.
        let bin_res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/binary"),
                method: HttpMethod::Post,
                headers: HashMap::new(),
                body: Some(vec![0x00, 0xff, 0x13, 0x37]),
                timeout_ms: None,
            })
            .expect("HTTP/3 binary POST");
        assert_eq!(bin_res.status, 201);
        assert_eq!(bin_res.http_version, crate::HttpProtocol::Http3);
        assert_eq!(bin_res.body, vec![0x00, 0xff, 0x13, 0x37]);

        let ck_res = client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/cookies"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("HTTP/3 cookies GET");
        let cookies: Vec<&str> = ck_res
            .header_entries
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(cookies, vec!["a=1; Path=/", "b=2; Path=/"]);

        // 4. Streaming download_to_file and upload_from_file over HTTP/3.
        let temp_dir = std::env::temp_dir().join(format!(
            "unireq_h3_stream_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let dl_path = temp_dir.join("h3_blob.bin");

        let dl_events = Arc::new(Mutex::new(Vec::new()));
        let dl_res = client
            .download_to_file(
                HttpRequest {
                    url: format!("https://localhost:{port}/blob.bin"),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                },
                dl_path.to_string_lossy().into_owned(),
                Some(Box::new(RecordingProgress {
                    events: Arc::clone(&dl_events),
                })),
            )
            .expect("HTTP/3 download_to_file");
        assert_eq!(dl_res.status, 200);
        assert_eq!(dl_res.http_version, crate::HttpProtocol::Http3);
        assert_eq!(dl_res.bytes_written, payload.len() as u64);
        assert_eq!(std::fs::read(&dl_path).expect("read h3 blob"), payload);
        assert!(dl_events.lock().unwrap().len() >= 3);

        let ul_events = Arc::new(Mutex::new(Vec::new()));
        let ul_res = client
            .upload_from_file(
                HttpRequest {
                    url: format!("https://localhost:{port}/upload.bin"),
                    method: HttpMethod::Put,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: None,
                },
                dl_path.to_string_lossy().into_owned(),
                Some(Box::new(RecordingProgress {
                    events: Arc::clone(&ul_events),
                })),
            )
            .expect("HTTP/3 upload_from_file");
        assert_eq!(ul_res.status, 201);
        assert_eq!(ul_res.http_version, crate::HttpProtocol::Http3);
        assert_eq!(ul_res.body, b"h3-uploaded");
        assert!(ul_events.lock().unwrap().len() >= 3);

        let _ = std::fs::remove_dir_all(&temp_dir);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "all HTTP/3 requests and file streams must multiplex over a single QUIC connection"
        );
    }

    #[test]
    fn http3_enforces_spki_pinning_mtls_and_rejects_untrusted_ca_without_fallback() {
        use base64::Engine;

        let (port, _, _server) = spawn_h3_server(test_server_config_owned(), 6, Vec::new());

        // 1. Untrusted CA in Http3Preferred mode MUST return TlsError (never mask via TCP fallback).
        let untrusted_pref_client = Client::with_options(crate::ClientOptions {
            timeout_ms: Some(5_000),
            connect_timeout_ms: Some(1_000),
            http_version_policy: Some(crate::HttpVersionPolicy::Http3Preferred),
            ..Default::default()
        });
        let err = untrusted_pref_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/untrusted"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("untrusted CA over QUIC must fail");
        assert!(
            matches!(err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError without fallback, got {err:?}"
        );

        // 2. SPKI pinning over HTTP/3: matching pin succeeds, wrong pin returns TlsError.
        let valid_pin = test_server_spki_pin();
        let wrong_pin = format!(
            "sha256/{}",
            base64::engine::general_purpose::STANDARD.encode([0x55u8; 32])
        );
        let h3_opts = crate::ClientOptions {
            timeout_ms: Some(5_000),
            http_version_policy: Some(crate::HttpVersionPolicy::Http3Only),
            ..Default::default()
        };

        let ok_pin_client = Client::build_full(
            h3_opts.clone(),
            CertVerifierSource::CustomRootStore(test_root_store()),
            Some(crate::tls::parse_spki_pins(&[valid_pin]).expect("valid pin")),
            None,
        )
        .expect("pinned H3 client");
        let pin_res = ok_pin_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/spki-ok"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("matching SPKI pin over HTTP/3 must succeed");
        assert_eq!(pin_res.http_version, crate::HttpProtocol::Http3);

        let bad_pin_client = Client::build_full(
            h3_opts.clone(),
            CertVerifierSource::CustomRootStore(test_root_store()),
            Some(crate::tls::parse_spki_pins(&[wrong_pin]).expect("wrong pin")),
            None,
        )
        .expect("wrong-pin H3 client");
        let pin_err = bad_pin_client
            .send(HttpRequest {
                url: format!("https://localhost:{port}/spki-bad"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("mismatched SPKI pin over HTTP/3 must fail");
        assert!(
            matches!(pin_err, HttpError::TlsError { .. }),
            "expected TlsError on H3 SPKI mismatch, got {pin_err:?}"
        );

        // 3. mTLS over HTTP/3: valid client identity succeeds, missing cert rejected.
        let mut client_ca_store = RootCertStore::empty();
        client_ca_store
            .add(CertificateDer::from_pem_slice(TEST_CLIENT_CA_CERT_PEM).expect("client CA"))
            .expect("add client CA");
        let provider = ring_crypto_provider();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_ca_store),
            Arc::clone(&provider),
        )
        .build()
        .expect("client verifier");
        let server_cert =
            CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM).expect("server cert");
        let server_key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("server key");
        let mtls_server_tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![server_cert], server_key)
            .expect("mTLS QUIC server config");

        let (mtls_port, _, _mtls_server) = spawn_h3_server(mtls_server_tls, 4, Vec::new());

        let mtls_client = Client::build_full(
            h3_opts.clone(),
            CertVerifierSource::CustomRootStore(test_root_store()),
            None,
            Some(
                crate::tls::parse_client_identity_pem(TEST_CLIENT_CERT_PEM, TEST_CLIENT_KEY_PEM)
                    .expect("client identity"),
            ),
        )
        .expect("mTLS H3 client");
        let mtls_res = mtls_client
            .send(HttpRequest {
                url: format!("https://localhost:{mtls_port}/mtls-h3"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("mTLS over HTTP/3 should succeed");
        assert_eq!(mtls_res.status, 200);
        assert_eq!(mtls_res.http_version, crate::HttpProtocol::Http3);

        let no_cert_h3 = Client::build_full(
            h3_opts,
            CertVerifierSource::CustomRootStore(test_root_store()),
            None,
            None,
        )
        .expect("no-cert H3 client");
        let mtls_err = no_cert_h3
            .send(HttpRequest {
                url: format!("https://localhost:{mtls_port}/mtls-h3"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect_err("missing client cert over QUIC mTLS must fail");
        assert!(
            matches!(mtls_err, HttpError::TlsError { .. }),
            "expected HttpError::TlsError on QUIC mTLS rejection, got {mtls_err:?}"
        );
    }

    #[test]
    fn alt_svc_header_upgrades_auto_client_from_http2_to_http3() {
        use bytes::Bytes;
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio_rustls::TlsAcceptor;

        // 1. Start local QUIC HTTP/3 server on an ephemeral UDP port.
        let (quic_port, _, _h3_server) = spawn_h3_server(test_server_config_owned(), 4, Vec::new());

        // 2. Start local HTTP/2 server advertising `Alt-Svc: h3=":<quic_port>"; ma=60`.
        let std_listener = TcpListener::bind("127.0.0.1:0").expect("bind H2 listener");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let tcp_port = std_listener.local_addr().expect("addr").port();
        let acceptor = TlsAcceptor::from(test_alpn_server_config(vec![b"h2".to_vec()]));

        let _h2_server = crate::runtime::shared_runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await
            {
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_string();
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("alt-svc", format!("h3=\":{quic_port}\"; ma=60"))
                            .body(Full::new(Bytes::from(format!("h2:{path}"))))
                            .expect("h2 alt-svc resp"),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            }
        });

        let client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Auto),
                ..Default::default()
            },
        )
        .expect("Auto client");

        // Request 1 hits H2 and caches `Alt-Svc: h3=":<quic_port>"`.
        let r1 = client
            .send(HttpRequest {
                url: format!("https://localhost:{tcp_port}/step1"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("first Auto request should succeed over H2");
        assert_eq!(r1.http_version, crate::HttpProtocol::Http2);
        assert_eq!(r1.body, b"h2:/step1");

        // Request 2 on the same origin URL automatically upgrades to HTTP/3 (QUIC).
        let r2 = client
            .send(HttpRequest {
                url: format!("https://localhost:{tcp_port}/step2"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("second Auto request should upgrade to HTTP/3 via Alt-Svc");
        assert_eq!(r2.http_version, crate::HttpProtocol::Http3);
        assert_eq!(r2.body, b"h3:/step2");
    }

    #[test]
    fn http3_preferred_falls_back_to_tcp_http2_when_udp_unreachable() {
        // TCP-only HTTP/2 server (no UDP socket listening on this port).
        let (tcp_port, _, _h2_server) =
            spawn_dual_h2_h1_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()], 4, 0);

        let client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                connect_timeout_ms: Some(300),
                http_version_policy: Some(crate::HttpVersionPolicy::Http3Preferred),
                ..Default::default()
            },
        )
        .expect("Http3Preferred client");

        // First request attempts QUIC briefly (300ms budget), falls back to TCP HTTP/2, and caches UDP cooldown.
        let r1 = client
            .send(HttpRequest {
                url: format!("https://localhost:{tcp_port}/fallback-1"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("Http3Preferred must fall back cleanly to TCP HTTP/2");
        assert_eq!(r1.status, 200);
        assert_eq!(r1.http_version, crate::HttpProtocol::Http2);
        assert_eq!(r1.body, b"ok:/fallback-1");

        // Second request skips QUIC immediately via the 60s UDP cooldown cache.
        let started = std::time::Instant::now();
        let r2 = client
            .send(HttpRequest {
                url: format!("https://localhost:{tcp_port}/fallback-2"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("second request should reuse TCP HTTP/2 immediately");
        assert_eq!(r2.status, 200);
        assert_eq!(r2.http_version, crate::HttpProtocol::Http2);
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "cooldown should skip QUIC retry delay, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn sse_streams_over_http2_and_http3_resets_idle_timeout_and_early_stop_preserves_connection() {
        use std::pin::Pin;
        use std::sync::Mutex;
        use std::task::{Context, Poll};

        use bytes::Bytes;
        use http_body::{Body, Frame};
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio_rustls::TlsAcceptor;

        struct TestChannelBody(tokio::sync::mpsc::Receiver<Frame<Bytes>>);
        impl Body for TestChannelBody {
            type Data = Bytes;
            type Error = std::convert::Infallible;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                self.0.poll_recv(cx).map(|opt| opt.map(Ok))
            }
        }

        struct CollectingSseListener {
            events: Arc<Mutex<Vec<crate::SseEvent>>>,
            stop_after: usize,
            opened_proto: Arc<Mutex<Option<crate::HttpProtocol>>>,
        }

        impl crate::SseListener for CollectingSseListener {
            fn on_open(
                &self,
                _status: u16,
                _headers: HashMap<String, String>,
                http_version: crate::HttpProtocol,
            ) {
                *self.opened_proto.lock().unwrap() = Some(http_version);
            }

            fn on_event(&self, event: crate::SseEvent) -> bool {
                let mut guard = self.events.lock().unwrap();
                guard.push(event);
                guard.len() < self.stop_after
            }
        }

        // Build deliberate split-byte UTF-8 SSE chunks ("こんにちは🚀" split mid-codepoint).
        let utf8_line = "event: delta\nid: id-1\ndata: こんにちは🚀\n\n".as_bytes();
        let split_at = "event: delta\nid: id-1\ndata: ".len() + 2; // middle of 'こ' (3-byte UTF-8)
        let part_a = Bytes::copy_from_slice(&utf8_line[..split_at]);
        let part_b = Bytes::copy_from_slice(&utf8_line[split_at..]);

        // --- Part 1: HTTP/2 SSE + idle timeout reset via heartbeat + early stop preserves single TCP conn ---
        let std_listener = TcpListener::bind("127.0.0.1:0").expect("bind H2 SSE listener");
        std_listener.set_nonblocking(true).expect("nonblocking");
        let h2_port = std_listener.local_addr().expect("addr").port();
        let h2_accepted = Arc::new(AtomicUsize::new(0));
        let h2_accepted_clone = Arc::clone(&h2_accepted);
        let acceptor = TlsAcceptor::from(test_alpn_server_config(vec![b"h2".to_vec()]));

        let pa = part_a.clone();
        let pb = part_b.clone();
        let _h2_server = crate::runtime::shared_runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
            for _ in 0..4 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                h2_accepted_clone.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let pa_c = pa.clone();
                let pb_c = pb.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let pa_r = pa_c.clone();
                        let pb_r = pb_c.clone();
                        async move {
                            let path = req.uri().path().to_string();
                            let (tx, rx) = tokio::sync::mpsc::channel::<Frame<Bytes>>(8);
                            if path == "/sse" {
                                tokio::spawn(async move {
                                    // Send keep-alive heartbeats every 90ms (exceeds 200ms total, stays under 200ms idle!)
                                    let _ = tx.send(Frame::data(Bytes::from_static(b": keep-alive\n\n"))).await;
                                    tokio::time::sleep(Duration::from_millis(90)).await;
                                    let _ = tx.send(Frame::data(pa_r)).await;
                                    tokio::time::sleep(Duration::from_millis(90)).await;
                                    let _ = tx.send(Frame::data(pb_r)).await;
                                    tokio::time::sleep(Duration::from_millis(90)).await;
                                    let _ = tx
                                        .send(Frame::data(Bytes::from_static(
                                            b"data: second\n\n",
                                        )))
                                        .await;
                                    // Keep stream open with more data so early stop triggers RST_STREAM
                                    tokio::time::sleep(Duration::from_millis(120)).await;
                                    let _ = tx
                                        .send(Frame::data(Bytes::from_static(
                                            b"data: third-never-consumed\n\n",
                                        )))
                                        .await;
                                });
                            } else {
                                let _ = tx
                                    .send(Frame::data(Bytes::from_static(b"after-sse-ok")))
                                    .await;
                            }
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .header("content-type", "text/event-stream")
                                    .body(TestChannelBody(rx))
                                    .expect("h2 sse resp"),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let h2_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Http2Only),
                ..Default::default()
            },
        )
        .expect("H2 client");

        let h2_events = Arc::new(Mutex::new(Vec::new()));
        let h2_opened = Arc::new(Mutex::new(None));
        let h2_res = h2_client
            .stream_sse_events(
                HttpRequest {
                    url: format!("https://localhost:{h2_port}/sse"),
                    method: HttpMethod::Post,
                    headers: HashMap::new(),
                    body: Some(b"{\"prompt\":\"hi\"}".to_vec()),
                    timeout_ms: Some(2_000),
                },
                Box::new(CollectingSseListener {
                    events: Arc::clone(&h2_events),
                    stop_after: 2,
                    opened_proto: Arc::clone(&h2_opened),
                }),
                Some(200),
                None,
            )
            .expect("H2 SSE should succeed with heartbeat idle resets and early stop");

        assert_eq!(h2_res.status, 200);
        assert_eq!(h2_res.http_version, crate::HttpProtocol::Http2);
        assert_eq!(h2_res.events_delivered, 2);
        assert_eq!(*h2_opened.lock().unwrap(), Some(crate::HttpProtocol::Http2));
        {
            let evs = h2_events.lock().unwrap();
            assert_eq!(evs.len(), 2);
            assert_eq!(evs[0].event, "delta");
            assert_eq!(evs[0].data, "こんにちは🚀");
            assert_eq!(evs[0].id.as_deref(), Some("id-1"));
            assert_eq!(evs[1].event, "message");
            assert_eq!(evs[1].data, "second");
            assert_eq!(evs[1].id.as_deref(), Some("id-1"));
        }

        // Subsequent request MUST reuse the exact same HTTP/2 TLS 1.3 connection (accepted == 1)!
        let follow_h2 = h2_client
            .send(HttpRequest {
                url: format!("https://localhost:{h2_port}/after"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("follow-up H2 GET must reuse connection after SSE early stop");
        assert_eq!(follow_h2.body, b"after-sse-ok");
        assert_eq!(h2_accepted.load(Ordering::SeqCst), 1);

        // --- Part 2: HTTP/3 (QUIC) SSE + early stop preserves single QUIC connection ---
        let mut h3_tls = test_server_config_owned();
        h3_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(h3_tls))
            .expect("h3 server crypto");
        let quinn_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let h3_accepted = Arc::new(AtomicUsize::new(0));
        let h3_accepted_clone = Arc::clone(&h3_accepted);
        let (h3_port_tx, h3_port_rx) = std::sync::mpsc::channel();

        let _h3_server = crate::runtime::shared_runtime().spawn(async move {
            let ep = quinn::Endpoint::server(
                quinn_srv_cfg,
                "127.0.0.1:0".parse().expect("loopback"),
            )
            .expect("bind H3 SSE server");
            let _ = h3_port_tx.send(ep.local_addr().expect("addr").port());

            for _ in 0..4 {
                let Some(incoming) = ep.accept().await else {
                    break;
                };
                let accepted_inner = Arc::clone(&h3_accepted_clone);
                let pa_c = part_a.clone();
                let pb_c = part_b.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    accepted_inner.fetch_add(1, Ordering::SeqCst);
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let pa_r = pa_c.clone();
                        let pb_r = pb_c.clone();
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let path = req.uri().path().to_string();
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/event-stream")
                                .body(())
                                .expect("h3 resp");
                            if stream.send_response(resp).await.is_err() {
                                return;
                            }
                            if path == "/sse" {
                                let _ = stream.send_data(Bytes::from_static(b": hb\n\n")).await;
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = stream.send_data(pa_r).await;
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = stream.send_data(pb_r).await;
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = stream
                                    .send_data(Bytes::from_static(b"data: h3-second\n\n"))
                                    .await;
                                tokio::time::sleep(Duration::from_millis(120)).await;
                                let _ = stream
                                    .send_data(Bytes::from_static(b"data: h3-third\n\n"))
                                    .await;
                            } else {
                                let _ = stream.send_data(Bytes::from_static(b"h3-after-sse")).await;
                            }
                            let _ = stream.finish().await;
                        });
                    }
                });
            }
        });

        let h3_port = h3_port_rx.recv_timeout(Duration::from_secs(5)).expect("h3 port");
        let h3_client = Client::with_custom_root_pem_and_options(
            TEST_CA_CERT_PEM.to_vec(),
            crate::ClientOptions {
                timeout_ms: Some(5_000),
                http_version_policy: Some(crate::HttpVersionPolicy::Http3Only),
                ..Default::default()
            },
        )
        .expect("H3 client");

        let h3_events = Arc::new(Mutex::new(Vec::new()));
        let h3_opened = Arc::new(Mutex::new(None));
        let h3_res = h3_client
            .stream_sse_events(
                HttpRequest {
                    url: format!("https://localhost:{h3_port}/sse"),
                    method: HttpMethod::Get,
                    headers: HashMap::new(),
                    body: None,
                    timeout_ms: Some(2_000),
                },
                Box::new(CollectingSseListener {
                    events: Arc::clone(&h3_events),
                    stop_after: 2,
                    opened_proto: Arc::clone(&h3_opened),
                }),
                Some(200),
                None,
            )
            .expect("H3 SSE should succeed");

        assert_eq!(h3_res.http_version, crate::HttpProtocol::Http3);
        assert_eq!(h3_res.events_delivered, 2);
        {
            let evs = h3_events.lock().unwrap();
            assert_eq!(evs[0].data, "こんにちは🚀");
            assert_eq!(evs[1].data, "h3-second");
        }

        let follow_h3 = h3_client
            .send(HttpRequest {
                url: format!("https://localhost:{h3_port}/after"),
                method: HttpMethod::Get,
                headers: HashMap::new(),
                body: None,
                timeout_ms: None,
            })
            .expect("follow-up H3 GET must reuse QUIC connection after SSE early stop");
        assert_eq!(follow_h3.http_version, crate::HttpProtocol::Http3);
        assert_eq!(follow_h3.body, b"h3-after-sse");
        assert_eq!(h3_accepted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn sse_non_2xx_response_preserves_status_and_error_body() {
        struct NoopSseListener;
        impl crate::SseListener for NoopSseListener {
            fn on_open(
                &self,
                _status: u16,
                _headers: HashMap<String, String>,
                _http_version: crate::HttpProtocol,
            ) {
            }
            fn on_event(&self, _event: crate::SseEvent) -> bool {
                true
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let port = listener.local_addr().expect("addr").port();
        let server_cfg = test_server_config();

        let server_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let conn = ServerConnection::new(server_cfg).expect("conn");
            let mut tls = StreamOwned::new(conn, tcp);
            let mut leftover = Vec::new();
            let req = read_http_request(&mut tls, &mut leftover).expect("read req");
            assert_eq!(
                req.headers.get("accept").map(String::as_str),
                Some("text/event-stream")
            );
            write_http_response(
                &mut tls,
                401,
                &[("Content-Type", "application/json")],
                br#"{"error":"invalid_api_key"}"#,
            );
        });

        let client = test_client(5_000);
        let res = client
            .stream_sse_events(
                HttpRequest {
                    url: format!("https://localhost:{port}/v1/chat"),
                    method: HttpMethod::Post,
                    headers: HashMap::new(),
                    body: Some(b"{}".to_vec()),
                    timeout_ms: None,
                },
                Box::new(NoopSseListener),
                None,
                None,
            )
            .expect("non-2xx SSE should return SseStreamResult with error body");
        assert_eq!(res.status, 401);
        assert_eq!(res.events_delivered, 0);
        assert_eq!(
            res.non_sse_body.as_deref(),
            Some(&br#"{"error":"invalid_api_key"}"#[..])
        );

        server_handle.join().expect("server panicked");
    }
}
