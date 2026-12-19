mod client;
mod tls;
mod types;

pub use client::{Client, DEFAULT_TIMEOUT_MS};
pub use types::{HttpError, HttpMethod, HttpRequest, HttpResponse};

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
}
