use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ureq::Agent;
use ureq::config::{Config, RedirectAuthHeaders};
use ureq::http::header::{CONTENT_LENGTH, HeaderName, HeaderValue};
use ureq::http::{HeaderMap, Method, Request, Response, Uri};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::Connector;

use crate::cancel::{ActiveTokenGuard, CancellableTcpConnector, CancellationToken};
use crate::tls::{
    CertVerifierSource, ClientIdentity, Tls13Connector, build_tls13_client_config,
    parse_client_identity_pem, parse_root_store_from_pem, parse_spki_pins,
};
use crate::types::{
    ClientOptions, DownloadResult, HttpError, HttpHeader, HttpRequest, HttpResponse,
    TransferProgress,
};

/// Default total request timeout (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default safety cap for response bodies read into memory (64 MiB).
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Fixed streaming chunk size (64 KiB) for file-backed transfers.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Validates that `url` is a well-formed `https://` URI with a non-empty host.
///
/// Plaintext `http://` and any other non-HTTPS schemes are rejected immediately
/// with `HttpError::InsecureUrl` before any DNS lookup or socket connection occurs.
pub(crate) fn validate_https_url(url: &str) -> Result<Uri, HttpError> {
    if url.is_empty() {
        return Err(HttpError::InvalidUrl {
            reason: "URL must not be empty".to_string(),
        });
    }

    // Explicitly reject `http://` or `http:` before general URI parsing so malformed
    // plaintext URLs are still reported as `InsecureUrl`.
    if url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || url.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("http:"))
    {
        return Err(HttpError::InsecureUrl {
            reason: "plaintext HTTP ('http://') is forbidden; only 'https://' is allowed"
                .to_string(),
        });
    }

    // Reject any other explicit non-HTTPS scheme (`ftp://`, `ws://`, `file://`, etc.).
    if let Some((scheme_prefix, _)) = url.split_once("://") {
        let is_valid_scheme = scheme_prefix
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));

        if is_valid_scheme && !scheme_prefix.eq_ignore_ascii_case("https") {
            return Err(HttpError::InsecureUrl {
                reason: format!(
                    "scheme '{scheme_prefix}://' is forbidden; only 'https://' is allowed"
                ),
            });
        }
    }

    let uri: Uri = url.parse().map_err(|e| HttpError::InvalidUrl {
        reason: format!("invalid URL: {e}"),
    })?;

    match uri.scheme() {
        Some(scheme) if scheme.as_str().eq_ignore_ascii_case("https") => {}
        Some(scheme) => {
            return Err(HttpError::InsecureUrl {
                reason: format!("scheme '{scheme}' is forbidden; only 'https://' is allowed"),
            });
        }
        None => {
            return Err(HttpError::InvalidUrl {
                reason: "URL must include the 'https://' scheme".to_string(),
            });
        }
    }

    match uri.authority() {
        Some(authority) if !authority.host().is_empty() => Ok(uri),
        _ => Err(HttpError::InvalidUrl {
            reason: "URL is missing a host".to_string(),
        }),
    }
}

fn validate_headers(
    headers: &HashMap<String, String>,
) -> Result<Vec<(HeaderName, HeaderValue)>, HttpError> {
    let mut validated = Vec::with_capacity(headers.len());
    for (key, value) in headers {
        let name = HeaderName::from_bytes(key.as_bytes()).map_err(|e| HttpError::InvalidHeader {
            reason: format!("invalid header name '{key}': {e}"),
        })?;
        let val = HeaderValue::from_str(value).map_err(|e| HttpError::InvalidHeader {
            reason: format!("invalid value for header '{key}': {e}"),
        })?;
        validated.push((name, val));
    }
    Ok(validated)
}

fn extract_response_headers(
    header_map: &HeaderMap,
) -> (HashMap<String, String>, Vec<HttpHeader>) {
    let mut headers = HashMap::with_capacity(header_map.len());
    let mut header_entries = Vec::with_capacity(header_map.len());
    for (name, value) in header_map {
        let key = name.as_str().to_string();
        let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
        header_entries.push(HttpHeader {
            name: key.clone(),
            value: val.clone(),
        });
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
    (headers, header_entries)
}

/// Reader adapter reporting upload progress in bounded chunks.
struct ProgressReader<'a, R: Read> {
    inner: R,
    total_bytes: Option<u64>,
    transferred: u64,
    progress: Option<&'a dyn TransferProgress>,
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max_len = buf.len().min(STREAM_CHUNK_BYTES);
        let n = self.inner.read(&mut buf[..max_len])?;
        if n > 0 {
            self.transferred = self.transferred.saturating_add(n as u64);
            if let Some(cb) = self.progress {
                cb.on_progress(self.transferred, self.total_bytes);
            }
        }
        Ok(n)
    }
}

/// Synchronous, connection-pooled HTTPS client enforcing TLS 1.3.
///
/// Designed to be called from background threads/dispatchers on mobile platforms
/// (e.g. `Dispatchers.IO` on Android, `Task.detached` / actor executor on iOS).
#[derive(uniffi::Object)]
pub struct Client {
    agent: Agent,
    default_timeout_ms: u64,
    max_response_body_bytes: u64,
}

impl Client {
    pub(crate) fn build_full(
        options: ClientOptions,
        verifier: CertVerifierSource,
        spki_pins: Option<Vec<[u8; 32]>>,
        client_identity: Option<ClientIdentity>,
    ) -> Result<Self, HttpError> {
        let default_timeout_ms = options.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        let max_response_body_bytes = options
            .max_response_body_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BODY_BYTES);

        let mut cfg = Config::builder()
            .https_only(true)
            .http_status_as_error(false)
            .redirect_auth_headers(RedirectAuthHeaders::Never)
            .timeout_global(Some(Duration::from_millis(default_timeout_ms)));

        if let Some(connect_ms) = options.connect_timeout_ms {
            cfg = cfg.timeout_connect(Some(Duration::from_millis(connect_ms)));
        }
        if let Some(read_ms) = options.read_timeout_ms {
            cfg = cfg.timeout_per_read(Some(Duration::from_millis(read_ms)));
        }
        if let Some(max_redirects) = options.max_redirects {
            cfg = cfg.max_redirects(max_redirects);
            if max_redirects == 0 {
                cfg = cfg.max_redirects_will_error(false);
            }
        }
        if let Some(ref ua) = options.user_agent {
            cfg = cfg.user_agent(ua.as_str());
        }

        let config = cfg.build();
        let tls_config = build_tls13_client_config(verifier, spki_pins, client_identity)?;
        let connector = ()
            .chain(CancellableTcpConnector::default())
            .chain(Tls13Connector::new(tls_config));

        let agent = Agent::with_parts(config, connector, DefaultResolver::default());

        Ok(Self {
            agent,
            default_timeout_ms,
            max_response_body_bytes,
        })
    }

    pub(crate) fn build_with_verifier(
        default_timeout_ms: u64,
        verifier: CertVerifierSource,
    ) -> Self {
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Self::build_full(options, verifier, None, None)
            .expect("default WebPKI / custom root store TLS 1.3 config is valid")
    }

    fn run_request<B: ureq::AsSendBody>(
        &self,
        method: Method,
        uri: Uri,
        headers: &[(HeaderName, HeaderValue)],
        body: B,
        timeout_ms: Option<u64>,
    ) -> Result<Response<ureq::Body>, ureq::Error> {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(header_map) = builder.headers_mut() {
            for (name, value) in headers {
                header_map.append(name.clone(), value.clone());
            }
        }

        let mut req = builder.body(body)?;
        if let Some(ms) = timeout_ms {
            req = self
                .agent
                .configure_request(req)
                .timeout_global(Some(Duration::from_millis(ms)))
                .build();
        }

        self.agent.run(req)
    }

    fn execute_request(
        &self,
        request: HttpRequest,
        token: Option<Arc<CancellationToken>>,
    ) -> Result<HttpResponse, HttpError> {
        if let Some(ref tok) = token
            && tok.is_cancelled()
        {
            return Err(HttpError::Cancelled {
                reason: "request was cancelled before execution".to_string(),
            });
        }

        let uri = validate_https_url(&request.url)?;
        let validated_headers = validate_headers(&request.headers)?;

        let effective_timeout_ms = request.timeout_ms.unwrap_or(self.default_timeout_ms);
        if effective_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "request timeout is 0ms".to_string(),
            });
        }

        let _guard = token.as_ref().map(|t| ActiveTokenGuard::enter(Arc::clone(t)));

        let method = request.method.as_http_method();
        let result = if let Some(body_bytes) = request.body {
            self.run_request(method, uri, &validated_headers, body_bytes, request.timeout_ms)
        } else if request.method.expects_body_by_default() {
            self.run_request(
                method,
                uri,
                &validated_headers,
                Vec::<u8>::new(),
                request.timeout_ms,
            )
        } else {
            self.run_request(method, uri, &validated_headers, (), request.timeout_ms)
        };

        let mut response = match result {
            Ok(resp) => resp,
            Err(err) => {
                if token.as_ref().is_some_and(|t| t.is_cancelled()) {
                    return Err(HttpError::Cancelled {
                        reason: "request cancelled during network I/O".to_string(),
                    });
                }
                return Err(map_ureq_error(err));
            }
        };

        let status = response.status().as_u16();
        let (headers, header_entries) = extract_response_headers(response.headers());

        let body = match response
            .body_mut()
            .with_config()
            .limit(self.max_response_body_bytes)
            .read_to_vec()
        {
            Ok(bytes) => bytes,
            Err(err) => {
                if token.as_ref().is_some_and(|t| t.is_cancelled()) {
                    return Err(HttpError::Cancelled {
                        reason: "request cancelled while reading response body".to_string(),
                    });
                }
                return Err(map_ureq_error(err));
            }
        };

        Ok(HttpResponse {
            status,
            headers,
            header_entries,
            body,
        })
    }
}

#[uniffi::export]
impl Client {
    /// Creates a new `Client` with the default 30-second timeout and `webpki-roots`.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Self::with_timeout(DEFAULT_TIMEOUT_MS)
    }

    /// Creates a new `Client` with a custom default timeout in milliseconds.
    #[uniffi::constructor]
    pub fn with_timeout(default_timeout_ms: u64) -> Arc<Self> {
        Arc::new(Self::build_with_verifier(
            default_timeout_ms,
            CertVerifierSource::WebPkiRoots,
        ))
    }

    /// Creates a new `Client` with custom `ClientOptions` and `webpki-roots`.
    #[uniffi::constructor]
    pub fn with_options(options: ClientOptions) -> Arc<Self> {
        Arc::new(
            Self::build_full(options, CertVerifierSource::WebPkiRoots, None, None)
                .expect("default WebPKI TLS 1.3 config is valid"),
        )
    }

    /// Creates a new `Client` trusting only the provided PEM-encoded Root CA certificate(s).
    ///
    /// Keeps strict TLS 1.3 enforcement and full X.509 certificate chain / SAN verification,
    /// enabling Root CA pinning in production or trusting a private/mock CA during integration tests.
    #[uniffi::constructor]
    pub fn with_custom_root_pem(
        root_ca_pem: Vec<u8>,
        default_timeout_ms: u64,
    ) -> Result<Arc<Self>, HttpError> {
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Self::with_custom_root_pem_and_options(root_ca_pem, options)
    }

    /// Creates a new `Client` with custom PEM Root CA certificate(s) and `ClientOptions`.
    #[uniffi::constructor]
    pub fn with_custom_root_pem_and_options(
        root_ca_pem: Vec<u8>,
        options: ClientOptions,
    ) -> Result<Arc<Self>, HttpError> {
        let root_store = parse_root_store_from_pem(&root_ca_pem)?;
        Ok(Arc::new(Self::build_full(
            options,
            CertVerifierSource::CustomRootStore(root_store),
            None,
            None,
        )?))
    }

    /// Creates a new `Client` using the host OS native certificate verifier
    /// (`SecTrust` on iOS/macOS, `X509TrustManager` on Android) with strict TLS 1.3 enforcement.
    #[uniffi::constructor]
    pub fn with_platform_verifier(default_timeout_ms: u64) -> Result<Arc<Self>, HttpError> {
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Self::with_platform_verifier_and_options(options)
    }

    /// Creates a new `Client` using the host OS native certificate verifier and custom `ClientOptions`.
    #[uniffi::constructor]
    pub fn with_platform_verifier_and_options(
        options: ClientOptions,
    ) -> Result<Arc<Self>, HttpError> {
        #[cfg(feature = "platform-verifier")]
        {
            Ok(Arc::new(Self::build_full(
                options,
                CertVerifierSource::PlatformVerifier,
                None,
                None,
            )?))
        }
        #[cfg(not(feature = "platform-verifier"))]
        {
            let _ = options;
            Err(HttpError::TlsError {
                reason: "unireq was compiled without the 'platform-verifier' feature".to_string(),
            })
        }
    }

    /// Creates a new `Client` using `webpki-roots` plus SPKI SHA-256 public key pinning.
    ///
    /// Each pin must be formatted as `"sha256/<base64>"`. Pass multiple pins to include backup pins.
    #[uniffi::constructor]
    pub fn with_spki_pins(
        spki_sha256_pins: Vec<String>,
        default_timeout_ms: u64,
    ) -> Result<Arc<Self>, HttpError> {
        let pins = parse_spki_pins(&spki_sha256_pins)?;
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Ok(Arc::new(Self::build_full(
            options,
            CertVerifierSource::WebPkiRoots,
            Some(pins),
            None,
        )?))
    }

    /// Creates a new `Client` using custom PEM Root CA(s) plus SPKI SHA-256 public key pinning.
    #[uniffi::constructor]
    pub fn with_custom_root_and_spki_pins(
        root_ca_pem: Vec<u8>,
        spki_sha256_pins: Vec<String>,
        default_timeout_ms: u64,
    ) -> Result<Arc<Self>, HttpError> {
        let root_store = parse_root_store_from_pem(&root_ca_pem)?;
        let pins = parse_spki_pins(&spki_sha256_pins)?;
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Ok(Arc::new(Self::build_full(
            options,
            CertVerifierSource::CustomRootStore(root_store),
            Some(pins),
            None,
        )?))
    }

    /// Creates a new `Client` configured for mutual TLS (mTLS) with a PEM client certificate chain
    /// and private key, optionally pinning a custom server Root CA PEM.
    #[uniffi::constructor]
    pub fn with_client_identity(
        cert_chain_pem: Vec<u8>,
        private_key_pem: Vec<u8>,
        root_ca_pem: Option<Vec<u8>>,
        default_timeout_ms: u64,
    ) -> Result<Arc<Self>, HttpError> {
        let identity = parse_client_identity_pem(&cert_chain_pem, &private_key_pem)?;
        let verifier = match root_ca_pem {
            Some(pem) => CertVerifierSource::CustomRootStore(parse_root_store_from_pem(&pem)?),
            None => CertVerifierSource::WebPkiRoots,
        };
        let options = ClientOptions {
            timeout_ms: Some(default_timeout_ms),
            ..ClientOptions::default()
        };
        Ok(Arc::new(Self::build_full(
            options,
            verifier,
            None,
            Some(identity),
        )?))
    }

    /// Returns the client's default request timeout in milliseconds.
    pub fn default_timeout_ms(&self) -> u64 {
        self.default_timeout_ms
    }

    /// Executes an HTTPS request synchronously over TLS 1.3 and returns the raw response.
    pub fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.execute_request(request, None)
    }

    /// Executes an HTTPS request synchronously over TLS 1.3 with cooperative cancellation.
    pub fn send_cancellable(
        &self,
        request: HttpRequest,
        token: Arc<CancellationToken>,
    ) -> Result<HttpResponse, HttpError> {
        self.execute_request(request, Some(token))
    }

    /// Streams an HTTPS response body directly to `destination_path` in fixed 64 KiB chunks
    /// without buffering the entire payload in memory across FFI.
    pub fn download_to_file(
        &self,
        request: HttpRequest,
        destination_path: String,
        progress: Option<Box<dyn TransferProgress>>,
    ) -> Result<DownloadResult, HttpError> {
        let uri = validate_https_url(&request.url)?;
        let validated_headers = validate_headers(&request.headers)?;

        let effective_timeout_ms = request.timeout_ms.unwrap_or(self.default_timeout_ms);
        if effective_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "request timeout is 0ms".to_string(),
            });
        }

        let dest = Path::new(&destination_path);
        let mut out_file = File::create(dest).map_err(|e| HttpError::NetworkError {
            reason: format!("failed to create destination file '{destination_path}': {e}"),
        })?;

        let method = request.method.as_http_method();
        let response_res = if let Some(body_bytes) = request.body {
            self.run_request(method, uri, &validated_headers, body_bytes, request.timeout_ms)
        } else if request.method.expects_body_by_default() {
            self.run_request(
                method,
                uri,
                &validated_headers,
                Vec::<u8>::new(),
                request.timeout_ms,
            )
        } else {
            self.run_request(method, uri, &validated_headers, (), request.timeout_ms)
        };

        let mut response = match response_res {
            Ok(resp) => resp,
            Err(err) => {
                drop(out_file);
                let _ = fs::remove_file(dest);
                return Err(map_ureq_error(err));
            }
        };

        let status = response.status().as_u16();
        let total_bytes = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let (headers, header_entries) = extract_response_headers(response.headers());

        let mut reader = response.body_mut().as_reader();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut bytes_written: u64 = 0;

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    drop(out_file);
                    let _ = fs::remove_file(dest);
                    return Err(map_io_error(e));
                }
            };

            let next_total = bytes_written.saturating_add(n as u64);
            if next_total > self.max_response_body_bytes {
                drop(out_file);
                let _ = fs::remove_file(dest);
                return Err(HttpError::ResponseTooLarge {
                    limit_bytes: self.max_response_body_bytes,
                    reason: format!(
                        "downloaded response exceeded limit of {} bytes",
                        self.max_response_body_bytes
                    ),
                });
            }

            if let Err(e) = out_file.write_all(&buf[..n]) {
                drop(out_file);
                let _ = fs::remove_file(dest);
                return Err(HttpError::NetworkError {
                    reason: format!("failed writing to '{destination_path}': {e}"),
                });
            }

            bytes_written = next_total;
            if let Some(ref cb) = progress {
                cb.on_progress(bytes_written, total_bytes);
            }
        }

        if let Err(e) = out_file.flush() {
            drop(out_file);
            let _ = fs::remove_file(dest);
            return Err(HttpError::NetworkError {
                reason: format!("failed flushing '{destination_path}': {e}"),
            });
        }

        Ok(DownloadResult {
            status,
            headers,
            header_entries,
            bytes_written,
        })
    }

    /// Streams `source_path` directly as the HTTPS request body in fixed 64 KiB chunks
    /// without buffering the file into a `Vec<u8>` across FFI.
    pub fn upload_from_file(
        &self,
        request: HttpRequest,
        source_path: String,
        progress: Option<Box<dyn TransferProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        let uri = validate_https_url(&request.url)?;
        let mut validated_headers = validate_headers(&request.headers)?;

        let effective_timeout_ms = request.timeout_ms.unwrap_or(self.default_timeout_ms);
        if effective_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "request timeout is 0ms".to_string(),
            });
        }

        let file = File::open(&source_path).map_err(|e| HttpError::NetworkError {
            reason: format!("failed to open source file '{source_path}': {e}"),
        })?;
        let file_len = file
            .metadata()
            .map_err(|e| HttpError::NetworkError {
                reason: format!("failed to stat source file '{source_path}': {e}"),
            })?
            .len();

        let has_content_length = validated_headers
            .iter()
            .any(|(name, _)| *name == CONTENT_LENGTH);
        if !has_content_length {
            let len_val = HeaderValue::from_str(&file_len.to_string()).map_err(|e| {
                HttpError::InvalidHeader {
                    reason: format!("invalid Content-Length: {e}"),
                }
            })?;
            validated_headers.push((CONTENT_LENGTH, len_val));
        }

        let mut reader = ProgressReader {
            inner: file,
            total_bytes: Some(file_len),
            transferred: 0,
            progress: progress.as_deref(),
        };

        let send_body = ureq::SendBody::from_reader(&mut reader);
        let method = request.method.as_http_method();
        let mut response = self
            .run_request(method, uri, &validated_headers, send_body, request.timeout_ms)
            .map_err(map_ureq_error)?;

        let status = response.status().as_u16();
        let (headers, header_entries) = extract_response_headers(response.headers());
        let body = response
            .body_mut()
            .with_config()
            .limit(self.max_response_body_bytes)
            .read_to_vec()
            .map_err(map_ureq_error)?;

        Ok(HttpResponse {
            status,
            headers,
            header_entries,
            body,
        })
    }
}

fn contains_rustls_error(io_err: &io::Error) -> bool {
    if let Some(inner) = io_err.get_ref() {
        if inner.is::<rustls::Error>() {
            return true;
        }
        let mut source = inner.source();
        while let Some(err) = source {
            if err.is::<rustls::Error>() {
                return true;
            }
            source = err.source();
        }
    }
    false
}

fn map_io_error(io_err: io::Error) -> HttpError {
    if contains_rustls_error(&io_err) {
        HttpError::TlsError {
            reason: io_err.to_string(),
        }
    } else if matches!(
        io_err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        HttpError::Timeout {
            reason: io_err.to_string(),
        }
    } else {
        HttpError::NetworkError {
            reason: io_err.to_string(),
        }
    }
}

fn map_ureq_error(err: ureq::Error) -> HttpError {
    match err {
        ureq::Error::RequireHttpsOnly(msg) => HttpError::InsecureUrl { reason: msg },
        ureq::Error::Timeout(timeout) => HttpError::Timeout {
            reason: format!("request timed out ({timeout})"),
        },
        ureq::Error::Tls(msg) => HttpError::TlsError {
            reason: msg.to_string(),
        },
        ureq::Error::BadUri(msg) => HttpError::InvalidUrl { reason: msg },
        ureq::Error::Http(e) => HttpError::InvalidHeader {
            reason: e.to_string(),
        },
        ureq::Error::BodyExceedsLimit(limit) => HttpError::ResponseTooLarge {
            limit_bytes: limit,
            reason: format!("response body exceeded configured limit of {limit} bytes"),
        },
        ureq::Error::Other(boxed) => {
            if boxed.is::<rustls::Error>() {
                HttpError::TlsError {
                    reason: boxed.to_string(),
                }
            } else {
                HttpError::NetworkError {
                    reason: boxed.to_string(),
                }
            }
        }
        ureq::Error::Io(io_err) => map_io_error(io_err),
        other => HttpError::NetworkError {
            reason: other.to_string(),
        },
    }
}
