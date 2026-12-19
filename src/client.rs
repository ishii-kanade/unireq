use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use ureq::Agent;
use ureq::config::Config;
use ureq::http::header::{HeaderName, HeaderValue};
use ureq::http::{Method, Request, Response, Uri};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{Connector, TcpConnector};

use crate::tls::{
    CertVerifierSource, Tls13Connector, build_tls13_client_config, parse_root_store_from_pem,
};
use crate::types::{HttpError, HttpRequest, HttpResponse};

/// Default total request timeout (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Safety cap for response bodies read into memory (64 MiB).
const MAX_RESPONSE_BODY_BYTES: u64 = 64 * 1024 * 1024;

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
                reason: format!(
                    "scheme '{scheme}' is forbidden; only 'https://' is allowed"
                ),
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

/// Synchronous, connection-pooled HTTPS client enforcing TLS 1.3.
///
/// Designed to be called from background threads/dispatchers on mobile platforms
/// (e.g. `Dispatchers.IO` on Android, `Task.detached` / actor executor on iOS).
#[derive(uniffi::Object)]
pub struct Client {
    agent: Agent,
    default_timeout_ms: u64,
}

impl Client {
    pub(crate) fn build_with_verifier(
        default_timeout_ms: u64,
        verifier: CertVerifierSource,
    ) -> Self {
        let config = Config::builder()
            .https_only(true)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_millis(default_timeout_ms)))
            .build();

        let tls_config = build_tls13_client_config(verifier);
        let connector = ()
            .chain(TcpConnector::default())
            .chain(Tls13Connector::new(tls_config));

        let agent = Agent::with_parts(config, connector, DefaultResolver::default());

        Self {
            agent,
            default_timeout_ms,
        }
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

    /// Creates a new `Client` trusting only the provided PEM-encoded Root CA certificate(s).
    ///
    /// Keeps strict TLS 1.3 enforcement and full X.509 certificate chain / SAN verification,
    /// enabling Root CA pinning in production or trusting a private/mock CA during integration tests.
    #[uniffi::constructor]
    pub fn with_custom_root_pem(
        root_ca_pem: Vec<u8>,
        default_timeout_ms: u64,
    ) -> Result<Arc<Self>, HttpError> {
        let root_store = parse_root_store_from_pem(&root_ca_pem)?;
        Ok(Arc::new(Self::build_with_verifier(
            default_timeout_ms,
            CertVerifierSource::CustomRootStore(root_store),
        )))
    }

    /// Returns the client's default request timeout in milliseconds.
    pub fn default_timeout_ms(&self) -> u64 {
        self.default_timeout_ms
    }

    /// Executes an HTTPS request synchronously over TLS 1.3 and returns the raw response.
    pub fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let uri = validate_https_url(&request.url)?;

        let mut validated_headers = Vec::with_capacity(request.headers.len());
        for (key, value) in &request.headers {
            let name = HeaderName::from_bytes(key.as_bytes()).map_err(|e| {
                HttpError::InvalidHeader {
                    reason: format!("invalid header name '{key}': {e}"),
                }
            })?;
            let val = HeaderValue::from_str(value).map_err(|e| HttpError::InvalidHeader {
                reason: format!("invalid value for header '{key}': {e}"),
            })?;
            validated_headers.push((name, val));
        }

        let effective_timeout_ms = request.timeout_ms.unwrap_or(self.default_timeout_ms);
        if effective_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "request timeout is 0ms".to_string(),
            });
        }

        let method = request.method.as_http_method();
        let mut response = if let Some(body_bytes) = request.body {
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
        }
        .map_err(map_ureq_error)?;

        let status = response.status().as_u16();

        let mut headers = HashMap::with_capacity(response.headers().len());
        for (name, value) in response.headers() {
            let key = name.as_str().to_string();
            let val = String::from_utf8_lossy(value.as_bytes()).into_owned();
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }

        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BODY_BYTES)
            .read_to_vec()
            .map_err(map_ureq_error)?;

        Ok(HttpResponse {
            status,
            headers,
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
        ureq::Error::Io(io_err) => {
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
        other => HttpError::NetworkError {
            reason: other.to_string(),
        },
    }
}
