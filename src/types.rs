use std::collections::HashMap;
use std::fmt;

use ureq::http::Method;

/// Supported HTTP methods exposed across UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
}

impl HttpMethod {
    pub(crate) fn as_http_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Delete => Method::DELETE,
            Self::Patch => Method::PATCH,
        }
    }

    pub(crate) fn expects_body_by_default(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }
}

/// Outgoing HTTPS request.
///
/// Payloads are transferred as raw byte slices (`Vec<u8>`) so JSON or
/// domain serialization remains entirely in Swift/Kotlin.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpRequest {
    pub url: String,
    pub method: HttpMethod,
    #[uniffi(default)]
    pub headers: HashMap<String, String>,
    #[uniffi(default)]
    pub body: Option<Vec<u8>>,
    #[uniffi(default)]
    pub timeout_ms: Option<u64>,
}

/// Incoming HTTPS response.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Structured errors returned across UniFFI.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum HttpError {
    /// Plaintext (`http://`) or non-HTTPS scheme was rejected before network I/O
    /// or during a redirect downgrade attempt.
    InsecureUrl { reason: String },
    /// Malformed URL or missing host.
    InvalidUrl { reason: String },
    /// Invalid HTTP header name or value (including CRLF injection attempts).
    InvalidHeader { reason: String },
    /// Connect, TLS handshake, or request/response I/O exceeded the timeout budget.
    Timeout { reason: String },
    /// TLS 1.3 handshake or certificate verification failure.
    TlsError { reason: String },
    /// Transport, DNS, or HTTP protocol failure.
    NetworkError { reason: String },
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureUrl { reason } => write!(f, "insecure URL: {reason}"),
            Self::InvalidUrl { reason } => write!(f, "invalid URL: {reason}"),
            Self::InvalidHeader { reason } => write!(f, "invalid header: {reason}"),
            Self::Timeout { reason } => write!(f, "timeout: {reason}"),
            Self::TlsError { reason } => write!(f, "TLS error: {reason}"),
            Self::NetworkError { reason } => write!(f, "network error: {reason}"),
        }
    }
}

impl std::error::Error for HttpError {}
