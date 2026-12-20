use std::collections::HashMap;
use std::fmt;

use http::Method;

/// Supported HTTP methods exposed across UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
}

impl HttpMethod {
    pub(crate) fn as_http_method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Delete => Method::DELETE,
            Self::Patch => Method::PATCH,
            Self::Head => Method::HEAD,
            Self::Options => Method::OPTIONS,
        }
    }

    pub(crate) fn expects_body_by_default(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }
}

/// Wire HTTP protocol version negotiated for a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HttpProtocol {
    Http11,
    Http2,
    Http3,
}

/// Protocol selection and fallback policy for `Client`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, uniffi::Enum)]
pub enum HttpVersionPolicy {
    /// Default: HTTP/2 + HTTP/1.1 via TLS ALPN, automatically upgrading to HTTP/3 (QUIC)
    /// when advertised via `Alt-Svc`, with automatic fast TCP fallback.
    #[default]
    Auto,
    /// Proactively attempt HTTP/3 (QUIC) first and automatically fall back to TCP
    /// (HTTP/2 or HTTP/1.1) if UDP/QUIC is unreachable or times out.
    Http3Preferred,
    /// Require HTTP/3 (QUIC) exclusively without TCP fallback.
    Http3Only,
    /// Require HTTP/2 over TCP + TLS 1.3 exclusively (ALPN `"h2"`).
    Http2Only,
    /// Require HTTP/1.1 over TCP + TLS 1.3 exclusively.
    Http1Only,
}

/// Raw HTTP header key/value pair preserving duplicates (such as multiple `Set-Cookie` headers).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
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
    /// Lowercase header map for convenient O(1) lookup (duplicate names joined with `", "`).
    pub headers: HashMap<String, String>,
    /// Raw response header entries in wire order, preserving repeated headers like `Set-Cookie`.
    pub header_entries: Vec<HttpHeader>,
    pub body: Vec<u8>,
    /// Negotiated wire HTTP protocol (`Http11`, `Http2`, or `Http3`).
    pub http_version: HttpProtocol,
}

/// Result returned by `Client::download_to_file`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DownloadResult {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub header_entries: Vec<HttpHeader>,
    pub bytes_written: u64,
    /// Negotiated wire HTTP protocol (`Http11`, `Http2`, or `Http3`).
    pub http_version: HttpProtocol,
}

/// Configurable client options exposed across UniFFI.
///
/// Every field defaults to `None` (using secure library defaults) so callers only
/// need to pass the values they want to customize.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct ClientOptions {
    /// Total per-request timeout budget in milliseconds (defaults to 30,000 ms).
    #[uniffi(default)]
    pub timeout_ms: Option<u64>,
    /// TCP/QUIC connect timeout in milliseconds.
    #[uniffi(default)]
    pub connect_timeout_ms: Option<u64>,
    /// Per-read frame/chunk timeout in milliseconds.
    #[uniffi(default)]
    pub read_timeout_ms: Option<u64>,
    /// Maximum number of HTTPS redirects to follow (defaults to 10; `0` disables redirects).
    #[uniffi(default)]
    pub max_redirects: Option<u32>,
    /// Maximum response body size in bytes (defaults to 64 MiB).
    #[uniffi(default)]
    pub max_response_body_bytes: Option<u64>,
    /// Optional default `User-Agent` header value.
    #[uniffi(default)]
    pub user_agent: Option<String>,
    /// Protocol negotiation & fallback policy (defaults to `HttpVersionPolicy::Auto`).
    #[uniffi(default)]
    pub http_version_policy: Option<HttpVersionPolicy>,
}

/// Progress callback invoked incrementally during file-backed streaming transfers.
#[uniffi::export(callback_interface)]
pub trait TransferProgress: Send + Sync {
    fn on_progress(&self, bytes_transferred: u64, total_bytes: Option<u64>);
}

/// Single parsed WHATWG Server-Sent Event (`text/event-stream`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SseEvent {
    /// Event type (`"message"` by default when omitted by the server).
    pub event: String,
    /// Reassembled UTF-8 payload (multiple `data:` lines joined with `"\n"`).
    pub data: String,
    /// Most recent `Last-Event-ID` value (persists across events per WHATWG §9.2.6).
    pub id: Option<String>,
    /// Optional reconnection delay in milliseconds specified via `retry:`.
    pub retry_ms: Option<u64>,
}

/// Summary returned when an SSE stream completes cleanly (EOF, early listener stop, or non-2xx status).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SseStreamResult {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub header_entries: Vec<HttpHeader>,
    pub http_version: HttpProtocol,
    pub events_delivered: u64,
    /// Populated when the server returned a non-2xx response (e.g. 401/429 JSON error body)
    /// instead of a `2xx` event stream.
    pub non_sse_body: Option<Vec<u8>>,
}

/// Callback interface receiving incremental Server-Sent Events on the calling FFI thread.
#[uniffi::export(callback_interface)]
pub trait SseListener: Send + Sync {
    /// Invoked once when response headers arrive.
    fn on_open(&self, status: u16, headers: HashMap<String, String>, http_version: HttpProtocol);
    /// Invoked for each complete `SseEvent`. Return `true` to continue, or `false` to stop early.
    fn on_event(&self, event: SseEvent) -> bool;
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
    /// TLS 1.3 handshake, SPKI pin, mTLS identity, or certificate verification failure.
    TlsError { reason: String },
    /// Transport, DNS, filesystem, or HTTP protocol failure.
    NetworkError { reason: String },
    /// Response body exceeded the configured `max_response_body_bytes` limit.
    ResponseTooLarge { limit_bytes: u64, reason: String },
    /// Request was cancelled cooperatively via `CancellationToken`.
    Cancelled { reason: String },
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
            Self::ResponseTooLarge {
                limit_bytes,
                reason,
            } => write!(f, "response too large (limit {limit_bytes} bytes): {reason}"),
            Self::Cancelled { reason } => write!(f, "cancelled: {reason}"),
        }
    }
}

impl std::error::Error for HttpError {}
