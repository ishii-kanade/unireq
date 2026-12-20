use std::collections::HashMap;
use std::error::Error as StdError;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HeaderName,
    HeaderValue, LOCATION, PROXY_AUTHORIZATION, TRANSFER_ENCODING, USER_AGENT,
};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::fs::File as TokioFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::cancel::CancellationToken;
use crate::h3_client::{H3ResponseStream, H3Transport, recv_h3_chunk, strip_ipv6_brackets};
use crate::runtime::{block_on_runtime, shared_runtime};
use crate::sse::SseParser;
use crate::tls::{
    CertVerifierSource, ClientIdentity, build_tls13_client_config, parse_client_identity_pem,
    parse_root_store_from_pem, parse_spki_pins,
};
use crate::types::{
    ClientOptions, DownloadResult, HttpError, HttpHeader, HttpProtocol, HttpRequest, HttpResponse,
    HttpVersionPolicy, SseEvent, SseListener, SseStreamResult, TransferProgress,
};

/// Default total request timeout (30 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Default safety cap for response bodies read into memory (64 MiB).
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum HTTPS redirects followed automatically.
const DEFAULT_MAX_REDIRECTS: u32 = 10;

/// Fixed streaming chunk size (64 KiB) for file-backed transfers.
pub(crate) const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Request body supporting both zero-overhead in-memory payloads and backpressured
/// 64 KiB chunked file streaming without buffering entire files in RAM.
pub(crate) enum RequestBody {
    InMemory(Option<Bytes>),
    Stream {
        rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
        remaining: u64,
    },
}

impl RequestBody {
    pub(crate) fn empty() -> Self {
        Self::InMemory(None)
    }

    pub(crate) fn from_bytes(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::InMemory(None)
        } else {
            Self::InMemory(Some(bytes))
        }
    }

    pub(crate) fn from_stream(
        rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
        total_len: u64,
    ) -> Self {
        Self::Stream {
            rx,
            remaining: total_len,
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::InMemory(slot) => match slot.take() {
                Some(bytes) if !bytes.is_empty() => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                _ => Poll::Ready(None),
            },
            Self::Stream { rx, remaining } => match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        *remaining = remaining.saturating_sub(data.len() as u64);
                    }
                    Poll::Ready(Some(Ok(frame)))
                }
                Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::InMemory(slot) => slot.as_ref().is_none_or(|b| b.is_empty()),
            Self::Stream { remaining, .. } => *remaining == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::InMemory(slot) => {
                SizeHint::with_exact(slot.as_ref().map_or(0, |b| b.len() as u64))
            }
            Self::Stream { remaining, .. } => SizeHint::with_exact(*remaining),
        }
    }
}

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

pub(crate) fn extract_response_headers(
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

fn protocol_from_version(version: Version) -> HttpProtocol {
    match version {
        Version::HTTP_2 => HttpProtocol::Http2,
        Version::HTTP_3 => HttpProtocol::Http3,
        _ => HttpProtocol::Http11,
    }
}

fn origin_key(uri: &Uri) -> (String, u16) {
    let host = uri.host().unwrap_or_default().to_ascii_lowercase();
    let port = uri.port_u16().unwrap_or(443);
    (host, port)
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn resolve_redirect_url(current: &Uri, location: &str) -> Result<String, HttpError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(HttpError::InvalidUrl {
            reason: "redirect Location header was empty".to_string(),
        });
    }

    if loc.contains("://") || loc.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("http:")) {
        return Ok(loc.to_string());
    }

    if loc.starts_with("//") {
        return Ok(format!("https:{loc}"));
    }

    let authority = current
        .authority()
        .ok_or_else(|| HttpError::InvalidUrl {
            reason: "current URI missing authority during redirect resolution".to_string(),
        })?
        .as_str();

    if loc.starts_with('/') {
        Ok(format!("https://{authority}{loc}"))
    } else if loc.starts_with('?') {
        Ok(format!("https://{authority}{}{loc}", current.path()))
    } else {
        let base_dir = current
            .path()
            .rsplit_once('/')
            .map_or("", |(prefix, _)| prefix);
        Ok(format!("https://{authority}{base_dir}/{loc}"))
    }
}

pub(crate) fn is_hop_by_hop_header(name: &HeaderName) -> bool {
    let s = name.as_str();
    s == "connection"
        || s == "keep-alive"
        || s == "proxy-connection"
        || s == "transfer-encoding"
        || s == "upgrade"
}

pub(crate) async fn race_with_deadline_and_cancel<F, T>(
    fut: F,
    deadline: Instant,
    token: Option<&CancellationToken>,
    cancel_msg: &'static str,
) -> Result<T, HttpError>
where
    F: std::future::Future<Output = Result<T, HttpError>>,
{
    if let Some(tok) = token
        && tok.is_cancelled()
    {
        return Err(HttpError::Cancelled {
            reason: cancel_msg.to_string(),
        });
    }

    match token {
        Some(tok) => {
            tokio::select! {
                biased;
                _ = tok.cancelled() => Err(HttpError::Cancelled {
                    reason: cancel_msg.to_string(),
                }),
                _ = tokio::time::sleep_until(deadline) => Err(HttpError::Timeout {
                    reason: "request exceeded timeout budget".to_string(),
                }),
                res = fut => res,
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => Err(HttpError::Timeout {
                    reason: "request exceeded timeout budget".to_string(),
                }),
                res = fut => res,
            }
        }
    }
}

pub(crate) enum UploadPayload {
    None,
    InMemory(Bytes),
    File {
        path: String,
        file_len: u64,
        progress: Option<Arc<dyn TransferProgress>>,
    },
}

enum TransportResponse {
    Hyper(hyper::Response<Incoming>),
    H3(Box<H3ResponseStream>),
}

impl TransportResponse {
    fn status(&self) -> StatusCode {
        match self {
            Self::Hyper(r) => r.status(),
            Self::H3(r) => r.head.status(),
        }
    }

    fn headers(&self) -> &HeaderMap {
        match self {
            Self::Hyper(r) => r.headers(),
            Self::H3(r) => r.head.headers(),
        }
    }

    fn http_version(&self) -> HttpProtocol {
        match self {
            Self::Hyper(r) => protocol_from_version(r.version()),
            Self::H3(_) => HttpProtocol::Http3,
        }
    }

    async fn next_data_chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        match self {
            Self::Hyper(resp) => loop {
                match resp.body_mut().frame().await {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Ok(Some(data));
                        }
                    }
                    Some(Err(err)) => return Err(map_hyper_error(err)),
                    None => return Ok(None),
                }
            },
            Self::H3(resp) => loop {
                match recv_h3_chunk(&mut resp.stream).await? {
                    Some(data) if !data.is_empty() => return Ok(Some(data)),
                    Some(_) => continue,
                    None => return Ok(None),
                }
            },
        }
    }
}

struct ClientInner {
    hyper_client: HyperClient<HttpsConnector<HttpConnector>, RequestBody>,
    h3_transport: H3Transport,
    default_timeout_ms: u64,
    connect_timeout_ms: Option<u64>,
    read_timeout_ms: Option<u64>,
    max_redirects: u32,
    max_response_body_bytes: u64,
    user_agent: Option<HeaderValue>,
    http_version_policy: HttpVersionPolicy,
}

impl ClientInner {
    async fn build_hyper_body(
        payload: &UploadPayload,
    ) -> Result<(RequestBody, Option<u64>), HttpError> {
        match payload {
            UploadPayload::None => Ok((RequestBody::empty(), None)),
            UploadPayload::InMemory(bytes) => {
                let len = bytes.len() as u64;
                Ok((RequestBody::from_bytes(bytes.clone()), Some(len)))
            }
            UploadPayload::File {
                path,
                file_len,
                progress,
            } => {
                let mut file = TokioFile::open(path).await.map_err(|e| HttpError::NetworkError {
                    reason: format!("failed to open source file '{path}': {e}"),
                })?;
                let total = *file_len;
                let progress_cb = progress.clone();
                let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, io::Error>>(2);

                tokio::spawn(async move {
                    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                    let mut transferred: u64 = 0;
                    loop {
                        match file.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                let chunk = Bytes::copy_from_slice(&buf[..n]);
                                if tx.send(Ok(Frame::data(chunk))).await.is_err() {
                                    break;
                                }
                                transferred = transferred.saturating_add(n as u64);
                                if let Some(ref cb) = progress_cb {
                                    cb.on_progress(transferred, Some(total));
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(Err(err)).await;
                                break;
                            }
                        }
                    }
                });

                Ok((RequestBody::from_stream(rx, total), Some(total)))
            }
        }
    }

    async fn send_single_hyper_hop(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &[(HeaderName, HeaderValue)],
        payload: &UploadPayload,
        deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<hyper::Response<Incoming>, HttpError> {
        let (body, exact_len) = Self::build_hyper_body(payload).await?;

        let mut req_builder = Request::builder().method(method.clone()).uri(uri.clone());
        let mut has_user_agent = false;
        let mut has_content_length = false;

        if let Some(map) = req_builder.headers_mut() {
            for (name, value) in headers {
                if self.http_version_policy != HttpVersionPolicy::Http1Only
                    && is_hop_by_hop_header(name)
                {
                    continue;
                }
                if *name == USER_AGENT {
                    has_user_agent = true;
                }
                if *name == CONTENT_LENGTH {
                    has_content_length = true;
                }
                map.append(name.clone(), value.clone());
            }

            if !has_user_agent
                && let Some(ref ua) = self.user_agent
            {
                map.insert(USER_AGENT, ua.clone());
            }

            if !has_content_length
                && let Some(len) = exact_len
                && let Ok(val) = HeaderValue::from_str(&len.to_string())
            {
                map.insert(CONTENT_LENGTH, val);
            }
        }

        let req = req_builder.body(body).map_err(|e| HttpError::InvalidHeader {
            reason: format!("failed to build HTTP request: {e}"),
        })?;

        let fut = async {
            self.hyper_client
                .request(req)
                .await
                .map_err(map_hyper_legacy_error)
        };

        race_with_deadline_and_cancel(
            fut,
            deadline,
            token,
            "request cancelled during network I/O",
        )
        .await
    }

    fn fast_h3_fallback_deadline(&self, global_deadline: Instant) -> Instant {
        let now = Instant::now();
        let remaining = global_deadline.saturating_duration_since(now);
        let configured = self
            .connect_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_millis(1_500));
        let budget = configured
            .min(remaining / 2)
            .max(Duration::from_millis(250))
            .min(remaining);
        now + budget
    }

    fn is_non_fallback_error(err: &HttpError) -> bool {
        // Security invariant: never fall back to TCP to mask TLS / cert / SPKI / mTLS failures,
        // nor after explicit user cancellation or response-size rejection.
        matches!(
            err,
            HttpError::TlsError { .. }
                | HttpError::Cancelled { .. }
                | HttpError::ResponseTooLarge { .. }
                | HttpError::InsecureUrl { .. }
                | HttpError::InvalidUrl { .. }
                | HttpError::InvalidHeader { .. }
        )
    }

    async fn send_single_hop(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &[(HeaderName, HeaderValue)],
        payload: &UploadPayload,
        deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<TransportResponse, HttpError> {
        let origin = origin_key(uri);
        let host_bare = strip_ipv6_brackets(uri.host().unwrap_or_default());

        match self.http_version_policy {
            HttpVersionPolicy::Http1Only | HttpVersionPolicy::Http2Only => {
                let resp = self
                    .send_single_hyper_hop(method, uri, headers, payload, deadline, token)
                    .await?;
                Ok(TransportResponse::Hyper(resp))
            }
            HttpVersionPolicy::Http3Only => {
                let connect_deadline = self
                    .connect_timeout_ms
                    .map(|ms| deadline.min(Instant::now() + Duration::from_millis(ms)))
                    .unwrap_or(deadline);
                let h3_resp = self
                    .h3_transport
                    .send_single_hop(
                        method,
                        uri,
                        host_bare,
                        origin.1,
                        host_bare,
                        headers,
                        self.user_agent.as_ref(),
                        payload,
                        connect_deadline,
                        deadline,
                        token,
                    )
                    .await?;
                Ok(TransportResponse::H3(Box::new(h3_resp)))
            }
            HttpVersionPolicy::Http3Preferred => {
                if !self.h3_transport.is_in_udp_cooldown(&origin) {
                    let (target_host, target_port) =
                        if let Some(alt) = self.h3_transport.lookup_alt_svc(&origin) {
                            (alt.host, alt.port)
                        } else {
                            (host_bare.to_string(), origin.1)
                        };
                    let connect_deadline = self.fast_h3_fallback_deadline(deadline);
                    match self
                        .h3_transport
                        .send_single_hop(
                            method,
                            uri,
                            &target_host,
                            target_port,
                            host_bare,
                            headers,
                            self.user_agent.as_ref(),
                            payload,
                            connect_deadline,
                            deadline,
                            token,
                        )
                        .await
                    {
                        Ok(h3_resp) => return Ok(TransportResponse::H3(Box::new(h3_resp))),
                        Err(err) => {
                            if Self::is_non_fallback_error(&err) {
                                return Err(err);
                            }
                            self.h3_transport.clear_alt_svc(&origin);
                            self.h3_transport.record_udp_cooldown(origin.clone());
                        }
                    }
                }

                let resp = self
                    .send_single_hyper_hop(method, uri, headers, payload, deadline, token)
                    .await?;
                self.h3_transport
                    .record_alt_svc_headers(&origin, resp.headers());
                Ok(TransportResponse::Hyper(resp))
            }
            HttpVersionPolicy::Auto => {
                if !self.h3_transport.is_in_udp_cooldown(&origin)
                    && let Some(alt) = self.h3_transport.lookup_alt_svc(&origin)
                {
                    let connect_deadline = self.fast_h3_fallback_deadline(deadline);
                    match self
                        .h3_transport
                        .send_single_hop(
                            method,
                            uri,
                            &alt.host,
                            alt.port,
                            host_bare,
                            headers,
                            self.user_agent.as_ref(),
                            payload,
                            connect_deadline,
                            deadline,
                            token,
                        )
                        .await
                    {
                        Ok(h3_resp) => return Ok(TransportResponse::H3(Box::new(h3_resp))),
                        Err(err) => {
                            if Self::is_non_fallback_error(&err) {
                                return Err(err);
                            }
                            self.h3_transport.clear_alt_svc(&origin);
                            self.h3_transport.record_udp_cooldown(origin.clone());
                        }
                    }
                }

                let resp = self
                    .send_single_hyper_hop(method, uri, headers, payload, deadline, token)
                    .await?;
                self.h3_transport
                    .record_alt_svc_headers(&origin, resp.headers());
                Ok(TransportResponse::Hyper(resp))
            }
        }
    }

    async fn execute_with_redirects(
        &self,
        initial_uri: Uri,
        initial_method: Method,
        initial_headers: Vec<(HeaderName, HeaderValue)>,
        mut payload: UploadPayload,
        effective_timeout_ms: u64,
        token: Option<&CancellationToken>,
    ) -> Result<(TransportResponse, Instant), HttpError> {
        let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
        let mut current_uri = initial_uri;
        let mut current_method = initial_method;
        let mut current_headers = initial_headers;
        let mut redirects_followed: u32 = 0;

        loop {
            let response = self
                .send_single_hop(
                    &current_method,
                    &current_uri,
                    &current_headers,
                    &payload,
                    deadline,
                    token,
                )
                .await?;

            if self.max_redirects > 0
                && is_redirect_status(response.status())
                && let Some(loc_val) = response.headers().get(LOCATION)
            {
                if redirects_followed >= self.max_redirects {
                    return Err(HttpError::NetworkError {
                        reason: format!("exceeded maximum redirects ({})", self.max_redirects),
                    });
                }

                let loc_str = loc_val.to_str().map_err(|e| HttpError::InvalidUrl {
                    reason: format!("invalid Location header in redirect: {e}"),
                })?;
                let resolved = resolve_redirect_url(&current_uri, loc_str)?;
                let next_uri = validate_https_url(&resolved)?;

                if origin_key(&next_uri) != origin_key(&current_uri) {
                    current_headers.retain(|(name, _)| {
                        *name != AUTHORIZATION
                            && *name != COOKIE
                            && *name != PROXY_AUTHORIZATION
                    });
                }

                let status = response.status();
                let should_switch_to_get = (status == StatusCode::SEE_OTHER
                    && current_method != Method::HEAD)
                    || (matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
                        && current_method == Method::POST);
                if should_switch_to_get {
                    current_method = Method::GET;
                    payload = UploadPayload::None;
                    current_headers.retain(|(name, _)| {
                        *name != CONTENT_LENGTH
                            && *name != CONTENT_TYPE
                            && *name != TRANSFER_ENCODING
                    });
                }

                current_uri = next_uri;
                redirects_followed += 1;
                continue;
            }

            return Ok((response, deadline));
        }
    }

    fn next_read_deadline(&self, global_deadline: Instant) -> Instant {
        match self.read_timeout_ms {
            Some(ms) => global_deadline.min(Instant::now() + Duration::from_millis(ms)),
            None => global_deadline,
        }
    }

    async fn read_body_to_vec(
        &self,
        response: &mut TransportResponse,
        global_deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<Vec<u8>, HttpError> {
        let mut out = Vec::new();
        loop {
            let step_deadline = self.next_read_deadline(global_deadline);
            let next = race_with_deadline_and_cancel(
                response.next_data_chunk(),
                step_deadline,
                token,
                "request cancelled while reading response body",
            )
            .await?;

            let Some(data) = next else {
                break;
            };
            let next_len = (out.len() as u64).saturating_add(data.len() as u64);
            if next_len > self.max_response_body_bytes {
                return Err(HttpError::ResponseTooLarge {
                    limit_bytes: self.max_response_body_bytes,
                    reason: format!(
                        "response body exceeded configured limit of {} bytes",
                        self.max_response_body_bytes
                    ),
                });
            }
            out.extend_from_slice(&data);
        }
        Ok(out)
    }

    async fn execute_request_async(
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

        let method = request.method.as_http_method();
        let payload = if let Some(body_bytes) = request.body {
            UploadPayload::InMemory(Bytes::from(body_bytes))
        } else if request.method.expects_body_by_default() {
            UploadPayload::InMemory(Bytes::new())
        } else {
            UploadPayload::None
        };

        let (mut response, deadline) = self
            .execute_with_redirects(
                uri,
                method,
                validated_headers,
                payload,
                effective_timeout_ms,
                token.as_deref(),
            )
            .await?;

        let status = response.status().as_u16();
        let http_version = response.http_version();
        let (headers, header_entries) = extract_response_headers(response.headers());
        let body = self
            .read_body_to_vec(&mut response, deadline, token.as_deref())
            .await?;

        Ok(HttpResponse {
            status,
            headers,
            header_entries,
            body,
            http_version,
        })
    }

    async fn download_to_file_async(
        &self,
        request: HttpRequest,
        destination_path: String,
        progress: Option<Arc<dyn TransferProgress>>,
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
        let mut out_file = TokioFile::create(dest)
            .await
            .map_err(|e| HttpError::NetworkError {
                reason: format!("failed to create destination file '{destination_path}': {e}"),
            })?;

        let method = request.method.as_http_method();
        let payload = if let Some(body_bytes) = request.body {
            UploadPayload::InMemory(Bytes::from(body_bytes))
        } else if request.method.expects_body_by_default() {
            UploadPayload::InMemory(Bytes::new())
        } else {
            UploadPayload::None
        };

        let (mut response, deadline) = match self
            .execute_with_redirects(
                uri,
                method,
                validated_headers,
                payload,
                effective_timeout_ms,
                None,
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                drop(out_file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(err);
            }
        };

        let status = response.status().as_u16();
        let http_version = response.http_version();
        let total_bytes = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let (headers, header_entries) = extract_response_headers(response.headers());

        let mut bytes_written: u64 = 0;

        loop {
            let step_deadline = self.next_read_deadline(deadline);
            let next = race_with_deadline_and_cancel(
                response.next_data_chunk(),
                step_deadline,
                None,
                "download cancelled",
            )
            .await;

            let data = match next {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(err) => {
                    drop(out_file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err(err);
                }
            };

            for slice in data.chunks(STREAM_CHUNK_BYTES) {
                let next_total = bytes_written.saturating_add(slice.len() as u64);
                if next_total > self.max_response_body_bytes {
                    drop(out_file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err(HttpError::ResponseTooLarge {
                        limit_bytes: self.max_response_body_bytes,
                        reason: format!(
                            "downloaded response exceeded limit of {} bytes",
                            self.max_response_body_bytes
                        ),
                    });
                }

                if let Err(e) = out_file.write_all(slice).await {
                    drop(out_file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err(HttpError::NetworkError {
                        reason: format!("failed writing to '{destination_path}': {e}"),
                    });
                }

                bytes_written = next_total;
                if let Some(ref cb) = progress {
                    cb.on_progress(bytes_written, total_bytes);
                }
            }
        }

        if let Err(e) = out_file.flush().await {
            drop(out_file);
            let _ = tokio::fs::remove_file(dest).await;
            return Err(HttpError::NetworkError {
                reason: format!("failed flushing '{destination_path}': {e}"),
            });
        }

        Ok(DownloadResult {
            status,
            headers,
            header_entries,
            bytes_written,
            http_version,
        })
    }

    async fn upload_from_file_async(
        &self,
        request: HttpRequest,
        source_path: String,
        progress: Option<Arc<dyn TransferProgress>>,
    ) -> Result<HttpResponse, HttpError> {
        let uri = validate_https_url(&request.url)?;
        let validated_headers = validate_headers(&request.headers)?;

        let effective_timeout_ms = request.timeout_ms.unwrap_or(self.default_timeout_ms);
        if effective_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "request timeout is 0ms".to_string(),
            });
        }

        let metadata = tokio::fs::metadata(&source_path)
            .await
            .map_err(|e| HttpError::NetworkError {
                reason: format!("failed to stat source file '{source_path}': {e}"),
            })?;
        let file_len = metadata.len();

        let method = request.method.as_http_method();
        let payload = UploadPayload::File {
            path: source_path,
            file_len,
            progress,
        };

        let (mut response, deadline) = self
            .execute_with_redirects(
                uri,
                method,
                validated_headers,
                payload,
                effective_timeout_ms,
                None,
            )
            .await?;

        let status = response.status().as_u16();
        let http_version = response.http_version();
        let (headers, header_entries) = extract_response_headers(response.headers());
        let body = self.read_body_to_vec(&mut response, deadline, None).await?;

        Ok(HttpResponse {
            status,
            headers,
            header_entries,
            body,
            http_version,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_sse_producer(
        self: Arc<Self>,
        uri: Uri,
        method: Method,
        headers: Vec<(HeaderName, HeaderValue)>,
        payload: UploadPayload,
        connect_timeout_ms: u64,
        idle_timeout_ms: u64,
        caller_token: Option<Arc<CancellationToken>>,
        internal_abort: Arc<CancellationToken>,
        tx: std::sync::mpsc::SyncSender<SseChannelMsg>,
    ) {
        let open_res = race_with_dual_cancel(
            self.execute_with_redirects(
                uri,
                method,
                headers,
                payload,
                connect_timeout_ms,
                caller_token.as_deref(),
            ),
            caller_token.as_deref(),
            &internal_abort,
            "SSE request cancelled during connect",
        )
        .await;

        let (mut response, connect_deadline) = match open_res {
            Ok(pair) => pair,
            Err(SseAbortOrErr::ListenerStopped) => return,
            Err(SseAbortOrErr::Error(err)) => {
                let _ = send_sse_channel_msg(&tx, SseChannelMsg::Err(err)).await;
                return;
            }
        };

        let status = response.status().as_u16();
        let http_version = response.http_version();
        let (resp_headers, header_entries) = extract_response_headers(response.headers());

        if !send_sse_channel_msg(
            &tx,
            SseChannelMsg::Open {
                status,
                headers: resp_headers,
                header_entries,
                http_version,
            },
        )
        .await
        {
            return;
        }

        // Preserve non-2xx error payload (e.g. 401/429 JSON error from an LLM API).
        if !(200..300).contains(&status) {
            let body_res = race_with_dual_cancel(
                self.read_body_to_vec(&mut response, connect_deadline, caller_token.as_deref()),
                caller_token.as_deref(),
                &internal_abort,
                "SSE error response cancelled",
            )
            .await;
            match body_res {
                Ok(body) => {
                    let _ = send_sse_channel_msg(&tx, SseChannelMsg::Non2xx(body)).await;
                }
                Err(SseAbortOrErr::ListenerStopped) => {}
                Err(SseAbortOrErr::Error(err)) => {
                    let _ = send_sse_channel_msg(&tx, SseChannelMsg::Err(err)).await;
                }
            }
            return;
        }

        let mut parser = SseParser::new(self.max_response_body_bytes);
        let mut parsed_batch = Vec::new();
        let idle_duration = Duration::from_millis(idle_timeout_ms);

        loop {
            let chunk_deadline = Instant::now() + idle_duration;
            let next = race_with_dual_cancel(
                race_with_deadline_and_cancel(
                    response.next_data_chunk(),
                    chunk_deadline,
                    caller_token.as_deref(),
                    "SSE stream cancelled",
                ),
                caller_token.as_deref(),
                &internal_abort,
                "SSE stream cancelled",
            )
            .await;

            let data = match next {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    let _ = send_sse_channel_msg(&tx, SseChannelMsg::Eof).await;
                    return;
                }
                Err(SseAbortOrErr::ListenerStopped) => return,
                Err(SseAbortOrErr::Error(err)) => {
                    let _ = send_sse_channel_msg(&tx, SseChannelMsg::Err(err)).await;
                    return;
                }
            };

            parsed_batch.clear();
            if let Err(err) = parser.feed(&data, &mut parsed_batch) {
                let _ = send_sse_channel_msg(&tx, SseChannelMsg::Err(err)).await;
                return;
            }

            for event in parsed_batch.drain(..) {
                if !send_sse_channel_msg(&tx, SseChannelMsg::Event(event)).await {
                    return;
                }
            }
        }
    }
}

async fn send_sse_channel_msg(
    tx: &std::sync::mpsc::SyncSender<SseChannelMsg>,
    msg: SseChannelMsg,
) -> bool {
    match tx.try_send(msg) {
        Ok(()) => true,
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
        Err(std::sync::mpsc::TrySendError::Full(pending)) => {
            let tx_bg = tx.clone();
            tokio::task::spawn_blocking(move || tx_bg.send(pending).is_ok())
                .await
                .unwrap_or(false)
        }
    }
}

enum SseChannelMsg {
    Open {
        status: u16,
        headers: HashMap<String, String>,
        header_entries: Vec<HttpHeader>,
        http_version: HttpProtocol,
    },
    Event(SseEvent),
    Non2xx(Vec<u8>),
    Eof,
    Err(HttpError),
}

enum SseAbortOrErr {
    ListenerStopped,
    Error(HttpError),
}

async fn race_with_dual_cancel<F, T>(
    fut: F,
    caller_token: Option<&CancellationToken>,
    internal_abort: &CancellationToken,
    cancel_msg: &'static str,
) -> Result<T, SseAbortOrErr>
where
    F: std::future::Future<Output = Result<T, HttpError>>,
{
    if internal_abort.is_cancelled() {
        return Err(SseAbortOrErr::ListenerStopped);
    }
    if let Some(tok) = caller_token
        && tok.is_cancelled()
    {
        return Err(SseAbortOrErr::Error(HttpError::Cancelled {
            reason: cancel_msg.to_string(),
        }));
    }

    match caller_token {
        Some(tok) => {
            tokio::select! {
                biased;
                _ = internal_abort.cancelled() => Err(SseAbortOrErr::ListenerStopped),
                _ = tok.cancelled() => Err(SseAbortOrErr::Error(HttpError::Cancelled {
                    reason: cancel_msg.to_string(),
                })),
                res = fut => res.map_err(SseAbortOrErr::Error),
            }
        }
        None => {
            tokio::select! {
                biased;
                _ = internal_abort.cancelled() => Err(SseAbortOrErr::ListenerStopped),
                res = fut => res.map_err(SseAbortOrErr::Error),
            }
        }
    }
}

/// Connection-pooled, multiplexed HTTPS client enforcing TLS 1.3 across HTTP/1.1,
/// HTTP/2, and HTTP/3 (QUIC).
///
/// Designed to be called from background threads/dispatchers on mobile platforms
/// (e.g. `Dispatchers.IO` on Android, `Task.detached` / actor executor on iOS)
/// while multiplexing concurrent requests internally on a shared Tokio runtime.
#[derive(uniffi::Object)]
pub struct Client {
    inner: Arc<ClientInner>,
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
        let max_redirects = options.max_redirects.unwrap_or(DEFAULT_MAX_REDIRECTS);
        let http_version_policy = options.http_version_policy.unwrap_or_default();

        let user_agent = match options.user_agent {
            Some(ref ua) => Some(HeaderValue::from_str(ua).map_err(|e| {
                HttpError::InvalidHeader {
                    reason: format!("invalid User-Agent header '{ua}': {e}"),
                }
            })?),
            None => None,
        };

        let tls_config = build_tls13_client_config(verifier, spki_pins, client_identity)?;
        let h3_transport = H3Transport::new(tls_config.clone())?;

        let mut http_connector = HttpConnector::new();
        http_connector.enforce_http(false);
        http_connector.set_nodelay(true);
        if let Some(connect_ms) = options.connect_timeout_ms {
            http_connector.set_connect_timeout(Some(Duration::from_millis(connect_ms)));
        }

        let https_connector = match http_version_policy {
            HttpVersionPolicy::Http1Only => HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_only()
                .enable_http1()
                .wrap_connector(http_connector),
            HttpVersionPolicy::Http2Only => HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_only()
                .enable_http2()
                .wrap_connector(http_connector),
            HttpVersionPolicy::Auto
            | HttpVersionPolicy::Http3Preferred
            | HttpVersionPolicy::Http3Only => HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_only()
                .enable_all_versions()
                .wrap_connector(http_connector),
        };

        let mut builder = HyperClient::builder(TokioExecutor::new());
        if http_version_policy == HttpVersionPolicy::Http2Only {
            builder.http2_only(true);
        }
        let hyper_client = builder.build(https_connector);

        Ok(Self {
            inner: Arc::new(ClientInner {
                hyper_client,
                h3_transport,
                default_timeout_ms,
                connect_timeout_ms: options.connect_timeout_ms,
                read_timeout_ms: options.read_timeout_ms,
                max_redirects,
                max_response_body_bytes,
                user_agent,
                http_version_policy,
            }),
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
        self.inner.default_timeout_ms
    }

    /// Executes an HTTPS request over TLS 1.3 and returns the raw response.
    pub fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let inner = Arc::clone(&self.inner);
        block_on_runtime(async move { inner.execute_request_async(request, None).await })
    }

    /// Executes an HTTPS request over TLS 1.3 with cooperative cancellation.
    pub fn send_cancellable(
        &self,
        request: HttpRequest,
        token: Arc<CancellationToken>,
    ) -> Result<HttpResponse, HttpError> {
        let inner = Arc::clone(&self.inner);
        block_on_runtime(async move { inner.execute_request_async(request, Some(token)).await })
    }

    /// Streams an HTTPS response body directly to `destination_path` in fixed 64 KiB chunks
    /// without buffering the entire payload in memory across FFI.
    pub fn download_to_file(
        &self,
        request: HttpRequest,
        destination_path: String,
        progress: Option<Box<dyn TransferProgress>>,
    ) -> Result<DownloadResult, HttpError> {
        let inner = Arc::clone(&self.inner);
        let progress_arc: Option<Arc<dyn TransferProgress>> = progress.map(Arc::from);
        block_on_runtime(async move {
            inner
                .download_to_file_async(request, destination_path, progress_arc)
                .await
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
        let inner = Arc::clone(&self.inner);
        let progress_arc: Option<Arc<dyn TransferProgress>> = progress.map(Arc::from);
        block_on_runtime(async move {
            inner
                .upload_from_file_async(request, source_path, progress_arc)
                .await
        })
    }

    /// Streams WHATWG Server-Sent Events (`text/event-stream`) over HTTP/1.1, HTTP/2, or HTTP/3 (QUIC).
    ///
    /// - Reassembles multi-byte UTF-8 characters and `\r\n`/`\r`/`\n` sequences across arbitrary packet boundaries.
    /// - Resets `idle_timeout_ms` on every incoming chunk (including `: keep-alive` comments) so long-lived
    ///   LLM or push streams do not hit whole-request timeout ceilings.
    /// - Invokes `listener.on_open` and `listener.on_event` synchronously on the calling FFI thread with
    ///   bounded backpressure. Returning `false` from `on_event` cleanly aborts only this stream
    ///   (`RST_STREAM` on HTTP/2, `STOP_SENDING` on HTTP/3) while preserving the pooled connection.
    pub fn stream_sse_events(
        &self,
        request: HttpRequest,
        listener: Box<dyn SseListener>,
        idle_timeout_ms: Option<u64>,
        token: Option<Arc<CancellationToken>>,
    ) -> Result<SseStreamResult, HttpError> {
        if let Some(ref tok) = token
            && tok.is_cancelled()
        {
            return Err(HttpError::Cancelled {
                reason: "SSE request was cancelled before execution".to_string(),
            });
        }

        let uri = validate_https_url(&request.url)?;
        let mut validated_headers = validate_headers(&request.headers)?;

        let has_accept = validated_headers.iter().any(|(name, _)| *name == ACCEPT);
        if !has_accept {
            validated_headers.push((ACCEPT, HeaderValue::from_static("text/event-stream")));
        }
        let has_cache_control = validated_headers
            .iter()
            .any(|(name, _)| *name == CACHE_CONTROL);
        if !has_cache_control {
            validated_headers.push((CACHE_CONTROL, HeaderValue::from_static("no-cache")));
        }

        let connect_timeout_ms = request.timeout_ms.unwrap_or(self.inner.default_timeout_ms);
        if connect_timeout_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "SSE connect timeout is 0ms".to_string(),
            });
        }

        let effective_idle_ms = idle_timeout_ms
            .or(self.inner.read_timeout_ms)
            .or(request.timeout_ms)
            .unwrap_or(self.inner.default_timeout_ms);
        if effective_idle_ms == 0 {
            return Err(HttpError::Timeout {
                reason: "SSE idle timeout is 0ms".to_string(),
            });
        }

        let method = request.method.as_http_method();
        let payload = if let Some(body_bytes) = request.body {
            UploadPayload::InMemory(Bytes::from(body_bytes))
        } else if request.method.expects_body_by_default() {
            UploadPayload::InMemory(Bytes::new())
        } else {
            UploadPayload::None
        };

        let internal_abort = CancellationToken::new();
        let (tx, rx) = std::sync::mpsc::sync_channel::<SseChannelMsg>(32);

        let inner = Arc::clone(&self.inner);
        let producer_caller_token = token.clone();
        let producer_abort = Arc::clone(&internal_abort);
        shared_runtime().spawn(async move {
            inner
                .run_sse_producer(
                    uri,
                    method,
                    validated_headers,
                    payload,
                    connect_timeout_ms,
                    effective_idle_ms,
                    producer_caller_token,
                    producer_abort,
                    tx,
                )
                .await;
        });

        type SseOpenMeta = (u16, HashMap<String, String>, Vec<HttpHeader>, HttpProtocol);
        let mut open_meta: Option<SseOpenMeta> = None;
        let mut events_delivered: u64 = 0;

        while let Ok(msg) = rx.recv() {
            match msg {
                SseChannelMsg::Open {
                    status,
                    headers,
                    header_entries,
                    http_version,
                } => {
                    listener.on_open(status, headers.clone(), http_version);
                    open_meta = Some((status, headers, header_entries, http_version));
                }
                SseChannelMsg::Event(event) => {
                    events_delivered = events_delivered.saturating_add(1);
                    if !listener.on_event(event) {
                        internal_abort.cancel();
                        drop(rx);
                        let (status, headers, header_entries, http_version) = open_meta
                            .unwrap_or((200, HashMap::new(), Vec::new(), HttpProtocol::Http11));
                        return Ok(SseStreamResult {
                            status,
                            headers,
                            header_entries,
                            http_version,
                            events_delivered,
                            non_sse_body: None,
                        });
                    }
                }
                SseChannelMsg::Non2xx(body) => {
                    let (status, headers, header_entries, http_version) = open_meta
                        .unwrap_or((500, HashMap::new(), Vec::new(), HttpProtocol::Http11));
                    return Ok(SseStreamResult {
                        status,
                        headers,
                        header_entries,
                        http_version,
                        events_delivered: 0,
                        non_sse_body: Some(body),
                    });
                }
                SseChannelMsg::Eof => {
                    let (status, headers, header_entries, http_version) = open_meta
                        .unwrap_or((200, HashMap::new(), Vec::new(), HttpProtocol::Http11));
                    return Ok(SseStreamResult {
                        status,
                        headers,
                        header_entries,
                        http_version,
                        events_delivered,
                        non_sse_body: None,
                    });
                }
                SseChannelMsg::Err(err) => {
                    return Err(err);
                }
            }
        }

        if token.as_ref().is_some_and(|t| t.is_cancelled()) {
            return Err(HttpError::Cancelled {
                reason: "SSE stream cancelled".to_string(),
            });
        }

        let (status, headers, header_entries, http_version) =
            open_meta.unwrap_or((200, HashMap::new(), Vec::new(), HttpProtocol::Http11));
        Ok(SseStreamResult {
            status,
            headers,
            header_entries,
            http_version,
            events_delivered,
            non_sse_body: None,
        })
    }
}

pub(crate) fn contains_rustls_error_chain(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<rustls::Error>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<io::Error>()
            && let Some(inner) = io_err.get_ref()
            && contains_rustls_error_chain(inner)
        {
            return true;
        }
        cur = e.source();
    }
    false
}

fn contains_timeout_chain(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<io::Error>() {
            if matches!(
                io_err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                return true;
            }
            if let Some(inner) = io_err.get_ref()
                && contains_timeout_chain(inner)
            {
                return true;
            }
        }
        cur = e.source();
    }
    false
}

fn map_hyper_legacy_error(err: hyper_util::client::legacy::Error) -> HttpError {
    if contains_rustls_error_chain(&err) {
        return HttpError::TlsError {
            reason: format_error_chain(&err),
        };
    }
    if contains_timeout_chain(&err) {
        return HttpError::Timeout {
            reason: format_error_chain(&err),
        };
    }
    HttpError::NetworkError {
        reason: format_error_chain(&err),
    }
}

fn map_hyper_error(err: hyper::Error) -> HttpError {
    if contains_rustls_error_chain(&err) {
        return HttpError::TlsError {
            reason: format_error_chain(&err),
        };
    }
    if err.is_timeout() || contains_timeout_chain(&err) {
        return HttpError::Timeout {
            reason: format_error_chain(&err),
        };
    }
    HttpError::NetworkError {
        reason: format_error_chain(&err),
    }
}

fn format_error_chain(err: &(dyn StdError + 'static)) -> String {
    let mut msg = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        msg.push_str(": ");
        msg.push_str(&cause.to_string());
        source = cause.source();
    }
    msg
}
