//! Minimal C FFI layer backing the first-party Kotlin Multiplatform (`unireq-kmp`)
//! Kotlin/Native (`iosArm64`, `iosSimulatorArm64`, `iosX64`) targets via `cinterop`.
//!
//! All transport, TLS 1.3 enforcement, certificate verification, SPKI pinning, mTLS,
//! redirect policy, and cooperative cancellation delegate directly to `crate::Client`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::slice;
use std::sync::Arc;

use crate::cancel::CancellationToken;
use crate::client::{Client, DEFAULT_MAX_RESPONSE_BODY_BYTES, DEFAULT_TIMEOUT_MS};
use crate::tls::{
    CertVerifierSource, parse_client_identity_pem, parse_root_store_from_pem, parse_spki_pins,
};
use crate::types::{
    ClientOptions, HttpError, HttpHeader, HttpMethod, HttpProtocol, HttpRequest, HttpVersionPolicy,
    SseEvent, SseListener,
};

/// Opaque client handle owned by Kotlin/Native and freed via `unireq_kmp_client_free`.
pub struct UnireqKmpClient {
    inner: Arc<Client>,
}

/// Opaque cancellation token handle owned by Kotlin/Native and freed via `unireq_kmp_cancel_token_free`.
pub struct UnireqKmpCancelToken {
    inner: Arc<CancellationToken>,
}

/// C-compatible client construction configuration.
#[repr(C)]
pub struct UnireqKmpClientConfig {
    /// Global request timeout in ms (`0` uses default 30,000 ms).
    pub timeout_ms: u64,
    /// Connect timeout in ms (`< 0` leaves unset).
    pub connect_timeout_ms: i64,
    /// Per-read timeout in ms (`< 0` leaves unset).
    pub read_timeout_ms: i64,
    /// Maximum redirects (`< 0` uses default 10; `0` disables redirects).
    pub max_redirects: i64,
    /// Maximum response body size in bytes (`0` uses default 64 MiB).
    pub max_response_body_bytes: u64,
    pub user_agent_ptr: *const u8,
    pub user_agent_len: usize,
    /// `0` = WebPkiRoots, `1` = CustomRootPem, `2` = PlatformVerifier.
    pub verifier_mode: u8,
    pub root_ca_pem_ptr: *const u8,
    pub root_ca_pem_len: usize,
    /// Length-prefixed big-endian UTF-8 list: `[u32 count]([u32 len][bytes])*`.
    pub spki_pins_blob_ptr: *const u8,
    pub spki_pins_blob_len: usize,
    pub client_cert_pem_ptr: *const u8,
    pub client_cert_pem_len: usize,
    pub client_key_pem_ptr: *const u8,
    pub client_key_pem_len: usize,
    /// `0`=Auto, `1`=Http3Preferred, `2`=Http3Only, `3`=Http2Only, `4`=Http1Only.
    pub http_version_policy: u8,
}

/// Result returned by `unireq_kmp_client_create` (free with `unireq_kmp_client_result_free`).
#[repr(C)]
pub struct UnireqKmpClientResult {
    pub client: *mut UnireqKmpClient,
    pub error_kind: u8,
    pub error_reason_ptr: *mut u8,
    pub error_reason_len: usize,
}

/// C-compatible request descriptor.
#[repr(C)]
pub struct UnireqKmpRequest {
    pub url_ptr: *const u8,
    pub url_len: usize,
    /// `0`=GET, `1`=POST, `2`=PUT, `3`=DELETE, `4`=PATCH, `5`=HEAD, `6`=OPTIONS.
    pub method: u8,
    /// Length-prefixed big-endian pairs: `[u32 count]([u32 klen][k][u32 vlen][v])*`.
    pub headers_blob_ptr: *const u8,
    pub headers_blob_len: usize,
    pub body_ptr: *const u8,
    pub body_len: usize,
    pub has_body: bool,
    /// Per-request timeout override in ms (`< 0` uses client default).
    pub timeout_ms: i64,
}

/// Result returned by `unireq_kmp_client_send` (free with `unireq_kmp_response_free`).
#[repr(C)]
pub struct UnireqKmpResponse {
    pub error_kind: u8,
    pub status: u16,
    pub limit_bytes: u64,
    pub headers_blob_ptr: *mut u8,
    pub headers_blob_len: usize,
    pub body_ptr: *mut u8,
    pub body_len: usize,
    pub error_reason_ptr: *mut u8,
    pub error_reason_len: usize,
    /// Negotiated wire protocol: `0`=Http11, `1`=Http2, `2`=Http3.
    pub http_version: u8,
}

/// C-compatible Server-Sent Event passed synchronously to `UnireqKmpSseCallback`.
#[repr(C)]
pub struct UnireqKmpSseEvent {
    pub event_ptr: *const u8,
    pub event_len: usize,
    pub data_ptr: *const u8,
    pub data_len: usize,
    pub id_ptr: *const u8,
    pub id_len: usize,
    pub has_id: bool,
    /// Reconnection delay in milliseconds (`< 0` if unset).
    pub retry_ms: i64,
}

/// Callback invoked synchronously on the calling thread for each parsed `SseEvent`.
/// Return `true` to continue streaming or `false` to stop early.
pub type UnireqKmpSseCallback =
    Option<unsafe extern "C" fn(user_data: *mut c_void, event: *const UnireqKmpSseEvent) -> bool>;

const ERR_NONE: u8 = 0;
const ERR_INSECURE_URL: u8 = 1;
const ERR_INVALID_URL: u8 = 2;
const ERR_INVALID_HEADER: u8 = 3;
const ERR_TIMEOUT: u8 = 4;
const ERR_TLS: u8 = 5;
const ERR_NETWORK: u8 = 6;
const ERR_RESPONSE_TOO_LARGE: u8 = 7;
const ERR_CANCELLED: u8 = 8;

fn into_raw_bytes(vec: Vec<u8>) -> (*mut u8, usize) {
    if vec.is_empty() {
        return (ptr::null_mut(), 0);
    }
    let len = vec.len();
    let boxed: Box<[u8]> = vec.into_boxed_slice();
    (Box::into_raw(boxed) as *mut u8, len)
}

unsafe fn free_raw_bytes(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let slice_ptr = ptr::slice_from_raw_parts_mut(ptr, len);
        drop(unsafe { Box::from_raw(slice_ptr) });
    }
}

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

fn error_parts(err: HttpError) -> (u8, u64, String) {
    match err {
        HttpError::InsecureUrl { reason } => (ERR_INSECURE_URL, 0, reason),
        HttpError::InvalidUrl { reason } => (ERR_INVALID_URL, 0, reason),
        HttpError::InvalidHeader { reason } => (ERR_INVALID_HEADER, 0, reason),
        HttpError::Timeout { reason } => (ERR_TIMEOUT, 0, reason),
        HttpError::TlsError { reason } => (ERR_TLS, 0, reason),
        HttpError::NetworkError { reason } => (ERR_NETWORK, 0, reason),
        HttpError::ResponseTooLarge {
            limit_bytes,
            reason,
        } => (ERR_RESPONSE_TOO_LARGE, limit_bytes, reason),
        HttpError::Cancelled { reason } => (ERR_CANCELLED, 0, reason),
    }
}

fn decode_u32(blob: &[u8], pos: &mut usize) -> Option<usize> {
    if *pos + 4 > blob.len() {
        return None;
    }
    let val = u32::from_be_bytes([blob[*pos], blob[*pos + 1], blob[*pos + 2], blob[*pos + 3]]);
    *pos += 4;
    Some(val as usize)
}

fn decode_utf8_field<'a>(blob: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = decode_u32(blob, pos)?;
    if *pos + len > blob.len() {
        return None;
    }
    let bytes = &blob[*pos..*pos + len];
    *pos += len;
    std::str::from_utf8(bytes).ok()
}

fn decode_string_list(blob: &[u8]) -> Result<Vec<String>, HttpError> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    let mut pos = 0;
    let count = decode_u32(blob, &mut pos).ok_or_else(|| HttpError::TlsError {
        reason: "malformed SPKI pin blob header".to_string(),
    })?;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let s = decode_utf8_field(blob, &mut pos).ok_or_else(|| HttpError::TlsError {
            reason: "malformed UTF-8 entry in SPKI pin blob".to_string(),
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn decode_headers_blob(blob: &[u8]) -> Result<HashMap<String, String>, HttpError> {
    if blob.is_empty() {
        return Ok(HashMap::new());
    }
    let mut pos = 0;
    let count = decode_u32(blob, &mut pos).ok_or_else(|| HttpError::InvalidHeader {
        reason: "malformed headers blob".to_string(),
    })?;
    let mut map = HashMap::with_capacity(count.min(128));
    for _ in 0..count {
        let k = decode_utf8_field(blob, &mut pos).ok_or_else(|| HttpError::InvalidHeader {
            reason: "malformed header name in headers blob".to_string(),
        })?;
        let v = decode_utf8_field(blob, &mut pos).ok_or_else(|| HttpError::InvalidHeader {
            reason: "malformed header value in headers blob".to_string(),
        })?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn encode_header_entries(entries: &[HttpHeader]) -> Vec<u8> {
    let mut out = Vec::new();
    let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries.iter().take(count as usize) {
        let kb = entry.name.as_bytes();
        let vb = entry.value.as_bytes();
        out.extend_from_slice(&(kb.len() as u32).to_be_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&(vb.len() as u32).to_be_bytes());
        out.extend_from_slice(vb);
    }
    out
}

fn method_from_code(code: u8) -> Result<HttpMethod, HttpError> {
    match code {
        0 => Ok(HttpMethod::Get),
        1 => Ok(HttpMethod::Post),
        2 => Ok(HttpMethod::Put),
        3 => Ok(HttpMethod::Delete),
        4 => Ok(HttpMethod::Patch),
        5 => Ok(HttpMethod::Head),
        6 => Ok(HttpMethod::Options),
        _ => Err(HttpError::NetworkError {
            reason: format!("unsupported HTTP method code: {code}"),
        }),
    }
}

fn policy_from_code(code: u8) -> Result<HttpVersionPolicy, HttpError> {
    match code {
        0 => Ok(HttpVersionPolicy::Auto),
        1 => Ok(HttpVersionPolicy::Http3Preferred),
        2 => Ok(HttpVersionPolicy::Http3Only),
        3 => Ok(HttpVersionPolicy::Http2Only),
        4 => Ok(HttpVersionPolicy::Http1Only),
        _ => Err(HttpError::NetworkError {
            reason: format!("unsupported HTTP version policy code: {code}"),
        }),
    }
}

fn protocol_to_code(protocol: HttpProtocol) -> u8 {
    match protocol {
        HttpProtocol::Http11 => 0,
        HttpProtocol::Http2 => 1,
        HttpProtocol::Http3 => 2,
    }
}

fn client_err_result(err: HttpError) -> *mut UnireqKmpClientResult {
    let (kind, _, reason) = error_parts(err);
    let (ptr, len) = into_raw_bytes(reason.into_bytes());
    Box::into_raw(Box::new(UnireqKmpClientResult {
        client: ptr::null_mut(),
        error_kind: kind,
        error_reason_ptr: ptr,
        error_reason_len: len,
    }))
}

fn response_err(err: HttpError) -> *mut UnireqKmpResponse {
    let (kind, limit_bytes, reason) = error_parts(err);
    let (ptr, len) = into_raw_bytes(reason.into_bytes());
    Box::into_raw(Box::new(UnireqKmpResponse {
        error_kind: kind,
        status: 0,
        limit_bytes,
        headers_blob_ptr: ptr::null_mut(),
        headers_blob_len: 0,
        body_ptr: ptr::null_mut(),
        body_len: 0,
        error_reason_ptr: ptr,
        error_reason_len: len,
        http_version: 0,
    }))
}

/// Creates a new `UnireqKmpClient` from a `UnireqKmpClientConfig`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_create(
    config: *const UnireqKmpClientConfig,
) -> *mut UnireqKmpClientResult {
    if config.is_null() {
        return client_err_result(HttpError::NetworkError {
            reason: "null UnireqKmpClientConfig pointer".to_string(),
        });
    }
    let cfg = unsafe { &*config };

    let user_agent = if !cfg.user_agent_ptr.is_null() && cfg.user_agent_len > 0 {
        let bytes = unsafe { read_slice(cfg.user_agent_ptr, cfg.user_agent_len) };
        match std::str::from_utf8(bytes) {
            Ok(s) => Some(s.to_string()),
            Err(_) => {
                return client_err_result(HttpError::InvalidHeader {
                    reason: "user_agent is not valid UTF-8".to_string(),
                });
            }
        }
    } else {
        None
    };

    let http_version_policy = match policy_from_code(cfg.http_version_policy) {
        Ok(p) => Some(p),
        Err(err) => return client_err_result(err),
    };

    let options = ClientOptions {
        timeout_ms: Some(if cfg.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            cfg.timeout_ms
        }),
        connect_timeout_ms: (cfg.connect_timeout_ms >= 0).then_some(cfg.connect_timeout_ms as u64),
        read_timeout_ms: (cfg.read_timeout_ms >= 0).then_some(cfg.read_timeout_ms as u64),
        max_redirects: (cfg.max_redirects >= 0).then_some(cfg.max_redirects as u32),
        max_response_body_bytes: Some(if cfg.max_response_body_bytes == 0 {
            DEFAULT_MAX_RESPONSE_BODY_BYTES
        } else {
            cfg.max_response_body_bytes
        }),
        user_agent,
        http_version_policy,
    };

    let verifier = match cfg.verifier_mode {
        0 => CertVerifierSource::WebPkiRoots,
        1 => {
            let pem = unsafe { read_slice(cfg.root_ca_pem_ptr, cfg.root_ca_pem_len) };
            match parse_root_store_from_pem(pem) {
                Ok(store) => CertVerifierSource::CustomRootStore(store),
                Err(err) => return client_err_result(err),
            }
        }
        2 => {
            #[cfg(feature = "platform-verifier")]
            {
                CertVerifierSource::PlatformVerifier
            }
            #[cfg(not(feature = "platform-verifier"))]
            {
                return client_err_result(HttpError::TlsError {
                    reason: "unireq was compiled without 'platform-verifier' feature".to_string(),
                });
            }
        }
        other => {
            return client_err_result(HttpError::TlsError {
                reason: format!("unknown verifier_mode: {other}"),
            });
        }
    };

    let spki_pins = if !cfg.spki_pins_blob_ptr.is_null() && cfg.spki_pins_blob_len > 0 {
        let blob = unsafe { read_slice(cfg.spki_pins_blob_ptr, cfg.spki_pins_blob_len) };
        let list = match decode_string_list(blob) {
            Ok(l) => l,
            Err(err) => return client_err_result(err),
        };
        match parse_spki_pins(&list) {
            Ok(pins) => Some(pins),
            Err(err) => return client_err_result(err),
        }
    } else {
        None
    };

    let client_identity = if (!cfg.client_cert_pem_ptr.is_null() && cfg.client_cert_pem_len > 0)
        || (!cfg.client_key_pem_ptr.is_null() && cfg.client_key_pem_len > 0)
    {
        let cert_pem = unsafe { read_slice(cfg.client_cert_pem_ptr, cfg.client_cert_pem_len) };
        let key_pem = unsafe { read_slice(cfg.client_key_pem_ptr, cfg.client_key_pem_len) };
        match parse_client_identity_pem(cert_pem, key_pem) {
            Ok(id) => Some(id),
            Err(err) => return client_err_result(err),
        }
    } else {
        None
    };

    match Client::build_full(options, verifier, spki_pins, client_identity) {
        Ok(client) => Box::into_raw(Box::new(UnireqKmpClientResult {
            client: Box::into_raw(Box::new(UnireqKmpClient {
                inner: Arc::new(client),
            })),
            error_kind: ERR_NONE,
            error_reason_ptr: ptr::null_mut(),
            error_reason_len: 0,
        })),
        Err(err) => client_err_result(err),
    }
}

/// Frees a `UnireqKmpClientResult` (does not free the returned `client` handle).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_result_free(result: *mut UnireqKmpClientResult) {
    if !result.is_null() {
        let boxed = unsafe { Box::from_raw(result) };
        unsafe { free_raw_bytes(boxed.error_reason_ptr, boxed.error_reason_len) };
    }
}

/// Returns the client's default timeout in milliseconds.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_default_timeout_ms(
    client: *const UnireqKmpClient,
) -> u64 {
    if client.is_null() {
        return 0;
    }
    unsafe { (&*client).inner.default_timeout_ms() }
}

/// Frees a `UnireqKmpClient` handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_free(client: *mut UnireqKmpClient) {
    if !client.is_null() {
        drop(unsafe { Box::from_raw(client) });
    }
}

/// Creates a new cooperative `UnireqKmpCancelToken`.
#[unsafe(no_mangle)]
pub extern "C" fn unireq_kmp_cancel_token_new() -> *mut UnireqKmpCancelToken {
    Box::into_raw(Box::new(UnireqKmpCancelToken {
        inner: CancellationToken::new(),
    }))
}

/// Triggers cooperative cancellation on `token`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_cancel_token_cancel(token: *const UnireqKmpCancelToken) {
    if !token.is_null() {
        unsafe { (&*token).inner.cancel() };
    }
}

/// Returns `true` if `token` has been cancelled.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_cancel_token_is_cancelled(
    token: *const UnireqKmpCancelToken,
) -> bool {
    if token.is_null() {
        return false;
    }
    unsafe { (&*token).inner.is_cancelled() }
}

/// Frees a `UnireqKmpCancelToken`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_cancel_token_free(token: *mut UnireqKmpCancelToken) {
    if !token.is_null() {
        drop(unsafe { Box::from_raw(token) });
    }
}

/// Executes an HTTPS request synchronously over TLS 1.3 with optional cancellation token.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_send(
    client: *const UnireqKmpClient,
    request: *const UnireqKmpRequest,
    cancel_token: *const UnireqKmpCancelToken,
) -> *mut UnireqKmpResponse {
    if client.is_null() || request.is_null() {
        return response_err(HttpError::NetworkError {
            reason: "null client or request pointer".to_string(),
        });
    }

    let client_ref = unsafe { &(&*client).inner };
    let req_ref = unsafe { &*request };

    let url_bytes = unsafe { read_slice(req_ref.url_ptr, req_ref.url_len) };
    let url = match std::str::from_utf8(url_bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            return response_err(HttpError::InvalidUrl {
                reason: "URL is not valid UTF-8".to_string(),
            });
        }
    };

    let method = match method_from_code(req_ref.method) {
        Ok(m) => m,
        Err(err) => return response_err(err),
    };

    let headers_blob = unsafe { read_slice(req_ref.headers_blob_ptr, req_ref.headers_blob_len) };
    let headers = match decode_headers_blob(headers_blob) {
        Ok(h) => h,
        Err(err) => return response_err(err),
    };

    let body = if req_ref.has_body {
        Some(unsafe { read_slice(req_ref.body_ptr, req_ref.body_len) }.to_vec())
    } else {
        None
    };

    let http_req = HttpRequest {
        url,
        method,
        headers,
        body,
        timeout_ms: (req_ref.timeout_ms >= 0).then_some(req_ref.timeout_ms as u64),
    };

    let result = if !cancel_token.is_null() {
        let token = unsafe { Arc::clone(&(&*cancel_token).inner) };
        client_ref.send_cancellable(http_req, token)
    } else {
        client_ref.send(http_req)
    };

    match result {
        Ok(resp) => {
            let headers_bytes = encode_header_entries(&resp.header_entries);
            let (headers_blob_ptr, headers_blob_len) = into_raw_bytes(headers_bytes);
            let (body_ptr, body_len) = into_raw_bytes(resp.body);
            Box::into_raw(Box::new(UnireqKmpResponse {
                error_kind: ERR_NONE,
                status: resp.status,
                limit_bytes: 0,
                headers_blob_ptr,
                headers_blob_len,
                body_ptr,
                body_len,
                error_reason_ptr: ptr::null_mut(),
                error_reason_len: 0,
                http_version: protocol_to_code(resp.http_version),
            }))
        }
        Err(err) => response_err(err),
    }
}

/// Frees a `UnireqKmpResponse` and all owned buffers inside it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_response_free(resp: *mut UnireqKmpResponse) {
    if !resp.is_null() {
        let boxed = unsafe { Box::from_raw(resp) };
        unsafe {
            free_raw_bytes(boxed.headers_blob_ptr, boxed.headers_blob_len);
            free_raw_bytes(boxed.body_ptr, boxed.body_len);
            free_raw_bytes(boxed.error_reason_ptr, boxed.error_reason_len);
        }
    }
}

struct KmpSseListenerBridge {
    callback: UnireqKmpSseCallback,
    user_data_addr: usize,
}

impl SseListener for KmpSseListenerBridge {
    fn on_open(&self, _status: u16, _headers: HashMap<String, String>, _http_version: HttpProtocol) {}

    fn on_event(&self, event: SseEvent) -> bool {
        let Some(cb) = self.callback else {
            return true;
        };
        let event_bytes = event.event.as_bytes();
        let data_bytes = event.data.as_bytes();
        let (id_ptr, id_len, has_id) = match event.id.as_ref() {
            Some(id) => {
                let bytes = id.as_bytes();
                let ptr = if bytes.is_empty() {
                    ptr::null()
                } else {
                    bytes.as_ptr()
                };
                (ptr, bytes.len(), true)
            }
            None => (ptr::null(), 0, false),
        };
        let c_event = UnireqKmpSseEvent {
            event_ptr: if event_bytes.is_empty() {
                ptr::null()
            } else {
                event_bytes.as_ptr()
            },
            event_len: event_bytes.len(),
            data_ptr: if data_bytes.is_empty() {
                ptr::null()
            } else {
                data_bytes.as_ptr()
            },
            data_len: data_bytes.len(),
            id_ptr,
            id_len,
            has_id,
            retry_ms: event
                .retry_ms
                .and_then(|ms| i64::try_from(ms).ok())
                .unwrap_or(-1),
        };
        unsafe { cb(self.user_data_addr as *mut c_void, &c_event) }
    }
}

/// Streams Server-Sent Events synchronously on the calling thread, invoking `on_event` for each
/// parsed WHATWG event. Returns a `UnireqKmpResponse` carrying status, headers, negotiated HTTP
/// version, optional non-2xx body, or typed error details.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unireq_kmp_client_stream_sse(
    client: *const UnireqKmpClient,
    request: *const UnireqKmpRequest,
    idle_timeout_ms: i64,
    cancel_token: *const UnireqKmpCancelToken,
    on_event: UnireqKmpSseCallback,
    user_data: *mut c_void,
) -> *mut UnireqKmpResponse {
    if client.is_null() || request.is_null() {
        return response_err(HttpError::NetworkError {
            reason: "null client or request pointer".to_string(),
        });
    }

    let client_ref = unsafe { &(&*client).inner };
    let req_ref = unsafe { &*request };

    let url_bytes = unsafe { read_slice(req_ref.url_ptr, req_ref.url_len) };
    let url = match std::str::from_utf8(url_bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            return response_err(HttpError::InvalidUrl {
                reason: "URL is not valid UTF-8".to_string(),
            });
        }
    };

    let method = match method_from_code(req_ref.method) {
        Ok(m) => m,
        Err(err) => return response_err(err),
    };

    let headers_blob = unsafe { read_slice(req_ref.headers_blob_ptr, req_ref.headers_blob_len) };
    let headers = match decode_headers_blob(headers_blob) {
        Ok(h) => h,
        Err(err) => return response_err(err),
    };

    let body = if req_ref.has_body {
        Some(unsafe { read_slice(req_ref.body_ptr, req_ref.body_len) }.to_vec())
    } else {
        None
    };

    let http_req = HttpRequest {
        url,
        method,
        headers,
        body,
        timeout_ms: (req_ref.timeout_ms >= 0).then_some(req_ref.timeout_ms as u64),
    };

    let token = if !cancel_token.is_null() {
        Some(unsafe { Arc::clone(&(&*cancel_token).inner) })
    } else {
        None
    };

    let idle_opt = (idle_timeout_ms > 0).then_some(idle_timeout_ms as u64);
    let listener = Box::new(KmpSseListenerBridge {
        callback: on_event,
        user_data_addr: user_data as usize,
    });

    match client_ref.stream_sse_events(http_req, listener, idle_opt, token) {
        Ok(res) => {
            let headers_bytes = encode_header_entries(&res.header_entries);
            let (headers_blob_ptr, headers_blob_len) = into_raw_bytes(headers_bytes);
            let (body_ptr, body_len) = match res.non_sse_body {
                Some(b) => into_raw_bytes(b),
                None => (ptr::null_mut(), 0),
            };
            Box::into_raw(Box::new(UnireqKmpResponse {
                error_kind: ERR_NONE,
                status: res.status,
                limit_bytes: 0,
                headers_blob_ptr,
                headers_blob_len,
                body_ptr,
                body_len,
                error_reason_ptr: ptr::null_mut(),
                error_reason_len: 0,
                http_version: protocol_to_code(res.http_version),
            }))
        }
        Err(err) => response_err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_c_config() -> UnireqKmpClientConfig {
        UnireqKmpClientConfig {
            timeout_ms: 0,
            connect_timeout_ms: -1,
            read_timeout_ms: -1,
            max_redirects: -1,
            max_response_body_bytes: 0,
            user_agent_ptr: ptr::null(),
            user_agent_len: 0,
            verifier_mode: 0,
            root_ca_pem_ptr: ptr::null(),
            root_ca_pem_len: 0,
            spki_pins_blob_ptr: ptr::null(),
            spki_pins_blob_len: 0,
            client_cert_pem_ptr: ptr::null(),
            client_cert_pem_len: 0,
            client_key_pem_ptr: ptr::null(),
            client_key_pem_len: 0,
            http_version_policy: 0,
        }
    }

    #[test]
    fn kmp_ffi_creates_client_rejects_http_and_handles_pre_cancelled_token() {
        unsafe {
            let cfg = default_c_config();
            let cres = unireq_kmp_client_create(&cfg);
            assert!(!cres.is_null());
            assert_eq!((*cres).error_kind, ERR_NONE);
            let client = (*cres).client;
            assert!(!client.is_null());
            assert_eq!(unireq_kmp_client_default_timeout_ms(client), DEFAULT_TIMEOUT_MS);
            unireq_kmp_client_result_free(cres);

            // Plaintext http:// rejected with ERR_INSECURE_URL
            let url = b"http://example.com/graphql";
            let req = UnireqKmpRequest {
                url_ptr: url.as_ptr(),
                url_len: url.len(),
                method: 0,
                headers_blob_ptr: ptr::null(),
                headers_blob_len: 0,
                body_ptr: ptr::null(),
                body_len: 0,
                has_body: false,
                timeout_ms: -1,
            };
            let resp = unireq_kmp_client_send(client, &req, ptr::null());
            assert_eq!((*resp).error_kind, ERR_INSECURE_URL);
            unireq_kmp_response_free(resp);

            // Pre-cancelled token returns ERR_CANCELLED
            let token = unireq_kmp_cancel_token_new();
            assert!(!unireq_kmp_cancel_token_is_cancelled(token));
            unireq_kmp_cancel_token_cancel(token);
            assert!(unireq_kmp_cancel_token_is_cancelled(token));

            let https_url = b"https://localhost:1/never";
            let req2 = UnireqKmpRequest {
                url_ptr: https_url.as_ptr(),
                url_len: https_url.len(),
                method: 0,
                headers_blob_ptr: ptr::null(),
                headers_blob_len: 0,
                body_ptr: ptr::null(),
                body_len: 0,
                has_body: false,
                timeout_ms: -1,
            };
            let resp2 = unireq_kmp_client_send(client, &req2, token);
            assert_eq!((*resp2).error_kind, ERR_CANCELLED);
            unireq_kmp_response_free(resp2);

            unireq_kmp_cancel_token_free(token);
            unireq_kmp_client_free(client);
        }
    }

    #[test]
    fn kmp_ffi_rejects_invalid_custom_root_pem() {
        unsafe {
            let mut cfg = default_c_config();
            let bad_pem = b"not-a-valid-pem";
            cfg.verifier_mode = 1;
            cfg.root_ca_pem_ptr = bad_pem.as_ptr();
            cfg.root_ca_pem_len = bad_pem.len();

            let cres = unireq_kmp_client_create(&cfg);
            assert_eq!((*cres).error_kind, ERR_TLS);
            assert!((*cres).client.is_null());
            assert!((*cres).error_reason_len > 0);
            unireq_kmp_client_result_free(cres);
        }
    }
}
