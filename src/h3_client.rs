use std::collections::HashMap;
use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::header::{CONTENT_LENGTH, HeaderName, HeaderValue, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, Uri};
use tokio::fs::File as TokioFile;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;

use crate::cancel::CancellationToken;
use crate::client::{
    STREAM_CHUNK_BYTES, UploadPayload, contains_rustls_error_chain, is_hop_by_hop_header,
    race_with_deadline_and_cancel,
};
use crate::types::HttpError;

/// Cooldown window after a UDP/QUIC connect failure before retrying HTTP/3 on that origin.
const UDP_COOLDOWN_SECS: u64 = 60;

/// Default `Alt-Svc` max-age per RFC 7838 when `ma=` parameter is omitted (24 hours).
const DEFAULT_ALT_SVC_MAX_AGE_SECS: u64 = 86_400;

/// Pool key for multiplexed HTTP/3 connections: `(connect_host, connect_port, sni_host)`.
type H3PoolKey = (String, u16, String);

/// Origin key `(origin_host, origin_port)` for `Alt-Svc` and UDP-unreachable cooldown caches.
pub(crate) type OriginKey = (String, u16);

#[derive(Clone, Debug)]
pub(crate) struct AltSvcTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) expires_at: Instant,
}

#[derive(Clone)]
struct PooledH3Conn {
    quinn_conn: quinn::Connection,
    send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
}

/// Active HTTP/3 response stream returned after receiving response headers.
pub(crate) struct H3ResponseStream {
    pub(crate) head: Response<()>,
    pub(crate) stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
}

/// Multiplexed HTTP/3 (QUIC) transport backed by `quinn` + `h3`, sharing the client's
/// `rustls` TLS 1.3 config (Root CAs, OS platform verifier, SPKI pinning, and mTLS).
pub(crate) struct H3Transport {
    quic_client_cfg: quinn::ClientConfig,
    endpoint_v4: Mutex<Option<quinn::Endpoint>>,
    endpoint_v6: Mutex<Option<quinn::Endpoint>>,
    pool: Mutex<HashMap<H3PoolKey, PooledH3Conn>>,
    alt_svc: Mutex<HashMap<OriginKey, AltSvcTarget>>,
    udp_cooldown: Mutex<HashMap<OriginKey, Instant>>,
}

impl Drop for H3Transport {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.endpoint_v4.lock()
            && let Some(ep) = guard.take()
        {
            ep.close(0u32.into(), b"client closed");
        }
        if let Ok(mut guard) = self.endpoint_v6.lock()
            && let Some(ep) = guard.take()
        {
            ep.close(0u32.into(), b"client closed");
        }
    }
}

impl H3Transport {
    pub(crate) fn new(mut tls_config: rustls::ClientConfig) -> Result<Self, HttpError> {
        tls_config.alpn_protocols = vec![b"h3".to_vec()];
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_config)).map_err(
                |e| HttpError::TlsError {
                    reason: format!("failed to build QUIC TLS 1.3 crypto config: {e}"),
                },
            )?;

        let mut transport = quinn::TransportConfig::default();
        if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(30)) {
            transport.max_idle_timeout(Some(idle));
        }
        transport.keep_alive_interval(None);

        let mut quic_client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
        quic_client_cfg.transport_config(Arc::new(transport));

        Ok(Self {
            quic_client_cfg,
            endpoint_v4: Mutex::new(None),
            endpoint_v6: Mutex::new(None),
            pool: Mutex::new(HashMap::new()),
            alt_svc: Mutex::new(HashMap::new()),
            udp_cooldown: Mutex::new(HashMap::new()),
        })
    }

    fn get_or_init_endpoint(&self, is_v6: bool) -> Result<quinn::Endpoint, HttpError> {
        let slot = if is_v6 {
            &self.endpoint_v6
        } else {
            &self.endpoint_v4
        };
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref ep) = *guard {
            return Ok(ep.clone());
        }

        let bind_addr = if is_v6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };

        let ep = quinn::Endpoint::client(bind_addr).map_err(|e| HttpError::NetworkError {
            reason: format!("failed to bind QUIC UDP socket ({bind_addr}): {e}"),
        })?;
        *guard = Some(ep.clone());
        Ok(ep)
    }

    pub(crate) fn is_in_udp_cooldown(&self, origin: &OriginKey) -> bool {
        let mut guard = self.udp_cooldown.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&until) = guard.get(origin) {
            if Instant::now() < until {
                return true;
            }
            guard.remove(origin);
        }
        false
    }

    pub(crate) fn record_udp_cooldown(&self, origin: OriginKey) {
        let until = Instant::now() + Duration::from_secs(UDP_COOLDOWN_SECS);
        let mut guard = self.udp_cooldown.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(origin, until);
    }

    pub(crate) fn clear_alt_svc(&self, origin: &OriginKey) {
        let mut guard = self.alt_svc.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(origin);
    }

    pub(crate) fn lookup_alt_svc(&self, origin: &OriginKey) -> Option<AltSvcTarget> {
        let mut guard = self.alt_svc.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(target) = guard.get(origin) {
            if Instant::now() < target.expires_at {
                return Some(target.clone());
            }
            guard.remove(origin);
        }
        None
    }

    pub(crate) fn record_alt_svc_headers(&self, origin: &OriginKey, headers: &HeaderMap) {
        for value in headers.get_all("alt-svc") {
            let Ok(raw) = value.to_str() else {
                continue;
            };
            match parse_alt_svc_header(&origin.0, raw) {
                AltSvcDirective::Clear => {
                    self.clear_alt_svc(origin);
                }
                AltSvcDirective::Set(target) => {
                    // Fresh Alt-Svc advertisement resets any previous cooldown on this origin.
                    {
                        let mut cd = self.udp_cooldown.lock().unwrap_or_else(|e| e.into_inner());
                        cd.remove(origin);
                    }
                    let mut guard = self.alt_svc.lock().unwrap_or_else(|e| e.into_inner());
                    guard.insert(origin.clone(), target);
                }
                AltSvcDirective::Ignore => {}
            }
        }
    }

    async fn get_or_connect(
        &self,
        connect_host: &str,
        connect_port: u16,
        sni_host: &str,
        connect_deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, HttpError> {
        let key: H3PoolKey = (
            connect_host.to_ascii_lowercase(),
            connect_port,
            sni_host.to_ascii_lowercase(),
        );

        {
            let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(&key) {
                if entry.quinn_conn.close_reason().is_none() {
                    return Ok(entry.send_request.clone());
                }
                guard.remove(&key);
            }
        }

        let host_bare = strip_ipv6_brackets(connect_host);
        let sni_bare = strip_ipv6_brackets(sni_host);

        let addrs: Vec<SocketAddr> = race_with_deadline_and_cancel(
            async {
                tokio::net::lookup_host((host_bare, connect_port))
                    .await
                    .map(|iter| iter.collect::<Vec<_>>())
                    .map_err(|e| HttpError::NetworkError {
                        reason: format!(
                            "DNS lookup failed for QUIC target '{host_bare}:{connect_port}': {e}"
                        ),
                    })
            },
            connect_deadline,
            token,
            "request cancelled during QUIC DNS lookup",
        )
        .await?;

        if addrs.is_empty() {
            return Err(HttpError::NetworkError {
                reason: format!("no addresses resolved for QUIC target '{host_bare}:{connect_port}'"),
            });
        }

        // Interleave IPv6 and IPv4 addresses (Happy Eyeballs, RFC 8305) so an unreachable
        // address family (e.g. `[::1]` on Linux when a peer only listens on `127.0.0.1`)
        // never starves the reachable address family during the QUIC handshake budget.
        let mut v6_addrs = Vec::new();
        let mut v4_addrs = Vec::new();
        for addr in addrs {
            if addr.is_ipv6() {
                if !v6_addrs.contains(&addr) {
                    v6_addrs.push(addr);
                }
            } else if !v4_addrs.contains(&addr) {
                v4_addrs.push(addr);
            }
        }
        let mut ordered = Vec::new();
        let max_pairs = v6_addrs.len().max(v4_addrs.len());
        for i in 0..max_pairs {
            if let Some(&a) = v6_addrs.get(i) {
                ordered.push(a);
            }
            if let Some(&a) = v4_addrs.get(i) {
                ordered.push(a);
            }
            if ordered.len() >= 6 {
                break;
            }
        }

        let quinn_conn = race_with_deadline_and_cancel(
            async {
                let mut set = tokio::task::JoinSet::new();
                let mut last_err: Option<HttpError> = None;

                for (idx, remote_addr) in ordered.into_iter().enumerate() {
                    let endpoint = match self.get_or_init_endpoint(remote_addr.is_ipv6()) {
                        Ok(ep) => ep,
                        Err(e) => {
                            last_err = Some(e);
                            continue;
                        }
                    };
                    let cfg = self.quic_client_cfg.clone();
                    let sni = sni_bare.to_string();
                    let stagger_ms = (idx as u64) * 25;
                    set.spawn(async move {
                        if stagger_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
                        }
                        let connecting = endpoint
                            .connect_with(cfg, remote_addr, &sni)
                            .map_err(map_quinn_connect_error)?;
                        connecting.await.map_err(map_quinn_connection_error)
                    });
                }

                while let Some(joined) = set.join_next().await {
                    match joined {
                        Ok(Ok(conn)) => {
                            set.abort_all();
                            return Ok(conn);
                        }
                        Ok(Err(err)) => {
                            // Never mask TLS / cert / SPKI / mTLS errors behind other addresses.
                            if matches!(err, HttpError::TlsError { .. }) {
                                set.abort_all();
                                return Err(err);
                            }
                            last_err = Some(err);
                        }
                        Err(join_err) => {
                            last_err = Some(HttpError::NetworkError {
                                reason: format!("QUIC connect task failed: {join_err}"),
                            });
                        }
                    }
                }

                Err(last_err.unwrap_or_else(|| HttpError::NetworkError {
                    reason: format!(
                        "failed to establish QUIC connection to '{host_bare}:{connect_port}'"
                    ),
                }))
            },
            connect_deadline,
            token,
            "request cancelled during QUIC handshake",
        )
        .await?;

        let h3_quinn_conn = h3_quinn::Connection::new(quinn_conn.clone());
        let (mut driver, send_request) = race_with_deadline_and_cancel(
            async {
                h3::client::new(h3_quinn_conn)
                    .await
                    .map_err(map_h3_connection_error)
            },
            connect_deadline,
            token,
            "request cancelled during HTTP/3 setup",
        )
        .await?;

        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });

        {
            let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                key,
                PooledH3Conn {
                    quinn_conn,
                    send_request: send_request.clone(),
                },
            );
        }

        Ok(send_request)
    }

    fn evict_connection(&self, connect_host: &str, connect_port: u16, sni_host: &str) {
        let key: H3PoolKey = (
            connect_host.to_ascii_lowercase(),
            connect_port,
            sni_host.to_ascii_lowercase(),
        );
        let mut guard = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&key);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_single_hop(
        &self,
        method: &Method,
        uri: &Uri,
        connect_host: &str,
        connect_port: u16,
        sni_host: &str,
        headers: &[(HeaderName, HeaderValue)],
        default_user_agent: Option<&HeaderValue>,
        payload: &UploadPayload,
        connect_deadline: Instant,
        request_deadline: Instant,
        token: Option<&CancellationToken>,
    ) -> Result<H3ResponseStream, HttpError> {
        let mut send_request = self
            .get_or_connect(connect_host, connect_port, sni_host, connect_deadline, token)
            .await?;

        let exact_len = match payload {
            UploadPayload::None => None,
            UploadPayload::InMemory(bytes) => Some(bytes.len() as u64),
            UploadPayload::File { file_len, .. } => Some(*file_len),
        };

        let mut req_builder = Request::builder().method(method.clone()).uri(uri.clone());
        let mut has_user_agent = false;
        let mut has_content_length = false;

        if let Some(map) = req_builder.headers_mut() {
            for (name, value) in headers {
                if is_hop_by_hop_header(name) {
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
                && let Some(ua) = default_user_agent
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

        let head_req = req_builder.body(()).map_err(|e| HttpError::InvalidHeader {
            reason: format!("failed to build HTTP/3 request: {e}"),
        })?;

        let mut req_stream = match race_with_deadline_and_cancel(
            async {
                send_request
                    .send_request(head_req)
                    .await
                    .map_err(map_h3_stream_error)
            },
            request_deadline,
            token,
            "request cancelled while opening HTTP/3 stream",
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                self.evict_connection(connect_host, connect_port, sni_host);
                return Err(err);
            }
        };

        // Stream request body (if any) and close the send half of the QUIC stream.
        match payload {
            UploadPayload::None => {}
            UploadPayload::InMemory(bytes) => {
                if !bytes.is_empty() {
                    race_with_deadline_and_cancel(
                        async {
                            req_stream
                                .send_data(bytes.clone())
                                .await
                                .map_err(map_h3_stream_error)
                        },
                        request_deadline,
                        token,
                        "request cancelled while sending HTTP/3 request body",
                    )
                    .await?;
                }
            }
            UploadPayload::File {
                path,
                file_len,
                progress,
            } => {
                let mut file =
                    TokioFile::open(path)
                        .await
                        .map_err(|e| HttpError::NetworkError {
                            reason: format!("failed to open source file '{path}': {e}"),
                        })?;
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                let mut transferred: u64 = 0;
                let total = *file_len;

                loop {
                    let n = file.read(&mut buf).await.map_err(|e| HttpError::NetworkError {
                        reason: format!("failed reading source file '{path}': {e}"),
                    })?;
                    if n == 0 {
                        break;
                    }
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    race_with_deadline_and_cancel(
                        async {
                            req_stream
                                .send_data(chunk)
                                .await
                                .map_err(map_h3_stream_error)
                        },
                        request_deadline,
                        token,
                        "request cancelled while uploading file over HTTP/3",
                    )
                    .await?;
                    transferred = transferred.saturating_add(n as u64);
                    if let Some(cb) = progress {
                        cb.on_progress(transferred, Some(total));
                    }
                }
            }
        }

        race_with_deadline_and_cancel(
            async { req_stream.finish().await.map_err(map_h3_stream_error) },
            request_deadline,
            token,
            "request cancelled while finishing HTTP/3 request",
        )
        .await?;

        let head = race_with_deadline_and_cancel(
            async { req_stream.recv_response().await.map_err(map_h3_stream_error) },
            request_deadline,
            token,
            "request cancelled while awaiting HTTP/3 response headers",
        )
        .await?;

        Ok(H3ResponseStream {
            head,
            stream: req_stream,
        })
    }
}

/// Reads the next chunk of data from an `h3::client::RequestStream` as `Bytes`.
pub(crate) async fn recv_h3_chunk(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<Option<Bytes>, HttpError> {
    match stream.recv_data().await.map_err(map_h3_stream_error)? {
        Some(mut buf) => Ok(Some(buf.copy_to_bytes(buf.remaining()))),
        None => Ok(None),
    }
}

pub(crate) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

#[derive(Debug)]
enum AltSvcDirective {
    Clear,
    Set(AltSvcTarget),
    Ignore,
}

/// Parses an RFC 7838 `Alt-Svc` header value looking for `h3="host:port"` or `h3=":port"`.
fn parse_alt_svc_header(origin_host: &str, header_val: &str) -> AltSvcDirective {
    let trimmed = header_val.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return AltSvcDirective::Clear;
    }

    for entry in split_alt_svc_entries(trimmed) {
        let mut parts = entry.split(';');
        let Some(proto_val) = parts.next().map(str::trim) else {
            continue;
        };
        let Some((proto, raw_authority)) = proto_val.split_once('=') else {
            continue;
        };
        if !proto.trim().eq_ignore_ascii_case("h3") {
            continue;
        }

        let authority = raw_authority.trim().trim_matches('"').trim();
        let Some((host_part, port_part)) = parse_alt_authority(authority) else {
            continue;
        };
        let Ok(port) = port_part.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let mut max_age_secs = DEFAULT_ALT_SVC_MAX_AGE_SECS;
        for param in parts {
            if let Some((k, v)) = param.trim().split_once('=')
                && k.trim().eq_ignore_ascii_case("ma")
                && let Ok(parsed) = v.trim().trim_matches('"').parse::<u64>()
            {
                max_age_secs = parsed;
            }
        }

        if max_age_secs == 0 {
            return AltSvcDirective::Clear;
        }

        let target_host = if host_part.is_empty() {
            origin_host.to_ascii_lowercase()
        } else {
            host_part.to_ascii_lowercase()
        };

        return AltSvcDirective::Set(AltSvcTarget {
            host: target_host,
            port,
            expires_at: Instant::now() + Duration::from_secs(max_age_secs.min(7 * 86_400)),
        });
    }

    AltSvcDirective::Ignore
}

fn split_alt_svc_entries(input: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                entries.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= input.len() {
        entries.push(input[start..].trim());
    }
    entries
}

fn parse_alt_authority(authority: &str) -> Option<(&str, &str)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ipv6, after) = rest.split_once("]:")?;
        Some((ipv6, after))
    } else {
        let (host, port) = authority.rsplit_once(':')?;
        Some((host, port))
    }
}

fn map_quinn_connect_error(err: quinn::ConnectError) -> HttpError {
    match err {
        quinn::ConnectError::InvalidServerName(_) | quinn::ConnectError::NoDefaultClientConfig => {
            HttpError::TlsError {
                reason: err.to_string(),
            }
        }
        other => HttpError::NetworkError {
            reason: other.to_string(),
        },
    }
}

fn is_quic_crypto_error(code: u64) -> bool {
    // RFC 9000 §20.1: CRYPTO_ERROR occupies 0x0100..=0x01ff and carries TLS 1.3 alerts.
    (code & !0xff) == 0x0100
}

fn map_quinn_connection_error(err: quinn::ConnectionError) -> HttpError {
    match err {
        quinn::ConnectionError::TransportError(ref te)
            if is_quic_crypto_error(u64::from(te.code))
                || te.reason.contains("TLS")
                || te.reason.contains("certificate")
                || te.reason.contains("SPKI") =>
        {
            HttpError::TlsError {
                reason: err.to_string(),
            }
        }
        quinn::ConnectionError::ConnectionClosed(ref close)
            if is_quic_crypto_error(u64::from(close.error_code)) =>
        {
            HttpError::TlsError {
                reason: err.to_string(),
            }
        }
        quinn::ConnectionError::TimedOut => HttpError::Timeout {
            reason: format!("QUIC connection timed out: {err}"),
        },
        other => {
            if contains_rustls_error_chain(&other) {
                HttpError::TlsError {
                    reason: other.to_string(),
                }
            } else {
                HttpError::NetworkError {
                    reason: other.to_string(),
                }
            }
        }
    }
}

fn map_h3_connection_error(err: h3::error::ConnectionError) -> HttpError {
    if contains_rustls_error_chain(&err) || is_h3_tls_text(&err) {
        return HttpError::TlsError {
            reason: err.to_string(),
        };
    }
    if matches!(err, h3::error::ConnectionError::Timeout { .. }) {
        return HttpError::Timeout {
            reason: err.to_string(),
        };
    }
    HttpError::NetworkError {
        reason: err.to_string(),
    }
}

fn map_h3_stream_error(err: h3::error::StreamError) -> HttpError {
    if contains_rustls_error_chain(&err) || is_h3_tls_text(&err) {
        return HttpError::TlsError {
            reason: err.to_string(),
        };
    }
    HttpError::NetworkError {
        reason: err.to_string(),
    }
}

fn contains_quic_crypto_close_code(s: &str) -> bool {
    if let Some(rest) = s.split("ConnectionClosed: 0x").nth(1) {
        let hex: String = rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if let Ok(code) = u64::from_str_radix(&hex, 16)
            && is_quic_crypto_error(code)
        {
            return true;
        }
    }
    false
}

fn is_h3_tls_text(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let s = e.to_string();
        if contains_quic_crypto_close_code(&s)
            || s.contains("CRYPTO_ERROR")
            || s.contains("invalid peer certificate")
            || s.contains("SPKI SHA-256")
            || s.contains("TLS error")
            || s.contains("certificate required")
            || s.contains("bad certificate")
        {
            return true;
        }
        cur = e.source();
    }
    false
}
