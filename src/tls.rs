use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use ureq::unversioned::transport::time::{
    Duration as TransportDuration, Instant as TransportInstant,
};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport, TransportAdapter,
};

use crate::types::HttpError;

/// Abstraction for TLS certificate verification.
///
/// The MVP uses Mozilla's bundled roots via `webpki-roots`.
/// To migrate to native OS certificate verification on iOS/Android later, add a
/// `PlatformVerifier` variant here and wire `rustls_platform_verifier::Verifier::new(provider)`
/// inside `build_tls13_client_config` without changing `Client` or UniFFI exports.
pub(crate) enum CertVerifierSource {
    WebPkiRoots,
    CustomRootStore(RootCertStore),
}

/// Parses one or more PEM-encoded X.509 Root CA certificates into a `RootCertStore`.
pub(crate) fn parse_root_store_from_pem(pem_bytes: &[u8]) -> Result<RootCertStore, HttpError> {
    let mut store = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|e| HttpError::TlsError {
            reason: format!("failed to decode PEM root certificate: {e}"),
        })?;
        store.add(cert).map_err(|e| HttpError::TlsError {
            reason: format!("invalid X.509 root certificate: {e}"),
        })?;
    }

    if store.is_empty() {
        return Err(HttpError::TlsError {
            reason: "no valid PEM root certificates found".to_string(),
        });
    }

    Ok(store)
}

/// Returns the `ring`-backed `CryptoProvider` chosen for minimal binary size
/// and mobile cross-compilation stability.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `rustls::ClientConfig` backed by `ring` and strictly restricted to TLS 1.3.
pub(crate) fn build_tls13_client_config(verifier: CertVerifierSource) -> Arc<ClientConfig> {
    let provider = ring_crypto_provider();

    // Enforce TLS 1.3 exclusively at the protocol layer (TLS 1.2 is also compiled out
    // because `rustls` is depended upon with `default-features = false`).
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3");

    let config = match verifier {
        CertVerifierSource::WebPkiRoots => {
            let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(root_store).with_no_client_auth()
        }
        CertVerifierSource::CustomRootStore(root_store) => {
            builder.with_root_certificates(root_store).with_no_client_auth()
        }
    };

    Arc::new(config)
}

/// Custom `ureq` connector that wraps an established TCP transport in a TLS 1.3 session.
pub(crate) struct Tls13Connector {
    config: Arc<ClientConfig>,
}

impl Tls13Connector {
    pub(crate) fn new(config: Arc<ClientConfig>) -> Self {
        Self { config }
    }
}

impl fmt::Debug for Tls13Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls13Connector").finish_non_exhaustive()
    }
}

impl<In: Transport> Connector<In> for Tls13Connector {
    type Out = Tls13Transport<In>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::ConnectionFailed);
        };

        // Defense-in-depth: never pass plaintext connections through.
        if !details.needs_tls() {
            return Err(ureq::Error::RequireHttpsOnly(details.uri.to_string()));
        }

        let Some(authority) = details.uri.authority() else {
            return Err(ureq::Error::Tls("missing URI authority for TLS"));
        };

        // Strip RFC 3986 brackets for IPv6 literals (e.g. `[::1]` -> `::1`).
        let host = authority.host();
        let host_bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);

        let server_name = ServerName::try_from(host_bare)
            .map_err(|_| ureq::Error::Tls("invalid TLS server name"))?
            .to_owned();

        let mut conn = ClientConnection::new(self.config.clone(), server_name)
            .map_err(|e| ureq::Error::Other(Box::new(e)))?;

        let mut sock = TransportAdapter::new(transport, details.current_time.clone());

        // Account for elapsed TCP connect time against the remaining handshake budget.
        let mut remaining = details.timeout;
        if let (
            TransportDuration::Exact(limit),
            TransportInstant::Exact(now),
            TransportInstant::Exact(started),
        ) = (remaining.after, (details.current_time)(), details.now)
        {
            let elapsed = now.saturating_duration_since(started);
            remaining.after = TransportDuration::Exact(limit.saturating_sub(elapsed));
        }
        sock.set_timeout(remaining);

        conn.complete_io(&mut sock)?;

        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );

        Ok(Some(Tls13Transport {
            buffers,
            stream: StreamOwned::new(conn, sock),
        }))
    }
}

/// Active TLS 1.3 transport implementing `ureq`'s synchronous `Transport` trait.
pub(crate) struct Tls13Transport<T: Transport> {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter<T>>,
}

impl<T: Transport> fmt::Debug for Tls13Transport<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls13Transport").finish_non_exhaustive()
    }
}

impl<T: Transport> Transport for Tls13Transport<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}
