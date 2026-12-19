use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
    StreamOwned,
};
use ureq::unversioned::transport::time::{
    Duration as TransportDuration, Instant as TransportInstant,
};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport, TransportAdapter,
};

use crate::types::HttpError;

/// Abstraction for TLS certificate verification.
///
/// The default uses Mozilla's bundled roots via `webpki-roots`.
/// `CustomRootStore` supports Root CA pinning or private/mock CAs.
pub(crate) enum CertVerifierSource {
    WebPkiRoots,
    CustomRootStore(RootCertStore),
}

/// Client certificate chain and private key for mutual TLS (mTLS).
pub(crate) struct ClientIdentity {
    pub(crate) certs: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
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

/// Parses a PEM-encoded client certificate chain and private key for mTLS.
pub(crate) fn parse_client_identity_pem(
    cert_chain_pem: &[u8],
    private_key_pem: &[u8],
) -> Result<ClientIdentity, HttpError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_chain_pem) {
        let cert = item.map_err(|e| HttpError::TlsError {
            reason: format!("failed to decode client certificate PEM: {e}"),
        })?;
        certs.push(cert);
    }

    if certs.is_empty() {
        return Err(HttpError::TlsError {
            reason: "no valid client certificates found in PEM".to_string(),
        });
    }

    let key = PrivateKeyDer::from_pem_slice(private_key_pem).map_err(|e| HttpError::TlsError {
        reason: format!("failed to decode client private key PEM: {e}"),
    })?;

    Ok(ClientIdentity { certs, key })
}

/// Parses `sha256/<base64>` SPKI SHA-256 public key pins (at least one required).
pub(crate) fn parse_spki_pins(pins: &[String]) -> Result<Vec<[u8; 32]>, HttpError> {
    if pins.is_empty() {
        return Err(HttpError::TlsError {
            reason: "SPKI pin list must contain at least one 'sha256/<base64>' pin".to_string(),
        });
    }

    let mut decoded_pins = Vec::with_capacity(pins.len());
    for raw in pins {
        let trimmed = raw.trim();
        let b64 = trimmed.strip_prefix("sha256/").ok_or_else(|| HttpError::TlsError {
            reason: format!(
                "invalid SPKI pin '{trimmed}': expected 'sha256/<base64>' prefix"
            ),
        })?;

        let bytes = BASE64_STANDARD
            .decode(b64)
            .map_err(|e| HttpError::TlsError {
                reason: format!("invalid base64 in SPKI pin '{trimmed}': {e}"),
            })?;

        let digest: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| HttpError::TlsError {
            reason: format!(
                "invalid SPKI SHA-256 digest length in '{trimmed}': expected 32 bytes, got {}",
                v.len()
            ),
        })?;

        decoded_pins.push(digest);
    }

    Ok(decoded_pins)
}

/// Computes the SHA-256 digest of a DER-encoded X.509 certificate's RFC 5280 SPKI.
pub(crate) fn cert_spki_sha256(cert: &CertificateDer<'_>) -> Result<[u8; 32], rustls::Error> {
    let anchor = webpki::anchor_from_trusted_cert(cert).map_err(|_| {
        rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
    })?;
    let spki = webpki::spki_for_anchor(&anchor);
    let digest = ring::digest::digest(&ring::digest::SHA256, spki.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// `ServerCertVerifier` wrapper that performs full X.509 chain & SAN validation first,
/// then requires at least one certificate in the presented chain to match a configured
/// SPKI SHA-256 pin (primary or backup pin).
#[derive(Debug)]
struct SpkiPinningVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for SpkiPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
            let spki_hash = cert_spki_sha256(cert)?;
            if self.pins.iter().any(|pin| pin == &spki_hash) {
                return Ok(verified);
            }
        }

        Err(rustls::Error::General(
            "SPKI SHA-256 public key pin mismatch: no certificate in verified chain matched any configured pin"
                .to_string(),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Returns the `ring`-backed `CryptoProvider` chosen for minimal binary size
/// and mobile cross-compilation stability.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `rustls::ClientConfig` backed by `ring` and strictly restricted to TLS 1.3.
pub(crate) fn build_tls13_client_config(
    verifier: CertVerifierSource,
    spki_pins: Option<Vec<[u8; 32]>>,
    client_identity: Option<ClientIdentity>,
) -> Result<Arc<ClientConfig>, HttpError> {
    let provider = ring_crypto_provider();

    // Enforce TLS 1.3 exclusively at the protocol layer (TLS 1.2 is also compiled out
    // because `rustls` is depended upon with `default-features = false`).
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3");

    let root_store = match verifier {
        CertVerifierSource::WebPkiRoots => {
            RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
        }
        CertVerifierSource::CustomRootStore(store) => store,
    };

    let wants_client_auth = if let Some(pins) = spki_pins {
        let base_verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
                .build()
                .map_err(|e| HttpError::TlsError {
                    reason: format!("failed to build WebPKI verifier for SPKI pinning: {e}"),
                })?;
        let pinned = SpkiPinningVerifier {
            inner: base_verifier,
            pins,
        };
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pinned))
    } else {
        builder.with_root_certificates(root_store)
    };

    let config = if let Some(identity) = client_identity {
        wants_client_auth
            .with_client_auth_cert(identity.certs, identity.key)
            .map_err(|e| HttpError::TlsError {
                reason: format!("invalid mTLS client certificate or private key: {e}"),
            })?
    } else {
        wants_client_auth.with_no_client_auth()
    };

    Ok(Arc::new(config))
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
