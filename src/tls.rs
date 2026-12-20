use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::types::HttpError;

#[cfg(all(feature = "platform-verifier", target_os = "android"))]
static ANDROID_VERIFIER_READY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// JNI entrypoint called automatically by `UnireqInitProvider` / `UnireqAndroid.init(context)`
/// on Android so `rustls-platform-verifier` can invoke Android's native `X509TrustManager`.
#[cfg(all(feature = "platform-verifier", target_os = "android"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_ishiikanade_unireq_UnireqAndroid_nativeInit<'local>(
    mut unowned_env: jni::EnvUnowned<'local>,
    _class: jni::objects::JClass<'local>,
    context: jni::objects::JObject<'local>,
) -> jni::sys::jboolean {
    let outcome = unowned_env
        .with_env(|env| rustls_platform_verifier::android::init_with_env(env, context))
        .into_outcome();
    match outcome {
        jni::Outcome::Ok(()) => {
            ANDROID_VERIFIER_READY.store(true, std::sync::atomic::Ordering::Release);
            jni::sys::JNI_TRUE
        }
        _ => jni::sys::JNI_FALSE,
    }
}

/// Abstraction for TLS certificate verification.
///
/// The default uses Mozilla's bundled roots via `webpki-roots`.
/// `CustomRootStore` supports Root CA pinning or private/mock CAs.
/// `PlatformVerifier` delegates verification to the native OS trust store
/// (iOS/macOS `SecTrust`, Android `X509TrustManager`, Linux system CAs).
pub(crate) enum CertVerifierSource {
    WebPkiRoots,
    CustomRootStore(RootCertStore),
    #[cfg(feature = "platform-verifier")]
    PlatformVerifier,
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

/// Builds an owned `rustls::ClientConfig` backed by `ring`, strictly restricted to TLS 1.3,
/// with `alpn_protocols` intentionally left empty so TCP (`hyper-rustls`) and QUIC (`quinn`)
/// can each configure their respective ALPN lists (`["h2", "http/1.1"]`, `["h2"]`, or `["h3"]`).
pub(crate) fn build_tls13_client_config(
    verifier: CertVerifierSource,
    spki_pins: Option<Vec<[u8; 32]>>,
    client_identity: Option<ClientIdentity>,
) -> Result<ClientConfig, HttpError> {
    let provider = ring_crypto_provider();

    // Enforce TLS 1.3 exclusively at the protocol layer (TLS 1.2 is also compiled out
    // because `rustls`, `tokio-rustls`, and `hyper-rustls` use `default-features = false`).
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring provider supports TLS 1.3");

    let wants_client_auth = match verifier {
        #[cfg(feature = "platform-verifier")]
        CertVerifierSource::PlatformVerifier => {
            #[cfg(target_os = "android")]
            if !ANDROID_VERIFIER_READY.load(std::sync::atomic::Ordering::Acquire) {
                return Err(HttpError::TlsError {
                    reason: "Android platform certificate verifier is not initialized; ensure UnireqInitProvider ran or call UnireqAndroid.init(context) first".to_string(),
                });
            }

            let platform_verifier: Arc<dyn ServerCertVerifier> = Arc::new(
                rustls_platform_verifier::Verifier::new(provider).map_err(|e| {
                    HttpError::TlsError {
                        reason: format!("failed to initialize OS platform certificate verifier: {e}"),
                    }
                })?,
            );

            let final_verifier: Arc<dyn ServerCertVerifier> = if let Some(pins) = spki_pins {
                Arc::new(SpkiPinningVerifier {
                    inner: platform_verifier,
                    pins,
                })
            } else {
                platform_verifier
            };

            builder
                .dangerous()
                .with_custom_certificate_verifier(final_verifier)
        }
        other => {
            let root_store = match other {
                CertVerifierSource::WebPkiRoots => {
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
                }
                CertVerifierSource::CustomRootStore(store) => store,
                #[cfg(feature = "platform-verifier")]
                CertVerifierSource::PlatformVerifier => unreachable!(),
            };

            if let Some(pins) = spki_pins {
                let base_verifier =
                    WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
                        .build()
                        .map_err(|e| HttpError::TlsError {
                            reason: format!(
                                "failed to build WebPKI verifier for SPKI pinning: {e}"
                            ),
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
            }
        }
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

    Ok(config)
}
