use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, OtherError,
    ServerConfig, SignatureScheme,
};
use subtle::ConstantTimeEq;

use crate::error::ProtoError;

/// Fixed ALPN protocol identifier enforced on both QUIC and TLS-over-TCP transports.
pub const HSL_ALPN: &[u8] = b"hsl/1";

/// SHA-256 fingerprint pin of a server's DER-encoded leaf certificate.
#[derive(Clone, Copy)]
pub struct CertPin([u8; 32]);

impl CertPin {
    pub const fn new(sha256: [u8; 32]) -> Self {
        Self(sha256)
    }

    pub fn from_der(cert_der: &[u8]) -> Self {
        let d = digest(&SHA256, cert_der);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        Self(out)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ConstantTimeEq for CertPin {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for CertPin {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CertPin {}

impl fmt::Debug for CertPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertPin(sha256:")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Shared `rustls` certificate verifier enforcing SHA-256 certificate pinning and
/// delegating TLS 1.3 handshake signature verification to the supplied [`CryptoProvider`].
///
/// Dummy SNI hostnames are intentionally allowed because server identity is anchored
/// by the SHA-256 certificate pin plus cryptographic proof of private-key possession.
pub struct PinnedServerCertVerifier {
    expected_pin: CertPin,
    crypto_provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    pub fn new(expected_pin: CertPin, crypto_provider: Arc<CryptoProvider>) -> Self {
        Self {
            expected_pin,
            crypto_provider,
        }
    }
}

impl fmt::Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedServerCertVerifier")
            .field("expected_pin", &self.expected_pin)
            .finish()
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual_pin = CertPin::from_der(end_entity.as_ref());
        if bool::from(actual_pin.ct_eq(&self.expected_pin)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(ProtoError::TlsPinMismatch)),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        // TLS 1.2 is strictly forbidden by protocol specification.
        Err(RustlsError::InvalidCertificate(
            CertificateError::BadSignature,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a TLS 1.3-only `rustls::ClientConfig` with SHA-256 pinning, fixed ALPN, and 0-RTT disabled.
pub fn build_pinned_client_config(
    expected_pin: CertPin,
    crypto_provider: Arc<CryptoProvider>,
) -> Result<ClientConfig, ProtoError> {
    let verifier = Arc::new(PinnedServerCertVerifier::new(
        expected_pin,
        Arc::clone(&crypto_provider),
    ));
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![HSL_ALPN.to_vec()];
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// Enforce the fixed `hsl` ALPN protocol on a `rustls::ServerConfig`.
pub fn configure_server_alpn(config: &mut ServerConfig) {
    config.alpn_protocols = vec![HSL_ALPN.to_vec()];
}
