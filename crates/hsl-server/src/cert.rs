use std::sync::Arc;

use hsl_proto::{CertPin, configure_server_alpn};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::error::ServerError;

/// Ephemeral self-signed certificate and matching TLS 1.3 `ServerConfig`.
pub struct GeneratedCert {
    pub pin: CertPin,
    pub tls_config: ServerConfig,
}

/// Format a [`CertPin`] as a 64-character lowercase hex string.
pub fn format_pin_hex(pin: &CertPin) -> String {
    let mut out = String::with_capacity(64);
    for b in pin.as_bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Generate an ephemeral self-signed certificate using `rcgen` (`aws_lc_rs` backend only),
/// compute its SHA-256 [`CertPin`], and build a TLS 1.3-only [`ServerConfig`] with fixed ALPN
/// and 0-RTT disabled.
pub fn generate_ephemeral_cert() -> Result<GeneratedCert, ServerError> {
    let certified = rcgen::generate_simple_self_signed(vec!["hsl.local".to_string()])?;
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let pin = CertPin::from_der(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    tls_config.max_early_data_size = 0;
    configure_server_alpn(&mut tls_config);

    Ok(GeneratedCert { pin, tls_config })
}
