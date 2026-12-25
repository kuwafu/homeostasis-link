use thiserror::Error;

/// Errors produced by `hsl-client`.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("protocol error: {0}")]
    Proto(#[from] hsl_proto::ProtoError),

    #[error("QUIC configuration error: {0}")]
    QuicConfig(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("QUIC idle timeout conversion error: {0}")]
    IdleTimeout(#[from] quinn::VarIntBoundsExceeded),

    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),

    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    #[error("QUIC write error: {0}")]
    Write(#[from] quinn::WriteError),

    #[error("QUIC read error: {0}")]
    ReadExact(#[from] quinn::ReadExactError),

    #[error("invalid server pin hex: {0}")]
    InvalidPin(&'static str),

    #[error("terminal is not an interactive TTY")]
    NotATty,

    #[error(
        "protocol version mismatch (server={server_version}, client={client_version}); stop or restart hsl-server and retry"
    )]
    ProtocolRejected {
        server_version: u16,
        client_version: u16,
    },

    #[error("authentication rejected: {0:?}")]
    AuthRejected(hsl_proto::DisconnectReason),

    #[error(
        "SSH config file contains a BOM: {0} (re-save it as UTF-8 without BOM; automatic BOM stripping / temporary -F generation is disabled)"
    )]
    SshConfigBom(String),

    #[error("SSH command failed: {0}")]
    SshFailed(String),

    #[error("bootstrap readiness magic not received from remote hsl-server")]
    BootstrapMissingReady,

    #[error("local output error: {0}")]
    LocalOutput(#[source] std::io::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
