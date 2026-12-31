use std::path::PathBuf;

use thiserror::Error;

/// Errors produced by `hsl-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("protocol error: {0}")]
    Proto(#[from] hsl_proto::ProtoError),

    #[error("certificate generation error: {0}")]
    CertGen(#[from] rcgen::Error),

    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("QUIC configuration error: {0}")]
    QuicConfig(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("QUIC idle timeout conversion error: {0}")]
    IdleTimeout(#[from] quinn::VarIntBoundsExceeded),

    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    #[error("QUIC write error: {0}")]
    Write(#[from] quinn::WriteError),

    #[error("QUIC read error: {0}")]
    ReadExact(#[from] quinn::ReadExactError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("daemon lock is already held by another hsl-server instance")]
    AlreadyLocked,

    #[error("daemon socket is already live")]
    AlreadyRunning,

    #[error("maximum session limit ({0}) reached")]
    MaxSessionsReached(usize),

    #[error("authentication rejected: {0:?}")]
    AuthRejected(hsl_proto::DisconnectReason),

    #[error("authentication timed out")]
    AuthTimeout,

    #[error("TLS handshake timed out")]
    TlsTimeout,

    #[error("unexpected end of QUIC stream")]
    StreamClosed,

    #[error("IPC protocol error: {0}")]
    Ipc(&'static str),

    #[error("invalid server state: {0}")]
    InvalidState(&'static str),

    #[error("invalid server config '{path}': {message}", path = path.display())]
    Config { path: PathBuf, message: String },
}
