use thiserror::Error;

use crate::disconnect::DisconnectReason;

/// Errors produced by protocol encoding, decoding, framing, version negotiation, or crypto checks.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame payload length {len} exceeds hard limit {max}")]
    FrameTooLarge { len: usize, max: usize },

    #[error("incomplete frame data: expected {expected} bytes, got {actual}")]
    IncompleteFrame { expected: usize, actual: usize },

    #[error("unknown stream id: {0}")]
    UnknownStreamId(u8),

    #[error("unknown message tag {tag:#04x} on stream {stream}")]
    UnknownMessageTag { stream: &'static str, tag: u8 },

    #[error("unknown disconnect reason code: {0}")]
    UnknownDisconnectCode(u16),

    #[error("unknown OSC 52 abort reason code: {0}")]
    UnknownOsc52AbortCode(u8),

    #[error("invalid protocol magic")]
    InvalidMagic,

    #[error("unsupported protocol version: peer={peer}, local={local}; stop or restart hsl-server")]
    UnsupportedVersion { peer: u16, local: u16 },

    #[error("OSC 52 total length {total_len} exceeds limit {max}")]
    Osc52TooLarge { total_len: u32, max: u32 },

    #[error("OSC 52 chunk length {chunk_len} exceeds limit {max}")]
    Osc52ChunkTooLarge { chunk_len: usize, max: usize },

    #[error("OSC 52 chunk range [{offset}..{end}] exceeds total length {total_len}")]
    Osc52RangeInvalid {
        offset: u32,
        end: u64,
        total_len: u32,
    },

    #[error("invalid UTF-8 string in message field")]
    InvalidUtf8,

    #[error("payload contains embedded NUL byte; refusing silent clipboard truncation")]
    EmbeddedNul,

    #[error("invalid RFC 4648 Base64 payload")]
    InvalidBase64,

    #[error("invalid field length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },

    #[error("trailing bytes ({0}) left after decoding message")]
    TrailingBytes(usize),

    #[error("unexpected end of message payload")]
    UnexpectedEof,

    #[error("invalid boolean encoding: {0}")]
    InvalidBool(u8),

    #[error("challenge proof verification failed")]
    InvalidProof,

    #[error("TLS certificate pin mismatch")]
    TlsPinMismatch,

    #[error("TLS configuration error: {0}")]
    TlsConfig(#[from] rustls::Error),

    #[error("protocol rejected: {0:?}")]
    Rejected(DisconnectReason),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
