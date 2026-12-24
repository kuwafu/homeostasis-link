use crate::error::ProtoError;

/// Strict disconnect reason codes separating fatal termination from retryable loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum DisconnectReason {
    /// Temporary network timeout or dead-peer detection; client may reconnect.
    NetworkTimeout = 1,

    /// Replaced by a newer connection with the same key generation or `--force` takeover.
    ReplacedByNewClient = 100,
    /// Server TLS certificate SHA-256 pin mismatch.
    TlsPinMismatch = 101,
    /// One-time token expired/invalid or reconnect challenge proof failed.
    AuthRejected = 102,
    /// Requested session ID does not exist.
    NotFound = 103,
    /// Incompatible protocol version (old daemon or client).
    ProtocolMismatch = 104,
    /// Another client holds the session and `--force` / `-d` was not specified.
    SessionConflict = 105,
    /// Malformed or disallowed wire message.
    InvalidMessage = 106,
    /// Remote session terminated normally or via signal.
    SessionEnded = 107,
    /// Server daemon is shutting down.
    ServerShutdown = 108,
}

impl DisconnectReason {
    pub const fn code(self) -> u16 {
        self as u16
    }

    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::NetworkTimeout),
            100 => Some(Self::ReplacedByNewClient),
            101 => Some(Self::TlsPinMismatch),
            102 => Some(Self::AuthRejected),
            103 => Some(Self::NotFound),
            104 => Some(Self::ProtocolMismatch),
            105 => Some(Self::SessionConflict),
            106 => Some(Self::InvalidMessage),
            107 => Some(Self::SessionEnded),
            108 => Some(Self::ServerShutdown),
            _ => None,
        }
    }

    pub fn try_from_code(code: u16) -> Result<Self, ProtoError> {
        Self::from_code(code).ok_or(ProtoError::UnknownDisconnectCode(code))
    }

    /// Returns `true` only for transient disconnect reasons where automatic reconnection is allowed.
    pub const fn is_retryable(self) -> bool {
        matches!(self, Self::NetworkTimeout)
    }

    /// Convenience inverse of [`Self::is_retryable`].
    pub const fn is_fatal(self) -> bool {
        !self.is_retryable()
    }
}
