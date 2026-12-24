use crate::error::ProtoError;

/// Fixed 4-byte protocol magic header sent before version negotiation.
pub const PROTOCOL_MAGIC: [u8; 4] = *b"HSL\x01";

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Minimum protocol version accepted by this build.
pub const MIN_SUPPORTED_VERSION: u16 = 1;

/// Initial version negotiation frame sent by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionHello {
    pub magic: [u8; 4],
    pub version: u16,
}

impl VersionHello {
    pub const WIRE_LEN: usize = 6;

    pub const fn current() -> Self {
        Self {
            magic: PROTOCOL_MAGIC,
            version: PROTOCOL_VERSION,
        }
    }

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(ProtoError::InvalidLength {
                expected: Self::WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PROTOCOL_MAGIC {
            return Err(ProtoError::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        Ok(Self { magic, version })
    }
}

/// Server reply to [`VersionHello`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionAck {
    pub accepted: bool,
    pub server_version: u16,
}

impl VersionAck {
    pub const WIRE_LEN: usize = 3;

    pub fn encode(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0] = u8::from(self.accepted);
        out[1..3].copy_from_slice(&self.server_version.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(ProtoError::InvalidLength {
                expected: Self::WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let accepted = match bytes[0] {
            0 => false,
            1 => true,
            other => return Err(ProtoError::InvalidBool(other)),
        };
        let server_version = u16::from_be_bytes([bytes[1], bytes[2]]);
        Ok(Self {
            accepted,
            server_version,
        })
    }
}

/// Validate a peer's version hello against this build's supported version.
pub fn negotiate_version(hello: VersionHello) -> Result<VersionAck, ProtoError> {
    if hello.magic != PROTOCOL_MAGIC {
        return Err(ProtoError::InvalidMagic);
    }
    if hello.version < MIN_SUPPORTED_VERSION || hello.version != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            peer: hello.version,
            local: PROTOCOL_VERSION,
        });
    }
    Ok(VersionAck {
        accepted: true,
        server_version: PROTOCOL_VERSION,
    })
}
