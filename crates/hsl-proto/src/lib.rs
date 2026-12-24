//! Wire protocol, framing, security primitives, and TLS pinning for Homeostasis Link (`hsl`).

pub mod base64;
pub mod disconnect;
pub mod error;
pub mod framing;
pub mod message;
pub mod osc52;
pub mod secret;
pub mod tls;
pub mod version;

pub use base64::{decode_base64_strict, encode_base64, utf8_to_utf16_nul};
pub use disconnect::DisconnectReason;
pub use error::ProtoError;
pub use framing::{
    FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, StreamId, decode_frame_from_slice,
    encode_frame, read_frame, write_frame,
};
pub use message::{
    MAX_OSC52_BYTES, MAX_OSC52_WIRE_BYTES, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Stream1Message,
    Stream2Message,
};
pub use osc52::{
    DEFAULT_OSC52_TIMEOUT, DemuxOutput, MAX_OSC52_BASE64_BYTES, Osc52Demux, Osc52Event,
};
pub use secret::{SecretBytes, SecretKey32, sign_challenge, verify_challenge};
pub use tls::{
    CertPin, HSL_ALPN, PinnedServerCertVerifier, build_pinned_client_config, configure_server_alpn,
};
pub use version::{PROTOCOL_MAGIC, PROTOCOL_VERSION, VersionAck, VersionHello, negotiate_version};
