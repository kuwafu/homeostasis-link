//! Wire protocol, framing, security primitives, and TLS pinning for Homeostasis Link (`hsl`).

pub mod disconnect;
pub mod error;
pub mod framing;
pub mod message;
pub mod secret;
pub mod tls;
pub mod version;

pub use disconnect::DisconnectReason;
pub use error::ProtoError;
pub use framing::{
    FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, StreamId, decode_frame_from_slice,
    encode_frame, read_frame, write_frame,
};
pub use message::{
    MAX_OSC52_BYTES, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Stream1Message, Stream2Message,
};
pub use secret::{SecretBytes, SecretKey32, sign_challenge, verify_challenge};
pub use tls::{
    CertPin, HSL_ALPN, PinnedServerCertVerifier, build_pinned_client_config, configure_server_alpn,
};
pub use version::{PROTOCOL_MAGIC, PROTOCOL_VERSION, VersionAck, VersionHello, negotiate_version};
