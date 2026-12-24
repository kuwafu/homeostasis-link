//! Phase 1 MVP server library for Homeostasis Link (`hsl-server`).

pub mod cert;
pub mod error;
#[cfg(unix)]
pub mod pty;
pub mod quic;
pub mod ringbuf;

pub use cert::{GeneratedCert, format_pin_hex, generate_ephemeral_cert};
pub use error::ServerError;
pub use ringbuf::{DEFAULT_RING_CAPACITY, GAP_RECOVERY_SEQ, OutputRingBuffer, ReadChunk};
