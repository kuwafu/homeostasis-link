//! Phase 2 server library for Homeostasis Link (`hsl-server`).

pub mod auth;
pub mod cert;
#[cfg(unix)]
pub mod daemon;
pub mod error;
#[cfg(unix)]
pub mod ipc;
#[cfg(unix)]
pub mod pty;
pub mod quic;
pub mod ringbuf;
pub mod session;
#[cfg(unix)]
pub mod state;

pub use auth::{AuthStore, TOKEN_TTL};
pub use cert::{GeneratedCert, format_pin_hex, generate_ephemeral_cert};
pub use error::ServerError;
pub use ringbuf::{DEFAULT_RING_CAPACITY, GAP_RECOVERY_SEQ, OutputRingBuffer, ReadChunk};
pub use session::{AttachGrant, MAX_SESSIONS, SessionInfo, SessionManager};
