//! Phase 3 server library for Homeostasis Link (`hsl-server`).

pub mod auth;
pub mod cert;
#[cfg(unix)]
pub mod daemon;
pub mod error;
#[cfg(unix)]
pub mod ipc;
pub mod kitty;
pub mod limits;
#[cfg(unix)]
pub mod pty;
pub mod quic;
#[cfg(unix)]
pub mod relay;
pub mod ringbuf;
pub mod session;
#[cfg(unix)]
pub mod state;
pub mod tcp;

pub use auth::{AuthStore, TOKEN_TTL};
pub use cert::{GeneratedCert, format_pin_hex, generate_ephemeral_cert};
pub use error::ServerError;
pub use kitty::KittyTracker;
pub use limits::{
    AuthRateLimiter, DEFAULT_AUTH_WINDOW, DEFAULT_MAX_AUTH_FAILURES, DEFAULT_MAX_UNAUTH_TCP,
    UnauthConnGuard, UnauthConnLimiter,
};
pub use ringbuf::{DEFAULT_RING_CAPACITY, GAP_RECOVERY_SEQ, OutputRingBuffer, ReadChunk};
pub use session::{AttachGrant, MAX_SESSIONS, SessionInfo, SessionManager};
pub use tcp::{
    AUTH_WAIT_TIMEOUT, LowatProbe, TLS_HANDSHAKE_TIMEOUT, TcpFrameTxQueue, configure_tcp_socket,
    read_frame_io, write_frame_io,
};
