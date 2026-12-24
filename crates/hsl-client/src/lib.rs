//! Phase 1 MVP client library for Homeostasis Link (`hsl-client`).

pub mod batch;
pub mod error;
pub mod quic;
pub mod terminal;

pub use batch::{BATCH_WINDOW, MAX_BATCH_BYTES, OutputBatcher, utf8_complete_prefix_len};
pub use error::ClientError;
pub use quic::{parse_pin_hex, run_quic_session};
pub use terminal::{TerminalSize, VT_DISABLE_SEQ};
