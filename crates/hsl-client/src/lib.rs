//! Phase 2 client library for Homeostasis Link (`hsl-client`).

pub mod batch;
pub mod error;
pub mod escape;
pub mod quic;
pub mod ssh;
pub mod terminal;

pub use batch::{BATCH_WINDOW, MAX_BATCH_BYTES, OutputBatcher, utf8_complete_prefix_len};
pub use error::ClientError;
pub use escape::{EscapeFilter, EscapeOutcome};
pub use quic::{parse_pin_hex, run_authenticated_quic_session, run_quic_session};
pub use ssh::{
    BOOTSTRAP_READY_MAGIC, ResolvedSshHost, check_ssh_config_no_bom, parse_secret_hex,
    parse_ssh_g_output, skip_noise_until_magic, version_mismatch_guidance,
};
pub use terminal::{TerminalSize, VT_DISABLE_SEQ};
