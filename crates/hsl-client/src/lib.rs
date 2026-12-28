//! Cross-platform client library for Homeostasis Link (`hsl-client`, Windows + Unix/Linux).

pub mod batch;
pub mod catchup;
pub mod clipboard;
pub mod error;
pub mod escape;
pub mod fallback;
pub mod health;
pub mod platform;
pub mod quic;
pub mod roaming;
pub mod ssh;
pub mod terminal;

pub use batch::{BATCH_WINDOW, MAX_BATCH_BYTES, OutputBatcher, utf8_complete_prefix_len};
pub use catchup::{CatchupQueryFilter, sanitize_control_chars};
pub use clipboard::{
    ClipboardError, Osc52Reassembler, deliver_clipboard_output, text_to_cf_unicodetext,
    write_clipboard_text,
};
pub use error::ClientError;
pub use escape::{EscapeFilter, EscapeOutcome};
pub use fallback::{
    ConnectedStream, FallbackConfig, QUIC_FALLBACK_TIMEOUT, ReconnectCredentials, TCP_AUTH_TIMEOUT,
    TCP_TLS_TIMEOUT, TransportKind, connect_serial_fallback, connect_tcp_tls_fallback,
    run_resilient_session, run_resilient_session_with_resize, should_reconnect,
};
pub use health::{
    DEAD_TIMEOUT, KEEPALIVE_ACTIVE, KEEPALIVE_IDLE, MAX_PENDING_INPUT_BYTES,
    MAX_PENDING_INPUT_CHUNKS, PendingInputBuffer, PendingPushError, ReconnectBackoff,
    SLEEP_JUMP_THRESHOLD, SleepDetector, adaptive_keepalive_interval,
};
pub use quic::{
    parse_pin_hex, run_authenticated_quic_session, run_quic_session, run_quic_session_with_resize,
};
pub use roaming::{bind_ephemeral_udp, rebind_quic_endpoint, suppress_udp_connreset};
pub use ssh::{
    BOOTSTRAP_READY_MAGIC, BOOTSTRAP_READY_TIMEOUT, MAX_SSH_STDERR_BYTES, RemoteOs,
    ResolvedSshHost, bootstrap_remote_command, check_ssh_config_no_bom, drain_pipe_bounded,
    looks_like_windows_cmd_not_found, parse_secret_hex, parse_ssh_g_output, resolve_connect_addr,
    run_ssh_bootstrap_for_os, run_ssh_bootstrap_with_host, run_ssh_bootstrap_with_host_for_os,
    skip_noise_until_magic, version_mismatch_guidance,
};
pub use terminal::{
    TerminalSize, VT_DISABLE_SEQ, VT_KITTY_POP_SEQ, build_vt_disable_seq, terminal_size_from_window,
};
