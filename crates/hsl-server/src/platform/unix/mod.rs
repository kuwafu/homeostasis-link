//! Unix / Linux platform backend implementation for `hsl-server`.

pub mod ipc;
pub mod process;
pub mod pty;
pub mod tcp;

pub use ipc::{
    IPC_DEFAULT_TIMEOUT, PlatformIpcConnection, PlatformIpcListener, cleanup_stale_ipc_endpoint,
    connect_ipc, remove_ipc_endpoint, verify_peer_euid,
};
pub use process::{
    PlatformDaemonLock, check_linger_warning, default_state_dir, detach_daemon_process,
    ensure_secure_state_dir, install_daemon_signal_handlers, open_secure_append_file,
    redirect_stdio_to_devnull, spawn_detached_daemon_child,
};
pub use pty::{PlatformPty, PlatformPtyIo};
pub use tcp::{LowatProbe, TCP_NOTSENT_LOWAT_BYTES, configure_tcp_socket, is_addr_not_available};
