//! Platform abstraction layer for `hsl-server`.
//!
//! All OS-specific syscalls (`nix`, `libc`, `std::os::unix`, Unix domain sockets, PTY,
//! `flock`, signal handling, and Linux TCP socket options) live strictly inside this module.
//! Phase 3 (Windows server) plugs in `platform/windows/` implementing the exact traits below.

use std::future::Future;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::error::ServerError;

/// Command specification used to spawn a PTY session (platform-agnostic).
#[derive(Debug, Clone)]
pub enum PtyLaunch {
    /// Interactive login shell (Unix: `$SHELL` or `/bin/sh`; Windows: `pwsh.exe` / `powershell.exe`).
    LoginShell,
    /// Explicit executable and arguments (used by automated tests).
    Command { program: String, args: Vec<String> },
}

/// Platform PTY backend contract (Unix: `openpty` + process group; Phase 3 Windows: ConPTY + Job Object).
pub trait PtyBackend: Sized + Send + Sync + 'static {
    /// Cloneable async I/O handle decoupled from lifecycle/teardown so reader and writer tasks
    /// can operate concurrently (Unix: `AsyncFd<OwnedFd>`; Windows: Overlapped Named Pipe / channels).
    type Io: Clone + Send + Sync + 'static;

    /// Spawn a child shell/process attached to a new pseudo-terminal of size `cols x rows`.
    fn spawn(launch: &PtyLaunch, cols: u16, rows: u16) -> Result<Self, ServerError>;

    /// Obtain a cloneable handle for non-blocking PTY read/write operations.
    fn io_handle(&self) -> Self::Io;

    /// Read available output bytes asynchronously (`Ok(0)` on EOF / PTY close).
    fn read(io: &Self::Io, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Write all input bytes to the PTY asynchronously.
    fn write_all(io: &Self::Io, data: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Resize the pseudo-terminal grid (`cols x rows`).
    fn resize(&self, cols: u16, rows: u16) -> Result<(), ServerError>;

    /// Reap the child process tree after output EOF and return its exit code.
    fn reap_after_eof(&self) -> i32;

    /// Forcefully terminate the entire child process tree and reap it, returning its exit code.
    fn terminate_and_reap(&self) -> i32;
}

/// Single-instance exclusive lock guard (`daemon.lock`).
///
/// Kept strictly separate from log/IPC files so Windows `LockFileEx` never hits
/// `ERROR_SHARING_VIOLATION` on concurrent log appends or IPC connections.
pub trait DaemonLockBackend: Sized + Send + 'static {
    /// Acquire a non-blocking exclusive lock on `lock_path`.
    /// Must return [`ServerError::AlreadyLocked`] if another daemon instance holds the lock.
    fn acquire(lock_path: &Path) -> Result<Self, ServerError>;
}

/// Local authenticated IPC connection (Unix: `UnixStream` + `SO_PEERCRED`; Phase 3 Windows: Named Pipe + SDDL).
pub trait IpcStream: Read + Write + Send + 'static {}

/// Local IPC listener contract bound to the per-user daemon endpoint.
pub trait IpcListenerBackend: Sized + Send + Sync + 'static {
    type Conn: IpcStream;

    /// Bind the local IPC endpoint with owner-only permissions (`0600` on Unix / SDDL on Windows).
    fn bind(endpoint: &Path) -> Result<Self, ServerError>;

    /// Accept one authenticated local client connection with bounded read/write timeouts.
    fn accept(
        &self,
        io_timeout: std::time::Duration,
    ) -> impl Future<Output = Result<Self::Conn, ServerError>> + Send;
}

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub use unix::{
    IPC_DEFAULT_TIMEOUT, LowatProbe, PlatformDaemonLock, PlatformIpcConnection,
    PlatformIpcListener, PlatformPty, PlatformPtyIo, TCP_NOTSENT_LOWAT_BYTES, check_linger_warning,
    cleanup_stale_ipc_endpoint, configure_tcp_socket, connect_ipc, default_state_dir,
    detach_daemon_process, ensure_secure_state_dir, install_daemon_signal_handlers,
    is_addr_not_available, open_secure_append_file, redirect_stdio_to_devnull, remove_ipc_endpoint,
    spawn_detached_daemon_child, verify_peer_euid,
};

#[cfg(windows)]
pub use windows::{
    IPC_DEFAULT_TIMEOUT, LowatProbe, PlatformDaemonLock, PlatformIpcConnection,
    PlatformIpcListener, PlatformPty, PlatformPtyIo, check_linger_warning,
    cleanup_stale_ipc_endpoint, configure_tcp_socket, connect_ipc, default_state_dir,
    detach_daemon_process, ensure_secure_state_dir, install_daemon_signal_handlers,
    is_addr_not_available, open_secure_append_file, redirect_stdio_to_devnull, remove_ipc_endpoint,
    spawn_detached_daemon_child,
};

#[cfg(not(any(unix, windows)))]
mod unsupported {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tokio::net::TcpStream;

    use super::{DaemonLockBackend, IpcListenerBackend, IpcStream, PtyBackend, PtyLaunch};
    use crate::error::ServerError;
    use crate::state::RotatingLogger;

    pub const IPC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

    fn unimplemented_err() -> ServerError {
        ServerError::InvalidState(
            "hsl-server platform backend is not yet implemented for this OS (scheduled for Phase 3)",
        )
    }

    #[derive(Clone)]
    pub struct PlatformPtyIo;

    pub struct PlatformPty;

    impl PlatformPty {
        pub fn master_handle(&self) -> PlatformPtyIo {
            PlatformPtyIo
        }

        pub fn reap_after_eio(&self) -> i32 {
            1
        }
    }

    impl PtyBackend for PlatformPty {
        type Io = PlatformPtyIo;

        fn spawn(_launch: &PtyLaunch, _cols: u16, _rows: u16) -> Result<Self, ServerError> {
            Err(unimplemented_err())
        }

        fn io_handle(&self) -> Self::Io {
            PlatformPtyIo
        }

        async fn read(_io: &Self::Io, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PTY backend not implemented",
            ))
        }

        async fn write_all(_io: &Self::Io, _data: &[u8]) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "PTY backend not implemented",
            ))
        }

        fn resize(&self, _cols: u16, _rows: u16) -> Result<(), ServerError> {
            Err(unimplemented_err())
        }

        fn reap_after_eof(&self) -> i32 {
            1
        }

        fn terminate_and_reap(&self) -> i32 {
            1
        }
    }

    pub struct PlatformDaemonLock;

    impl DaemonLockBackend for PlatformDaemonLock {
        fn acquire(_lock_path: &Path) -> Result<Self, ServerError> {
            Err(unimplemented_err())
        }
    }

    pub struct PlatformIpcConnection;

    impl Read for PlatformIpcConnection {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPC backend not implemented",
            ))
        }
    }

    impl Write for PlatformIpcConnection {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPC backend not implemented",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl IpcStream for PlatformIpcConnection {}

    pub struct PlatformIpcListener;

    impl IpcListenerBackend for PlatformIpcListener {
        type Conn = PlatformIpcConnection;

        fn bind(_endpoint: &Path) -> Result<Self, ServerError> {
            Err(unimplemented_err())
        }

        async fn accept(&self, _io_timeout: Duration) -> Result<Self::Conn, ServerError> {
            Err(unimplemented_err())
        }
    }

    #[derive(Clone)]
    pub struct LowatProbe;

    impl LowatProbe {
        pub fn from_tcp(_stream: &TcpStream) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "LowatProbe unsupported on this platform",
            ))
        }

        pub fn is_lowat_ready(&self) -> bool {
            true
        }

        pub async fn wait_ready(&self) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub fn configure_tcp_socket(stream: &TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)
    }

    pub fn is_addr_not_available(_err: &io::Error) -> bool {
        false
    }

    pub fn default_state_dir() -> Result<PathBuf, ServerError> {
        Err(unimplemented_err())
    }

    pub fn ensure_secure_state_dir(_dir: &Path) -> Result<(), ServerError> {
        Err(unimplemented_err())
    }

    pub fn open_secure_append_file(_path: &Path) -> io::Result<File> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secure append not implemented",
        ))
    }

    pub fn connect_ipc(
        _endpoint: &Path,
        _timeout: Duration,
    ) -> Result<PlatformIpcConnection, ServerError> {
        Err(unimplemented_err())
    }

    pub fn cleanup_stale_ipc_endpoint(
        _endpoint: &Path,
        _lock: &PlatformDaemonLock,
    ) -> Result<bool, ServerError> {
        Err(unimplemented_err())
    }

    pub fn remove_ipc_endpoint(_endpoint: &Path) {}

    pub fn detach_daemon_process() -> Result<(), ServerError> {
        Err(unimplemented_err())
    }

    pub fn redirect_stdio_to_devnull() -> Result<(), ServerError> {
        Err(unimplemented_err())
    }

    pub fn spawn_detached_daemon_child(
        _exe: &Path,
        _listen_addr: SocketAddr,
        _retry_bind: bool,
    ) -> Result<(), ServerError> {
        Err(unimplemented_err())
    }

    pub fn install_daemon_signal_handlers(_on_shutdown: impl FnOnce() + Send + 'static) {}

    pub fn check_linger_warning(_logger: &RotatingLogger) {}
}

#[cfg(not(any(unix, windows)))]
pub use unsupported::{
    IPC_DEFAULT_TIMEOUT, LowatProbe, PlatformDaemonLock, PlatformIpcConnection,
    PlatformIpcListener, PlatformPty, PlatformPtyIo, check_linger_warning,
    cleanup_stale_ipc_endpoint, configure_tcp_socket, connect_ipc, default_state_dir,
    detach_daemon_process, ensure_secure_state_dir, install_daemon_signal_handlers,
    is_addr_not_available, open_secure_append_file, redirect_stdio_to_devnull, remove_ipc_endpoint,
    spawn_detached_daemon_child,
};
