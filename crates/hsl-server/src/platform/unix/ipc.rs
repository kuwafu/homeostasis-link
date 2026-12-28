use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use nix::libc;
use tokio::net::UnixListener;

use crate::error::ServerError;
use crate::platform::unix::process::PlatformDaemonLock;
use crate::platform::{IpcListenerBackend, IpcStream};

/// Default read/write timeout for local `daemon.sock` IPC connections.
pub const IPC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

/// Authenticated local Unix domain socket IPC stream.
pub struct PlatformIpcConnection(UnixStream);

impl Read for PlatformIpcConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for PlatformIpcConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl IpcStream for PlatformIpcConnection {}

/// Async Unix domain socket listener bound with mode `0o600` and peer-EUID verification.
pub struct PlatformIpcListener {
    listener: UnixListener,
}

impl IpcListenerBackend for PlatformIpcListener {
    type Conn = PlatformIpcConnection;

    fn bind(endpoint: &Path) -> Result<Self, ServerError> {
        let std_unix = StdUnixListener::bind(endpoint)?;
        fs::set_permissions(endpoint, fs::Permissions::from_mode(0o600))?;
        std_unix.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_unix)?;
        Ok(Self { listener })
    }

    async fn accept(&self, io_timeout: Duration) -> Result<Self::Conn, ServerError> {
        let (stream, _) = self.listener.accept().await?;
        let std_stream = stream.into_std()?;
        std_stream.set_nonblocking(false)?;
        std_stream.set_read_timeout(Some(io_timeout))?;
        std_stream.set_write_timeout(Some(io_timeout))?;
        verify_peer_euid(&std_stream)?;
        Ok(PlatformIpcConnection(std_stream))
    }
}

/// Verify that a connected Unix domain socket peer shares the server's effective UID.
pub fn verify_peer_euid(stream: &UnixStream) -> Result<(), ServerError> {
    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{getsockopt, sockopt};
        let cred = getsockopt(stream, sockopt::PeerCredentials).map_err(io::Error::from)?;
        let euid = nix::unistd::geteuid().as_raw();
        if cred.uid() != euid {
            return Err(ServerError::Ipc("peer UID does not match daemon EUID"));
        }
    }
    let _ = stream;
    Ok(())
}

/// Connect to the local `daemon.sock` endpoint with bounded read/write timeouts.
pub fn connect_ipc(
    endpoint: &Path,
    timeout: Duration,
) -> Result<PlatformIpcConnection, ServerError> {
    let stream = UnixStream::connect(endpoint)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(PlatformIpcConnection(stream))
}

/// Under an acquired [`PlatformDaemonLock`], inspect `daemon.sock` using `symlink_metadata`,
/// refuse symlinks, and unlink only when `connect()` returns `ECONNREFUSED`.
pub fn cleanup_stale_ipc_endpoint(
    endpoint: &Path,
    _lock: &PlatformDaemonLock,
) -> Result<bool, ServerError> {
    let meta = match fs::symlink_metadata(endpoint) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(ServerError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(ServerError::InvalidState(
            "daemon.sock must not be a symlink",
        ));
    }
    match UnixStream::connect(endpoint) {
        Ok(_stream) => Err(ServerError::AlreadyRunning),
        Err(err) if err.raw_os_error() == Some(libc::ECONNREFUSED) => {
            fs::remove_file(endpoint)?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ServerError::Io(err)),
    }
}

/// Best-effort cleanup of the Unix socket file on daemon shutdown.
pub fn remove_ipc_endpoint(endpoint: &Path) {
    let _ = fs::remove_file(endpoint);
}
