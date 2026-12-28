use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::error::ServerError;
use crate::platform::{
    DaemonLockBackend, PlatformDaemonLock, check_linger_warning as platform_check_linger_warning,
    cleanup_stale_ipc_endpoint, default_state_dir,
    detach_daemon_process as platform_detach_daemon_process, ensure_secure_state_dir,
    open_secure_append_file, redirect_stdio_to_devnull as platform_redirect_stdio_to_devnull,
};

/// Maximum log file size before rotation (5 MiB).
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Paths inside the per-user state directory (Unix: `~/.local/state/hsl/`).
///
/// Lock file (`daemon.lock`), IPC endpoint (`daemon.sock`), and log file (`daemon.log`)
/// are kept strictly distinct so OS-level exclusive locking (Unix `flock` / Windows `LockFileEx`)
/// never interferes with concurrent log appends or IPC connections.
#[derive(Debug, Clone)]
pub struct StatePaths {
    pub dir: PathBuf,
    pub lock_path: PathBuf,
    pub sock_path: PathBuf,
    pub log_path: PathBuf,
}

impl StatePaths {
    /// Resolve the platform default per-user state directory.
    pub fn default_user() -> Result<Self, ServerError> {
        Ok(Self::from_dir(default_state_dir()?))
    }

    pub fn from_dir(dir: PathBuf) -> Self {
        let lock_path = dir.join("daemon.lock");
        let sock_path = dir.join("daemon.sock");
        let log_path = dir.join("daemon.log");
        Self {
            dir,
            lock_path,
            sock_path,
            log_path,
        }
    }

    /// Ensure the state directory exists with owner-only permissions and symlink/reparse rejection.
    pub fn ensure_dir(&self) -> Result<(), ServerError> {
        ensure_secure_state_dir(&self.dir)
    }
}

/// Exclusive single-instance daemon lock guard backed by [`crate::platform::DaemonLockBackend`].
pub struct DaemonLock {
    inner: PlatformDaemonLock,
}

impl DaemonLock {
    /// Acquire a non-blocking exclusive lock on `paths.lock_path`.
    ///
    /// Returns [`ServerError::AlreadyLocked`] if another daemon holds the lock.
    pub fn acquire(paths: &StatePaths) -> Result<Self, ServerError> {
        paths.ensure_dir()?;
        let inner = PlatformDaemonLock::acquire(&paths.lock_path)?;
        Ok(Self { inner })
    }
}

/// Under an acquired [`DaemonLock`], clean up any stale local IPC endpoint left by a dead daemon.
pub fn cleanup_stale_sock(paths: &StatePaths, lock: &DaemonLock) -> Result<bool, ServerError> {
    cleanup_stale_ipc_endpoint(&paths.sock_path, &lock.inner)
}

/// Detach the current process into a background daemon (platform-specific).
pub fn detach_daemon_process() -> Result<(), ServerError> {
    platform_detach_daemon_process()
}

/// Redirect standard I/O streams to the platform null device.
pub fn redirect_stdio_to_devnull() -> Result<(), ServerError> {
    platform_redirect_stdio_to_devnull()
}

/// Emit a non-fatal warning when the OS session persistence prerequisite is unset (e.g. Linux linger).
pub fn check_linger_warning(logger: &RotatingLogger) {
    platform_check_linger_warning(logger);
}

/// Simple size-capped rotating logger (`daemon.log` -> `daemon.log.1`).
///
/// Callers must never pass secrets or raw terminal byte streams to this logger.
#[derive(Clone)]
pub struct RotatingLogger {
    path: PathBuf,
    max_bytes: u64,
}

impl RotatingLogger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: MAX_LOG_BYTES,
        }
    }

    pub fn with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        Self { path, max_bytes }
    }

    pub fn log_line(&self, line: &str) {
        let _ = self.try_log_line(line);
    }

    fn try_log_line(&self, line: &str) -> io::Result<()> {
        if let Ok(meta) = fs::metadata(&self.path)
            && meta.len().saturating_add(line.len() as u64 + 1) > self.max_bytes
        {
            rotate_log(&self.path)?;
        }
        let mut file = open_secure_append_file(&self.path)?;
        writeln!(file, "{line}")?;
        Ok(())
    }
}

fn rotate_log(path: &Path) -> io::Result<()> {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".1");
    let backup_path = PathBuf::from(backup);
    let _ = fs::remove_file(&backup_path);
    fs::rename(path, backup_path)?;
    Ok(())
}
