use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, Flock, FlockArg, fcntl};
use nix::libc;
use nix::unistd::{chdir, geteuid, setsid};

use crate::error::ServerError;

/// Maximum log file size before rotation (5 MiB).
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Paths inside the per-user state directory (`~/.local/state/hsl/`).
#[derive(Debug, Clone)]
pub struct StatePaths {
    pub dir: PathBuf,
    pub lock_path: PathBuf,
    pub sock_path: PathBuf,
    pub log_path: PathBuf,
}

impl StatePaths {
    /// Resolve the default state directory (`$HOME/.local/state/hsl`).
    pub fn default_user() -> Result<Self, ServerError> {
        let home = env::var_os("HOME")
            .ok_or(ServerError::InvalidState("HOME environment variable unset"))?;
        Ok(Self::from_dir(PathBuf::from(home).join(".local/state/hsl")))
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

    /// Ensure the state directory exists, is not a symlink, is owned by the current EUID,
    /// and has mode `0o700`.
    pub fn ensure_dir(&self) -> Result<(), ServerError> {
        match fs::symlink_metadata(&self.dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ServerError::InvalidState(
                        "state directory must not be a symlink",
                    ));
                }
                if !meta.is_dir() {
                    return Err(ServerError::InvalidState(
                        "state path exists and is not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&self.dir)?;
            }
            Err(err) => return Err(ServerError::Io(err)),
        }

        let meta = fs::symlink_metadata(&self.dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ServerError::InvalidState("invalid state directory"));
        }
        if meta.uid() != geteuid().as_raw() {
            return Err(ServerError::InvalidState(
                "state directory is not owned by current user",
            ));
        }
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}

/// Exclusive non-blocking `flock(LOCK_EX)` guard on `daemon.lock`.
pub struct DaemonLock {
    _lock: Flock<File>,
}

impl DaemonLock {
    /// Acquire `flock(LOCK_EX | LOCK_NB)` on `paths.lock_path`.
    ///
    /// Returns [`ServerError::AlreadyLocked`] if another daemon holds the lock.
    pub fn acquire(paths: &StatePaths) -> Result<Self, ServerError> {
        paths.ensure_dir()?;
        let mut opts = OpenOptions::new();
        opts.read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(&paths.lock_path)?;
        set_cloexec(file.as_raw_fd())?;

        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => Ok(Self { _lock: lock }),
            Err((_file, Errno::EWOULDBLOCK)) => Err(ServerError::AlreadyLocked),
            Err((_file, err)) => Err(ServerError::Nix(err)),
        }
    }
}

/// Under an acquired [`DaemonLock`], inspect `daemon.sock` using `symlink_metadata`,
/// refuse symlinks, and unlink only when `connect()` returns `ECONNREFUSED`.
pub fn cleanup_stale_sock(paths: &StatePaths, _lock: &DaemonLock) -> Result<bool, ServerError> {
    let meta = match fs::symlink_metadata(&paths.sock_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(ServerError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(ServerError::InvalidState(
            "daemon.sock must not be a symlink",
        ));
    }
    match UnixStream::connect(&paths.sock_path) {
        Ok(_stream) => Err(ServerError::AlreadyRunning),
        Err(err) if err.raw_os_error() == Some(libc::ECONNREFUSED) => {
            fs::remove_file(&paths.sock_path)?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ServerError::Io(err)),
    }
}

/// Detach the current process into a true background daemon (must be called while single-threaded):
/// `fork()` (parent exits immediately) -> child runs `setsid()` + `umask(0o077)` + `chdir("/")`
/// + redirect fd 0/1/2 to `/dev/null`.
///
/// The acquired [`DaemonLock`] remains held by the child's inherited open file description.
pub fn detach_daemon_process() -> Result<(), ServerError> {
    // SAFETY: Invoked by `hsl-server daemon` before initializing the Tokio runtime.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    if pid > 0 {
        // Parent exits immediately without running destructors or flushing stdio buffers twice.
        unsafe { libc::_exit(0) };
    }

    setsid()?;
    unsafe {
        libc::umask(0o077);
    }
    chdir("/")?;
    redirect_stdio_to_devnull()?;
    Ok(())
}

/// Redirect stdin/stdout/stderr (fds 0, 1, 2) to `/dev/null`.
pub fn redirect_stdio_to_devnull() -> Result<(), ServerError> {
    let devnull = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let null_fd = devnull.as_raw_fd();
    unsafe {
        for target in [0, 1, 2] {
            if libc::dup2(null_fd, target) < 0 {
                return Err(ServerError::Io(io::Error::last_os_error()));
            }
        }
    }
    // Never close fd 0/1/2 if the caller launched with stdio closed and /dev/null got <= 2.
    if null_fd > 2 {
        drop(devnull);
    } else {
        std::mem::forget(devnull);
    }
    Ok(())
}

fn set_cloexec(fd: i32) -> Result<(), ServerError> {
    // SAFETY: Caller passes a valid open file descriptor.
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    let flags = fcntl(borrowed, FcntlArg::F_GETFD)?;
    let mut fd_flags = FdFlag::from_bits_truncate(flags);
    fd_flags.insert(FdFlag::FD_CLOEXEC);
    fcntl(borrowed, FcntlArg::F_SETFD(fd_flags))?;
    Ok(())
}

/// Warn (without aborting) if `loginctl enable-linger $USER` does not appear enabled.
pub fn check_linger_warning(logger: &RotatingLogger) {
    let Ok(user) = env::var("USER") else {
        return;
    };
    let output = Command::new("loginctl")
        .args(["show-user", &user, "-p", "Linger"])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.trim() == "Linger=no" {
                let msg = format!(
                    "warning: linger is disabled for user '{user}'; run `loginctl enable-linger {user}` so hsl-server survives logout"
                );
                logger.log_line(&msg);
                eprintln!("hsl-server: {msg}");
            }
        }
        _ => {}
    }
}

/// Simple size-capped rotating logger (`daemon.log` -> `daemon.log.1`, mode `0o600`).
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
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)?;
        let _ = set_cloexec(file.as_raw_fd());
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
