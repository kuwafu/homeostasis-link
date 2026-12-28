use std::env;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, Flock, FlockArg, fcntl};
use nix::libc;
use nix::unistd::{chdir, geteuid, setsid};
use tokio::signal::unix::{SignalKind, signal};

use crate::error::ServerError;
use crate::platform::DaemonLockBackend;
use crate::state::RotatingLogger;

/// Resolve the default Unix per-user state directory (`$HOME/.local/state/hsl`).
pub fn default_state_dir() -> Result<PathBuf, ServerError> {
    let home =
        env::var_os("HOME").ok_or(ServerError::InvalidState("HOME environment variable unset"))?;
    Ok(PathBuf::from(home).join(".local/state/hsl"))
}

/// Ensure the state directory exists, is not a symlink, is owned by the current EUID,
/// and has mode `0o700`.
pub fn ensure_secure_state_dir(dir: &Path) -> Result<(), ServerError> {
    match fs::symlink_metadata(dir) {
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
            fs::create_dir_all(dir)?;
        }
        Err(err) => return Err(ServerError::Io(err)),
    }

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ServerError::InvalidState("invalid state directory"));
    }
    if meta.uid() != geteuid().as_raw() {
        return Err(ServerError::InvalidState(
            "state directory is not owned by current user",
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Open a log/state file for append with `0o600`, `O_NOFOLLOW`, and `O_CLOEXEC`.
pub fn open_secure_append_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let _ = set_cloexec(file.as_raw_fd());
    Ok(file)
}

/// Exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` guard on `daemon.lock`.
pub struct PlatformDaemonLock {
    _lock: Flock<File>,
}

impl DaemonLockBackend for PlatformDaemonLock {
    fn acquire(lock_path: &Path) -> Result<Self, ServerError> {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(lock_path)?;
        set_cloexec(file.as_raw_fd())?;

        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => Ok(Self { _lock: lock }),
            Err((_file, Errno::EWOULDBLOCK)) => Err(ServerError::AlreadyLocked),
            Err((_file, err)) => Err(ServerError::Io(io::Error::from(err))),
        }
    }
}

/// Detach the current process into a true background daemon (must be called while single-threaded):
/// `fork()` (parent exits immediately) -> child runs `setsid()` + `umask(0o077)` + `chdir("/")`
/// + redirect fd 0/1/2 to `/dev/null`.
///
/// The acquired [`PlatformDaemonLock`] remains held by the child's inherited open file description.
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

    setsid().map_err(io::Error::from)?;
    unsafe {
        libc::umask(0o077);
    }
    chdir("/").map_err(io::Error::from)?;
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

/// Spawn `hsl-server daemon` detached from parent stdio pipes so SSH bootstrap never hangs.
pub fn spawn_detached_daemon_child(
    exe: &Path,
    listen_addr: SocketAddr,
    retry_bind: bool,
) -> Result<(), ServerError> {
    let mut cmd = Command::new(exe);
    cmd.arg("daemon")
        .arg("--listen")
        .arg(listen_addr.to_string());
    if retry_bind {
        cmd.arg("--retry-bind");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _child = cmd.spawn()?;
    Ok(())
}

/// Subscribe to Unix `SIGTERM` / `SIGINT` and invoke `on_shutdown` to trigger graceful teardown.
/// (`SIGPIPE` remains ignored by Rust's standard runtime in the daemon process; child PTY
/// processes explicitly restore `SIGPIPE -> SIG_DFL` in `platform::unix::pty`.)
pub fn install_daemon_signal_handlers(on_shutdown: impl FnOnce() + Send + 'static) {
    let sigterm = signal(SignalKind::terminate()).ok();
    let sigint = signal(SignalKind::interrupt()).ok();
    tokio::spawn(async move {
        let mut sigterm = sigterm;
        let mut sigint = sigint;
        tokio::select! {
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match sigint.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
        on_shutdown();
    });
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

fn set_cloexec(fd: i32) -> Result<(), ServerError> {
    // SAFETY: Caller passes a valid open file descriptor.
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    let flags = fcntl(borrowed, FcntlArg::F_GETFD).map_err(io::Error::from)?;
    let mut fd_flags = FdFlag::from_bits_truncate(flags);
    fd_flags.insert(FdFlag::FD_CLOEXEC);
    fcntl(borrowed, FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::from)?;
    Ok(())
}
