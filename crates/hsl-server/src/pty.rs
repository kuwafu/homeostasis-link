use std::env;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::libc;
use nix::pty::{Winsize, openpty};
use nix::sys::signal::{SigHandler, Signal, killpg, signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, setsid};
use tokio::io::unix::AsyncFd;

use crate::error::ServerError;

/// Command specification used to spawn a PTY session.
#[derive(Debug, Clone)]
pub enum PtyLaunch {
    /// Interactive login shell selected from `$SHELL` (fallback `/bin/sh`).
    LoginShell,
    /// Explicit executable and arguments (used by automated tests).
    Command { program: String, args: Vec<String> },
}

/// Active pseudo-terminal session owning the child process group and async master FD.
pub struct PtySession {
    master: Arc<AsyncFd<OwnedFd>>,
    child_pid: Pid,
    reaped: AtomicBool,
}

impl PtySession {
    /// Spawn a PTY running `launch` with explicit terminal environment variables and
    /// `O_CLOEXEC` / `SIGPIPE -> SIG_DFL` hygiene.
    pub fn spawn(launch: &PtyLaunch, cols: u16, rows: u16) -> Result<Self, ServerError> {
        let ws = make_winsize(cols, rows);
        let pty = openpty(Some(&ws), None)?;
        let master_fd = pty.master;
        let slave_fd = pty.slave;

        set_cloexec(&master_fd)?;
        set_cloexec(&slave_fd)?;
        set_nonblocking(&master_fd)?;

        let slave_raw = slave_fd.as_raw_fd();
        let master_raw = master_fd.as_raw_fd();

        let (program, args, is_login) = resolve_launch(launch);
        let mut cmd = Command::new(&program);
        cmd.args(&args);

        if is_login {
            let base = Path::new(&program)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sh");
            cmd.arg0(format!("-{base}"));
        }

        // Explicitly set terminal environment variables.
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        if env::var_os("LANG").is_none() {
            cmd.env("LANG", "C.UTF-8");
        }

        let slave_out = slave_fd.try_clone()?;
        let slave_err = slave_fd.try_clone()?;
        set_cloexec(&slave_out)?;
        set_cloexec(&slave_err)?;

        cmd.stdin(Stdio::from(slave_fd));
        cmd.stdout(Stdio::from(slave_out));
        cmd.stderr(Stdio::from(slave_err));

        // SAFETY: The closure runs in the forked child before exec and only invokes
        // async-signal-safe operations (setsid, ioctl, signal, close).
        unsafe {
            cmd.pre_exec(move || {
                // Start a new session so this child leads its own process group.
                let _ = setsid().map_err(io::Error::from)?;
                // Bind the slave PTY (already dup2'd to fd 0) as the controlling terminal.
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // Restore default SIGPIPE handling (Rust ignores SIGPIPE at startup).
                let _ = signal(Signal::SIGPIPE, SigHandler::SigDfl);
                // Explicitly close the master FD and original slave FD if still open.
                let _ = libc::close(master_raw);
                if slave_raw > 2 {
                    let _ = libc::close(slave_raw);
                }
                close_extra_fds();
                Ok(())
            });
        }

        let child: Child = cmd.spawn()?;
        let child_pid = Pid::from_raw(child.id() as i32);
        // Intentionally drop Child handle; we reap explicitly with waitpid to control exit code
        // collection and process-group teardown.
        drop(child);

        // SAFETY: `master_fd` is a valid OwnedFd exclusively owned by this AsyncFd.
        let master = Arc::new(unsafe { AsyncFd::register(master_fd) }.map_err(io::Error::from)?);
        Ok(Self {
            master,
            child_pid,
            reaped: AtomicBool::new(false),
        })
    }

    pub fn child_pid(&self) -> Pid {
        self.child_pid
    }

    /// Resize the PTY window via `TIOCSWINSZ`.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), ServerError> {
        let ws = make_winsize(cols, rows);
        let fd = self.master.get_ref().as_raw_fd();
        let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
        if rc < 0 {
            return Err(ServerError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Cloneable handle to perform non-blocking PTY master reads.
    pub fn master_handle(&self) -> Arc<AsyncFd<OwnedFd>> {
        Arc::clone(&self.master)
    }

    /// Read available bytes from the PTY master without blocking the runtime.
    ///
    /// Returns `Ok(0)` on EOF or `EIO` (normal Linux indication that the slave side closed).
    pub async fn read(master: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = master.readable().await?;
            match guard.try_io(|inner| read_fd_nonblock(inner.get_ref().as_raw_fd(), buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write all bytes to the PTY master asynchronously.
    pub async fn write_all(master: &AsyncFd<OwnedFd>, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = master.writable().await?;
            match guard.try_io(|inner| write_fd_nonblock(inner.get_ref().as_raw_fd(), data)) {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "PTY master write returned 0",
                    ));
                }
                Ok(Ok(n)) => data = &data[n..],
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }

    /// Terminate any remaining processes in the child's process group and reap the child.
    pub fn terminate_and_reap(&self) -> i32 {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return 0;
        }
        let _ = killpg(self.child_pid, Signal::SIGTERM);
        match waitpid(self.child_pid, None) {
            Ok(WaitStatus::Exited(_, code)) => code,
            Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
            _ => 1,
        }
    }

    /// Reap the child process after `EIO` and send `SIGTERM` to clean up stray group members.
    pub fn reap_after_eio(&self) -> i32 {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return 0;
        }
        let code = match waitpid(self.child_pid, None) {
            Ok(WaitStatus::Exited(_, code)) => code,
            Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
            _ => 1,
        };
        let _ = killpg(self.child_pid, Signal::SIGTERM);
        code
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if !self.reaped.swap(true, Ordering::SeqCst) {
            let _ = killpg(self.child_pid, Signal::SIGTERM);
            let _ = waitpid(self.child_pid, Some(WaitPidFlag::WNOHANG));
        }
    }
}

fn resolve_launch(launch: &PtyLaunch) -> (String, Vec<String>, bool) {
    match launch {
        PtyLaunch::LoginShell => {
            let shell = env::var("SHELL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/bin/sh".to_string());
            (shell, Vec::new(), true)
        }
        PtyLaunch::Command { program, args } => (program.clone(), args.clone(), false),
    }
}

fn make_winsize(cols: u16, rows: u16) -> Winsize {
    Winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn set_cloexec(fd: &OwnedFd) -> Result<(), ServerError> {
    let flags = fcntl(fd, FcntlArg::F_GETFD)?;
    let mut fd_flags = FdFlag::from_bits_truncate(flags);
    fd_flags.insert(FdFlag::FD_CLOEXEC);
    fcntl(fd, FcntlArg::F_SETFD(fd_flags))?;
    Ok(())
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), ServerError> {
    let flags = fcntl(fd, FcntlArg::F_GETFL)?;
    let mut o_flags = OFlag::from_bits_truncate(flags);
    o_flags.insert(OFlag::O_NONBLOCK);
    fcntl(fd, FcntlArg::F_SETFL(o_flags))?;
    Ok(())
}

fn read_fd_nonblock(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EIO) {
            return Ok(0);
        }
        return Err(err);
    }
    Ok(n as usize)
}

fn write_fd_nonblock(fd: i32, data: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Best-effort close of inherited file descriptors >= 3 in the forked child before exec.
///
/// Uses `close_range` on Linux when available, falling back to scanning `OPEN_MAX`.
fn close_extra_fds() {
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::syscall(libc::SYS_close_range, 3usize, !0u32 as usize, 0usize) == 0 {
            return;
        }
    }
    unsafe {
        let max_fd = libc::sysconf(libc::_SC_OPEN_MAX);
        let limit = if max_fd > 3 { max_fd.min(4096) } else { 1024 };
        for fd in 3..limit {
            let _ = libc::close(fd as i32);
        }
    }
}
