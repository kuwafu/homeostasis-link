use std::env;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::libc;
use nix::pty::{Winsize, openpty};
use nix::sys::signal::{SigHandler, Signal, killpg, signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, setsid};
use tokio::io::unix::AsyncFd;

use crate::error::ServerError;
use crate::platform::{PtyBackend, PtyLaunch};

/// Grace period after `EIO` to let a normally-exiting leader become a zombie before `SIGTERM`.
const EIO_NATURAL_EXIT_GRACE: Duration = Duration::from_millis(250);
/// Grace period after `SIGTERM` before escalating to `SIGKILL`.
const TERM_GRACE: Duration = Duration::from_millis(500);
/// Grace period after `SIGKILL` while polling `waitpid(WNOHANG)`.
const KILL_GRACE: Duration = Duration::from_millis(500);
/// Poll interval for non-blocking `waitpid` / `waitid` loops.
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Cloneable async handle to the Unix PTY master file descriptor.
#[derive(Clone)]
pub struct PlatformPtyIo {
    master: Arc<AsyncFd<OwnedFd>>,
}

/// Active Unix pseudo-terminal session owning the child process group and async master FD.
pub struct PlatformPty {
    master: Arc<AsyncFd<OwnedFd>>,
    child_pid: Pid,
    reaped: AtomicBool,
}

impl PlatformPty {
    /// Spawn a PTY running `launch` with explicit terminal environment variables and
    /// `O_CLOEXEC` / `SIGPIPE -> SIG_DFL` hygiene.
    pub fn spawn(launch: &PtyLaunch, cols: u16, rows: u16) -> Result<Self, ServerError> {
        let ws = make_winsize(cols, rows);
        let pty = openpty(Some(&ws), None).map_err(io::Error::from)?;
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
        // async-signal-safe operations (setsid, ioctl, signal, close, close_range).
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

    /// Cloneable handle to perform non-blocking PTY master I/O.
    pub fn master_handle(&self) -> PlatformPtyIo {
        PlatformPtyIo {
            master: Arc::clone(&self.master),
        }
    }

    /// Read available bytes from the PTY master without blocking the runtime.
    ///
    /// Returns `Ok(0)` on EOF or `EIO` (normal Linux indication that the slave side closed).
    pub async fn read(io: &PlatformPtyIo, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = io.master.readable().await?;
            match guard.try_io(|inner| read_fd_nonblock(inner.get_ref().as_raw_fd(), buf)) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write all bytes to the PTY master asynchronously.
    pub async fn write_all(io: &PlatformPtyIo, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let mut guard = io.master.writable().await?;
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

    /// Terminate any remaining processes in the child's process group and reap the child
    /// with a bounded `SIGTERM` -> `SIGKILL` escalation.
    pub fn terminate_and_reap(&self) -> i32 {
        self.terminate_and_reap_with_timeouts(TERM_GRACE, KILL_GRACE)
    }

    /// Terminate and reap with explicit grace timeouts (used by unit tests).
    pub fn terminate_and_reap_with_timeouts(
        &self,
        term_grace: Duration,
        kill_grace: Duration,
    ) -> i32 {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return 0;
        }
        let _ = killpg(self.child_pid, Signal::SIGTERM);
        wait_pid_with_escalation(self.child_pid, term_grace, kill_grace)
    }

    /// Reap the child process after `EIO`:
    /// 1. Briefly wait (without reaping, via `WNOWAIT`) for a normally-exiting leader to become a zombie.
    /// 2. Send `SIGTERM` to the process group BEFORE reaping so the PID/PGID cannot be reused.
    /// 3. Reap with bounded `SIGTERM` -> `SIGKILL` escalation.
    pub fn reap_after_eio(&self) -> i32 {
        self.reap_after_eio_with_timeouts(EIO_NATURAL_EXIT_GRACE, TERM_GRACE, KILL_GRACE)
    }

    /// Reap after `EIO` with explicit grace timeouts (used by unit tests).
    pub fn reap_after_eio_with_timeouts(
        &self,
        natural_exit_grace: Duration,
        term_grace: Duration,
        kill_grace: Duration,
    ) -> i32 {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return 0;
        }
        let _ = wait_exited_nowait(self.child_pid, natural_exit_grace);
        // Send killpg while the leader is still unreaped (zombie or alive) to avoid PID reuse race.
        let _ = killpg(self.child_pid, Signal::SIGTERM);
        wait_pid_with_escalation(self.child_pid, term_grace, kill_grace)
    }
}

impl PtyBackend for PlatformPty {
    type Io = PlatformPtyIo;

    fn spawn(launch: &PtyLaunch, cols: u16, rows: u16) -> Result<Self, ServerError> {
        Self::spawn(launch, cols, rows)
    }

    fn io_handle(&self) -> Self::Io {
        self.master_handle()
    }

    async fn read(io: &Self::Io, buf: &mut [u8]) -> io::Result<usize> {
        Self::read(io, buf).await
    }

    async fn write_all(io: &Self::Io, data: &[u8]) -> io::Result<()> {
        Self::write_all(io, data).await
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), ServerError> {
        Self::resize(self, cols, rows)
    }

    fn reap_after_eof(&self) -> i32 {
        Self::reap_after_eio(self)
    }

    fn terminate_and_reap(&self) -> i32 {
        Self::terminate_and_reap(self)
    }
}

impl Drop for PlatformPty {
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
    let flags = fcntl(fd, FcntlArg::F_GETFD).map_err(io::Error::from)?;
    let mut fd_flags = FdFlag::from_bits_truncate(flags);
    fd_flags.insert(FdFlag::FD_CLOEXEC);
    fcntl(fd, FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::from)?;
    Ok(())
}

fn set_nonblocking(fd: &OwnedFd) -> Result<(), ServerError> {
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(io::Error::from)?;
    let mut o_flags = OFlag::from_bits_truncate(flags);
    o_flags.insert(OFlag::O_NONBLOCK);
    fcntl(fd, FcntlArg::F_SETFL(o_flags)).map_err(io::Error::from)?;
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

/// Wait (without reaping) until `pid` enters an exited state or `grace` elapses.
fn wait_exited_nowait(pid: Pid, grace: Duration) -> bool {
    let deadline = Instant::now() + grace;
    loop {
        let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid.as_raw() as libc::id_t,
                &mut siginfo,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            let si_pid = unsafe { siginfo.si_pid() };
            if si_pid != 0 {
                return true;
            }
        } else {
            return false;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(WAIT_POLL_INTERVAL);
    }
}

/// Poll `waitpid(WNOHANG)` up to `term_grace`, escalating to `SIGKILL` for `kill_grace` if needed.
fn wait_pid_with_escalation(pid: Pid, term_grace: Duration, kill_grace: Duration) -> i32 {
    if let Some(code) = poll_waitpid(pid, term_grace) {
        return code;
    }
    let _ = killpg(pid, Signal::SIGKILL);
    poll_waitpid(pid, kill_grace).unwrap_or(1)
}

fn poll_waitpid(pid: Pid, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    loop {
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => return Some(code),
            Ok(WaitStatus::Signaled(_, sig, _)) => return Some(128 + sig as i32),
            Ok(WaitStatus::StillAlive) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(WAIT_POLL_INTERVAL);
            }
            Ok(_) => return None,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return Some(1),
        }
    }
}

/// Mark inherited file descriptors >= 3 as `O_CLOEXEC` in the forked child before exec.
///
/// Uses Linux `close_range(..., CLOSE_RANGE_CLOEXEC)` so Rust's internal `O_CLOEXEC` exec
/// error pipe is preserved intact and `sysconf(_SC_OPEN_MAX)` (not async-signal-safe) is avoided.
fn close_extra_fds() {
    #[cfg(target_os = "linux")]
    unsafe {
        // Linux UAPI <linux/close_range.h>: CLOSE_RANGE_CLOEXEC = 1 << 2 (4).
        const CLOSE_RANGE_CLOEXEC: usize = 1 << 2;
        let _ = libc::syscall(
            libc::SYS_close_range,
            3usize,
            !0u32 as usize,
            CLOSE_RANGE_CLOEXEC,
        );
    }
}
