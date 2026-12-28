use std::cell::UnsafeCell;
use std::io::{self, IsTerminal, Write};
use std::mem::MaybeUninit;
use std::net::UdpSocket;
use std::os::fd::{BorrowedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, Once};
use std::thread;

use hsl_proto::encode_base64;
use nix::libc;
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};
use tokio::signal::unix::{SignalKind, signal as unix_signal};
use tokio::sync::mpsc;

use crate::clipboard::ClipboardError;
use crate::error::ClientError;
use crate::terminal::{TerminalSize, VT_DISABLE_SEQ, VT_KITTY_POP_SEQ};

/// Async-signal-safe storage for the saved `libc::termios` snapshot.
///
/// Written once before `ACTIVE` transitions to `true` (Release), and only read after observing
/// `ACTIVE == true` (Acquire) inside `restore_async_signal_safe()`.
struct SavedTermiosSlot(UnsafeCell<MaybeUninit<libc::termios>>);

unsafe impl Sync for SavedTermiosSlot {}

static SAVED_TERMIOS: SavedTermiosSlot = SavedTermiosSlot(UnsafeCell::new(MaybeUninit::uninit()));
static SAVED_IN_FD: AtomicI32 = AtomicI32::new(libc::STDIN_FILENO);
static SAVED_OUT_FD: AtomicI32 = AtomicI32::new(libc::STDOUT_FILENO);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RESTORED: AtomicBool = AtomicBool::new(false);
static KITTY_PUSHED: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: Once = Once::new();

/// Process-wide serialization lock for terminal stdout writes so Stream 1 output and
/// Stream 2 OSC 52 passthrough sequences can never interleave mid-sequence across threads.
static STDOUT_WRITE_LOCK: Mutex<()> = Mutex::new(());

fn write_all_fd_signal_safe(fd: RawFd, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        let rc = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if rc > 0 {
            bytes = &bytes[rc as usize..];
        } else if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        } else {
            break;
        }
    }
}

/// Strictly async-signal-safe restoration (no heap allocation, no mutex locks).
///
/// Safe to invoke from `Drop`, POSIX signal handlers (`SIGTERM`/`SIGHUP`/`SIGINT`/`SIGQUIT`),
/// and panic hooks. Idempotent per active `TerminalGuard` session.
pub fn restore_async_signal_safe() {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    if RESTORED.swap(true, Ordering::AcqRel) {
        return;
    }
    let in_fd = SAVED_IN_FD.load(Ordering::Acquire);
    let out_fd = SAVED_OUT_FD.load(Ordering::Acquire);

    // Emit VT disable sequences before restoring termios, using static byte slices only.
    if KITTY_PUSHED.load(Ordering::Acquire) {
        write_all_fd_signal_safe(out_fd, VT_KITTY_POP_SEQ);
    }
    write_all_fd_signal_safe(out_fd, VT_DISABLE_SEQ);

    // Restore original termios (`tcsetattr` is POSIX async-signal-safe).
    unsafe {
        let saved_ptr = (*SAVED_TERMIOS.0.get()).as_ptr();
        let _ = libc::tcsetattr(in_fd, libc::TCSANOW, saved_ptr);
    }
    ACTIVE.store(false, Ordering::Release);
}

extern "C" fn termination_signal_handler(sig: libc::c_int) {
    restore_async_signal_safe();
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

fn install_signal_handlers() {
    let action = SigAction::new(
        SigHandler::Handler(termination_signal_handler),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for sig in [
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGINT,
        Signal::SIGQUIT,
    ] {
        // SAFETY: `termination_signal_handler` only invokes async-signal-safe syscalls.
        unsafe {
            let _ = sigaction(sig, &action);
        }
    }
}

fn install_panic_hook_once() {
    PANIC_HOOK_INSTALLED.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_async_signal_safe();
            prev(info);
        }));
    });
}

/// Query terminal grid size for `fd` via `TIOCGWINSZ`, returning `None` for zero/invalid dimensions.
pub fn query_terminal_size_fd(fd: RawFd) -> Option<TerminalSize> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if rc < 0 || ws.ws_col == 0 || ws.ws_row == 0 {
        return None;
    }
    Some(TerminalSize {
        cols: ws.ws_col,
        rows: ws.ws_row,
    })
}

/// Guards Unix TTY raw mode (`termios` / `cfmakeraw`) with 3-layer restoration:
/// 1. RAII `Drop`
/// 2. Termination signals (`SIGTERM` / `SIGHUP` / `SIGINT` / `SIGQUIT`)
/// 3. Panic hook
pub struct TerminalGuard {
    in_fd: RawFd,
    out_fd: RawFd,
}

impl TerminalGuard {
    /// Enter raw mode on standard input/output (fails with [`ClientError::NotATty`] if non-TTY).
    pub fn enter_raw() -> Result<Self, ClientError> {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(ClientError::NotATty);
        }
        Self::enter_raw_fds(libc::STDIN_FILENO, libc::STDOUT_FILENO)
    }

    /// Enter raw mode on explicit TTY file descriptors (used by `enter_raw` and PTY tests).
    pub fn enter_raw_fds(in_fd: RawFd, out_fd: RawFd) -> Result<Self, ClientError> {
        // SAFETY: Caller supplies valid open file descriptors for the guard's lifetime.
        let in_bfd = unsafe { BorrowedFd::borrow_raw(in_fd) };
        let out_bfd = unsafe { BorrowedFd::borrow_raw(out_fd) };
        if !nix::unistd::isatty(in_bfd).unwrap_or(false)
            || !nix::unistd::isatty(out_bfd).unwrap_or(false)
        {
            return Err(ClientError::NotATty);
        }

        let orig = tcgetattr(in_bfd).map_err(|_| ClientError::NotATty)?;
        let mut orig_libc: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(in_fd, &mut orig_libc) } != 0 {
            return Err(ClientError::Io(io::Error::last_os_error()));
        }

        // Publish saved snapshot before setting `ACTIVE = true`.
        ACTIVE.store(false, Ordering::SeqCst);
        unsafe {
            (*SAVED_TERMIOS.0.get()).write(orig_libc);
        }
        SAVED_IN_FD.store(in_fd, Ordering::Release);
        SAVED_OUT_FD.store(out_fd, Ordering::Release);
        KITTY_PUSHED.store(false, Ordering::Release);
        RESTORED.store(false, Ordering::Release);
        ACTIVE.store(true, Ordering::Release);

        // Layer 2: POSIX termination signals.
        install_signal_handlers();
        // Layer 3: Panic hook.
        install_panic_hook_once();

        let mut raw = orig;
        cfmakeraw(&mut raw);
        if let Err(err) = tcsetattr(in_bfd, SetArg::TCSANOW, &raw) {
            restore_async_signal_safe();
            return Err(ClientError::Io(io::Error::from(err)));
        }

        Ok(Self { in_fd, out_fd })
    }

    pub fn set_kitty_pushed(&self, active: bool) {
        KITTY_PUSHED.store(active, Ordering::Release);
    }

    pub fn restore_and_disable_vt(&self) {
        restore_async_signal_safe();
    }

    pub fn current_size(&self) -> Option<TerminalSize> {
        query_terminal_size_fd(self.out_fd).or_else(|| query_terminal_size_fd(self.in_fd))
    }

    /// Subscribe to `SIGWINCH` and emit updated `TIOCGWINSZ` sizes without polling.
    pub fn spawn_resize_watcher(&self) -> Option<mpsc::UnboundedReceiver<TerminalSize>> {
        let mut sigwinch = unix_signal(SignalKind::window_change()).ok()?;
        let (tx, rx) = mpsc::unbounded_channel();
        let out_fd = self.out_fd;
        let in_fd = self.in_fd;
        tokio::spawn(async move {
            while sigwinch.recv().await.is_some() {
                if let Some(size) =
                    query_terminal_size_fd(out_fd).or_else(|| query_terminal_size_fd(in_fd))
                    && tx.send(size).is_err()
                {
                    break;
                }
            }
        });
        Some(rx)
    }

    /// Spawn a dedicated OS thread reading raw input bytes from the TTY (`EINTR`-safe).
    pub fn spawn_input_reader(&self, tx: mpsc::UnboundedSender<Vec<u8>>) {
        let in_fd = self.in_fd;
        thread::Builder::new()
            .name("hsl-unix-input".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let rc = unsafe { libc::read(in_fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if rc > 0 {
                        if tx.send(buf[..rc as usize].to_vec()).is_err() {
                            break;
                        }
                    } else if rc == 0 {
                        break;
                    } else {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                }
            })
            .expect("spawn input reader thread");
    }

    /// Write bytes to stdout atomically under `STDOUT_WRITE_LOCK` so Stream 1 and
    /// Stream 2 OSC 52 passthrough sequences never interleave.
    pub fn write_stdout(&self, bytes: &[u8]) -> io::Result<()> {
        write_stdout_locked(self.out_fd, bytes)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Layer 1: RAII Drop.
        restore_async_signal_safe();
    }
}

fn write_stdout_locked(fd: RawFd, bytes: &[u8]) -> io::Result<()> {
    let _guard = STDOUT_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if fd == libc::STDOUT_FILENO {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes)?;
        stdout.flush()
    } else {
        let mut rest = bytes;
        while !rest.is_empty() {
            let rc = unsafe { libc::write(fd, rest.as_ptr().cast(), rest.len()) };
            if rc > 0 {
                rest = &rest[rc as usize..];
            } else if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write to terminal fd",
                ));
            }
        }
        Ok(())
    }
}

/// Encode validated UTF-8 clipboard text as a standard OSC 52 Write sequence (`BEL`-terminated)
/// for passthrough to the outer Unix terminal without external `xclip`/`wl-copy` dependencies.
pub fn format_osc52_sequence(text: &str) -> Vec<u8> {
    let b64 = encode_base64(text.as_bytes());
    let mut seq = Vec::with_capacity(8 + b64.len());
    seq.extend_from_slice(b"\x1b]52;c;");
    seq.extend_from_slice(&b64);
    seq.push(0x07);
    seq
}

/// Write an OSC 52 sequence atomically to stdout under `STDOUT_WRITE_LOCK`.
pub fn write_clipboard_text(text: &str) -> Result<(), ClipboardError> {
    let seq = format_osc52_sequence(text);
    write_stdout_locked(libc::STDOUT_FILENO, &seq)
        .map_err(|e| ClipboardError::PlatformWriteFailed(e.to_string()))
}

/// On Unix, pass Stream 2 clipboard data through as a standard OSC 52 sequence on the
/// exact serialized output channel shared with Stream 1 (zero interleaving, zero external tools).
pub fn deliver_clipboard_output<FWrite>(
    text: &str,
    write_out: &mut FWrite,
) -> Result<(), ClipboardError>
where
    FWrite: FnMut(&[u8]) -> io::Result<()>,
{
    let seq = format_osc52_sequence(text);
    write_out(&seq).map_err(|e| ClipboardError::PlatformWriteFailed(e.to_string()))
}

pub fn suppress_udp_connreset(_socket: &UdpSocket) {}

pub fn ssh_binary_name() -> &'static str {
    "ssh"
}

pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}
