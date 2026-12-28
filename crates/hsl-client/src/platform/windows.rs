use std::io::{self, Write};
use std::net::UdpSocket;
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, WSAIoctl};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType, ReadFile};
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle,
    STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCP, SetConsoleCtrlHandler, SetConsoleMode,
    SetConsoleOutputCP,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

use crate::clipboard::{ClipboardError, text_to_cf_unicodetext};
use crate::error::ClientError;
use crate::terminal::{TerminalSize, build_vt_disable_seq, terminal_size_from_window};

const CP_UTF8: u32 = 65001;

static RESTORED: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static KITTY_PUSHED: AtomicBool = AtomicBool::new(false);
static SAVED_IN_MODE: AtomicU32 = AtomicU32::new(0);
static SAVED_OUT_MODE: AtomicU32 = AtomicU32::new(0);
static SAVED_IN_CP: AtomicU32 = AtomicU32::new(0);
static SAVED_OUT_CP: AtomicU32 = AtomicU32::new(0);

unsafe fn stdin_handle() -> HANDLE {
    unsafe { GetStdHandle(STD_INPUT_HANDLE) }
}

unsafe fn stdout_handle() -> HANDLE {
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

fn is_console_handle(handle: HANDLE) -> bool {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    unsafe { GetFileType(handle) == FILE_TYPE_CHAR }
}

/// Restore terminal state in strict order:
/// 1. Restore input console mode
/// 2. Emit VT disable sequence (while VT output processing is still enabled)
/// 3. Restore output console mode and `CP_UTF8` code pages
///
/// Safe to call from `Drop`, `SetConsoleCtrlHandler`, or a panic hook.
pub fn restore_once() {
    if !ACTIVE.load(Ordering::SeqCst) {
        return;
    }
    if RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    unsafe {
        let h_in = stdin_handle();
        let h_out = stdout_handle();
        // 1. Restore input mode first.
        if is_console_handle(h_in) {
            let _ = SetConsoleMode(h_in, SAVED_IN_MODE.load(Ordering::SeqCst));
        }
        // 2. Emit VT disable sequence while VT output mode is still active.
        let mut stdout = io::stdout();
        let disable = build_vt_disable_seq(KITTY_PUSHED.load(Ordering::SeqCst));
        let _ = stdout.write_all(&disable);
        let _ = stdout.flush();
        // 3. Restore output mode and code pages.
        if is_console_handle(h_out) {
            let _ = SetConsoleMode(h_out, SAVED_OUT_MODE.load(Ordering::SeqCst));
        }
        let in_cp = SAVED_IN_CP.load(Ordering::SeqCst);
        let out_cp = SAVED_OUT_CP.load(Ordering::SeqCst);
        if in_cp != 0 {
            let _ = SetConsoleCP(in_cp);
        }
        if out_cp != 0 {
            let _ = SetConsoleOutputCP(out_cp);
        }
    }
}

unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
    restore_once();
    // Return 0 to let the default handler terminate the process cleanly.
    0
}

/// Guards Win32 raw VT mode and `CP_UTF8` with 3-layer restoration:
/// `Drop` + `SetConsoleCtrlHandler` + panic hook.
pub struct TerminalGuard;

impl TerminalGuard {
    pub fn enter_raw() -> Result<Self, ClientError> {
        unsafe {
            let h_in = stdin_handle();
            let h_out = stdout_handle();
            if !is_console_handle(h_in) || !is_console_handle(h_out) {
                return Err(ClientError::NotATty);
            }

            let mut in_mode: u32 = 0;
            let mut out_mode: u32 = 0;
            if GetConsoleMode(h_in, &mut in_mode) == 0 || GetConsoleMode(h_out, &mut out_mode) == 0
            {
                return Err(ClientError::NotATty);
            }

            SAVED_IN_MODE.store(in_mode, Ordering::SeqCst);
            SAVED_OUT_MODE.store(out_mode, Ordering::SeqCst);
            SAVED_IN_CP.store(GetConsoleCP(), Ordering::SeqCst);
            SAVED_OUT_CP.store(GetConsoleOutputCP(), Ordering::SeqCst);
            RESTORED.store(false, Ordering::SeqCst);
            ACTIVE.store(true, Ordering::SeqCst);

            // Layer 2: Ctrl+C / Close / Logoff handler.
            let _ = SetConsoleCtrlHandler(Some(ctrl_handler), 1);

            // Layer 3: Panic hook.
            let prev_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_once();
                prev_hook(info);
            }));

            // Switch code pages to UTF-8.
            let _ = SetConsoleCP(CP_UTF8);
            let _ = SetConsoleOutputCP(CP_UTF8);

            // Raw VT input/output while preserving scrollback/search/selection.
            let raw_in = (in_mode
                & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            let raw_out = out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            if SetConsoleMode(h_in, raw_in) == 0 || SetConsoleMode(h_out, raw_out) == 0 {
                restore_once();
                return Err(ClientError::Io(io::Error::last_os_error()));
            }
        }
        Ok(Self)
    }

    pub fn set_kitty_pushed(&self, active: bool) {
        KITTY_PUSHED.store(active, Ordering::SeqCst);
    }

    pub fn restore_and_disable_vt(&self) {
        restore_once();
    }

    pub fn current_size(&self) -> Option<TerminalSize> {
        unsafe {
            let h_out = stdout_handle();
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(h_out, &mut info) == 0 {
                return None;
            }
            terminal_size_from_window(
                info.srWindow.Left,
                info.srWindow.Top,
                info.srWindow.Right,
                info.srWindow.Bottom,
            )
        }
    }

    /// Windows monitors terminal resize via periodic `srWindow` polling in the session loop.
    pub fn spawn_resize_watcher(&self) -> Option<mpsc::UnboundedReceiver<TerminalSize>> {
        None
    }

    /// Spawn a dedicated OS thread blocking on Win32 `ReadFile` (no `CancelIoEx` / `WFMO`).
    pub fn spawn_input_reader(&self, tx: mpsc::UnboundedSender<Vec<u8>>) {
        thread::Builder::new()
            .name("hsl-win-input".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let mut read: u32 = 0;
                    let ok = unsafe {
                        ReadFile(
                            stdin_handle(),
                            buf.as_mut_ptr().cast(),
                            buf.len() as u32,
                            &mut read,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read == 0 {
                        break;
                    }
                    if tx.send(buf[..read as usize].to_vec()).is_err() {
                        break;
                    }
                }
            })
            .expect("spawn input reader thread");
    }

    pub fn write_stdout(&self, bytes: &[u8]) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(bytes)?;
        stdout.flush()
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Layer 1: Drop.
        restore_once();
    }
}

/// Write UTF-8 text directly to the Windows clipboard as `CF_UNICODETEXT` (UTF-16LE + NUL)
/// with `OpenClipboard` retries and correct `GlobalAlloc`/`GlobalFree` ownership semantics.
pub fn write_clipboard_text(text: &str) -> Result<(), ClipboardError> {
    const CF_UNICODETEXT: u32 = 13;
    const MAX_RETRIES: usize = 5;

    let utf16 = text_to_cf_unicodetext(text)?;
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    unsafe {
        let mut opened = false;
        for attempt in 0..MAX_RETRIES {
            if OpenClipboard(ptr::null_mut()) != 0 {
                opened = true;
                break;
            }
            if attempt + 1 < MAX_RETRIES {
                thread::sleep(Duration::from_millis(10));
            }
        }
        if !opened {
            return Err(ClipboardError::PlatformWriteFailed(
                "OpenClipboard failed after retries".to_string(),
            ));
        }

        if EmptyClipboard() == 0 {
            let _ = CloseClipboard();
            return Err(ClipboardError::PlatformWriteFailed(
                "EmptyClipboard failed".to_string(),
            ));
        }

        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            let _ = CloseClipboard();
            return Err(ClipboardError::PlatformWriteFailed(
                "GlobalAlloc failed".to_string(),
            ));
        }

        let dst = GlobalLock(hmem);
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err(ClipboardError::PlatformWriteFailed(
                "GlobalLock failed".to_string(),
            ));
        }

        ptr::copy_nonoverlapping(utf16.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len);
        let _ = GlobalUnlock(hmem);

        // On success, the OS takes ownership of `hmem`; ONLY call GlobalFree on failure.
        if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
            let _ = GlobalFree(hmem);
            let _ = CloseClipboard();
            return Err(ClipboardError::PlatformWriteFailed(
                "SetClipboardData failed".to_string(),
            ));
        }

        let _ = CloseClipboard();
    }
    Ok(())
}

/// On Windows, Stream 2 writes directly to the Win32 clipboard (never sent to terminal stdout).
pub fn deliver_clipboard_output<FWrite>(
    text: &str,
    _write_out: &mut FWrite,
) -> Result<(), ClipboardError>
where
    FWrite: FnMut(&[u8]) -> io::Result<()>,
{
    write_clipboard_text(text)
}

/// Disable Windows `WSAECONNRESET` notifications on unconnected UDP sockets
/// via `SIO_UDP_CONNRESET`.
pub fn suppress_udp_connreset(socket: &UdpSocket) {
    let raw = socket.as_raw_socket() as usize;
    let mut enable: u32 = 0; // FALSE: suppress ICMP Port Unreachable -> WSAECONNRESET
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            ptr::null_mut(),
            0,
            &mut bytes_returned,
            ptr::null_mut(),
            None,
        );
    }
}

pub fn ssh_binary_name() -> &'static str {
    "ssh.exe"
}

pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
}
