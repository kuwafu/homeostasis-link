/// VT mode reset sequence emitted before closing or exiting.
///
/// Disables bracketed paste and mouse tracking, resets SGR attributes, and shows the cursor.
pub const VT_DISABLE_SEQ: &[u8] =
    b"\x1b[?2004l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[0m\x1b[?25h";

/// Kitty keyboard protocol pop sequence, emitted on exit **only** if server observed a Push.
pub const VT_KITTY_POP_SEQ: &[u8] = b"\x1b[<u";

/// Build the exit VT disable byte sequence, conditionally appending Kitty Pop only when pushed.
pub fn build_vt_disable_seq(kitty_pushed: bool) -> Vec<u8> {
    let mut seq = Vec::with_capacity(VT_DISABLE_SEQ.len() + VT_KITTY_POP_SEQ.len());
    if kitty_pushed {
        seq.extend_from_slice(VT_KITTY_POP_SEQ);
    }
    seq.extend_from_slice(VT_DISABLE_SEQ);
    seq
}

/// Polling interval for `srWindow` terminal resize checks (150 ms).
pub const RESIZE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);

/// Terminal grid size in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalSize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for TerminalSize {
    fn default() -> Self {
        Self { cols: 80, rows: 24 }
    }
}

/// Convert a Win32 `srWindow` rectangle (`left`, `top`, `right`, `bottom`) into a
/// terminal grid size, returning `None` when the window is zero-sized (e.g. minimized).
pub fn terminal_size_from_window(
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
) -> Option<TerminalSize> {
    let width = right.checked_sub(left).and_then(|d| d.checked_add(1))?;
    let height = bottom.checked_sub(top).and_then(|d| d.checked_add(1))?;
    if width <= 0 || height <= 0 {
        return None;
    }
    Some(TerminalSize {
        cols: width as u16,
        rows: height as u16,
    })
}

#[cfg(windows)]
mod platform {
    use std::io::{self, Write};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::thread;

    use tokio::sync::mpsc;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType, ReadFile};
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
        GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle,
        STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleCP, SetConsoleCtrlHandler, SetConsoleMode,
        SetConsoleOutputCP,
    };

    use super::TerminalSize;
    use crate::error::ClientError;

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
            let disable = super::build_vt_disable_seq(KITTY_PUSHED.load(Ordering::SeqCst));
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
                if GetConsoleMode(h_in, &mut in_mode) == 0
                    || GetConsoleMode(h_out, &mut out_mode) == 0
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
                let raw_out =
                    out_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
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
                super::terminal_size_from_window(
                    info.srWindow.Left,
                    info.srWindow.Top,
                    info.srWindow.Right,
                    info.srWindow.Bottom,
                )
            }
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
                                std::ptr::null_mut(),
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
}

#[cfg(not(windows))]
mod platform {
    use std::io::{self, IsTerminal, Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use tokio::sync::mpsc;

    use super::TerminalSize;
    use crate::error::ClientError;

    static RESTORED: AtomicBool = AtomicBool::new(false);
    static KITTY_PUSHED: AtomicBool = AtomicBool::new(false);

    /// Non-Windows fallback guard (keeps Linux builds and tests working without Win32).
    pub struct TerminalGuard;

    impl TerminalGuard {
        pub fn enter_raw() -> Result<Self, ClientError> {
            if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                return Err(ClientError::NotATty);
            }
            RESTORED.store(false, Ordering::SeqCst);
            KITTY_PUSHED.store(false, Ordering::SeqCst);
            Ok(Self)
        }

        pub fn set_kitty_pushed(&self, active: bool) {
            KITTY_PUSHED.store(active, Ordering::SeqCst);
        }

        pub fn restore_and_disable_vt(&self) {
            if RESTORED.swap(true, Ordering::SeqCst) {
                return;
            }
            let mut stdout = io::stdout().lock();
            let disable = super::build_vt_disable_seq(KITTY_PUSHED.load(Ordering::SeqCst));
            let _ = stdout.write_all(&disable);
            let _ = stdout.flush();
        }

        pub fn current_size(&self) -> Option<TerminalSize> {
            Some(TerminalSize::default())
        }

        pub fn spawn_input_reader(&self, tx: mpsc::UnboundedSender<Vec<u8>>) {
            thread::Builder::new()
                .name("hsl-stdin".to_string())
                .spawn(move || {
                    let mut stdin = io::stdin().lock();
                    let mut buf = [0u8; 4096];
                    loop {
                        match stdin.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx.send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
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
            self.restore_and_disable_vt();
        }
    }
}

pub use platform::TerminalGuard;
