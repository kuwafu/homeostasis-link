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

/// Polling interval for Windows `srWindow` terminal resize checks (150 ms).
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

pub use crate::platform::TerminalGuard;
