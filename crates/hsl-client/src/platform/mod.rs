//! Platform-specific terminal, clipboard, socket, and SSH integration for `hsl-client`.

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

#[cfg(unix)]
pub use unix::{
    TerminalGuard, deliver_clipboard_output, ssh_binary_name, suppress_udp_connreset,
    user_home_dir, write_clipboard_text,
};
#[cfg(windows)]
pub use windows::{
    TerminalGuard, deliver_clipboard_output, ssh_binary_name, suppress_udp_connreset,
    user_home_dir, write_clipboard_text,
};
