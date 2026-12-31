//! Windows platform backend implementation for `hsl-server` (ConPTY + Named Pipe + LockFileEx + Job Object).

pub mod ipc;
pub mod process;
pub mod pty;
pub mod tcp;

use std::ffi::OsStr;
use std::io;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken};

use crate::error::ServerError;

pub use ipc::{
    IPC_DEFAULT_TIMEOUT, PlatformIpcConnection, PlatformIpcListener, cleanup_stale_ipc_endpoint,
    connect_ipc, remove_ipc_endpoint,
};
pub use process::{
    PlatformDaemonLock, check_linger_warning, default_state_dir, detach_daemon_process,
    ensure_secure_state_dir, install_daemon_signal_handlers, open_secure_append_file,
    redirect_stdio_to_devnull, spawn_detached_daemon_child,
};
pub use pty::{PlatformPty, PlatformPtyIo, synthesize_detached_query_reply};
pub use tcp::{LowatProbe, configure_tcp_socket, is_addr_not_available};

/// Owned Win32 `HANDLE` closed automatically on drop.
pub(crate) struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn from_raw(h: HANDLE) -> io::Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Owned Win32 `PSECURITY_DESCRIPTOR` allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
pub(crate) struct OwnedSd(PSECURITY_DESCRIPTOR);

unsafe impl Send for OwnedSd {}
unsafe impl Sync for OwnedSd {}

impl OwnedSd {
    pub(crate) fn from_sddl(sddl: &str) -> Result<Self, ServerError> {
        let wide = to_wide_nul(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(ServerError::Io(io::Error::last_os_error()));
        }
        Ok(Self(sd))
    }

    pub(crate) fn raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    pub(crate) fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for OwnedSd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_nul(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Query the current process user SID in SDDL string form (e.g. `S-1-5-21-...`).
pub(crate) fn current_user_sid_string() -> Result<String, ServerError> {
    let mut token_raw: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if ok == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let token = OwnedHandle::from_raw(token_raw)?;

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token.raw(), TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut str_sid: *mut u16 = ptr::null_mut();
    let conv = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut str_sid) };
    if conv == 0 || str_sid.is_null() {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let sid_string = unsafe {
        let mut len = 0usize;
        while *str_sid.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_sid, len);
        let s = String::from_utf16_lossy(slice);
        LocalFree(str_sid.cast());
        s
    };
    Ok(sid_string)
}

/// Protected DACL blocking inheritance, granting full access strictly to SYSTEM and current user
/// (for non-container objects such as Named Pipes and individual files).
pub(crate) fn user_only_sddl() -> Result<String, ServerError> {
    let sid = current_user_sid_string()?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})"))
}

/// Protected directory DACL blocking parent inheritance while granting inheritable
/// (`OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` = `OICI`) full access strictly to SYSTEM and
/// current user so child files and subdirectories never lose access on `SetNamedSecurityInfoW`.
pub(crate) fn user_only_dir_sddl() -> Result<String, ServerError> {
    let sid = current_user_sid_string()?;
    Ok(format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;{sid})"))
}

pub(crate) fn new_overlapped_event() -> io::Result<(OVERLAPPED, OwnedHandle)> {
    let ev_raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    let ev = OwnedHandle::from_raw(ev_raw)?;
    let mut ov: OVERLAPPED = unsafe { mem::zeroed() };
    ov.hEvent = ev.raw();
    Ok((ov, ev))
}

pub(crate) fn last_win32_error_code() -> u32 {
    unsafe { GetLastError() }
}
