use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND, GENERIC_READ,
    GENERIC_WRITE,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW,
    INVALID_FILE_ATTRIBUTES, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    OPEN_ALWAYS,
};
use windows_sys::Win32::System::Console::{
    FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, CreateProcessW, DETACHED_PROCESS,
    PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::error::ServerError;
use crate::platform::DaemonLockBackend;
use crate::platform::windows::{
    OwnedHandle, OwnedSd, last_win32_error_code, to_wide_nul, user_only_dir_sddl, user_only_sddl,
};
use crate::state::RotatingLogger;

/// Pure helper resolving the Windows runtime state directory from environment values:
/// `%LOCALAPPDATA%\hsl\state` (isolated from `%LOCALAPPDATA%\hsl` where `bin\`, `server.conf`,
/// and helper scripts live), falling back to `%USERPROFILE%\.local\state\hsl`.
pub fn default_state_dir_from_env(
    local_app_data: Option<&OsStr>,
    user_profile: Option<&OsStr>,
) -> Result<PathBuf, ServerError> {
    if let Some(local) = local_app_data.filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(local).join("hsl").join("state"));
    }
    if let Some(profile) = user_profile.filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(profile)
            .join(".local")
            .join("state")
            .join("hsl"));
    }
    Err(ServerError::InvalidState(
        "neither LOCALAPPDATA nor USERPROFILE environment variable is set",
    ))
}

/// Resolve the default Windows per-user runtime state directory (`%LOCALAPPDATA%\hsl\state`,
/// falling back to `%USERPROFILE%\.local\state\hsl`).
pub fn default_state_dir() -> Result<PathBuf, ServerError> {
    let local = env::var_os("LOCALAPPDATA");
    let profile = env::var_os("USERPROFILE");
    default_state_dir_from_env(local.as_deref(), profile.as_deref())
}

fn reject_reparse_point(path: &Path) -> Result<(), ServerError> {
    let wide = to_wide_nul(path);
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = last_win32_error_code();
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(());
        }
        return Err(ServerError::Io(io::Error::from_raw_os_error(err as i32)));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(ServerError::InvalidState(
            "state path must not be a symlink or junction (reparse point)",
        ));
    }
    Ok(())
}

fn apply_user_only_dacl(path: &Path) -> Result<(), ServerError> {
    let sddl = user_only_dir_sddl()?;
    let sd = OwnedSd::from_sddl(&sddl)?;
    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let ok = unsafe {
        GetSecurityDescriptorDacl(sd.raw(), &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if ok == 0 || dacl_present == 0 || dacl.is_null() {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let wide = to_wide_nul(path);
    let rc = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(ServerError::Io(io::Error::from_raw_os_error(rc as i32)));
    }
    Ok(())
}

/// Ensure the state directory exists, is not a reparse point (symlink/junction),
/// and has an owner+SYSTEM-only protected DACL.
pub fn ensure_secure_state_dir(dir: &Path) -> Result<(), ServerError> {
    reject_reparse_point(dir)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ServerError::InvalidState(
                    "state path exists and is not a real directory",
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(err) => return Err(ServerError::Io(err)),
    }
    reject_reparse_point(dir)?;
    apply_user_only_dacl(dir)?;
    Ok(())
}

/// Open a log file for append rejecting reparse points, with `FILE_SHARE_READ | FILE_SHARE_WRITE`
/// and user+SYSTEM SDDL so concurrent readers/log rotation never hit sharing violations.
pub fn open_secure_append_file(path: &Path) -> io::Result<File> {
    reject_reparse_point(path).map_err(|e| io::Error::other(e.to_string()))?;
    let sddl = user_only_sddl().map_err(|e| io::Error::other(e.to_string()))?;
    let sd = OwnedSd::from_sddl(&sddl).map_err(|e| io::Error::other(e.to_string()))?;
    let sa = sd.security_attributes();
    let wide = to_wide_nul(path);
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_APPEND_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    let owned = OwnedHandle::from_raw(raw)?;
    let handle = owned.raw();
    mem::forget(owned);
    // SAFETY: `handle` is an exclusive valid file handle created by `CreateFileW`.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Exclusive non-blocking `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)`
/// guard on `daemon.lock` (strictly separate from log/IPC endpoints).
pub struct PlatformDaemonLock {
    _file: OwnedHandle,
}

impl DaemonLockBackend for PlatformDaemonLock {
    fn acquire(lock_path: &Path) -> Result<Self, ServerError> {
        reject_reparse_point(lock_path)?;
        let sddl = user_only_sddl()?;
        let sd = OwnedSd::from_sddl(&sddl)?;
        let sa = sd.security_attributes();
        let wide = to_wide_nul(lock_path);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        let file = OwnedHandle::from_raw(raw)?;

        let mut ov: OVERLAPPED = unsafe { mem::zeroed() };
        let ok = unsafe {
            LockFileEx(
                file.raw(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = last_win32_error_code();
            if err == ERROR_LOCK_VIOLATION {
                return Err(ServerError::AlreadyLocked);
            }
            return Err(ServerError::Io(io::Error::from_raw_os_error(err as i32)));
        }
        Ok(Self { _file: file })
    }
}

/// Detach the current daemon process from any inherited console and redirect stdio to `NUL`
/// so parent SSH sessions never hang holding stdout/stderr pipes.
pub fn detach_daemon_process() -> Result<(), ServerError> {
    redirect_stdio_to_devnull()?;
    unsafe {
        // FreeConsole returns 0 if the process already has no console; safe to ignore.
        let _ = FreeConsole();
    }
    Ok(())
}

/// Redirect Windows standard handles (`STDIN`, `STDOUT`, `STDERR`) to the `NUL` device.
pub fn redirect_stdio_to_devnull() -> Result<(), ServerError> {
    let nul = to_wide_nul("NUL");
    for (std_id, access) in [
        (STD_INPUT_HANDLE, GENERIC_READ),
        (STD_OUTPUT_HANDLE, GENERIC_WRITE),
        (STD_ERROR_HANDLE, GENERIC_WRITE),
    ] {
        let raw = unsafe {
            CreateFileW(
                nul.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if let Ok(owned) = OwnedHandle::from_raw(raw) {
            unsafe {
                let _ = SetStdHandle(std_id, owned.raw());
            }
            mem::forget(owned);
        }
    }
    Ok(())
}

/// Spawn `hsl-server daemon` detached from the parent process (e.g. OpenSSH `sshd`):
/// 1. Try `DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB` first.
/// 2. If rejected (e.g. `ERROR_ACCESS_DENIED` inside a non-breakaway Job), fall back to
///    `DETACHED_PROCESS | CREATE_NO_WINDOW` and record the chosen launch mode to `daemon.log`.
pub fn spawn_detached_daemon_child(
    exe: &Path,
    listen_addr: SocketAddr,
    retry_bind: bool,
) -> Result<(), ServerError> {
    let mut cmdline = format!("\"{}\" daemon --listen {listen_addr}", exe.display());
    if retry_bind {
        cmdline.push_str(" --retry-bind");
    }

    let log_helper = default_state_dir()
        .ok()
        .map(|d| RotatingLogger::new(d.join("daemon.log")));

    let primary_flags = DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB;
    match try_create_detached(&cmdline, primary_flags) {
        Ok(pid) => {
            if let Some(ref logger) = log_helper {
                logger.log_line(&format!(
                    "spawn_detached_daemon_child: launched pid={pid} with CREATE_BREAKAWAY_FROM_JOB"
                ));
            }
            Ok(())
        }
        Err(breakaway_err) => {
            let fallback_flags = DETACHED_PROCESS | CREATE_NO_WINDOW;
            match try_create_detached(&cmdline, fallback_flags) {
                Ok(pid) => {
                    if let Some(ref logger) = log_helper {
                        logger.log_line(&format!(
                            "spawn_detached_daemon_child: CREATE_BREAKAWAY_FROM_JOB failed (GetLastError={breakaway_err}); launched pid={pid} with fallback DETACHED_PROCESS|CREATE_NO_WINDOW"
                        ));
                    }
                    Ok(())
                }
                Err(fb_err) => {
                    if let Some(ref logger) = log_helper {
                        logger.log_line(&format!(
                            "spawn_detached_daemon_child: failed both breakaway ({breakaway_err}) and fallback ({fb_err})"
                        ));
                    }
                    Err(ServerError::Io(io::Error::from_raw_os_error(fb_err as i32)))
                }
            }
        }
    }
}

fn try_create_detached(cmdline: &str, flags: u32) -> Result<u32, u32> {
    let mut wide = to_wide_nul(cmdline);
    let mut si: STARTUPINFOW = unsafe { mem::zeroed() };
    si.cb = mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };

    // `bInheritHandles = 0` ensures parent SSH stdout/stderr pipes are never inherited.
    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            flags,
            ptr::null(),
            ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(last_win32_error_code());
    }
    let pid = pi.dwProcessId;
    unsafe {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    Ok(pid)
}

/// Subscribe to Windows Ctrl+C / termination events and trigger graceful daemon shutdown.
pub fn install_daemon_signal_handlers(on_shutdown: impl FnOnce() + Send + 'static) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            on_shutdown();
        }
    });
}

/// Linux `loginctl enable-linger` check does not apply on Windows (no-op).
pub fn check_linger_warning(_logger: &RotatingLogger) {}
