use std::io::{self, Read, Write};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::error::ServerError;
use crate::platform::windows::process::PlatformDaemonLock;
use crate::platform::windows::{
    OwnedHandle, OwnedSd, current_user_sid_string, last_win32_error_code, new_overlapped_event,
    to_wide_nul, user_only_sddl,
};
use crate::platform::{IpcListenerBackend, IpcStream};

/// Default read/write timeout for local Named Pipe IPC connections.
pub const IPC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);

const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const PIPE_BUF_BYTES: u32 = 64 * 1024;

/// Derive a deterministic per-user local Named Pipe name (`\\.\pipe\hsl-<sid>-<hash>`)
/// from `endpoint` so distinct state directories (e.g. concurrent tests) never collide.
pub fn pipe_name_for_endpoint(endpoint: &Path) -> Result<String, ServerError> {
    let sid = current_user_sid_string()?;
    let raw = endpoint.to_string_lossy();
    // FNV-1a 64-bit hash (deterministic across runs, zero external crates).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in raw.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    Ok(format!(r"\\.\pipe\hsl-{sid}-{hash:016x}"))
}

fn create_pipe_instance(pipe_name: &str, sddl: &str) -> Result<OwnedHandle, ServerError> {
    let sd = OwnedSd::from_sddl(sddl)?;
    let sa = sd.security_attributes();
    let wide = to_wide_nul(pipe_name);
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUF_BYTES,
            PIPE_BUF_BYTES,
            0,
            &sa,
        )
    };
    Ok(OwnedHandle::from_raw(raw)?)
}

/// Authenticated local Windows Named Pipe stream with bounded overlapped I/O timeouts.
pub struct PlatformIpcConnection {
    handle: OwnedHandle,
    is_server: bool,
    io_timeout: Duration,
}

impl Drop for PlatformIpcConnection {
    fn drop(&mut self) {
        if self.is_server {
            unsafe {
                let _ = DisconnectNamedPipe(self.handle.raw());
            }
        }
    }
}

impl Read for PlatformIpcConnection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        overlapped_read_timeout(self.handle.raw(), buf, self.io_timeout)
    }
}

impl Write for PlatformIpcConnection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        overlapped_write_timeout(self.handle.raw(), buf, self.io_timeout)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl IpcStream for PlatformIpcConnection {}

/// Async Windows Named Pipe IPC listener protected by SDDL (`SYSTEM` + current user only).
pub struct PlatformIpcListener {
    pipe_name: String,
    sddl: String,
    next_instance: Mutex<Option<OwnedHandle>>,
}

impl IpcListenerBackend for PlatformIpcListener {
    type Conn = PlatformIpcConnection;

    fn bind(endpoint: &Path) -> Result<Self, ServerError> {
        let pipe_name = pipe_name_for_endpoint(endpoint)?;
        let sddl = user_only_sddl()?;
        let first = create_pipe_instance(&pipe_name, &sddl)?;
        Ok(Self {
            pipe_name,
            sddl,
            next_instance: Mutex::new(Some(first)),
        })
    }

    async fn accept(&self, io_timeout: Duration) -> Result<Self::Conn, ServerError> {
        let pending_handle = {
            let mut slot = self
                .next_instance
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match slot.take() {
                Some(h) => h,
                None => create_pipe_instance(&self.pipe_name, &self.sddl)?,
            }
        };

        let pipe_name = self.pipe_name.clone();
        let sddl = self.sddl.clone();
        let cancelled = Arc::new(AtomicBool::new(false));
        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _cancel_guard = CancelOnDrop(Arc::clone(&cancelled));

        let connected = tokio::task::spawn_blocking(move || -> Result<OwnedHandle, ServerError> {
            let (mut ov, _ev) = new_overlapped_event()?;
            let ok = unsafe { ConnectNamedPipe(pending_handle.raw(), &mut ov) };
            if ok == 0 {
                let err = last_win32_error_code();
                if err == ERROR_IO_PENDING {
                    loop {
                        let w = unsafe { WaitForSingleObject(ov.hEvent, 100) };
                        if w == WAIT_OBJECT_0 {
                            break;
                        }
                        if w == WAIT_TIMEOUT {
                            if cancelled.load(Ordering::Acquire) {
                                unsafe {
                                    let _ = CancelIoEx(pending_handle.raw(), &ov);
                                    let mut dummy: u32 = 0;
                                    let _ = GetOverlappedResult(
                                        pending_handle.raw(),
                                        &ov,
                                        &mut dummy,
                                        1,
                                    );
                                }
                                return Err(ServerError::Io(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "Named Pipe accept cancelled",
                                )));
                            }
                            continue;
                        }
                        unsafe {
                            let _ = CancelIoEx(pending_handle.raw(), &ov);
                            let mut dummy: u32 = 0;
                            let _ = GetOverlappedResult(pending_handle.raw(), &ov, &mut dummy, 1);
                        }
                        return Err(ServerError::Io(io::Error::other(format!(
                            "ConnectNamedPipe wait failed (rc={w})"
                        ))));
                    }
                    let mut dummy: u32 = 0;
                    let got =
                        unsafe { GetOverlappedResult(pending_handle.raw(), &ov, &mut dummy, 0) };
                    if got == 0 {
                        return Err(ServerError::Io(io::Error::last_os_error()));
                    }
                } else if err != ERROR_PIPE_CONNECTED {
                    return Err(ServerError::Io(io::Error::from_raw_os_error(err as i32)));
                }
            }
            Ok(pending_handle)
        })
        .await
        .map_err(|_| ServerError::Ipc("Named Pipe accept worker panicked"))??;

        // Immediately replenish the next listening instance so concurrent IPC clients never miss.
        if let Ok(repl) = create_pipe_instance(&pipe_name, &sddl) {
            *self
                .next_instance
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(repl);
        }

        Ok(PlatformIpcConnection {
            handle: connected,
            is_server: true,
            io_timeout,
        })
    }
}

/// Connect to the local Windows Named Pipe endpoint with bounded timeout and `ERROR_PIPE_BUSY` retry.
pub fn connect_ipc(
    endpoint: &Path,
    timeout: Duration,
) -> Result<PlatformIpcConnection, ServerError> {
    let pipe_name = pipe_name_for_endpoint(endpoint)?;
    let wide = to_wide_nul(&pipe_name);
    let deadline = Instant::now() + timeout;

    loop {
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                ptr::null_mut(),
            )
        };
        match OwnedHandle::from_raw(raw) {
            Ok(handle) => {
                return Ok(PlatformIpcConnection {
                    handle,
                    is_server: false,
                    io_timeout: timeout,
                });
            }
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(ServerError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for busy Named Pipe",
                    )));
                }
                let wait_ms = rem.as_millis().min(u32::MAX as u128) as u32;
                unsafe {
                    let _ = WaitNamedPipeW(wide.as_ptr(), wait_ms.max(1));
                }
            }
            Err(err) => return Err(ServerError::Io(err)),
        }
    }
}

/// Named Pipe kernel objects disappear automatically when the last handle closes (safe no-op).
pub fn cleanup_stale_ipc_endpoint(
    _endpoint: &Path,
    _lock: &PlatformDaemonLock,
) -> Result<bool, ServerError> {
    Ok(false)
}

/// Named Pipe endpoints do not create filesystem files to remove (safe no-op).
pub fn remove_ipc_endpoint(_endpoint: &Path) {}

fn overlapped_read_timeout(handle: HANDLE, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
    let (mut ov, _ev) = new_overlapped_event()?;
    let mut read: u32 = 0;
    let ok = unsafe {
        ReadFile(
            handle,
            buf.as_mut_ptr(),
            buf.len().min(u32::MAX as usize) as u32,
            &mut read,
            &mut ov,
        )
    };
    if ok == 0 {
        let err = last_win32_error_code();
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
            return Ok(0);
        }
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let w = unsafe { WaitForSingleObject(ov.hEvent, ms) };
        if w == WAIT_TIMEOUT {
            unsafe {
                let _ = CancelIoEx(handle, &ov);
                let mut dummy: u32 = 0;
                let _ = GetOverlappedResult(handle, &ov, &mut dummy, 1);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Named Pipe read timeout",
            ));
        }
        if w != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!(
                "Named Pipe read wait failed (rc={w})"
            )));
        }
        let got = unsafe { GetOverlappedResult(handle, &ov, &mut read, 0) };
        if got == 0 {
            let ge = last_win32_error_code();
            if ge == ERROR_BROKEN_PIPE || ge == ERROR_NO_DATA {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(ge as i32));
        }
    }
    Ok(read as usize)
}

fn overlapped_write_timeout(handle: HANDLE, buf: &[u8], timeout: Duration) -> io::Result<usize> {
    let (mut ov, _ev) = new_overlapped_event()?;
    let mut written: u32 = 0;
    let ok = unsafe {
        WriteFile(
            handle,
            buf.as_ptr(),
            buf.len().min(u32::MAX as usize) as u32,
            &mut written,
            &mut ov,
        )
    };
    if ok == 0 {
        let err = last_win32_error_code();
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let w = unsafe { WaitForSingleObject(ov.hEvent, ms) };
        if w == WAIT_TIMEOUT {
            unsafe {
                let _ = CancelIoEx(handle, &ov);
                let mut dummy: u32 = 0;
                let _ = GetOverlappedResult(handle, &ov, &mut dummy, 1);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Named Pipe write timeout",
            ));
        }
        if w != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!(
                "Named Pipe write wait failed (rc={w})"
            )));
        }
        let got = unsafe { GetOverlappedResult(handle, &ov, &mut written, 0) };
        if got == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(written as usize)
}
