use std::io;
use std::mem;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HANDLE, STILL_ACTIVE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::IO::CancelIoEx;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::error::ServerError;
use crate::platform::windows::{OwnedHandle, to_wide_nul};
use crate::platform::{PtyBackend, PtyLaunch};

const EIO_NATURAL_EXIT_GRACE_MS: u32 = 250;
const TEARDOWN_WAIT_MS: u32 = 3000;
const PTY_READ_QUEUE_CAP: usize = 64;

/// Minimal detached-client query defense for ConPTY.
///
/// If ConPTY emits a Cursor Position Report query (`ESC[6n`) while no client is attached,
/// returns a synthetic `ESC[1;1R` reply so child processes do not block on stdout I/O.
/// Kept isolated as a pure helper so it can be tuned or toggled cleanly after real-device tests.
pub fn synthesize_detached_query_reply(chunk: &[u8]) -> Option<&'static [u8]> {
    if chunk.windows(4).any(|w| w == b"\x1b[6n") {
        Some(b"\x1b[1;1R")
    } else {
        None
    }
}

/// Cloneable async I/O handle backed by dedicated OS reader/writer threads around ConPTY pipes.
#[derive(Clone)]
pub struct PlatformPtyIo {
    read_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    read_rem: Arc<tokio::sync::Mutex<Vec<u8>>>,
    write_tx: mpsc::UnboundedSender<Option<Vec<u8>>>,
    detached_auto_reply: Arc<AtomicBool>,
}

impl PlatformPtyIo {
    /// Enable or disable synthetic replies to ConPTY terminal queries while detached.
    pub fn set_detached_auto_reply(&self, enabled: bool) {
        self.detached_auto_reply.store(enabled, Ordering::Relaxed);
    }
}

/// Active Windows ConPTY session owning a `KILL_ON_JOB_CLOSE` Job Object, ConPTY handle,
/// and background drain/write threads that guarantee `ClosePseudoConsole` never deadlocks.
pub struct PlatformPty {
    io: PlatformPtyIo,
    hpc: Mutex<Option<HPCON>>,
    job: Mutex<Option<OwnedHandle>>,
    proc_handle: OwnedHandle,
    in_write: Mutex<Option<Arc<OwnedHandle>>>,
    drain_thread: Mutex<Option<JoinHandle<()>>>,
    writer_thread: Mutex<Option<JoinHandle<()>>>,
    reaped: AtomicBool,
}

impl PlatformPty {
    pub fn spawn(launch: &PtyLaunch, cols: u16, rows: u16) -> Result<Self, ServerError> {
        let (pty_in_read, pty_in_write) = create_anon_pipe()?;
        let (pty_out_read, pty_out_write) = create_anon_pipe()?;

        let mut hpc: HPCON = 0;
        let hr = unsafe {
            CreatePseudoConsole(
                make_coord(cols, rows),
                pty_in_read.raw(),
                pty_out_write.raw(),
                0,
                &mut hpc,
            )
        };
        if hr < 0 {
            return Err(ServerError::Io(io::Error::other(format!(
                "CreatePseudoConsole failed (HRESULT=0x{:08x})",
                hr as u32
            ))));
        }
        // ConPTY duplicated its pipe ends; drop our local copies immediately so EOF propagates.
        drop(pty_in_read);
        drop(pty_out_write);

        let job = create_kill_on_close_job()?;
        let cmdline = build_command_line(launch);
        let mut cmd_wide = to_wide_nul(cmdline);
        let pi = match spawn_with_conpty(hpc, &mut cmd_wide) {
            Ok(pi) => pi,
            Err(err) => {
                unsafe { ClosePseudoConsole(hpc) };
                return Err(err);
            }
        };
        let proc_handle = OwnedHandle::from_raw(pi.hProcess)?;
        let _thread_handle = OwnedHandle::from_raw(pi.hThread)?;

        let assigned = unsafe { AssignProcessToJobObject(job.raw(), proc_handle.raw()) };
        if assigned == 0 {
            let err = io::Error::last_os_error();
            drop(job);
            unsafe { ClosePseudoConsole(hpc) };
            return Err(ServerError::Io(err));
        }

        let (read_tx, read_rx) = mpsc::channel::<Vec<u8>>(PTY_READ_QUEUE_CAP);
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let detached_auto_reply = Arc::new(AtomicBool::new(false));
        let in_write_shared = Arc::new(pty_in_write);
        let writer_handle = Arc::clone(&in_write_shared);

        // Dedicated writer OS thread: preserves FIFO order and never blocks Tokio worker threads.
        let writer_thread = thread::Builder::new()
            .name("hsl-conpty-write".to_string())
            .spawn(move || {
                let handle = writer_handle;
                while let Some(Some(chunk)) = write_rx.blocking_recv() {
                    let mut rest = chunk.as_slice();
                    while !rest.is_empty() {
                        let mut written: u32 = 0;
                        let ok = unsafe {
                            WriteFile(
                                handle.raw(),
                                rest.as_ptr(),
                                rest.len().min(u32::MAX as usize) as u32,
                                &mut written,
                                ptr::null_mut(),
                            )
                        };
                        if ok == 0 || written == 0 {
                            return;
                        }
                        rest = &rest[written as usize..];
                    }
                }
            })
            .map_err(ServerError::Io)?;

        // Dedicated reader OS thread: ALWAYS drains `pty_out_read` to EOF even if `read_rx`
        // is dropped, ensuring `ClosePseudoConsole` never deadlocks on a full pipe buffer.
        let auto_reply_flag = Arc::clone(&detached_auto_reply);
        let reply_tx = write_tx.clone();
        let drain_thread = thread::Builder::new()
            .name("hsl-conpty-drain".to_string())
            .spawn(move || {
                let handle = pty_out_read;
                let mut buf = [0u8; 16 * 1024];
                let mut receiver_open = true;
                loop {
                    let mut n: u32 = 0;
                    let ok = unsafe {
                        ReadFile(
                            handle.raw(),
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                            &mut n,
                            ptr::null_mut(),
                        )
                    };
                    if ok == 0 || n == 0 {
                        break;
                    }
                    let slice = &buf[..n as usize];
                    if auto_reply_flag.load(Ordering::Relaxed)
                        && let Some(reply) = synthesize_detached_query_reply(slice)
                    {
                        let _ = reply_tx.send(Some(reply.to_vec()));
                    }
                    if receiver_open && read_tx.blocking_send(slice.to_vec()).is_err() {
                        // Receiver closed: continue draining to EOF so ClosePseudoConsole won't hang.
                        receiver_open = false;
                    }
                }
            })
            .map_err(ServerError::Io)?;

        let io_handle = PlatformPtyIo {
            read_rx: Arc::new(tokio::sync::Mutex::new(read_rx)),
            read_rem: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            write_tx,
            detached_auto_reply,
        };

        Ok(Self {
            io: io_handle,
            hpc: Mutex::new(Some(hpc)),
            job: Mutex::new(Some(job)),
            proc_handle,
            in_write: Mutex::new(Some(in_write_shared)),
            drain_thread: Mutex::new(Some(drain_thread)),
            writer_thread: Mutex::new(Some(writer_thread)),
            reaped: AtomicBool::new(false),
        })
    }

    /// Resize the ConPTY grid via `ResizePseudoConsole`.
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), ServerError> {
        let guard = self
            .hpc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(hpc) = *guard else {
            return Ok(());
        };
        let hr = unsafe { ResizePseudoConsole(hpc, make_coord(cols, rows)) };
        if hr < 0 {
            return Err(ServerError::Io(io::Error::other(format!(
                "ResizePseudoConsole failed (HRESULT=0x{:08x})",
                hr as u32
            ))));
        }
        Ok(())
    }

    pub fn master_handle(&self) -> PlatformPtyIo {
        self.io.clone()
    }

    pub async fn read(io: &PlatformPtyIo, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        {
            let mut rem = io.read_rem.lock().await;
            if !rem.is_empty() {
                let take = buf.len().min(rem.len());
                buf[..take].copy_from_slice(&rem[..take]);
                rem.drain(..take);
                return Ok(take);
            }
        }
        let mut rx = io.read_rx.lock().await;
        match rx.recv().await {
            Some(chunk) => {
                let take = buf.len().min(chunk.len());
                buf[..take].copy_from_slice(&chunk[..take]);
                if chunk.len() > take {
                    let mut rem = io.read_rem.lock().await;
                    rem.extend_from_slice(&chunk[take..]);
                }
                Ok(take)
            }
            None => Ok(0),
        }
    }

    pub async fn write_all(io: &PlatformPtyIo, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        io.write_tx
            .send(Some(data.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "ConPTY writer closed"))
    }

    /// Compatibility alias matching Unix `reap_after_eio`.
    pub fn reap_after_eio(&self) -> i32 {
        self.reap_internal(true)
    }

    pub fn terminate_and_reap(&self) -> i32 {
        self.reap_internal(false)
    }

    fn reap_internal(&self, allow_natural_grace: bool) -> i32 {
        if self.reaped.swap(true, Ordering::SeqCst) {
            return 0;
        }
        if allow_natural_grace {
            let _ =
                unsafe { WaitForSingleObject(self.proc_handle.raw(), EIO_NATURAL_EXIT_GRACE_MS) };
        }

        // Signal writer thread to stop and cancel any pending write while holding a live handle ref.
        let _ = self.io.write_tx.send(None);
        if let Some(in_write) = self
            .in_write
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            unsafe {
                let _ = CancelIoEx(in_write.raw(), ptr::null());
            }
            drop(in_write);
        }

        // Closing the `KILL_ON_JOB_CLOSE` Job Object terminates the entire process tree.
        let job_opt = self
            .job
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(job_opt);

        // ClosePseudoConsole while `drain_thread` continues draining `pty_out_read` to EOF.
        let hpc_opt = self
            .hpc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(hpc) = hpc_opt {
            unsafe {
                ClosePseudoConsole(hpc);
            }
        }

        let wait_rc = unsafe { WaitForSingleObject(self.proc_handle.raw(), TEARDOWN_WAIT_MS) };
        let exit_code = if wait_rc == WAIT_OBJECT_0 {
            let mut raw_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.proc_handle.raw(), &mut raw_code) };
            if ok != 0 && raw_code != STILL_ACTIVE as u32 {
                raw_code as i32
            } else {
                1
            }
        } else {
            1
        };

        if let Some(handle) = self
            .drain_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
        if let Some(handle) = self
            .writer_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }

        exit_code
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
        let _ = self.reap_internal(false);
    }
}

fn make_coord(cols: u16, rows: u16) -> COORD {
    COORD {
        X: cols.clamp(1, i16::MAX as u16) as i16,
        Y: rows.clamp(1, i16::MAX as u16) as i16,
    }
}

fn create_anon_pipe() -> Result<(OwnedHandle, OwnedHandle), ServerError> {
    let mut read_h: HANDLE = ptr::null_mut();
    let mut write_h: HANDLE = ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, ptr::null(), 0) };
    if ok == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    Ok((
        OwnedHandle::from_raw(read_h)?,
        OwnedHandle::from_raw(write_h)?,
    ))
}

fn create_kill_on_close_job() -> Result<OwnedHandle, ServerError> {
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = OwnedHandle::from_raw(raw)?;
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    Ok(job)
}

fn find_default_windows_shell() -> String {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate: PathBuf = dir.join("pwsh.exe");
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    "powershell.exe".to_string()
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_command_line(launch: &PtyLaunch) -> String {
    match launch {
        PtyLaunch::LoginShell => {
            let shell = find_default_windows_shell();
            let init = concat!(
                "[Console]::InputEncoding=[System.Text.Encoding]::UTF8;",
                "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;",
                "chcp 65001 > $null"
            );
            format!(
                "{} -NoLogo -NoExit -Command {}",
                quote_win_arg(&shell),
                quote_win_arg(init)
            )
        }
        PtyLaunch::Command { program, args } => {
            let mut line = quote_win_arg(program);
            for arg in args {
                line.push(' ');
                line.push_str(&quote_win_arg(arg));
            }
            line
        }
    }
}

fn spawn_with_conpty(hpc: HPCON, cmd_wide: &mut [u16]) -> Result<PROCESS_INFORMATION, ServerError> {
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr().cast();
    let ok = unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) };
    if ok == 0 {
        return Err(ServerError::Io(io::Error::last_os_error()));
    }

    let upd = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const core::ffi::c_void,
            mem::size_of::<HPCON>(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if upd == 0 {
        let err = io::Error::last_os_error();
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        return Err(ServerError::Io(err));
    }

    let mut si: STARTUPINFOEXW = unsafe { mem::zeroed() };
    si.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
    // Prevent Windows from duplicating the parent's redirected stdio pipes onto the child
    // (which would bypass ConPTY when launched under a daemon or test runner).
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = ptr::null_mut();
    si.StartupInfo.hStdOutput = ptr::null_mut();
    si.StartupInfo.hStdError = ptr::null_mut();
    si.lpAttributeList = attr_list;
    let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };

    // `bInheritHandles = 0` prevents any accidental handle leakage into the child process.
    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            cmd_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT,
            ptr::null(),
            ptr::null(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let err = if created == 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe { DeleteProcThreadAttributeList(attr_list) };
    if let Some(e) = err {
        return Err(ServerError::Io(e));
    }
    Ok(pi)
}
