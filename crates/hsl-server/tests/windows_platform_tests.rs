#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hsl_server::IpcListenerBackend;
use hsl_server::PtyBackend;
use hsl_server::error::ServerError;
use hsl_server::ipc::{
    IpcRequest, IpcResponse, bind_ipc_listener, read_ipc_msg, send_ipc_request, write_ipc_msg,
};
use hsl_server::platform::windows::process::default_state_dir_from_env;
use hsl_server::platform::windows::{ensure_secure_state_dir, synthesize_detached_query_reply};
use hsl_server::pty::{PtyLaunch, PtySession};
use hsl_server::state::{DaemonLock, RotatingLogger, StatePaths};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hsl-win-{label}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn windows_daemon_lock_rejects_second_exclusive_acquire() {
    let dir = unique_temp_dir("lock");
    let paths = StatePaths::from_dir(dir.clone());

    let first = DaemonLock::acquire(&paths).expect("first lock acquire");
    let second = DaemonLock::acquire(&paths);
    assert!(
        matches!(second, Err(ServerError::AlreadyLocked)),
        "expected AlreadyLocked while first LockFileEx guard is held"
    );

    drop(first);
    let third = DaemonLock::acquire(&paths).expect("re-acquire after drop");
    drop(third);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn windows_rotating_logger_writes_with_secure_append() {
    let dir = unique_temp_dir("log");
    let paths = StatePaths::from_dir(dir.clone());
    paths.ensure_dir().expect("ensure secure state dir");

    let logger = RotatingLogger::with_max_bytes(paths.log_path.clone(), 4096);
    logger.log_line("windows phase3 logger check");
    let contents = fs::read_to_string(&paths.log_path).expect("read daemon.log");
    assert!(contents.contains("windows phase3 logger check"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn windows_detached_query_reply_helper() {
    assert_eq!(synthesize_detached_query_reply(b"hello world"), None);
    assert_eq!(
        synthesize_detached_query_reply(b"prefix\x1b[6nsuffix"),
        Some(&b"\x1b[1;1R"[..])
    );
}

#[tokio::test]
async fn windows_named_pipe_ipc_roundtrip_and_cancel_cleanly() {
    let dir = unique_temp_dir("ipc");
    let paths = StatePaths::from_dir(dir.clone());
    paths.ensure_dir().expect("ensure secure state dir");

    let listener = bind_ipc_listener(&paths.sock_path).expect("bind named pipe listener");

    let server_task = tokio::spawn(async move {
        let mut conn = listener
            .accept(Duration::from_secs(3))
            .await
            .expect("accept named pipe");
        tokio::task::spawn_blocking(move || {
            let payload = read_ipc_msg(&mut conn).expect("read ipc request");
            let req = IpcRequest::decode(&payload).expect("decode ipc request");
            let resp = match req {
                IpcRequest::Ping => IpcResponse::Pong {
                    protocol_version: hsl_proto::PROTOCOL_VERSION,
                    addr: "127.0.0.1:49222".to_string(),
                    pin_hex: "00".repeat(32),
                },
                _ => IpcResponse::Error {
                    message: "unexpected request".to_string(),
                },
            };
            write_ipc_msg(&mut conn, &resp.encode()).expect("write ipc response");
        })
        .await
        .expect("server worker join");
    });

    let sock_path = paths.sock_path.clone();
    let resp = tokio::task::spawn_blocking(move || send_ipc_request(&sock_path, &IpcRequest::Ping))
        .await
        .expect("join client")
        .expect("send_ipc_request");

    match resp {
        IpcResponse::Pong {
            protocol_version,
            addr,
            ..
        } => {
            assert_eq!(protocol_version, hsl_proto::PROTOCOL_VERSION);
            assert_eq!(addr, "127.0.0.1:49222");
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    server_task.await.expect("server_task join");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn windows_conpty_spawn_resize_read_and_reap() {
    let launch = PtyLaunch::Command {
        program: "cmd.exe".to_string(),
        args: vec!["/c".to_string(), "echo WIN_CONPTY_OK".to_string()],
    };
    let pty = PtySession::spawn(&launch, 80, 24).expect("spawn ConPTY");
    pty.resize(100, 30).expect("resize ConPTY");

    let io = pty.master_handle();
    let mut collected = Vec::new();
    let mut buf = [0u8; 4096];

    let read_result = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = PtySession::read(&io, &mut buf).await.expect("conpty read");
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
            if collected
                .windows(b"WIN_CONPTY_OK".len())
                .any(|w| w == b"WIN_CONPTY_OK")
            {
                break;
            }
        }
    })
    .await;

    assert!(
        read_result.is_ok(),
        "timed out waiting for ConPTY output; collected={:?}",
        String::from_utf8_lossy(&collected)
    );
    let text = String::from_utf8_lossy(&collected);
    assert!(
        text.contains("WIN_CONPTY_OK"),
        "expected WIN_CONPTY_OK in ConPTY output, got: {text:?}"
    );

    let exit_code = pty.reap_after_eio();
    assert_eq!(exit_code, 0, "cmd.exe /c echo should exit 0");
}

#[tokio::test]
async fn windows_conpty_exit_code_reaches_eof_without_external_close() {
    let pty = PtySession::spawn(&PtyLaunch::LoginShell, 80, 24).expect("spawn ConPTY shell");
    let io = pty.master_handle();
    let mut buf = [0u8; 4096];
    let mut startup = Vec::new();

    // Wait for the interactive shell to emit its initial prompt before sending `exit 42`.
    let prompt_ready = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = PtySession::read(&io, &mut buf).await.expect("conpty read");
            assert!(n > 0, "shell exited before emitting prompt");
            startup.extend_from_slice(&buf[..n]);
            if startup.contains(&b'>') {
                break;
            }
        }
    })
    .await;
    assert!(
        prompt_ready.is_ok(),
        "timed out waiting for shell prompt; collected={:?}",
        String::from_utf8_lossy(&startup)
    );

    // Regression test: do NOT call terminate_and_reap() or ClosePseudoConsole externally.
    // The ConPTY child-exit watcher must close the pseudo console so read() drains to EOF (Ok(0)).
    PtySession::write_all(&io, b"exit 42\r\n")
        .await
        .expect("write exit 42");

    let mut trailing = Vec::new();
    let eof_result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = PtySession::read(&io, &mut buf).await.expect("conpty read");
            if n == 0 {
                break;
            }
            trailing.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    assert!(
        eof_result.is_ok(),
        "timed out waiting for ConPTY EOF after `exit 42`; trailing={:?}",
        String::from_utf8_lossy(&trailing)
    );

    let exit_code = pty.reap_after_eof();
    assert_eq!(
        exit_code, 42,
        "interactive shell should return exit code 42"
    );
}

#[test]
fn windows_default_state_dir_is_isolated_under_state_subdir() {
    let local = default_state_dir_from_env(
        Some(OsStr::new(r"C:\Users\alice\AppData\Local")),
        Some(OsStr::new(r"C:\Users\alice")),
    )
    .expect("resolve with LOCALAPPDATA");
    assert_eq!(
        local,
        PathBuf::from(r"C:\Users\alice\AppData\Local")
            .join("hsl")
            .join("state")
    );

    let fallback = default_state_dir_from_env(None, Some(OsStr::new(r"C:\Users\alice")))
        .expect("resolve with USERPROFILE fallback");
    assert_eq!(
        fallback,
        PathBuf::from(r"C:\Users\alice")
            .join(".local")
            .join("state")
            .join("hsl")
    );
}

#[test]
fn windows_state_dir_acl_preserves_child_access_and_inheritance() {
    let root = unique_temp_dir("acl-inherit");
    let bin_dir = root.join("bin");
    let conf_file = root.join("server.conf");
    let state_dir = root.join("state");

    fs::create_dir_all(&bin_dir).expect("create sibling bin dir");
    fs::write(&conf_file, "listen = 127.0.0.1:49222\r\n").expect("write sibling server.conf");
    let sibling_cmd = bin_dir.join("probe.cmd");
    fs::write(&sibling_cmd, "@echo SIBLING_EXEC_OK\r\n").expect("write sibling cmd");

    // 1. Securing `state` must leave sibling files/dirs under `root` completely untouched.
    let paths = StatePaths::from_dir(state_dir.clone());
    paths.ensure_dir().expect("ensure secure state dir");
    assert_eq!(
        fs::read_to_string(&conf_file).expect("read sibling server.conf"),
        "listen = 127.0.0.1:49222\r\n"
    );
    let sibling_out = Command::new("cmd.exe")
        .args(["/c", sibling_cmd.to_string_lossy().as_ref()])
        .output()
        .expect("execute sibling cmd");
    assert!(
        sibling_out.status.success()
            && String::from_utf8_lossy(&sibling_out.stdout).contains("SIBLING_EXEC_OK"),
        "sibling cmd execution failed: {sibling_out:?}"
    );

    // 2. Even when `ensure_secure_state_dir` is applied directly to a directory that ALREADY
    //    contains child dirs/files (and re-applied), `(OI)(CI)` inheritance keeps existing and
    //    newly created children readable, writable, and executable without Access Denied.
    let direct = unique_temp_dir("acl-direct");
    let existing_sub = direct.join("existing_sub");
    let existing_file = direct.join("existing.txt");
    let existing_cmd = existing_sub.join("existing.cmd");
    fs::create_dir_all(&existing_sub).expect("create existing_sub");
    fs::write(&existing_file, "before-acl").expect("write existing.txt");
    fs::write(&existing_cmd, "@echo EXISTING_EXEC_OK\r\n").expect("write existing.cmd");

    ensure_secure_state_dir(&direct).expect("apply protected OICI DACL");

    assert_eq!(
        fs::read_to_string(&existing_file).expect("read existing.txt after ACL"),
        "before-acl"
    );
    fs::write(&existing_file, "after-acl").expect("rewrite existing.txt after ACL");
    let existing_entries: Vec<_> = fs::read_dir(&existing_sub)
        .expect("list existing_sub after ACL")
        .collect();
    assert_eq!(existing_entries.len(), 1);
    let existing_out = Command::new("cmd.exe")
        .args(["/c", existing_cmd.to_string_lossy().as_ref()])
        .output()
        .expect("execute existing.cmd after ACL");
    assert!(
        existing_out.status.success()
            && String::from_utf8_lossy(&existing_out.stdout).contains("EXISTING_EXEC_OK"),
        "existing cmd execution failed: {existing_out:?}"
    );

    // Newly created child directory and script inherit access from the protected OICI DACL.
    let new_sub = direct.join("new_sub");
    fs::create_dir(&new_sub).expect("create new_sub under secured dir");
    let new_cmd = new_sub.join("new.cmd");
    fs::write(&new_cmd, "@echo NEW_EXEC_OK\r\n").expect("write new.cmd under secured dir");
    let new_out = Command::new("cmd.exe")
        .args(["/c", new_cmd.to_string_lossy().as_ref()])
        .output()
        .expect("execute new.cmd under secured dir");
    assert!(
        new_out.status.success()
            && String::from_utf8_lossy(&new_out.stdout).contains("NEW_EXEC_OK"),
        "new cmd execution failed: {new_out:?}"
    );

    // Re-applying ensure_secure_state_dir must stay idempotent and preserve child access.
    ensure_secure_state_dir(&direct).expect("re-apply protected OICI DACL");
    assert_eq!(
        fs::read_to_string(&existing_file).expect("read existing.txt after re-apply"),
        "after-acl"
    );
    assert!(
        fs::read_to_string(&new_cmd)
            .expect("read new.cmd after re-apply")
            .contains("NEW_EXEC_OK")
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&direct);
}
