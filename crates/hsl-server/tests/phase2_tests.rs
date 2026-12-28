use std::time::{Duration, Instant};

use hsl_proto::{DisconnectReason, SecretBytes, sign_challenge};
use hsl_server::auth::{AuthStore, TOKEN_TTL};
use hsl_server::session::{MAX_SESSIONS, SessionManager};

#[test]
fn token_expiry_and_single_use_rejection() {
    let mut store = AuthStore::new();
    let t0 = Instant::now();

    let token = store.issue_token(None, false, t0);
    // First valid consumption succeeds.
    assert_eq!(store.consume_token(&token, t0), Ok((None, false)));
    // Reuse MUST be rejected immediately.
    assert_eq!(
        store.consume_token(&token, t0 + Duration::from_secs(1)),
        Err(DisconnectReason::AuthRejected)
    );

    // Expired monotonic token MUST be rejected.
    let exp_token = store.issue_token(Some(5), true, t0);
    assert_eq!(
        store.consume_token(&exp_token, t0 + TOKEN_TTL),
        Err(DisconnectReason::AuthRejected)
    );

    // Unknown token MUST be rejected.
    let fake = SecretBytes::from_slice(&[0xaa; 32]);
    assert_eq!(
        store.consume_token(&fake, t0),
        Err(DisconnectReason::AuthRejected)
    );
}

#[test]
fn attach_conflict_default_deny_and_force_takeover_and_reconnect_seq() {
    let auth = AuthStore::new();
    let mut mgr = SessionManager::new();

    let key_gen1 = auth.generate_reconnect_key();
    let grant1 = mgr
        .create_session(key_gen1.clone())
        .expect("create session");
    let sid = grant1.session_id;
    let mut old_kick = grant1.kick_rx;

    // Separate SSH token attach without --force MUST be denied by default.
    let key_attempt = auth.generate_reconnect_key();
    assert!(matches!(
        mgr.attach_with_token(sid, false, key_attempt),
        Err(DisconnectReason::SessionConflict)
    ));

    // Same-generation reconnect with higher conn_seq auto-replaces older connection.
    let nonce = auth.generate_nonce();
    let proof_stale = sign_challenge(&key_gen1, &nonce, sid, 1, 1);
    assert!(matches!(
        mgr.reconnect_with_proof(sid, 1, 1, &nonce, &proof_stale),
        Err(DisconnectReason::AuthRejected)
    ));
    let proof_new = sign_challenge(&key_gen1, &nonce, sid, 1, 2);
    let mut gen1_kick = mgr
        .reconnect_with_proof(sid, 1, 2, &nonce, &proof_new)
        .expect("higher conn_seq replaces");
    assert_eq!(
        old_kick.try_recv(),
        Ok(DisconnectReason::ReplacedByNewClient)
    );

    // --force takeover kicks active client, rotates key_generation and reconnect_key.
    let key_gen2 = auth.generate_reconnect_key();
    let grant2 = mgr
        .attach_with_token(sid, true, key_gen2)
        .expect("force takeover");
    assert_eq!(grant2.key_generation, 2);
    assert_eq!(grant2.conn_seq, 1);
    assert_eq!(
        gen1_kick.try_recv(),
        Ok(DisconnectReason::ReplacedByNewClient)
    );

    // Old generation key can no longer reconnect.
    let old_gen_proof = sign_challenge(&key_gen1, &nonce, sid, 1, 99);
    assert!(matches!(
        mgr.reconnect_with_proof(sid, 1, 99, &nonce, &old_gen_proof),
        Err(DisconnectReason::AuthRejected)
    ));
}

#[test]
fn session_limit_enforced_at_16() {
    let auth = AuthStore::new();
    let mut mgr = SessionManager::new();
    for _ in 0..MAX_SESSIONS {
        mgr.create_session(auth.generate_reconnect_key())
            .expect("within limit");
    }
    assert!(mgr.create_session(auth.generate_reconnect_key()).is_err());
    assert_eq!(mgr.list_sessions().len(), MAX_SESSIONS);
}

#[cfg(unix)]
mod unix_daemon_tests {
    use super::*;
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use hsl_server::ServerError;
    use hsl_server::ipc::{IpcRequest, IpcResponse, read_ipc_msg, send_ipc_request, write_ipc_msg};
    use hsl_server::state::{DaemonLock, RotatingLogger, StatePaths, cleanup_stale_sock};

    static COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_state_dir(prefix: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hsl-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn flock_prevents_concurrent_daemon_startup() {
        let dir = temp_state_dir("flock");
        let paths = StatePaths::from_dir(dir.clone());
        let lock1 = DaemonLock::acquire(&paths).expect("first lock succeeds");
        let mode = fs::metadata(&paths.dir).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "state dir must be chmod 0700");

        let lock2 = DaemonLock::acquire(&paths);
        assert!(matches!(lock2, Err(ServerError::AlreadyLocked)));

        drop(lock1);
        let _lock3 = DaemonLock::acquire(&paths).expect("lock succeeds after release");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_stale_sock_unlinks_dead_and_keeps_live() {
        let dir = temp_state_dir("sock");
        let paths = StatePaths::from_dir(dir.clone());
        let lock = DaemonLock::acquire(&paths).expect("lock");

        // Live listener must NOT be unlinked.
        let listener = UnixListener::bind(&paths.sock_path).expect("bind live sock");
        assert!(matches!(
            cleanup_stale_sock(&paths, &lock),
            Err(ServerError::AlreadyRunning)
        ));
        assert!(paths.sock_path.exists());

        // Drop listener -> stale socket returns ECONNREFUSED and MUST be unlinked.
        drop(listener);
        assert!(cleanup_stale_sock(&paths, &lock).expect("cleanup"));
        assert!(!paths.sock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_logger_rotates_on_size_cap() {
        let dir = temp_state_dir("log");
        let log_path = dir.join("daemon.log");
        let logger = RotatingLogger::with_max_bytes(log_path.clone(), 40);
        logger.log_line("1234567890123456789012345");
        logger.log_line("abcdefghijklmnopqrstuvwxyz");
        let backup = dir.join("daemon.log.1");
        assert!(backup.exists(), "rotated backup file should exist");
        assert!(log_path.exists(), "active log file should exist");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_version_mismatch_is_reported() {
        let dir = temp_state_dir("ver");
        let paths = StatePaths::from_dir(dir.clone());
        let listener = UnixListener::bind(&paths.sock_path).expect("bind sock");
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_ipc_msg(&mut stream);
                let old_pong = IpcResponse::Pong {
                    protocol_version: 0,
                    addr: "127.0.0.1:49222".to_string(),
                    pin_hex: "00".repeat(32),
                };
                let _ = write_ipc_msg(&mut stream, &old_pong.encode());
            }
        });

        let resp = send_ipc_request(&paths.sock_path, &IpcRequest::Ping).expect("ipc ping");
        match resp {
            IpcResponse::Pong {
                protocol_version, ..
            } => assert_ne!(protocol_version, hsl_proto::PROTOCOL_VERSION),
            other => panic!("unexpected response: {other:?}"),
        }
        server.join().expect("join ipc thread");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_detached_child_does_not_leak_stdio_fds() {
        let dir = temp_state_dir("fdleak");
        let paths = StatePaths::from_dir(dir.clone());
        let exe = env!("CARGO_BIN_EXE_hsl-server");

        // Launch daemon with piped stdout/stderr; because detach redirects fd 0/1/2 to /dev/null
        // before entering the runtime, reading stdout to EOF MUST return immediately without hang.
        let mut child = Command::new(exe)
            .args(["daemon", "--listen", "127.0.0.1:0"])
            .env("HOME", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hsl-server daemon");

        let mut stdout = child.stdout.take().expect("stdout pipe");
        let mut stderr = child.stderr.take().expect("stderr pipe");
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let start = Instant::now();
        stdout.read_to_end(&mut out_buf).expect("stdout eof");
        stderr.read_to_end(&mut err_buf).expect("stderr eof");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "daemon leaked stdout/stderr FD and blocked caller"
        );
        let _ = child.wait();

        // Daemon state lives under $HOME/.local/state/hsl; clean up daemon if it started.
        let daemon_paths = StatePaths::from_dir(dir.join(".local/state/hsl"));
        for _ in 0..40 {
            if send_ipc_request(&daemon_paths.sock_path, &IpcRequest::Ping).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = send_ipc_request(&daemon_paths.sock_path, &IpcRequest::Shutdown);
        let _ = paths;
        let _ = fs::remove_dir_all(&dir);
    }
}
