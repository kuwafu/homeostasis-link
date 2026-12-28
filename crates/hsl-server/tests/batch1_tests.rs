#[cfg(unix)]
mod batch1_regression_tests {
    use std::collections::HashMap;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{DisconnectReason, Stream1Message, StreamId, VersionAck, VersionHello};
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::DaemonState;
    use hsl_server::error::ServerError;
    use hsl_server::ipc::read_ipc_msg;
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::platform::verify_peer_euid;
    use hsl_server::pty::PtyLaunch;
    use hsl_server::relay::handle_stream_session;
    use hsl_server::session::SessionManager;
    use hsl_server::state::{DaemonLock, RotatingLogger, StatePaths, cleanup_stale_sock};
    use hsl_server::tcp::{read_frame_io, write_frame_io};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    fn make_state(max_unauth: usize) -> Arc<DaemonState> {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!("hsl-b1-{}.log", std::process::id()));
        Arc::new(DaemonState {
            auth: Mutex::new(AuthStore::new()),
            sessions: Mutex::new(SessionManager::new()),
            runtimes: Mutex::new(HashMap::new()),
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            unauth_tcp: UnauthConnLimiter::new(max_unauth),
            unauth_quic: UnauthConnLimiter::new(max_unauth),
            logger: RotatingLogger::new(log_path),
            addr_str: "127.0.0.1:0".to_string(),
            pin_hex,
            shutdown: Notify::new(),
        })
    }

    #[tokio::test]
    async fn client_forged_force_flag_cannot_escalate_non_force_token() {
        let state = make_state(4);
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let key = state.auth.lock().unwrap().generate_reconnect_key();
        let grant = state.sessions.lock().unwrap().create_session(key).unwrap();
        let sid = grant.session_id;

        // Issue a NON-force attach token.
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(Some(sid), false, Instant::now());

        let (c, s) = tokio::io::duplex(16 * 1024);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (sr, sw) = tokio::io::split(s);
        let st = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            handle_stream_session(
                sr,
                sw,
                st,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "exit 0".to_string()],
                },
                None,
            )
            .await
        });

        cw.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        cr.read_exact(&mut ack_buf).await.unwrap();

        // Attacker attempts privilege escalation by sending force: true on wire.
        let forged = Stream1Message::AuthToken { token, force: true };
        write_frame_io(&mut cw, StreamId::Primary, &forged.encode().unwrap())
            .await
            .unwrap();

        let resp = read_frame_io(&mut cr).await.unwrap().unwrap();
        assert_eq!(
            Stream1Message::decode(&resp.payload).unwrap(),
            Stream1Message::AuthRejected {
                reason: DisconnectReason::AuthRejected
            }
        );
        assert!(matches!(
            srv.await.unwrap(),
            Err(ServerError::AuthRejected(DisconnectReason::AuthRejected))
        ));
    }

    #[tokio::test]
    async fn exited_sessions_are_reaped_so_17th_session_succeeds() {
        let state = make_state(4);
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        for i in 0..17 {
            let token = state
                .auth
                .lock()
                .unwrap()
                .issue_token(None, false, Instant::now());
            let (c, s) = tokio::io::duplex(16 * 1024);
            let (mut cr, mut cw) = tokio::io::split(c);
            let (sr, sw) = tokio::io::split(s);
            let st = Arc::clone(&state);
            let srv = tokio::spawn(async move {
                handle_stream_session(
                    sr,
                    sw,
                    st,
                    peer_ip,
                    Duration::from_secs(4),
                    PtyLaunch::Command {
                        program: "/bin/sh".to_string(),
                        args: vec!["-c".to_string(), "exit 0".to_string()],
                    },
                    None,
                )
                .await
            });

            cw.write_all(&VersionHello::current().encode())
                .await
                .unwrap();
            let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
            cr.read_exact(&mut ack_buf).await.unwrap();
            let auth = Stream1Message::AuthToken {
                token,
                force: false,
            };
            write_frame_io(&mut cw, StreamId::Primary, &auth.encode().unwrap())
                .await
                .unwrap();

            let mut exited = false;
            while let Some(f) = read_frame_io(&mut cr).await.unwrap() {
                if matches!(
                    Stream1Message::decode(&f.payload).unwrap(),
                    Stream1Message::SessionExited { exit_code: 0, .. }
                ) {
                    exited = true;
                    break;
                }
            }
            assert!(exited, "session {i} must exit cleanly");
            drop(cr);
            drop(cw);
            srv.await.unwrap().expect("session task ok");
            assert!(
                state.sessions.lock().unwrap().is_empty(),
                "exited session {i} must be removed from SessionManager"
            );
            assert!(
                state.runtimes.lock().unwrap().is_empty(),
                "exited runtime {i} must be removed from runtimes map"
            );
        }
    }

    #[tokio::test]
    async fn unauth_guard_is_released_immediately_after_auth() {
        let state = make_state(1);
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let guard = state.unauth_tcp.try_acquire().expect("slot 1");
        assert_eq!(state.unauth_tcp.active(), 1);

        let (c, s) = tokio::io::duplex(16 * 1024);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (sr, sw) = tokio::io::split(s);
        let st = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            handle_stream_session(
                sr,
                sw,
                st,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "sleep 1; exit 0".to_string()],
                },
                Some(guard),
            )
            .await
        });

        cw.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        cr.read_exact(&mut ack_buf).await.unwrap();
        let auth = Stream1Message::AuthToken {
            token,
            force: false,
        };
        write_frame_io(&mut cw, StreamId::Primary, &auth.encode().unwrap())
            .await
            .unwrap();
        let _accepted = read_frame_io(&mut cr).await.unwrap().unwrap();

        // While the authenticated session is still alive, the unauth slot MUST already be free!
        assert_eq!(state.unauth_tcp.active(), 0);
        drop(cr);
        drop(cw);
        let _ = srv.await;
    }

    #[test]
    fn rate_limiter_bounds_map_entries_and_sweeps_expired() {
        let mut rl = AuthRateLimiter::with_max_entries(Duration::from_secs(10), 5, 3);
        let t0 = Instant::now();
        for i in 1..=10u8 {
            rl.record_failure(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), t0);
            assert!(
                rl.tracked_ips() <= 3,
                "map must stay bounded at max_entries"
            );
        }
        rl.prune_all_expired(t0 + Duration::from_secs(11));
        assert_eq!(rl.tracked_ips(), 0);
    }

    #[test]
    fn ipc_peer_euid_and_read_timeout() {
        let (mut a, b) = UnixStream::pair().expect("pair");
        verify_peer_euid(&a).expect("same EUID must pass");
        a.set_read_timeout(Some(Duration::from_millis(80))).unwrap();
        let start = Instant::now();
        let res = read_ipc_msg(&mut a);
        assert!(res.is_err(), "stalled IPC read must time out");
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(b);
    }

    #[test]
    fn state_dir_and_sock_reject_symlinks() {
        let base = std::env::temp_dir().join(format!("hsl-symlink-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let real_dir = base.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let link_dir = base.join("link");
        symlink(&real_dir, &link_dir).unwrap();

        let link_paths = StatePaths::from_dir(link_dir);
        assert!(matches!(
            link_paths.ensure_dir(),
            Err(ServerError::InvalidState(_))
        ));

        // Broken symlink at daemon.sock must be rejected (not silently ignored via .exists()).
        let real_paths = StatePaths::from_dir(real_dir.clone());
        let lock = DaemonLock::acquire(&real_paths).unwrap();
        symlink(base.join("nonexistent-target"), &real_paths.sock_path).unwrap();
        assert!(matches!(
            cleanup_stale_sock(&real_paths, &lock),
            Err(ServerError::InvalidState(_))
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
