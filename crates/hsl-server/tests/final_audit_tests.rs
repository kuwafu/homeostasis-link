#[cfg(unix)]
mod final_audit_regression_tests {
    use std::collections::HashMap;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{
        DisconnectReason, Osc52AbortReason, SecretKey32, Stream1Message, Stream2Message, StreamId,
        VersionAck, VersionHello,
    };
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::{DaemonState, reap_exited_detached};
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::pty::PtyLaunch;
    use hsl_server::relay::{
        S2SendState, StreamExtras, handle_stream_session, handle_stream_session_with_extras,
    };
    use hsl_server::session::{MAX_SESSIONS, SessionManager};
    use hsl_server::state::RotatingLogger;
    use hsl_server::tcp::{read_frame_io, write_frame_io};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};

    fn make_state() -> (Arc<DaemonState>, std::path::PathBuf) {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!(
            "hsl-final-{}-{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_file(&log_path);
        let state = Arc::new(DaemonState {
            auth: Mutex::new(AuthStore::new()),
            sessions: Mutex::new(SessionManager::new()),
            runtimes: Mutex::new(HashMap::new()),
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            unauth_tcp: UnauthConnLimiter::default(),
            unauth_quic: UnauthConnLimiter::default(),
            logger: RotatingLogger::new(log_path.clone()),
            addr_str: "127.0.0.1:0".to_string(),
            pin_hex,
            shutdown: Notify::new(),
        });
        (state, log_path)
    }

    async fn handshake_token<R: AsyncReadExt + Unpin, W: AsyncWriteExt + Unpin>(
        cr: &mut R,
        cw: &mut W,
        token: hsl_proto::SecretBytes,
        force: bool,
    ) -> (u64, u64, u64, bool) {
        cw.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        cw.flush().await.unwrap();
        let mut ack = [0u8; VersionAck::WIRE_LEN];
        cr.read_exact(&mut ack).await.unwrap();
        assert!(VersionAck::decode(&ack).unwrap().accepted);

        let auth = Stream1Message::AuthToken { token, force };
        write_frame_io(cw, StreamId::Primary, &auth.encode().unwrap())
            .await
            .unwrap();
        let frame = read_frame_io(cr).await.unwrap().unwrap();
        match Stream1Message::decode(&frame.payload).unwrap() {
            Stream1Message::AuthAccepted {
                session_id,
                key_generation,
                conn_seq,
                expect_catchup,
                ..
            } => (session_id, key_generation, conn_seq, expect_catchup),
            other => panic!("expected AuthAccepted, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn attach_resets_input_seq_and_sets_expect_catchup() {
        let (state, _log) = make_state();
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let tok1 = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());

        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let (mut c1r, mut c1w) = tokio::io::split(c1);
        let (s1r, s1w) = tokio::io::split(s1);
        let st1 = Arc::clone(&state);
        let srv1 = tokio::spawn(async move {
            handle_stream_session(
                s1r,
                s1w,
                st1,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/cat".to_string(),
                    args: vec![],
                },
                None,
            )
            .await
        });

        let (sid, _gen1, _seq1, expect_catchup1) =
            handshake_token(&mut c1r, &mut c1w, tok1, false).await;
        assert!(!expect_catchup1);

        // Send 3 inputs on session 1 so `last_applied_input_seq == 3`.
        for seq in 1..=3 {
            let msg = Stream1Message::Input {
                input_seq: seq,
                data: format!("k{seq}").into_bytes(),
            };
            write_frame_io(&mut c1w, StreamId::Primary, &msg.encode().unwrap())
                .await
                .unwrap();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(Duration::from_millis(200), read_frame_io(&mut c1r)).await
                && let Stream1Message::InputAck {
                    last_applied_input_seq: 3,
                } = Stream1Message::decode(&f.payload).unwrap()
            {
                break;
            }
        }

        // Detach client 1.
        drop(c1w);
        drop(c1r);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv1).await;

        // Attach via fresh AuthToken (`--attach`).
        let tok2 = state
            .auth
            .lock()
            .unwrap()
            .issue_token(Some(sid), false, Instant::now());
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let (mut c2r, mut c2w) = tokio::io::split(c2);
        let (s2r, s2w) = tokio::io::split(s2);
        let st2 = Arc::clone(&state);
        let srv2 = tokio::spawn(async move {
            handle_stream_session(
                s2r,
                s2w,
                st2,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/cat".to_string(),
                    args: vec![],
                },
                None,
            )
            .await
        });

        let (sid2, gen2, seq2, expect_catchup2) =
            handshake_token(&mut c2r, &mut c2w, tok2, false).await;
        assert_eq!(sid2, sid);
        assert_eq!(gen2, 2);
        assert_eq!(seq2, 1);
        assert!(expect_catchup2, "attach must advertise expect_catchup=true");

        // Drain through CatchupEnd.
        let mut saw_end = false;
        while let Ok(Ok(Some(f))) =
            tokio::time::timeout(Duration::from_secs(2), read_frame_io(&mut c2r)).await
        {
            if matches!(
                Stream1Message::decode(&f.payload).unwrap(),
                Stream1Message::CatchupEnd { .. }
            ) {
                saw_end = true;
                break;
            }
        }
        assert!(saw_end);

        // First keystroke (`input_seq = 1`) MUST succeed and be ACKed immediately!
        let first_key = Stream1Message::Input {
            input_seq: 1,
            data: b"OK\n".to_vec(),
        };
        write_frame_io(&mut c2w, StreamId::Primary, &first_key.encode().unwrap())
            .await
            .unwrap();

        let mut saw_ack_1 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(Duration::from_millis(300), read_frame_io(&mut c2r)).await
                && let Stream1Message::InputAck {
                    last_applied_input_seq,
                } = Stream1Message::decode(&f.payload).unwrap()
            {
                assert_eq!(last_applied_input_seq, 1);
                saw_ack_1 = true;
                break;
            }
        }
        assert!(saw_ack_1, "1st keystroke after --attach must be ACKed as 1");

        drop(c2w);
        drop(c2r);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv2).await;
        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
    }

    #[test]
    fn old_generation_exit_cannot_clear_force_takeover_sink_or_kick_guard() {
        let mut mgr = SessionManager::new();
        let g1 = mgr.create_session(SecretKey32::new([1; 32])).unwrap();
        let sid = g1.session_id;
        assert_eq!((g1.key_generation, g1.conn_seq), (1, 1));

        // `--force` takeover bumps generation to 2 and resets conn_seq to 1.
        let g2 = mgr
            .attach_with_token(sid, true, SecretKey32::new([2; 32]))
            .unwrap();
        assert_eq!((g2.key_generation, g2.conn_seq), (2, 1));

        // Old connection (gen=1, conn_seq=1) tries to detach/remove: MUST be ignored.
        mgr.mark_detached(sid, g1.key_generation, g1.conn_seq);
        assert!(!mgr.remove_if_current(sid, g1.key_generation, g1.conn_seq));
        assert!(!mgr.is_current(sid, g1.key_generation, g1.conn_seq));
        assert!(mgr.is_current(sid, g2.key_generation, g2.conn_seq));

        // A 3rd non-force attach MUST still hit SessionConflict!
        let err = mgr.attach_with_token(sid, false, SecretKey32::new([3; 32]));
        assert!(matches!(err, Err(DisconnectReason::SessionConflict)));
    }

    #[tokio::test]
    async fn old_connection_detach_osc52_sink_preserves_new_owner_sink() {
        let rt = hsl_server::relay::LiveSessionRuntime::spawn(
            1,
            &PtyLaunch::Command {
                program: "/bin/sleep".to_string(),
                args: vec!["5".to_string()],
            },
        )
        .unwrap();
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);

        rt.attach_osc52_sink_owned(1, 1, tx1);
        rt.attach_osc52_sink_owned(2, 1, tx2);
        // Stale gen=1 disconnect must NOT clear gen=2's sink.
        assert!(!rt.detach_osc52_sink_owned(1, 1));
        assert!(rt.has_osc52_sink());
        // Active owner gen=2 detach clears it.
        assert!(rt.detach_osc52_sink_owned(2, 1));
        assert!(!rt.has_osc52_sink());

        rt.terminate();
    }

    #[tokio::test]
    async fn wedged_downlink_is_interrupted_by_kick_and_stale_uplink_exits() {
        let (state, _log) = make_state();
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let tok1 = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());

        // Tiny duplex buffer (1 KiB) never read by peer -> `writer.write_all` blocks immediately.
        let (c1, s1) = tokio::io::duplex(1024);
        let (mut c1r, mut c1w) = tokio::io::split(c1);
        let (s1r, s1w) = tokio::io::split(s1);
        let st1 = Arc::clone(&state);
        let srv1 = tokio::spawn(async move {
            handle_stream_session_with_extras(
                s1r,
                s1w,
                st1,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "yes wedged".to_string()],
                },
                None,
                StreamExtras {
                    write_timeout: Some(Duration::from_secs(10)),
                    idle_read_timeout: Some(Duration::from_secs(10)),
                    ..StreamExtras::default()
                },
            )
            .await
        });

        let (sid, _gen1, _seq1, _) = handshake_token(&mut c1r, &mut c1w, tok1, false).await;
        // Stop reading `c1r` so server writer_task wedges in write_all.
        tokio::time::sleep(Duration::from_millis(100)).await;

        let rt = state.runtimes.lock().unwrap().get(&sid).cloned().unwrap();
        let before_seq = rt.last_applied_input_seq.load(Ordering::SeqCst);

        // Kick via `--force` takeover; wedged srv1 MUST exit promptly (well before 10s write timeout).
        let _g2 = state
            .sessions
            .lock()
            .unwrap()
            .attach_with_token(sid, true, SecretKey32::new([9; 32]))
            .unwrap();

        let res1 = tokio::time::timeout(Duration::from_secs(1), srv1)
            .await
            .expect("kick_rx must interrupt blocked write_all immediately")
            .unwrap();
        assert!(res1.is_err());

        // New owner's sink and attached state must remain intact.
        assert!(state.sessions.lock().unwrap().is_current(sid, 2, 1));
        assert_eq!(rt.last_applied_input_seq.load(Ordering::SeqCst), before_seq);

        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
    }

    #[test]
    fn s2_send_state_skips_failed_transfer_chunks_and_emits_single_abort() {
        let mut s2 = S2SendState::new();
        let c0 = Stream2Message::Osc52Chunk {
            transfer_id: 10,
            offset: 0,
            total_len: 12,
            data: b"abcd".to_vec(),
        };
        let c1 = Stream2Message::Osc52Chunk {
            transfer_id: 10,
            offset: 4,
            total_len: 12,
            data: b"efgh".to_vec(),
        };
        let c2 = Stream2Message::Osc52Chunk {
            transfer_id: 10,
            offset: 8,
            total_len: 12,
            data: b"ijkl".to_vec(),
        };
        let next = Stream2Message::Osc52Chunk {
            transfer_id: 11,
            offset: 0,
            total_len: 4,
            data: b"zzzz".to_vec(),
        };

        assert!(s2.should_send(&c0));
        s2.on_write_failed(&c0);
        // Remaining chunks of failed transfer 10 MUST be skipped.
        assert!(!s2.should_send(&c1));
        assert!(!s2.should_send(&c2));
        // Exactly one abort is emitted on reopen.
        assert!(matches!(
            s2.take_pending_abort(),
            Some(Stream2Message::Osc52Abort {
                transfer_id: 10,
                reason: Osc52AbortReason::Disconnected
            })
        ));
        assert!(s2.take_pending_abort().is_none());
        // Fresh transfer 11 starting at offset 0 resumes normally.
        assert!(s2.should_send(&next));
    }

    #[tokio::test]
    async fn detached_naturally_exited_sessions_are_reaped_so_17th_succeeds() {
        let (state, _log) = make_state();
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        for i in 0..MAX_SESSIONS {
            let tok = state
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
                        args: vec!["-c".to_string(), "sleep 0.12".to_string()],
                    },
                    None,
                )
                .await
            });
            let (sid, _g, _cs, _) = handshake_token(&mut cr, &mut cw, tok, false).await;
            // Detach BEFORE PTY exits.
            drop(cw);
            drop(cr);
            let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
            assert!(
                state
                    .sessions
                    .lock()
                    .unwrap()
                    .list_sessions()
                    .iter()
                    .any(|s| s.session_id == sid),
                "session {i} should still be present while detached & alive"
            );
        }

        // Wait for all 16 detached PTYs to exit naturally.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let reaped = reap_exited_detached(&state);
        assert_eq!(reaped, MAX_SESSIONS);
        assert!(state.sessions.lock().unwrap().is_empty());
        assert!(state.runtimes.lock().unwrap().is_empty());

        // 17th session creation MUST succeed.
        let tok17 = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let (c17, s17) = tokio::io::duplex(16 * 1024);
        let (mut c17r, mut c17w) = tokio::io::split(c17);
        let (s17r, s17w) = tokio::io::split(s17);
        let st17 = Arc::clone(&state);
        let srv17 = tokio::spawn(async move {
            handle_stream_session(
                s17r,
                s17w,
                st17,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/true".to_string(),
                    args: vec![],
                },
                None,
            )
            .await
        });
        let (sid17, _, _, _) = handshake_token(&mut c17r, &mut c17w, tok17, false).await;
        assert!(sid17 > MAX_SESSIONS as u64);
        drop(c17w);
        drop(c17r);
        let _ = tokio::time::timeout(Duration::from_secs(2), srv17).await;
    }

    #[test]
    fn bootstrap_addr_rewrites_unspecified_using_ssh_connection() {
        use hsl_server::daemon::resolve_bootstrap_addr;

        // IPv4 unspecified uses 3rd field of SSH_CONNECTION.
        assert_eq!(
            resolve_bootstrap_addr("0.0.0.0:49222", Some("100.64.0.1 55555 100.64.0.2 22")),
            "100.64.0.2:49222"
        );
        // IPv4-mapped IPv6 in SSH_CONNECTION is canonicalized for 0.0.0.0.
        assert_eq!(
            resolve_bootstrap_addr(
                "0.0.0.0:49222",
                Some("::ffff:100.64.0.1 55555 ::ffff:100.64.0.2 22")
            ),
            "100.64.0.2:49222"
        );
        // Pure IPv6 server IP is NOT forced onto an IPv4-only 0.0.0.0 listener.
        assert_eq!(
            resolve_bootstrap_addr("0.0.0.0:49222", Some("fd7a::1 55555 fd7a::2 22")),
            "0.0.0.0:49222"
        );
        // IPv6 unspecified accepts IPv6 or IPv4 server IP.
        assert_eq!(
            resolve_bootstrap_addr("[::]:49222", Some("fd7a::1 55555 fd7a::2 22")),
            "[fd7a::2]:49222"
        );
        // Explicit listen IP is never overwritten.
        assert_eq!(
            resolve_bootstrap_addr("100.64.0.99:49222", Some("100.64.0.1 55555 100.64.0.2 22")),
            "100.64.0.99:49222"
        );
        // Missing SSH_CONNECTION leaves unspecified intact for client fallback.
        assert_eq!(
            resolve_bootstrap_addr("0.0.0.0:49222", None),
            "0.0.0.0:49222"
        );
    }

    #[test]
    fn bootstrap_listen_addr_uses_ssh_interface_ip_without_wildcard() {
        use hsl_server::daemon::resolve_bootstrap_listen_addr;
        use std::net::SocketAddr;

        let loopback: SocketAddr = "127.0.0.1:49222".parse().unwrap();

        // Explicit --listen always wins over SSH_CONNECTION.
        let explicit: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        assert_eq!(
            resolve_bootstrap_listen_addr(
                Some(explicit),
                49222,
                Some("100.64.0.1 55555 100.64.0.2 22")
            ),
            explicit
        );

        // Remote IPv4 SSH_CONNECTION binds strictly to the server interface IP (never 0.0.0.0).
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("100.64.0.1 55555 100.64.0.2 22")),
            "100.64.0.2:49222".parse::<SocketAddr>().unwrap()
        );
        // IPv4-mapped IPv6 is canonicalized to IPv4.
        assert_eq!(
            resolve_bootstrap_listen_addr(
                None,
                49222,
                Some("::ffff:100.64.0.1 55555 ::ffff:100.64.0.2 22")
            ),
            "100.64.0.2:49222".parse::<SocketAddr>().unwrap()
        );
        // Global / ULA IPv6 binds to that specific IPv6 address.
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("fd7a::1 55555 fd7a::2 22")),
            "[fd7a::2]:49222".parse::<SocketAddr>().unwrap()
        );

        // Loopback, unspecified, multicast, scope-less link-local IPv6, missing, or malformed
        // SSH_CONNECTION all fall back safely to 127.0.0.1:<port>.
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("127.0.0.1 55555 127.0.0.1 22")),
            loopback
        );
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("::1 55555 ::1 22")),
            loopback
        );
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("100.64.0.1 55555 0.0.0.0 22")),
            loopback
        );
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("fd7a::1 55555 :: 22")),
            loopback
        );
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("fe80::1 55555 fe80::2 22")),
            loopback
        );
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("100.64.0.1 55555 224.0.0.1 22")),
            loopback
        );
        assert_eq!(resolve_bootstrap_listen_addr(None, 49222, None), loopback);
        assert_eq!(
            resolve_bootstrap_listen_addr(None, 49222, Some("not-a-valid-ssh-connection")),
            loopback
        );
    }
}
