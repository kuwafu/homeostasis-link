#[cfg(unix)]
mod batch2_regression_tests {
    use std::collections::HashMap;
    use std::fs;
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicU64;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{
        CertPin, DisconnectReason, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Osc52Event,
        Stream1Message, Stream2Message, StreamId, VersionAck, VersionHello,
        build_pinned_client_config, decode_base64_strict, sign_challenge,
    };
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::{DaemonState, shutdown_daemon};
    use hsl_server::error::ServerError;
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::pty::{PtyLaunch, PtySession};
    use hsl_server::quic::{build_quinn_server_config, read_frame_async};
    use hsl_server::relay::{
        Osc52DispatchState, StreamExtras, dispatch_osc52_abort_once,
        dispatch_osc52_event_with_state, handle_stream_session, handle_stream_session_with_extras,
    };
    use hsl_server::session::SessionManager;
    use hsl_server::state::RotatingLogger;
    use hsl_server::tcp::{read_frame_io, write_frame_io};
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Endpoint};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};

    fn make_state_with_logger() -> (Arc<DaemonState>, std::path::PathBuf) {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!(
            "hsl-b2-{}-{}.log",
            std::process::id(),
            rand_suffix()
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

    fn rand_suffix() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[tokio::test]
    async fn kick_interrupts_continuous_output_flood_immediately() {
        let (state, _log) = make_state_with_logger();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (c, s) = tokio::io::duplex(64 * 1024);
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
                    args: vec!["-c".to_string(), "yes flooding".to_string()],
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
        let accepted = read_frame_io(&mut cr).await.unwrap().unwrap();
        let sid = match Stream1Message::decode(&accepted.payload).unwrap() {
            Stream1Message::AuthAccepted { session_id, .. } => session_id,
            other => panic!("expected AuthAccepted, got {other:?}"),
        };

        // Wait until flood output is actively arriving.
        let _ = read_frame_io(&mut cr).await.unwrap().unwrap();

        // Kick via --force equivalent while output is flooding.
        let new_key = state.auth.lock().unwrap().generate_reconnect_key();
        let _new_grant = state
            .sessions
            .lock()
            .unwrap()
            .attach_with_token(sid, true, new_key)
            .expect("force attach");

        let mut saw_disconnect = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), read_frame_io(&mut cr)).await {
                Ok(Ok(Some(f))) if f.stream == StreamId::Primary => {
                    if let Stream1Message::Disconnect { reason, .. } =
                        Stream1Message::decode(&f.payload).unwrap()
                    {
                        assert_eq!(reason, DisconnectReason::ReplacedByNewClient);
                        saw_disconnect = true;
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(
            saw_disconnect,
            "kick_rx must preempt continuous output flood"
        );
        let srv_res = tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("writer task must exit promptly on kick")
            .unwrap();
        assert!(matches!(
            srv_res,
            Err(ServerError::AuthRejected(
                DisconnectReason::ReplacedByNewClient
            ))
        ));

        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
    }

    #[tokio::test]
    async fn shutdown_daemon_sends_server_shutdown_and_reaps_runtimes() {
        let (state, _log) = make_state_with_logger();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (c, s) = tokio::io::duplex(64 * 1024);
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
                    args: vec!["-c".to_string(), "sleep 30".to_string()],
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
        let _accepted = read_frame_io(&mut cr).await.unwrap().unwrap();

        let shut_state = Arc::clone(&state);
        let shut_task = tokio::spawn(async move {
            shutdown_daemon(&shut_state, None).await;
        });

        let msg = tokio::time::timeout(Duration::from_secs(2), read_frame_io(&mut cr))
            .await
            .expect("must receive ServerShutdown")
            .unwrap()
            .unwrap();
        assert!(matches!(
            Stream1Message::decode(&msg.payload).unwrap(),
            Stream1Message::Disconnect {
                reason: DisconnectReason::ServerShutdown,
                ..
            }
        ));

        shut_task.await.unwrap();
        let _ = srv.await;
        assert!(state.sessions.lock().unwrap().is_empty());
        assert!(state.runtimes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn catchup_replays_from_client_last_received_seq_not_sent_cursor() {
        let (state, _log) = make_state_with_logger();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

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
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "sleep 5; exit 0".to_string()],
                },
                None,
            )
            .await
        });

        c1w.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        c1r.read_exact(&mut ack_buf).await.unwrap();
        let auth = Stream1Message::AuthToken {
            token,
            force: false,
        };
        write_frame_io(&mut c1w, StreamId::Primary, &auth.encode().unwrap())
            .await
            .unwrap();
        let accepted = read_frame_io(&mut c1r).await.unwrap().unwrap();
        let (sid, key_gen, conn_seq, reconnect_key) =
            match Stream1Message::decode(&accepted.payload).unwrap() {
                Stream1Message::AuthAccepted {
                    session_id,
                    key_generation,
                    conn_seq,
                    reconnect_key,
                    ..
                } => (session_id, key_generation, conn_seq, reconnect_key),
                other => panic!("expected AuthAccepted, got {other:?}"),
            };

        // Simulate bytes written by server right before network drop: ring buffer AND sent_cursor
        // both advance, while client's last_received_seq stays at 0.
        let rt = state.runtimes.lock().unwrap().get(&sid).cloned().unwrap();
        {
            let mut rb = rt.ring.lock().unwrap();
            rb.push(b"IN_FLIGHT_BYTES");
        }
        rt.sent_cursor.store(
            b"IN_FLIGHT_BYTES".len() as u64,
            std::sync::atomic::Ordering::SeqCst,
        );

        drop(c1r);
        drop(c1w);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv1).await;

        // Reconnect reporting last_received_seq = 5 (middle of the in-flight bytes).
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
                    program: "/bin/sh".to_string(),
                    args: vec!["-c".to_string(), "exit 0".to_string()],
                },
                None,
            )
            .await
        });

        c2w.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        c2r.read_exact(&mut ack_buf).await.unwrap();
        let next_seq = conn_seq + 1;
        let init = Stream1Message::AuthReconnect {
            session_id: sid,
            key_generation: key_gen,
            conn_seq: next_seq,
            last_received_seq: 3,
            proof: [0u8; 32],
        };
        write_frame_io(&mut c2w, StreamId::Primary, &init.encode().unwrap())
            .await
            .unwrap();
        let ch = read_frame_io(&mut c2r).await.unwrap().unwrap();
        let nonce = match Stream1Message::decode(&ch.payload).unwrap() {
            Stream1Message::AuthChallenge { nonce, .. } => nonce,
            other => panic!("expected AuthChallenge, got {other:?}"),
        };
        let proof = sign_challenge(&reconnect_key, &nonce, sid, key_gen, next_seq);
        let reply = Stream1Message::AuthReconnect {
            session_id: sid,
            key_generation: key_gen,
            conn_seq: next_seq,
            last_received_seq: 3,
            proof,
        };
        write_frame_io(&mut c2w, StreamId::Primary, &reply.encode().unwrap())
            .await
            .unwrap();
        let _ack = read_frame_io(&mut c2r).await.unwrap().unwrap();

        let mut replayed = Vec::new();
        while let Some(f) = read_frame_io(&mut c2r).await.unwrap() {
            match Stream1Message::decode(&f.payload).unwrap() {
                Stream1Message::PtyOutput {
                    is_catchup, data, ..
                } => {
                    assert!(is_catchup);
                    replayed.extend_from_slice(&data);
                }
                Stream1Message::CatchupEnd { .. } => break,
                _ => {}
            }
        }
        assert_eq!(replayed, b"FLIGHT_BYTES");

        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
        drop(c2r);
        drop(c2w);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv2).await;
    }

    #[tokio::test]
    async fn input_seq_enforces_strict_continuity_without_skipping_gaps() {
        let (state, _log) = make_state_with_logger();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (c, s) = tokio::io::duplex(64 * 1024);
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
                    args: vec![
                        "-c".to_string(),
                        "stty -echo; read x; echo GOT:$x; exit 0".to_string(),
                    ],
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
        let _accepted = read_frame_io(&mut cr).await.unwrap().unwrap();

        // Send 1 ("A"), then GAP 3 ("C\n"), then 2 ("B"), then replay 3 ("C\n").
        for (seq, data) in [
            (1, b"A".as_slice()),
            (3, b"C\n".as_slice()),
            (2, b"B".as_slice()),
            (3, b"C\n".as_slice()),
        ] {
            let msg = Stream1Message::Input {
                input_seq: seq,
                data: data.to_vec(),
            };
            write_frame_io(&mut cw, StreamId::Primary, &msg.encode().unwrap())
                .await
                .unwrap();
        }

        let mut acks = Vec::new();
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(400), read_frame_io(&mut cr)).await {
                Ok(Ok(Some(f))) => match Stream1Message::decode(&f.payload).unwrap() {
                    Stream1Message::InputAck {
                        last_applied_input_seq,
                    } => acks.push(last_applied_input_seq),
                    Stream1Message::PtyOutput { data, .. } => out.extend_from_slice(&data),
                    Stream1Message::SessionExited { .. } => break,
                    _ => {}
                },
                _ => break,
            }
        }
        assert_eq!(acks, vec![1, 1, 2, 3], "gap seq 3 must NOT advance ack");
        assert!(
            String::from_utf8_lossy(&out).contains("GOT:ABC"),
            "expected ordered ABC, got {:?}",
            String::from_utf8_lossy(&out)
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;
    }

    #[tokio::test]
    async fn pty_missing_executable_propagates_not_found_and_sigkill_reaps_term_ignorer() {
        // Proves CLOSE_RANGE_CLOEXEC preserves Rust's internal exec error pipe.
        let err = PtySession::spawn(
            &PtyLaunch::Command {
                program: "/nonexistent/hsl-missing-shell".to_string(),
                args: Vec::new(),
            },
            80,
            24,
        );
        match err {
            Err(ServerError::Io(io_err)) => assert_eq!(io_err.kind(), ErrorKind::NotFound),
            Ok(_) => panic!("missing executable must fail to spawn"),
            Err(other) => panic!("expected NotFound Io error, got {other:?}"),
        }

        // SIGTERM-ignoring process must be escalated to SIGKILL and reaped within timeouts.
        let pty = PtySession::spawn(
            &PtyLaunch::Command {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "trap '' TERM; sleep 60".to_string()],
            },
            80,
            24,
        )
        .expect("spawn term ignorer");
        tokio::time::sleep(Duration::from_millis(80)).await;
        let start = Instant::now();
        let code = tokio::task::spawn_blocking(move || {
            pty.terminate_and_reap_with_timeouts(Duration::from_millis(120), Duration::from_secs(1))
        })
        .await
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(code, 128 + 9, "expected SIGKILL exit code 137");
    }

    #[tokio::test]
    async fn quic_delivers_osc52_on_independent_uni_stream() {
        let (state, _log) = make_state_with_logger();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());

        let generated = generate_ephemeral_cert().expect("cert");
        let pin: CertPin = generated.pin;
        let server_cfg = build_quinn_server_config(generated.tls_config).expect("quinn cfg");
        let ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = ep.local_addr().unwrap();

        let st = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            let incoming = ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (send, recv) = conn.accept_bi().await.unwrap();
            let extras = StreamExtras {
                quic_conn: Some(conn.clone()),
                lowat_probe: None,
                logger: Some(st.logger.clone()),
                ..StreamExtras::default()
            };
            handle_stream_session_with_extras(
                recv,
                send,
                st,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/sh".to_string(),
                    args: vec![
                        "-c".to_string(),
                        "printf 'UNI_OK\\033]52;c;dW5pLXN0cmVhbQ==\\007'; sleep 0.1; exit 0"
                            .to_string(),
                    ],
                },
                None,
                extras,
            )
            .await
        });

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = build_pinned_client_config(pin, provider).unwrap();
        let quic_tls = QuicClientConfig::try_from(tls_cfg).unwrap();
        let mut client_ep = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(ClientConfig::new(Arc::new(quic_tls)));

        let conn = client_ep.connect(addr, "hsl.local").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();

        send.write_all(&VersionHello::current().encode())
            .await
            .unwrap();
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        recv.read_exact(&mut ack_buf).await.unwrap();
        let auth = Stream1Message::AuthToken {
            token,
            force: false,
        };
        let auth_wire =
            hsl_proto::encode_frame(StreamId::Primary, &auth.encode().unwrap()).unwrap();
        send.write_all(&auth_wire).await.unwrap();

        let conn_uni = conn.clone();
        let uni_task = tokio::spawn(async move {
            let mut uni = conn_uni
                .accept_uni()
                .await
                .expect("accept_uni for Stream 2");
            let mut s2_b64 = Vec::new();
            while let Some(f) = read_frame_async(&mut uni).await.unwrap() {
                assert_eq!(f.stream, StreamId::Clipboard);
                if let Stream2Message::Osc52Chunk { data, .. } =
                    Stream2Message::decode(&f.payload).unwrap()
                {
                    s2_b64.extend_from_slice(&data);
                }
            }
            s2_b64
        });

        let mut s1_bytes = Vec::new();
        while let Some(f) = read_frame_async(&mut recv).await.unwrap() {
            assert_eq!(
                f.stream,
                StreamId::Primary,
                "QUIC bi-stream must carry ONLY Stream 1"
            );
            match Stream1Message::decode(&f.payload).unwrap() {
                Stream1Message::PtyOutput { data, .. } => s1_bytes.extend_from_slice(&data),
                Stream1Message::SessionExited { exit_code, .. } => {
                    assert_eq!(exit_code, 0);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(s1_bytes, b"UNI_OK");

        let s2_b64 = tokio::time::timeout(Duration::from_secs(2), uni_task)
            .await
            .expect("must receive Stream 2 over uni-stream")
            .unwrap();
        assert_eq!(decode_base64_strict(&s2_b64).unwrap(), b"uni-stream");

        conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        let _ = srv.await;
    }

    #[test]
    fn osc52_abort_throttling_and_rotating_logger_routing() {
        let log_path = std::env::temp_dir().join(format!(
            "hsl-b2-osc52-{}-{}.log",
            std::process::id(),
            rand_suffix()
        ));
        let _ = fs::remove_file(&log_path);
        let logger = RotatingLogger::new(log_path.clone());

        let (tx, mut rx) = mpsc::channel(2);
        let sink = Mutex::new(Some(tx));
        let tid_counter = AtomicU64::new(1);
        let mut dstate = Osc52DispatchState::new();

        // First oversized write fills slot 1 and writes single Osc52Abort into reserved slot 2.
        let big = vec![b'A'; OSC52_CHUNK_MAX_BYTES * 3];
        dispatch_osc52_event_with_state(
            Osc52Event::Write {
                payload: big.clone(),
            },
            &sink,
            &tid_counter,
            &mut dstate,
            Some(&logger),
        );
        // Repeated write while queue is still full must be suppressed (no warning/abort flood).
        dispatch_osc52_event_with_state(
            Osc52Event::Write { payload: big },
            &sink,
            &tid_counter,
            &mut dstate,
            Some(&logger),
        );
        assert!(matches!(
            rx.try_recv().unwrap(),
            Stream2Message::Osc52Chunk { .. }
        ));
        assert!(matches!(
            rx.try_recv().unwrap(),
            Stream2Message::Osc52Abort {
                reason: Osc52AbortReason::SizeLimitExceeded,
                ..
            }
        ));
        assert!(rx.try_recv().is_err());

        // Duplicate abort for the same tid is suppressed.
        dispatch_osc52_abort_once(
            77,
            Osc52AbortReason::MissingTerminator,
            &sink,
            &mut dstate,
            Some(&logger),
        );
        dispatch_osc52_abort_once(
            77,
            Osc52AbortReason::MissingTerminator,
            &sink,
            &mut dstate,
            Some(&logger),
        );
        assert!(matches!(
            rx.try_recv().unwrap(),
            Stream2Message::Osc52Abort {
                transfer_id: 77,
                ..
            }
        ));
        assert!(rx.try_recv().is_err());
        assert!(dstate.suppressed_warn_count() >= 1);

        let contents = fs::read_to_string(&log_path).expect("logger must record warning");
        assert!(contents.contains("Stream 2 queue full"));
        let _ = fs::remove_file(&log_path);
    }
}
