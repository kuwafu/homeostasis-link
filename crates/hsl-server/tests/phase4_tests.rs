#[cfg(unix)]
mod unix_phase4_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{
        Stream1Message, Stream2Message, StreamId, VersionAck, VersionHello, decode_base64_strict,
        encode_base64, sign_challenge,
    };
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::DaemonState;
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::pty::PtyLaunch;
    use hsl_server::relay::{LiveSessionRuntime, chunk_osc52_write, handle_stream_session};
    use hsl_server::ringbuf::GAP_RECOVERY_SEQ;
    use hsl_server::session::SessionManager;
    use hsl_server::state::RotatingLogger;
    use hsl_server::tcp::{TcpFrameTxQueue, read_frame_io, write_frame_io};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};

    fn make_state() -> Arc<DaemonState> {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!("hsl-p4-{}.log", std::process::id()));
        Arc::new(DaemonState {
            auth: Mutex::new(AuthStore::new()),
            sessions: Mutex::new(SessionManager::new()),
            runtimes: Mutex::new(HashMap::new()),
            rate_limiter: Mutex::new(AuthRateLimiter::default()),
            unauth_tcp: UnauthConnLimiter::default(),
            unauth_quic: UnauthConnLimiter::default(),
            logger: RotatingLogger::new(log_path),
            addr_str: "127.0.0.1:0".to_string(),
            pin_hex,
            shutdown: Notify::new(),
        })
    }

    #[tokio::test]
    async fn serial_pipeline_extracts_osc52_keeps_seq_clean_and_blocks_read() {
        let state = make_state();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (c, s) = tokio::io::duplex(256 * 1024);
        let (mut cr, mut cw) = tokio::io::split(c);
        let (sr, sw) = tokio::io::split(s);

        let payload_b64 = String::from_utf8(encode_base64(b"copied-via-hsl")).unwrap();
        let script =
            format!("printf 'BEFORE\\033]52;c;{payload_b64}\\007\\033]52;c;?\\007AFTER'; exit 0");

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
                    args: vec!["-c".to_string(), script],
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

        // Hold a handle before SessionExited triggers automatic session/runtime cleanup.
        let rt = state.runtimes.lock().unwrap().get(&sid).cloned().unwrap();

        let mut s1_bytes = Vec::new();
        let mut s2_bytes = Vec::new();
        let mut expected_next_seq: u64 = 0;

        while let Some(frame) = read_frame_io(&mut cr).await.unwrap() {
            match frame.stream {
                StreamId::Primary => match Stream1Message::decode(&frame.payload).unwrap() {
                    Stream1Message::PtyOutput { seq, data, .. } => {
                        assert_eq!(seq, expected_next_seq, "Stream 1 seq must stay contiguous");
                        expected_next_seq += data.len() as u64;
                        s1_bytes.extend_from_slice(&data);
                    }
                    Stream1Message::SessionExited { exit_code, .. } => {
                        assert_eq!(exit_code, 0);
                        break;
                    }
                    _ => {}
                },
                StreamId::Clipboard => {
                    if let Stream2Message::Osc52Chunk { data, .. } =
                        Stream2Message::decode(&frame.payload).unwrap()
                    {
                        s2_bytes.extend_from_slice(&data);
                    }
                }
            }
        }

        // Stream 1 must contain ONLY "BEFOREAFTER" (no OSC 52 Write and no Read(?)).
        assert_eq!(s1_bytes, b"BEFOREAFTER");
        assert_eq!(expected_next_seq, b"BEFOREAFTER".len() as u64);

        // Stream 2 must deliver the extracted Base64 payload.
        assert_eq!(
            decode_base64_strict(&s2_bytes).expect("decode s2"),
            b"copied-via-hsl"
        );

        let _ = srv.await;

        // Also confirm ring buffer has zero OSC 52 bytes and runtime was reaped after exit.
        assert_eq!(rt.head_seq(), b"BEFOREAFTER".len() as u64);
        assert!(state.runtimes.lock().unwrap().get(&sid).is_none());
        let _ = (key_gen, conn_seq, reconnect_key, sign_challenge);
    }

    #[tokio::test]
    async fn disconnected_osc52_write_is_dropped_not_buffered() {
        let rt = LiveSessionRuntime::spawn(
            1,
            &PtyLaunch::Command {
                program: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "printf '\\033]52;c;c3RhbGU=\\007'; sleep 0.2; exit 0".to_string(),
                ],
            },
        )
        .expect("spawn runtime");

        // No Stream 2 sink attached -> wait for PTY to emit OSC 52 while detached.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let (tx, mut rx) = mpsc::channel(hsl_server::relay::OSC52_CHANNEL_CAP);
        rt.attach_osc52_sink(tx);
        assert!(
            rx.try_recv().is_err(),
            "OSC 52 written while disconnected MUST be dropped"
        );
        rt.terminate();
    }

    #[tokio::test]
    async fn live_session_runtime_emits_gap_recovery_on_32mib_overflow() {
        let state = make_state();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Create session and attach runtime first.
        let (c, s) = tokio::io::duplex(256 * 1024);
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
                    args: vec!["-c".to_string(), "sleep 2; exit 0".to_string()],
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

        // Push > 32 MiB directly into the live ring buffer to force a wraparound gap.
        let rt = state.runtimes.lock().unwrap().get(&sid).cloned().unwrap();
        {
            let mut rb = rt.ring.lock().unwrap();
            let block = vec![b'Z'; 1024 * 1024];
            for _ in 0..34 {
                rb.push(&block);
            }
        }
        rt.notify.notify_waiters();

        let mut saw_gap = false;
        let mut saw_synthetic_pty_recovery = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && !saw_gap {
            if let Ok(Ok(Some(frame))) =
                tokio::time::timeout(Duration::from_millis(500), read_frame_io(&mut cr)).await
                && frame.stream == StreamId::Primary
            {
                match Stream1Message::decode(&frame.payload).unwrap() {
                    Stream1Message::OutputGap { dropped_bytes, .. } if dropped_bytes > 0 => {
                        saw_gap = true;
                    }
                    Stream1Message::PtyOutput { data, .. } if data == GAP_RECOVERY_SEQ => {
                        saw_synthetic_pty_recovery = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_gap, "must emit OutputGap on 32 MiB wrap");
        assert!(
            !saw_synthetic_pty_recovery,
            "server must NOT emit synthetic GAP_RECOVERY_SEQ as PtyOutput"
        );

        rt.terminate();
        drop(cr);
        drop(cw);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv).await;
    }

    #[test]
    fn osc52_queue_full_reserves_slot_for_guaranteed_abort() {
        use hsl_proto::{OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Osc52Event};
        use hsl_server::relay::dispatch_osc52_event;
        use std::sync::atomic::AtomicU64;

        // Capacity 2: chunk 1 fills 1 slot; before chunk 2, capacity() == 1 triggers reserved abort.
        let (tx, mut rx) = mpsc::channel(2);
        let sink = Mutex::new(Some(tx));
        let tid_counter = AtomicU64::new(42);
        let payload = vec![b'A'; OSC52_CHUNK_MAX_BYTES * 4];

        dispatch_osc52_event(Osc52Event::Write { payload }, &sink, &tid_counter);

        let first = rx.try_recv().expect("first chunk must be enqueued");
        assert!(matches!(
            first,
            Stream2Message::Osc52Chunk {
                transfer_id: 42,
                offset: 0,
                ..
            }
        ));
        let second = rx
            .try_recv()
            .expect("reserved slot MUST carry Osc52Abort notification");
        assert_eq!(
            second,
            Stream2Message::Osc52Abort {
                transfer_id: 42,
                reason: Osc52AbortReason::SizeLimitExceeded,
            }
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn tcp_priority_queue_and_chunking_helper() {
        let chunks = chunk_osc52_write(99, &vec![b'A'; 40 * 1024]);
        assert_eq!(chunks.len(), 3);
        let mut q = TcpFrameTxQueue::new();
        for c in chunks {
            q.enqueue_secondary(c.encode().unwrap());
        }
        q.enqueue_primary(b"key-echo".to_vec());
        assert_eq!(q.pop_next(true), Some(b"key-echo".to_vec()));
        assert_eq!(q.pop_next(false), None);
        assert!(q.pop_next(true).is_some());
    }
}
