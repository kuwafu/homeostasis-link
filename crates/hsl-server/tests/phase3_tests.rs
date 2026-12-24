use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use hsl_server::kitty::KittyTracker;
use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
use hsl_server::tcp::TcpFrameTxQueue;

#[test]
fn kitty_tracker_detects_push_and_pop_across_chunks() {
    let mut tracker = KittyTracker::new();
    assert!(!tracker.is_active());
    assert_eq!(tracker.observe(b"normal output"), None);

    // Split CSI > 1 u across chunks.
    assert_eq!(tracker.observe(b"\x1b[>"), None);
    assert_eq!(tracker.observe(b"1u"), Some(true));
    assert!(tracker.is_active());

    // Nested push stays active without duplicate transition.
    assert_eq!(tracker.observe(b"\x1b[>1u"), None);
    assert!(tracker.is_active());

    // One pop leaves depth=1.
    assert_eq!(tracker.observe(b"\x1b[<u"), None);
    assert!(tracker.is_active());

    // Final pop transitions back to false.
    assert_eq!(tracker.observe(b"\x1b[<"), None);
    assert_eq!(tracker.observe(b"u"), Some(false));
    assert!(!tracker.is_active());
}

#[test]
fn unauth_tcp_limiter_and_auth_rate_limiter() {
    let unauth = UnauthConnLimiter::new(2);
    let g1 = unauth.try_acquire().expect("slot 1");
    let g2 = unauth.try_acquire().expect("slot 2");
    assert!(
        unauth.try_acquire().is_none(),
        "3rd unauth TCP must be rejected"
    );
    assert_eq!(unauth.active(), 2);
    drop(g1);
    assert_eq!(unauth.active(), 1);
    let _g3 = unauth.try_acquire().expect("slot freed");
    drop(g2);

    let mut rl = AuthRateLimiter::new(Duration::from_secs(60), 3);
    let ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5));
    let t0 = Instant::now();
    assert!(rl.allow(ip, t0));
    rl.record_failure(ip, t0);
    rl.record_failure(ip, t0 + Duration::from_secs(1));
    assert!(rl.allow(ip, t0 + Duration::from_secs(2)));
    rl.record_failure(ip, t0 + Duration::from_secs(2));
    assert!(!rl.allow(ip, t0 + Duration::from_secs(3)));

    // After sliding window expires, attempts are allowed again.
    assert!(rl.allow(ip, t0 + Duration::from_secs(61)));

    // Success resets failure history.
    rl.record_failure(ip, t0 + Duration::from_secs(62));
    rl.record_success(ip);
    assert!(rl.allow(ip, t0 + Duration::from_secs(62)));
}

#[test]
fn tcp_tx_queue_prioritizes_stream1_and_gates_stream2_on_lowat() {
    let mut q = TcpFrameTxQueue::new();
    q.enqueue_secondary(b"s2-chunk-1".to_vec());
    q.enqueue_primary(b"s1-msg".to_vec());

    // Stream 1 always wins even when LOWAT is ready.
    assert_eq!(q.pop_next(true), Some(b"s1-msg".to_vec()));
    // Stream 1 empty, LOWAT NOT ready -> hold Stream 2.
    assert_eq!(q.pop_next(false), None);
    // Stream 1 empty, LOWAT ready -> emit one Stream 2 chunk.
    assert_eq!(q.pop_next(true), Some(b"s2-chunk-1".to_vec()));
    assert_eq!(q.pop_next(true), None);
}

#[cfg(unix)]
mod unix_phase3_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{
        DisconnectReason, Stream1Message, StreamId, VersionAck, VersionHello, sign_challenge,
    };
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::DaemonState;
    use hsl_server::error::ServerError;
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::pty::PtyLaunch;
    use hsl_server::relay::handle_stream_session;
    use hsl_server::session::SessionManager;
    use hsl_server::state::RotatingLogger;
    use hsl_server::tcp::{read_frame_io, write_frame_io};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    fn make_test_state() -> Arc<DaemonState> {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!("hsl-p3-{}.log", std::process::id()));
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
    async fn auth_wait_timeout_disconnects_stalling_client() {
        let state = make_test_state();
        let (client_io, server_io) = tokio::io::duplex(4096);
        let (sr, sw) = tokio::io::split(server_io);
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Keep client side open without sending VersionHello/Auth.
        let _keep_open = client_io;
        let res = handle_stream_session(
            sr,
            sw,
            Arc::clone(&state),
            peer_ip,
            Duration::from_millis(120),
            PtyLaunch::Command {
                program: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "exit 0".to_string()],
            },
            None,
        )
        .await;
        assert!(matches!(res, Err(ServerError::AuthTimeout)));
    }

    #[tokio::test]
    async fn reconnect_order_and_input_seq_dedup_over_stream() {
        let state = make_test_state();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Connection 1: token auth, send input_seq=1 twice, verify only applied once.
        let (c1, s1) = tokio::io::duplex(64 * 1024);
        let (mut c1r, mut c1w) = tokio::io::split(c1);
        let (s1r, s1w) = tokio::io::split(s1);
        let st1 = Arc::clone(&state);
        let server1 = tokio::spawn(async move {
            handle_stream_session(
                s1r,
                s1w,
                st1,
                peer_ip,
                Duration::from_secs(4),
                PtyLaunch::Command {
                    program: "/bin/sh".to_string(),
                    args: vec![
                        "-c".to_string(),
                        "stty -echo; read a; echo ONCE:$a; sleep 1".to_string(),
                    ],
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
        assert!(VersionAck::decode(&ack_buf).unwrap().accepted);

        let auth = Stream1Message::AuthToken {
            token,
            force: false,
        };
        write_frame_io(&mut c1w, StreamId::Primary, &auth.encode().unwrap())
            .await
            .unwrap();
        let frame = read_frame_io(&mut c1r).await.unwrap().unwrap();
        let (sid, key_gen, conn_seq, reconnect_key) =
            match Stream1Message::decode(&frame.payload).unwrap() {
                Stream1Message::AuthAccepted {
                    session_id,
                    key_generation,
                    conn_seq,
                    reconnect_key,
                    ..
                } => (session_id, key_generation, conn_seq, reconnect_key),
                other => panic!("expected AuthAccepted, got {other:?}"),
            };

        // Send input_seq=1 twice (duplicate must NOT be applied twice).
        let inp = Stream1Message::Input {
            input_seq: 1,
            data: b"abc\n".to_vec(),
        };
        let encoded_inp = inp.encode().unwrap();
        write_frame_io(&mut c1w, StreamId::Primary, &encoded_inp)
            .await
            .unwrap();
        write_frame_io(&mut c1w, StreamId::Primary, &encoded_inp)
            .await
            .unwrap();

        let mut ack_count = 0;
        let mut saw_once = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline && (!saw_once || ack_count < 2) {
            if let Ok(Ok(Some(f))) =
                tokio::time::timeout(Duration::from_millis(500), read_frame_io(&mut c1r)).await
            {
                match Stream1Message::decode(&f.payload).unwrap() {
                    Stream1Message::InputAck {
                        last_applied_input_seq,
                    } => {
                        assert_eq!(last_applied_input_seq, 1);
                        ack_count += 1;
                    }
                    Stream1Message::PtyOutput { data, .. }
                        if String::from_utf8_lossy(&data).contains("ONCE:abc") =>
                    {
                        saw_once = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(
            ack_count >= 2,
            "expected acks for both original and duplicate input_seq"
        );
        assert!(saw_once, "expected shell output from single applied line");

        // Disconnect client 1 (simulating transient drop).
        drop(c1r);
        drop(c1w);
        let _ = tokio::time::timeout(Duration::from_secs(1), server1).await;

        // Connection 2: verify strict reconnect order:
        // AuthReconnect -> AuthChallenge -> AuthReconnect(proof) -> InputAck -> CatchupEnd -> Resize.
        let (c2, s2) = tokio::io::duplex(64 * 1024);
        let (mut c2r, mut c2w) = tokio::io::split(c2);
        let (s2r, s2w) = tokio::io::split(s2);
        let st2 = Arc::clone(&state);
        let server2 = tokio::spawn(async move {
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
            last_received_seq: 0,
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
            last_received_seq: 0,
            proof,
        };
        write_frame_io(&mut c2w, StreamId::Primary, &reply.encode().unwrap())
            .await
            .unwrap();

        let ack_frame = read_frame_io(&mut c2r).await.unwrap().unwrap();
        assert_eq!(
            Stream1Message::decode(&ack_frame.payload).unwrap(),
            Stream1Message::InputAck {
                last_applied_input_seq: 1
            }
        );

        let mut saw_catchup_end = false;
        while let Some(f) = read_frame_io(&mut c2r).await.unwrap() {
            match Stream1Message::decode(&f.payload).unwrap() {
                Stream1Message::PtyOutput { is_catchup, .. } => assert!(is_catchup),
                Stream1Message::OutputGap { is_catchup, .. } => assert!(is_catchup),
                Stream1Message::CatchupEnd { .. } => {
                    saw_catchup_end = true;
                    break;
                }
                other => panic!("unexpected message before CatchupEnd: {other:?}"),
            }
        }
        assert!(
            saw_catchup_end,
            "CatchupEnd must be delivered before Resize"
        );

        // Now send Resize (TIOCSWINSZ) after CatchupEnd.
        let resize = Stream1Message::Resize {
            ctrl_seq: 1,
            cols: 132,
            rows: 43,
        };
        write_frame_io(&mut c2w, StreamId::Primary, &resize.encode().unwrap())
            .await
            .unwrap();

        // Clean up runtime.
        let _ = DisconnectReason::ReplacedByNewClient;
        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
        drop(c2r);
        drop(c2w);
        let _ = tokio::time::timeout(Duration::from_secs(1), server2).await;
    }
}
