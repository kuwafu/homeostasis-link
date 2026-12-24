#[cfg(unix)]
mod batch3_regression_tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use hsl_proto::{Stream1Message, StreamId, VersionAck, VersionHello, sign_challenge};
    use hsl_server::auth::AuthStore;
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::daemon::DaemonState;
    use hsl_server::limits::{AuthRateLimiter, UnauthConnLimiter};
    use hsl_server::pty::PtyLaunch;
    use hsl_server::relay::handle_stream_session;
    use hsl_server::session::SessionManager;
    use hsl_server::state::RotatingLogger;
    use hsl_server::tcp::{LowatProbe, configure_tcp_socket, read_frame_io, write_frame_io};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Notify;

    fn make_state() -> Arc<DaemonState> {
        let generated = generate_ephemeral_cert().expect("cert");
        let pin_hex = hsl_server::cert::format_pin_hex(&generated.pin);
        let log_path = std::env::temp_dir().join(format!("hsl-b3-{}.log", std::process::id()));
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
    async fn reconnect_with_last_received_seq_gt_head_seq_is_safe() {
        let state = make_state();
        let token = state
            .auth
            .lock()
            .unwrap()
            .issue_token(None, false, Instant::now());
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (c1, s1) = tokio::io::duplex(16 * 1024);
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
                } => (session_id, key_generation, conn_seq, reconnect_key),
                other => panic!("expected AuthAccepted, got {other:?}"),
            };

        drop(c1r);
        drop(c1w);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv1).await;

        // Reconnect claiming u64::MAX (far beyond head_seq == 0): must clamp safely without panic/underflow.
        let (c2, s2) = tokio::io::duplex(16 * 1024);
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
            last_received_seq: u64::MAX,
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
            last_received_seq: u64::MAX,
            proof,
        };
        write_frame_io(&mut c2w, StreamId::Primary, &reply.encode().unwrap())
            .await
            .unwrap();
        let _ack = read_frame_io(&mut c2r).await.unwrap().unwrap();
        let end = read_frame_io(&mut c2r).await.unwrap().unwrap();
        assert!(matches!(
            Stream1Message::decode(&end.payload).unwrap(),
            Stream1Message::CatchupEnd { head_seq: 0, .. }
        ));

        if let Some(rt) = state.runtimes.lock().unwrap().remove(&sid) {
            rt.terminate();
        }
        drop(c2r);
        drop(c2w);
        let _ = tokio::time::timeout(Duration::from_secs(1), srv2).await;
    }

    #[tokio::test]
    async fn lowat_probe_reports_ready_on_idle_tcp_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let client = TcpStream::connect(addr).await.unwrap();
        configure_tcp_socket(&client).unwrap();
        let probe = LowatProbe::from_tcp(&client).unwrap();
        assert!(probe.is_lowat_ready());
        let _ = accept.await;
    }
}
