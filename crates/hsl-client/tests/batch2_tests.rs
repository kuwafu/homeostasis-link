use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hsl_client::{
    FallbackConfig, PendingInputBuffer, PendingPushError, connect_tcp_tls_fallback,
    run_resilient_session,
};
use hsl_proto::{
    CertPin, DisconnectReason, SecretBytes, SecretKey32, Stream1Message, StreamId, VersionAck,
    VersionHello, configure_server_alpn, encode_frame,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

fn generate_tcp_tls_server() -> (CertPin, TlsAcceptor) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["hsl.local".to_string()]).expect("rcgen");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let pin = CertPin::from_der(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("single cert");
    configure_server_alpn(&mut cfg);
    (pin, TlsAcceptor::from(Arc::new(cfg)))
}

async fn read_one_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.unwrap();
    payload
}

#[test]
fn pending_input_buffer_enforces_count_and_byte_limits() {
    let mut by_count = PendingInputBuffer::with_limits(2, 1024);
    assert_eq!(by_count.push(b"a".to_vec()), Ok(Some(1)));
    assert_eq!(by_count.push(b"b".to_vec()), Ok(Some(2)));
    assert_eq!(
        by_count.push(b"c".to_vec()),
        Err(PendingPushError::Overflow)
    );
    assert_eq!(by_count.len(), 2, "overflow must not drop existing items");
    by_count.ack(1);
    assert_eq!(by_count.buffered_bytes(), 1);
    assert_eq!(by_count.push(b"d".to_vec()), Ok(Some(3)));

    let mut by_bytes = PendingInputBuffer::with_limits(10, 5);
    assert_eq!(by_bytes.push(b"123".to_vec()), Ok(Some(1)));
    assert_eq!(
        by_bytes.push(b"456".to_vec()),
        Err(PendingPushError::Overflow)
    );
    assert_eq!(by_bytes.buffered_bytes(), 3);
    assert_eq!(by_bytes.push(b"45".to_vec()), Ok(Some(2)));
    assert_eq!(by_bytes.buffered_bytes(), 5);
    by_bytes.confirm_dead();
    assert_eq!(by_bytes.buffered_bytes(), 0);
}

#[tokio::test]
async fn second_transient_disconnect_reconnects_after_health_reset() {
    let (pin, acceptor) = generate_tcp_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let srv = tokio::spawn(async move {
        for round in 1..=3usize {
            let (tcp, _) = listener.accept().await.unwrap();
            attempts_srv.fetch_add(1, Ordering::SeqCst);
            let mut tls = acceptor.accept(tcp).await.unwrap();

            let mut hello = [0u8; VersionHello::WIRE_LEN];
            tls.read_exact(&mut hello).await.unwrap();
            tls.write_all(
                &VersionAck {
                    accepted: true,
                    server_version: 1,
                }
                .encode(),
            )
            .await
            .unwrap();

            let auth_raw = read_one_frame(&mut tls).await;
            match Stream1Message::decode(&auth_raw).unwrap() {
                Stream1Message::AuthToken { .. } => {
                    let ok = Stream1Message::AuthAccepted {
                        session_id: 1,
                        key_generation: 1,
                        conn_seq: 1,
                        expect_catchup: false,
                        reconnect_key: SecretKey32::new([0x22; 32]),
                    };
                    let f = encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap();
                    tls.write_all(&f).await.unwrap();
                }
                Stream1Message::AuthReconnect {
                    session_id,
                    key_generation,
                    conn_seq,
                    ..
                } => {
                    let ch = Stream1Message::AuthChallenge {
                        nonce: [0x33; 32],
                        session_id,
                        key_generation,
                    };
                    let f = encode_frame(StreamId::Primary, &ch.encode().unwrap()).unwrap();
                    tls.write_all(&f).await.unwrap();
                    let _proof_raw = read_one_frame(&mut tls).await;
                    let ack = Stream1Message::InputAck {
                        last_applied_input_seq: 0,
                    };
                    let f = encode_frame(StreamId::Primary, &ack.encode().unwrap()).unwrap();
                    tls.write_all(&f).await.unwrap();
                    let _ = conn_seq;
                    let end = Stream1Message::CatchupEnd {
                        ctrl_seq: 1,
                        head_seq: 0,
                    };
                    let f = encode_frame(StreamId::Primary, &end.encode().unwrap()).unwrap();
                    tls.write_all(&f).await.unwrap();
                }
                other => panic!("unexpected auth msg: {other:?}"),
            }
            tls.flush().await.unwrap();

            if round < 3 {
                // Stay healthy past dead_timeout between round 2 and 3 so an unreset
                // `disconnected_at` from round 1 would falsely declare Dead on round 2.
                if round == 2 {
                    tokio::time::sleep(Duration::from_millis(550)).await;
                }
                let dc = Stream1Message::Disconnect {
                    ctrl_seq: 2,
                    reason: DisconnectReason::NetworkTimeout,
                };
                let f = encode_frame(StreamId::Primary, &dc.encode().unwrap()).unwrap();
                tls.write_all(&f).await.unwrap();
                tls.flush().await.unwrap();
            } else {
                let exit = Stream1Message::SessionExited {
                    ctrl_seq: 2,
                    exit_code: 0,
                };
                let f = encode_frame(StreamId::Primary, &exit.encode().unwrap()).unwrap();
                tls.write_all(&f).await.unwrap();
                tls.flush().await.unwrap();
            }
        }
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_millis(450),
    };
    let (_tx, rx) = mpsc::unbounded_channel();
    let res = run_resilient_session(
        addr,
        pin,
        SecretBytes::from_slice(b"tok"),
        false,
        cfg,
        rx,
        |_| Ok(()),
        || None,
        |_| {},
    )
    .await;
    assert_eq!(res.unwrap().0, 0);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    let _ = srv.await;
}

#[tokio::test]
async fn local_input_does_not_reset_last_traffic_dead_timer() {
    let (pin, acceptor) = generate_tcp_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connects = Arc::new(AtomicUsize::new(0));
    let connects_srv = Arc::clone(&connects);

    let srv = tokio::spawn(async move {
        // Connection 1: accept auth, then go completely silent while client keeps typing.
        let (tcp1, _) = listener.accept().await.unwrap();
        connects_srv.fetch_add(1, Ordering::SeqCst);
        let mut tls1 = acceptor.accept(tcp1).await.unwrap();
        let mut hello = [0u8; VersionHello::WIRE_LEN];
        tls1.read_exact(&mut hello).await.unwrap();
        tls1.write_all(
            &VersionAck {
                accepted: true,
                server_version: 1,
            }
            .encode(),
        )
        .await
        .unwrap();
        let _auth = read_one_frame(&mut tls1).await;
        let ok = Stream1Message::AuthAccepted {
            session_id: 1,
            key_generation: 1,
            conn_seq: 1,
            expect_catchup: false,
            reconnect_key: SecretKey32::new([0x44; 32]),
        };
        let f = encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap();
        tls1.write_all(&f).await.unwrap();
        tls1.flush().await.unwrap();

        // Connection 2: once client detects Dead despite local input and reconnects, reject cleanly.
        let (tcp2, _) = listener.accept().await.unwrap();
        connects_srv.fetch_add(1, Ordering::SeqCst);
        let mut tls2 = acceptor.accept(tcp2).await.unwrap();
        tls2.read_exact(&mut hello).await.unwrap();
        tls2.write_all(
            &VersionAck {
                accepted: true,
                server_version: 1,
            }
            .encode(),
        )
        .await
        .unwrap();
        let msg = Stream1Message::decode(&read_one_frame(&mut tls2).await).unwrap();
        assert!(matches!(msg, Stream1Message::AuthReconnect { .. }));
        let rej = Stream1Message::AuthRejected {
            reason: DisconnectReason::AuthRejected,
        };
        let f = encode_frame(StreamId::Primary, &rej.encode().unwrap()).unwrap();
        tls2.write_all(&f).await.unwrap();
        tls2.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(100),
        tcp_tls_timeout: Duration::from_secs(2),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_millis(300),
    };
    let (tx, rx) = mpsc::unbounded_channel();
    let spammer = tokio::spawn(async move {
        for _ in 0..40 {
            if tx.send(b"x".to_vec()).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    let start = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        run_resilient_session(
            addr,
            pin,
            SecretBytes::from_slice(b"tok"),
            false,
            cfg,
            rx,
            |_| Ok(()),
            || None,
            |_| {},
        ),
    )
    .await
    .expect("local input must NOT keep dead session alive indefinitely");
    assert!(matches!(
        res,
        Err(hsl_client::ClientError::AuthRejected(
            DisconnectReason::AuthRejected
        ))
    ));
    assert_eq!(connects.load(Ordering::SeqCst), 2);
    assert!(start.elapsed() >= Duration::from_millis(280));
    spammer.abort();
    let _ = srv.await;
}

#[tokio::test]
async fn tcp_connect_and_tls_handshake_share_single_deadline() {
    let (pin, _acceptor) = generate_tcp_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Accept TCP immediately, then stall TLS handshake indefinitely.
    let srv = tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(100),
        tcp_tls_timeout: Duration::from_millis(250),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_secs(2),
    };

    let start = Instant::now();
    let err = connect_tcp_tls_fallback(addr, pin, cfg).await;
    let elapsed = start.elapsed();
    assert!(err.is_err());
    assert!(
        elapsed < Duration::from_millis(450),
        "TCP+TLS must share a single deadline, took {elapsed:?}"
    );
    srv.abort();
}
