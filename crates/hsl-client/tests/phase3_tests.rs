use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use hsl_client::{
    CatchupQueryFilter, FallbackConfig, KEEPALIVE_ACTIVE, KEEPALIVE_IDLE, PendingInputBuffer,
    ReconnectBackoff, SleepDetector, TransportKind, VT_KITTY_POP_SEQ, adaptive_keepalive_interval,
    build_vt_disable_seq, connect_serial_fallback, run_resilient_session, should_reconnect,
};
use hsl_proto::{
    CertPin, DisconnectReason, SecretBytes, Stream1Message, StreamId, VersionAck, VersionHello,
    configure_server_alpn,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

#[test]
fn catchup_filter_strips_queries_only_during_catchup() {
    let mut filter = CatchupQueryFilter::new();

    // Outside catchup: queries pass through untouched.
    let raw = b"hello\x1b[6n\x1b[?6n\x1b[c\x1b[0c\x1b[>c\x1b]10;?\x07\x1b]11;?\x1b\\\x1b[31mred";
    assert_eq!(filter.filter(raw), raw);

    // During catchup: queries are stripped across chunk boundaries while SGR color remains.
    filter.set_active(true);
    let mut out = Vec::new();
    out.extend_from_slice(&filter.filter(b"hi\x1b[6"));
    out.extend_from_slice(&filter.filter(b"n!\x1b[?6n\x1b[c\x1b[>c\x1b]10;"));
    out.extend_from_slice(&filter.filter(b"?\x07\x1b]11;?\x1b\\\x1b[32mok\x1b[0m"));
    assert_eq!(out, b"hi!\x1b[32mok\x1b[0m");

    // Exiting catchup restores full passthrough.
    assert!(filter.set_active(false).is_empty());
    assert_eq!(filter.filter(b"\x1b[6n"), b"\x1b[6n");
}

#[test]
fn health_keepalive_backoff_sleep_and_pending_input_buffer() {
    assert_eq!(
        adaptive_keepalive_interval(Duration::from_secs(1)),
        KEEPALIVE_ACTIVE
    );
    assert_eq!(
        adaptive_keepalive_interval(Duration::from_secs(12)),
        KEEPALIVE_IDLE
    );

    let mut backoff = ReconnectBackoff::default();
    let d1 = backoff.next_delay();
    let d2 = backoff.next_delay();
    assert!(d2 > d1);
    backoff.reset();
    assert_eq!(backoff.next_delay(), d1);

    // Sleep wake detection: wall clock jumps 20s while monotonic moves 1s.
    let m0 = Instant::now();
    let w0 = SystemTime::now();
    let mut sd = SleepDetector::new(m0, w0, Duration::from_secs(5));
    assert!(!sd.check_wake(m0 + Duration::from_secs(2), w0 + Duration::from_secs(2)));
    assert!(sd.check_wake(m0 + Duration::from_secs(3), w0 + Duration::from_secs(23)));

    // Pending input buffer retains across transient blip and drops only on confirm_dead().
    let mut buf = PendingInputBuffer::new();
    let s1 = buf.push(b"a".to_vec()).unwrap().unwrap();
    let s2 = buf.push(b"b".to_vec()).unwrap().unwrap();
    assert_eq!((s1, s2), (1, 2));
    buf.ack(1);
    assert_eq!(buf.unacked(), vec![(2, b"b".to_vec())]);
    buf.confirm_dead();
    assert!(buf.is_dead());
    assert!(buf.is_empty());
    assert_eq!(
        buf.push(b"c".to_vec()),
        Err(hsl_client::PendingPushError::Dead)
    );
}

#[test]
fn kitty_pop_emitted_only_when_server_observed_push() {
    let without_push = build_vt_disable_seq(false);
    let with_push = build_vt_disable_seq(true);
    assert!(
        !without_push
            .windows(VT_KITTY_POP_SEQ.len())
            .any(|w| w == VT_KITTY_POP_SEQ)
    );
    assert!(with_push.starts_with(VT_KITTY_POP_SEQ));
}

#[test]
fn fatal_disconnect_reasons_do_not_reconnect() {
    assert!(should_reconnect(DisconnectReason::NetworkTimeout));
    for fatal in [
        DisconnectReason::ReplacedByNewClient,
        DisconnectReason::TlsPinMismatch,
        DisconnectReason::AuthRejected,
        DisconnectReason::NotFound,
        DisconnectReason::ProtocolMismatch,
        DisconnectReason::SessionConflict,
        DisconnectReason::InvalidMessage,
        DisconnectReason::SessionEnded,
        DisconnectReason::ServerShutdown,
    ] {
        assert!(!should_reconnect(fatal), "{fatal:?} must stop immediately");
    }
}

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

#[tokio::test]
async fn serial_fallback_switches_to_tls_tcp_when_udp_blocked() {
    // Bind ONLY TCP (no UDP listener => simulates UDP blocked/blackholed).
    let (pin, acceptor) = generate_tcp_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("tcp addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept tcp");
        let _tls = acceptor.accept(tcp).await.expect("tls accept");
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(250),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_secs(5),
    };

    let start = Instant::now();
    let connected = connect_serial_fallback(addr, pin, cfg)
        .await
        .expect("must fall back to TLS-over-TCP");
    assert_eq!(connected.kind(), TransportKind::TcpTls);
    assert!(
        start.elapsed() >= Duration::from_millis(200),
        "must wait for QUIC timeout serially before TCP fallback"
    );
    let _ = server_task.await;
}

#[tokio::test]
async fn replaced_by_new_client_exits_immediately_without_reconnect_loop() {
    let (pin, acceptor) = generate_tcp_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let addr = listener.local_addr().expect("tcp addr");
    let accept_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_srv = Arc::clone(&accept_count);

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        count_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut tls = acceptor.accept(tcp).await.expect("tls");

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

        // Read AuthToken frame header + payload.
        let mut hdr = [0u8; 5];
        tls.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let mut payload = vec![0u8; len];
        tls.read_exact(&mut payload).await.unwrap();

        let accepted = Stream1Message::AuthAccepted {
            session_id: 1,
            key_generation: 1,
            conn_seq: 1,
            expect_catchup: false,
            reconnect_key: hsl_proto::SecretKey32::new([0x11; 32]),
        };
        let wire_ok =
            hsl_proto::encode_frame(StreamId::Primary, &accepted.encode().unwrap()).unwrap();
        tls.write_all(&wire_ok).await.unwrap();

        // Immediately send REPLACED_BY_NEW_CLIENT disconnect reason.
        let dc = Stream1Message::Disconnect {
            ctrl_seq: 1,
            reason: DisconnectReason::ReplacedByNewClient,
        };
        let wire_dc = hsl_proto::encode_frame(StreamId::Primary, &dc.encode().unwrap()).unwrap();
        tls.write_all(&wire_dc).await.unwrap();
        tls.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(150),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_secs(5),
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

    assert!(matches!(
        res,
        Err(hsl_client::ClientError::AuthRejected(
            DisconnectReason::ReplacedByNewClient
        ))
    ));
    assert_eq!(
        accept_count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "client MUST NOT reconnect after REPLACED_BY_NEW_CLIENT"
    );
    let _ = server_task.await;
}
