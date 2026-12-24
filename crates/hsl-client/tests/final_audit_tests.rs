use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hsl_client::ClientError;
use hsl_client::fallback::{FallbackConfig, run_resilient_session};
use hsl_client::terminal::TerminalSize;
use hsl_proto::{
    CertPin, SecretBytes, SecretKey32, Stream1Message, StreamId, VersionAck, VersionHello,
    encode_frame,
};
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

fn make_tls_server() -> (ServerConfig, CertPin) {
    let certified = generate_simple_self_signed(vec!["hsl.local".to_string()]).expect("cert");
    let cert_der = certified.cert.der().clone();
    let pin = CertPin::from_der(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = vec![hsl_proto::HSL_ALPN.to_vec()];
    cfg.max_early_data_size = 0;
    (cfg, pin)
}

async fn read_one_payload<R: AsyncReadExt + Unpin>(r: &mut R) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.unwrap();
    payload
}

#[tokio::test]
async fn split_frame_survives_resize_ticks_and_inputs_without_corruption() {
    let (tls_cfg, pin) = make_tls_server();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let size_calls = Arc::new(AtomicUsize::new(0));
    let size_calls_srv = Arc::clone(&size_calls);

    let expected_payload = vec![b'X'; 4096];
    let expected_srv = expected_payload.clone();

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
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
        let _auth = read_one_payload(&mut tls).await;
        let ok = Stream1Message::AuthAccepted {
            session_id: 1,
            key_generation: 1,
            conn_seq: 1,
            expect_catchup: false,
            reconnect_key: SecretKey32::new([0x21; 32]),
        };
        tls.write_all(&encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();

        // Drip a single large frame across >300 ms so multiple 150 ms resize_ticks and
        // local keystrokes fire strictly mid-header and mid-payload.
        let pty_msg = Stream1Message::PtyOutput {
            seq: 0,
            is_catchup: false,
            data: expected_srv,
        };
        let wire = encode_frame(StreamId::Primary, &pty_msg.encode().unwrap()).unwrap();
        // Split right inside the 5-byte frame header first.
        tls.write_all(&wire[..2]).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        input_tx.send(b"a".to_vec()).unwrap();
        tls.write_all(&wire[2..100]).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        input_tx.send(b"b".to_vec()).unwrap();
        tls.write_all(&wire[100..]).await.unwrap();
        tls.flush().await.unwrap();

        let exit_msg = Stream1Message::SessionExited {
            ctrl_seq: 1,
            exit_code: 0,
        };
        tls.write_all(&encode_frame(StreamId::Primary, &exit_msg.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();
        assert!(size_calls_srv.load(Ordering::SeqCst) >= 2);
        // Drain client frames (Resize / Input) until peer closes so Linux does not send TCP RST
        // over unread data and clobber our just-flushed SessionExited frame.
        let mut sink = [0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            while let Ok(n) = tls.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(2),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_secs(5),
    };
    let mut rendered = Vec::new();
    let (code, _) = run_resilient_session(
        addr,
        pin,
        SecretBytes::new(vec![1; 16]),
        false,
        cfg,
        input_rx,
        |chunk| {
            rendered.extend_from_slice(chunk);
            Ok(())
        },
        || {
            let n = size_calls.fetch_add(1, Ordering::SeqCst);
            Some(TerminalSize {
                cols: 80 + (n as u16 % 5),
                rows: 24,
            })
        },
        |_| {},
    )
    .await
    .expect("split frame must survive select! arms");

    assert_eq!(code, 0);
    assert_eq!(rendered, expected_payload);
    srv.await.unwrap();
}

#[tokio::test]
async fn auth_token_attach_with_expect_catchup_defers_resize_and_input_until_catchup_end() {
    let (tls_cfg, pin) = make_tls_server();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (input_tx, input_rx) = mpsc::unbounded_channel();

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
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
        let _auth = read_one_payload(&mut tls).await;
        let ok = Stream1Message::AuthAccepted {
            session_id: 7,
            key_generation: 2,
            conn_seq: 1,
            expect_catchup: true,
            reconnect_key: SecretKey32::new([0x33; 32]),
        };
        tls.write_all(&encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap())
            .await
            .unwrap();
        // Send a catchup chunk with a query (`ESC[6n`) before CatchupEnd.
        let catchup_data = Stream1Message::PtyOutput {
            seq: 10,
            is_catchup: true,
            data: b"OLD\x1b[6n".to_vec(),
        };
        tls.write_all(&encode_frame(StreamId::Primary, &catchup_data.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();

        // Trigger local typing while CatchupEnd has NOT arrived yet.
        input_tx.send(b"z".to_vec()).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Finish catchup.
        let end = Stream1Message::CatchupEnd {
            ctrl_seq: 1,
            head_seq: 17,
        };
        tls.write_all(&encode_frame(StreamId::Primary, &end.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();

        // Client MUST send Resize FIRST, THEN Input(seq=1, "z").
        let m1 = Stream1Message::decode(&read_one_payload(&mut tls).await).unwrap();
        let m2 = Stream1Message::decode(&read_one_payload(&mut tls).await).unwrap();
        assert!(
            matches!(m1, Stream1Message::Resize { .. }),
            "expected Resize first after CatchupEnd, got {m1:?}"
        );
        assert!(
            matches!(m2, Stream1Message::Input { input_seq: 1, ref data } if data == b"z"),
            "expected Input(seq=1) after Resize, got {m2:?}"
        );

        let exit_msg = Stream1Message::SessionExited {
            ctrl_seq: 2,
            exit_code: 0,
        };
        tls.write_all(&encode_frame(StreamId::Primary, &exit_msg.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(2),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_secs(5),
    };
    let mut rendered = Vec::new();
    let (code, _) = run_resilient_session(
        addr,
        pin,
        SecretBytes::new(vec![2; 16]),
        true,
        cfg,
        input_rx,
        |chunk| {
            rendered.extend_from_slice(chunk);
            Ok(())
        },
        || Some(TerminalSize { cols: 90, rows: 30 }),
        |_| {},
    )
    .await
    .unwrap();

    assert_eq!(code, 0);
    assert_eq!(rendered, b"OLD");
    srv.await.unwrap();
}

#[tokio::test]
async fn local_write_out_broken_pipe_exits_immediately_without_reconnecting() {
    let (tls_cfg, pin) = make_tls_server();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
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
        let _auth = read_one_payload(&mut tls).await;
        for msg in [
            Stream1Message::AuthAccepted {
                session_id: 1,
                key_generation: 1,
                conn_seq: 1,
                expect_catchup: false,
                reconnect_key: SecretKey32::new([0x44; 32]),
            },
            Stream1Message::PtyOutput {
                seq: 0,
                is_catchup: false,
                data: b"boom".to_vec(),
            },
        ] {
            tls.write_all(&encode_frame(StreamId::Primary, &msg.encode().unwrap()).unwrap())
                .await
                .unwrap();
        }
        tls.flush().await.unwrap();
        // Wait briefly to confirm client does NOT reconnect.
        let _ = tokio::time::timeout(Duration::from_millis(250), listener.accept()).await;
    });

    let (_input_tx, input_rx) = mpsc::unbounded_channel();
    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(2),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_secs(5),
    };
    let start = tokio::time::Instant::now();
    let err = run_resilient_session(
        addr,
        pin,
        SecretBytes::new(vec![3; 16]),
        false,
        cfg,
        input_rx,
        |_chunk| Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed")),
        || None,
        |_| {},
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, ClientError::LocalOutput(_)),
        "expected LocalOutput error, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "must not spin in reconnect loop on local BrokenPipe"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    srv.await.unwrap();
}
