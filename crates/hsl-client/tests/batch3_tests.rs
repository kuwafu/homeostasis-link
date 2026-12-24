use std::fs;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hsl_client::{
    CatchupQueryFilter, ClipboardError, FallbackConfig, MAX_SSH_STDERR_BYTES,
    check_ssh_config_no_bom, drain_pipe_bounded, run_resilient_session, sanitize_control_chars,
    terminal_size_from_window, text_to_cf_unicodetext,
};
use hsl_proto::{
    CertPin, SecretBytes, SecretKey32, Stream1Message, StreamId, VersionAck, VersionHello,
    configure_server_alpn, encode_frame,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

#[test]
fn catchup_filter_strips_extended_queries_only_during_catchup() {
    let mut filter = CatchupQueryFilter::new();
    let raw = b"A\x1b[5n\x1b[14t\x1b[16t\x1b[18t\x1b[?u\x1b[>0q\x1b]4;0;?\x07\x1b]4;?\x1b\\\x1b]12;?\x07\x1bP$qm\x1b\\B\x1b[32mok\x1b[0m";

    // Outside catchup: everything passes through untouched.
    assert_eq!(filter.filter(raw), raw);

    // During catchup: all extended queries are stripped across byte boundaries while SGR survives.
    filter.set_active(true);
    let mut out = Vec::new();
    for &b in raw {
        out.extend_from_slice(&filter.filter(&[b]));
    }
    assert_eq!(out, b"AB\x1b[32mok\x1b[0m");

    assert!(filter.set_active(false).is_empty());
    assert_eq!(filter.filter(b"\x1b[?u"), b"\x1b[?u");
}

#[test]
fn sanitize_control_chars_drops_dangerous_c0_and_preserves_vt_and_utf8() {
    let mut input = vec![
        0x00, 0x01, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x0e, 0x0f, 0x17, 0x18, 0x19, 0x1b, b'[',
        b'0', b'm', 0x7f,
    ];
    input.extend_from_slice("日本語😀".as_bytes());
    let cleaned = sanitize_control_chars(&input);
    // SO (0x0E) / SI (0x0F) must be preserved for VT100 ACS box-drawing.
    let mut expected = vec![
        0x07, 0x08, 0x09, 0x0a, 0x0d, 0x0e, 0x0f, 0x18, 0x1b, b'[', b'0', b'm',
    ];
    expected.extend_from_slice("日本語😀".as_bytes());
    assert_eq!(cleaned, expected);
}

#[test]
fn ssh_config_include_bom_detected_and_cycles_safe() {
    let dir = std::env::temp_dir().join(format!(
        "hsl-b3-ssh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let sub = dir.join("conf.d");
    fs::create_dir_all(&sub).unwrap();

    let main_cfg = dir.join("config");
    let inc_ok = sub.join("01-ok.conf");
    let inc_bom = sub.join("02-bom.conf");

    // Circular include back to main config must not loop forever.
    fs::write(
        &main_cfg,
        format!("Include {}\n", sub.join("*.conf").display()),
    )
    .unwrap();
    fs::write(
        &inc_ok,
        format!("Include {}\nHost ok\n", main_cfg.display()),
    )
    .unwrap();
    fs::write(&inc_bom, b"\xEF\xBB\xBFHost bad\n").unwrap();

    let err = check_ssh_config_no_bom(&main_cfg).expect_err("BOM in included file must fail");
    assert!(
        err.to_string().contains("02-bom.conf"),
        "error should name the BOM file: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn drain_pipe_bounded_consumes_all_and_caps_memory() {
    let big = vec![b'E'; MAX_SSH_STDERR_BYTES * 3];
    let kept = drain_pipe_bounded(Cursor::new(big), MAX_SSH_STDERR_BYTES)
        .join()
        .unwrap();
    assert_eq!(kept.len(), MAX_SSH_STDERR_BYTES);
    assert!(kept.iter().all(|&b| b == b'E'));
}

#[test]
fn terminal_size_from_window_ignores_zero_and_negative_sizes() {
    assert_eq!(terminal_size_from_window(0, 0, -1, -1), None);
    assert_eq!(terminal_size_from_window(5, 5, 2, 2), None);
    let sz = terminal_size_from_window(0, 0, 119, 39).expect("valid size");
    assert_eq!((sz.cols, sz.rows), (120, 40));
}

#[test]
fn clipboard_rejects_embedded_nul() {
    assert_eq!(
        text_to_cf_unicodetext("abc\0def"),
        Err(ClipboardError::EmbeddedNul)
    );
}

#[tokio::test]
async fn output_gap_resets_client_parsers_without_leaking_stale_prefix() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["hsl.local".to_string()]).expect("rcgen");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let pin = CertPin::from_der(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    configure_server_alpn(&mut tls_cfg);
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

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

        let mut hdr = [0u8; 5];
        tls.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let mut payload = vec![0u8; len];
        tls.read_exact(&mut payload).await.unwrap();

        let msgs = [
            Stream1Message::AuthAccepted {
                session_id: 1,
                key_generation: 1,
                conn_seq: 1,
                expect_catchup: false,
                reconnect_key: SecretKey32::new([0x77; 32]),
            },
            // Incomplete OSC 52 sequence right before OutputGap.
            Stream1Message::PtyOutput {
                seq: 0,
                is_catchup: false,
                data: b"\x1b]52;c;STALE".to_vec(),
            },
            Stream1Message::OutputGap {
                ctrl_seq: 1,
                next_seq: 100,
                dropped_bytes: 88,
                is_catchup: false,
            },
            Stream1Message::PtyOutput {
                seq: 100,
                is_catchup: false,
                data: b"FRESH".to_vec(),
            },
            Stream1Message::SessionExited {
                ctrl_seq: 2,
                exit_code: 0,
            },
        ];
        for m in msgs {
            let f = encode_frame(StreamId::Primary, &m.encode().unwrap()).unwrap();
            tls.write_all(&f).await.unwrap();
        }
        tls.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_secs(3),
    };
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut rendered = Vec::new();
    let _start = Instant::now();
    let res = run_resilient_session(
        addr,
        pin,
        SecretBytes::from_slice(b"tok"),
        false,
        cfg,
        rx,
        |chunk| {
            rendered.extend_from_slice(chunk);
            Ok(())
        },
        || None,
        |_| {},
    )
    .await;
    assert_eq!(res.unwrap().0, 0);
    assert_eq!(
        rendered, b"\x18\x1b\\\x1b[0mFRESH",
        "OutputGap must emit local recovery sequence and drop stale pre-gap OSC 52 prefix"
    );
    let _ = srv.await;
}

fn make_tls_server() -> (CertPin, TlsAcceptor) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["hsl.local".to_string()]).expect("rcgen");
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let pin = CertPin::from_der(cert_der.as_ref());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    configure_server_alpn(&mut tls_cfg);
    (pin, TlsAcceptor::from(Arc::new(tls_cfg)))
}

async fn read_one_payload<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.unwrap();
    payload
}

#[tokio::test]
async fn gap_recovery_does_not_advance_last_received_seq_on_reconnect() {
    let (pin, acceptor) = make_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // Round 1: send OutputGap { next_seq: 100 } then drop connection immediately.
        let (tcp1, _) = listener.accept().await.unwrap();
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
        let _auth = read_one_payload(&mut tls1).await;
        for m in [
            Stream1Message::AuthAccepted {
                session_id: 1,
                key_generation: 1,
                conn_seq: 1,
                expect_catchup: false,
                reconnect_key: SecretKey32::new([0x55; 32]),
            },
            Stream1Message::OutputGap {
                ctrl_seq: 1,
                next_seq: 100,
                dropped_bytes: 100,
                is_catchup: false,
            },
        ] {
            let f = encode_frame(StreamId::Primary, &m.encode().unwrap()).unwrap();
            tls1.write_all(&f).await.unwrap();
        }
        tls1.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(tls1);

        // Round 2: verify client reports last_received_seq == 100 (NOT 107).
        let (tcp2, _) = listener.accept().await.unwrap();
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
        let init = Stream1Message::decode(&read_one_payload(&mut tls2).await).unwrap();
        match init {
            Stream1Message::AuthReconnect {
                last_received_seq, ..
            } => {
                assert_eq!(
                    last_received_seq, 100,
                    "GAP_RECOVERY_SEQ must NOT advance last_received_seq"
                );
            }
            other => panic!("expected AuthReconnect, got {other:?}"),
        }
        let rej = Stream1Message::AuthRejected {
            reason: hsl_proto::DisconnectReason::SessionEnded,
        };
        let f = encode_frame(StreamId::Primary, &rej.encode().unwrap()).unwrap();
        tls2.write_all(&f).await.unwrap();
        tls2.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_secs(3),
    };
    let (_tx, rx) = mpsc::unbounded_channel();
    let mut rendered = Vec::new();
    let _ = run_resilient_session(
        addr,
        pin,
        SecretBytes::from_slice(b"tok"),
        false,
        cfg,
        rx,
        |chunk| {
            rendered.extend_from_slice(chunk);
            Ok(())
        },
        || None,
        |_| {},
    )
    .await;
    assert_eq!(rendered, b"\x18\x1b\\\x1b[0m");
    let _ = srv.await;
}

#[tokio::test]
async fn input_during_catchup_is_held_and_sent_in_order_after_catchup_end() {
    let (pin, acceptor) = make_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx_in, rx_in) = mpsc::unbounded_channel();
    let tx_trigger = tx_in.clone();

    let srv = tokio::spawn(async move {
        // Round 1: receive seq=1 ("a") WITHOUT acking it, then disconnect.
        let (tcp1, _) = listener.accept().await.unwrap();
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
        let _auth = read_one_payload(&mut tls1).await;
        let ok = Stream1Message::AuthAccepted {
            session_id: 1,
            key_generation: 1,
            conn_seq: 1,
            expect_catchup: false,
            reconnect_key: SecretKey32::new([0x66; 32]),
        };
        tls1.write_all(&encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls1.flush().await.unwrap();
        tx_trigger.send(b"a".to_vec()).unwrap();
        let first_in = Stream1Message::decode(&read_one_payload(&mut tls1).await).unwrap();
        assert!(matches!(
            first_in,
            Stream1Message::Input { input_seq: 1, .. }
        ));
        drop(tls1);

        // Round 2: pause before CatchupEnd while user types "b"; verify NO Input arrives before CatchupEnd.
        let (tcp2, _) = listener.accept().await.unwrap();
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
        let _init = read_one_payload(&mut tls2).await;
        let ch = Stream1Message::AuthChallenge {
            nonce: [0x11; 32],
            session_id: 1,
            key_generation: 1,
        };
        tls2.write_all(&encode_frame(StreamId::Primary, &ch.encode().unwrap()).unwrap())
            .await
            .unwrap();
        let _proof = read_one_payload(&mut tls2).await;
        let ack = Stream1Message::InputAck {
            last_applied_input_seq: 0,
        };
        tls2.write_all(&encode_frame(StreamId::Primary, &ack.encode().unwrap()).unwrap())
            .await
            .unwrap();
        let catchup_data = Stream1Message::PtyOutput {
            seq: 0,
            is_catchup: true,
            data: b"old".to_vec(),
        };
        tls2.write_all(&encode_frame(StreamId::Primary, &catchup_data.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls2.flush().await.unwrap();

        // User types "b" while CatchupEnd has NOT been sent yet.
        tx_trigger.send(b"b".to_vec()).unwrap();
        let premature =
            tokio::time::timeout(Duration::from_millis(120), read_one_payload(&mut tls2)).await;
        assert!(
            premature.is_err(),
            "client MUST hold normal input until CatchupEnd"
        );

        let end = Stream1Message::CatchupEnd {
            ctrl_seq: 1,
            head_seq: 3,
        };
        tls2.write_all(&encode_frame(StreamId::Primary, &end.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls2.flush().await.unwrap();

        let in1 = Stream1Message::decode(&read_one_payload(&mut tls2).await).unwrap();
        let in2 = Stream1Message::decode(&read_one_payload(&mut tls2).await).unwrap();
        assert_eq!(
            in1,
            Stream1Message::Input {
                input_seq: 1,
                data: b"a".to_vec()
            }
        );
        assert_eq!(
            in2,
            Stream1Message::Input {
                input_seq: 2,
                data: b"b".to_vec()
            }
        );

        let exit = Stream1Message::SessionExited {
            ctrl_seq: 2,
            exit_code: 0,
        };
        tls2.write_all(&encode_frame(StreamId::Primary, &exit.encode().unwrap()).unwrap())
            .await
            .unwrap();
        tls2.flush().await.unwrap();
    });

    let cfg = FallbackConfig {
        quic_timeout: Duration::from_millis(120),
        tcp_tls_timeout: Duration::from_secs(3),
        tcp_auth_timeout: Duration::from_secs(3),
        dead_timeout: Duration::from_secs(3),
    };
    let res = run_resilient_session(
        addr,
        pin,
        SecretBytes::from_slice(b"tok"),
        false,
        cfg,
        rx_in,
        |_| Ok(()),
        || None,
        |_| {},
    )
    .await;
    assert_eq!(res.unwrap().0, 0);
    let _ = srv.await;
}

#[test]
fn catchup_filter_does_not_split_osc_or_dcs_on_utf8_9c() {
    let mut filter = CatchupQueryFilter::new();
    filter.set_active(true);
    let input = "ぐぜそ〜\x1b]0;ぐぜそ〜\x07\x1bP$qぐぜそ〜\x1b\\OK".as_bytes();
    let mut out = Vec::new();
    for &b in input {
        out.extend_from_slice(&filter.filter(&[b]));
    }
    // OSC 0 title passes through intact; DECRQSS DCS $ q ... ST is stripped cleanly without splitting on ぜ/〜 (0x9C).
    assert_eq!(out, "ぐぜそ〜\x1b]0;ぐぜそ〜\x07OK".as_bytes());
}
