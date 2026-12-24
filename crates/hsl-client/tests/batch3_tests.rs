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
        0x00, 0x01, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x17, 0x18, 0x19, 0x1b, b'[', b'0', b'm',
        0x7f,
    ];
    input.extend_from_slice("日本語😀".as_bytes());
    let cleaned = sanitize_control_chars(&input);
    let mut expected = vec![0x07, 0x08, 0x09, 0x0a, 0x0d, 0x18, 0x1b, b'[', b'0', b'm'];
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
        rendered, b"FRESH",
        "stale pre-gap OSC 52 prefix must be cleared on OutputGap"
    );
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
