#![cfg(unix)]

use std::io::Read;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use hsl_client::ClientError;
use hsl_client::fallback::{FallbackConfig, TransportKind, run_resilient_session_with_resize};
use hsl_client::platform::unix::{
    TerminalGuard, format_osc52_sequence, query_terminal_size_fd, restore_async_signal_safe,
};
use hsl_client::terminal::{TerminalSize, VT_DISABLE_SEQ};
use hsl_proto::{
    CertPin, HSL_ALPN, OSC52_CHUNK_MAX_BYTES, SecretBytes, SecretKey32, Stream1Message,
    Stream2Message, StreamId, VersionAck, VersionHello, encode_base64, encode_frame,
};
use nix::libc;
use nix::pty::{Winsize, openpty};
use nix::sys::signal::{Signal, raise};
use nix::sys::termios::{LocalFlags, tcgetattr};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig as QuinnServerConfig, TransportConfig};
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

fn make_tls_and_quic_server() -> (ServerConfig, QuinnServerConfig, CertPin) {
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
    cfg.alpn_protocols = vec![HSL_ALPN.to_vec()];
    cfg.max_early_data_size = 0;

    let quic_tls = QuicServerConfig::try_from(cfg.clone()).unwrap();
    let mut quinn_cfg = QuinnServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = TransportConfig::default();
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(None);
    transport.max_concurrent_bidi_streams(4u32.into());
    transport.max_concurrent_uni_streams(4u32.into());
    quinn_cfg.transport_config(Arc::new(transport));

    (cfg, quinn_cfg, pin)
}

async fn read_one_payload<R: AsyncReadExt + Unpin>(r: &mut R) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await.unwrap();
    payload
}

#[test]
fn unix_termios_raw_mode_non_tty_drop_and_panic_restore() {
    // 1. Non-TTY pipe must be rejected with ClientError::NotATty.
    let (r_pipe, w_pipe) = nix::unistd::pipe().expect("pipe");
    let err = TerminalGuard::enter_raw_fds(r_pipe.as_raw_fd(), w_pipe.as_raw_fd())
        .err()
        .expect("pipe must be rejected as non-TTY");
    assert!(matches!(err, ClientError::NotATty));

    // 2. Real PTY: enter raw mode -> verify raw flags -> Drop restores original termios + emits VT_DISABLE_SEQ.
    let ws = Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = openpty(Some(&ws), None).expect("openpty");
    let orig = tcgetattr(&pty.slave).expect("orig termios");
    assert!(orig.local_flags.contains(LocalFlags::ICANON));
    assert!(orig.local_flags.contains(LocalFlags::ECHO));

    {
        let guard =
            TerminalGuard::enter_raw_fds(pty.slave.as_raw_fd(), pty.slave.as_raw_fd()).unwrap();
        let raw = tcgetattr(&pty.slave).expect("raw termios");
        assert!(!raw.local_flags.contains(LocalFlags::ICANON));
        assert!(!raw.local_flags.contains(LocalFlags::ECHO));
        assert!(!raw.local_flags.contains(LocalFlags::ISIG));
        assert_eq!(
            guard.current_size(),
            Some(TerminalSize { cols: 80, rows: 24 })
        );
    }

    let after_drop = tcgetattr(&pty.slave).expect("after drop termios");
    assert_eq!(after_drop.local_flags, orig.local_flags);
    assert_eq!(after_drop.input_flags, orig.input_flags);
    assert_eq!(after_drop.output_flags, orig.output_flags);

    // Confirm VT_DISABLE_SEQ was written to PTY master on drop.
    let mut master_file = std::fs::File::from(pty.master);
    let mut out_buf = vec![0u8; 256];
    let n = master_file.read(&mut out_buf).expect("read VT disable");
    assert!(
        out_buf[..n]
            .windows(VT_DISABLE_SEQ.len())
            .any(|w| w == VT_DISABLE_SEQ),
        "expected VT_DISABLE_SEQ on drop"
    );

    // 3. Panic path restores original termios via installed panic hook.
    let slave_fd = pty.slave.as_raw_fd();
    let panic_res = std::panic::catch_unwind(move || {
        let _guard = TerminalGuard::enter_raw_fds(slave_fd, slave_fd).unwrap();
        let raw = tcgetattr(unsafe { std::os::fd::BorrowedFd::borrow_raw(slave_fd) }).unwrap();
        assert!(!raw.local_flags.contains(LocalFlags::ICANON));
        panic!("simulated crash inside raw mode");
    });
    assert!(panic_res.is_err());

    let after_panic = tcgetattr(&pty.slave).expect("after panic termios");
    assert_eq!(after_panic.local_flags, orig.local_flags);
    assert_eq!(after_panic.input_flags, orig.input_flags);

    // 4. Direct async-signal-safe restore path restores termios cleanly.
    let guard = TerminalGuard::enter_raw_fds(slave_fd, slave_fd).unwrap();
    restore_async_signal_safe();
    let after_sig_restore = tcgetattr(&pty.slave).expect("after signal restore");
    assert_eq!(after_sig_restore.local_flags, orig.local_flags);
    drop(guard);
}

#[tokio::test]
async fn unix_sigwinch_delivers_tiocgwinsz_resize_event() {
    let ws_init = Winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let pty = openpty(Some(&ws_init), None).expect("openpty");
    let guard =
        TerminalGuard::enter_raw_fds(pty.slave.as_raw_fd(), pty.slave.as_raw_fd()).expect("raw");
    assert_eq!(
        query_terminal_size_fd(pty.slave.as_raw_fd()),
        Some(TerminalSize { cols: 80, rows: 24 })
    );

    let mut resize_rx = guard
        .spawn_resize_watcher()
        .expect("SIGWINCH watcher must be available on Unix");

    let ws_next = Winsize {
        ws_row: 43,
        ws_col: 132,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let rc = unsafe { libc::ioctl(pty.master.as_raw_fd(), libc::TIOCSWINSZ, &ws_next) };
    assert_eq!(rc, 0, "TIOCSWINSZ must succeed");
    raise(Signal::SIGWINCH).expect("raise SIGWINCH");

    let received = tokio::time::timeout(Duration::from_secs(2), resize_rx.recv())
        .await
        .expect("SIGWINCH notification must arrive promptly")
        .expect("resize channel must stay open");
    assert_eq!(
        received,
        TerminalSize {
            cols: 132,
            rows: 43
        }
    );
    drop(guard);
}

#[tokio::test]
async fn unix_quic_ll_sigwinch_large_osc52_passthrough_and_reconnect() {
    let (_tls_cfg, quinn_cfg, pin) = make_tls_and_quic_server();
    let endpoint = Endpoint::server(quinn_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    // 256 KiB OSC 52 payload (16+ Stream 2 chunks) sent concurrently with Stream 1 UTF-8 output.
    let clipboard_text = "クリップボード_OK_".repeat(12_000); // ~276 KiB UTF-8
    let expected_osc52 = format_osc52_sequence(&clipboard_text);
    let b64_payload = encode_base64(clipboard_text.as_bytes());
    let (resize_tx, resize_rx) = mpsc::unbounded_channel();
    let resize_tx_srv = resize_tx.clone();
    let current_sim_size = Arc::new(std::sync::Mutex::new(TerminalSize { cols: 80, rows: 24 }));
    let sim_size_srv = Arc::clone(&current_sim_size);
    let osc52_seen = Arc::new(tokio::sync::Notify::new());
    let osc52_seen_srv = Arc::clone(&osc52_seen);

    let srv = tokio::spawn(async move {
        // --- Connection 1: initial auth, Resize(80x24), concurrent Stream 1 + Stream 2, SIGWINCH Resize(120x40), then drop ---
        let conn1 = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send1, mut recv1) = conn1.accept_bi().await.unwrap();

        let mut hello = [0u8; VersionHello::WIRE_LEN];
        recv1.read_exact(&mut hello).await.unwrap();
        send1
            .write_all(
                &VersionAck {
                    accepted: true,
                    server_version: 1,
                }
                .encode(),
            )
            .await
            .unwrap();
        let _auth1 = read_one_payload(&mut recv1).await;
        let ok = Stream1Message::AuthAccepted {
            session_id: 42,
            key_generation: 1,
            conn_seq: 1,
            expect_catchup: false,
            reconnect_key: SecretKey32::new([0x5A; 32]),
        };
        send1
            .write_all(&encode_frame(StreamId::Primary, &ok.encode().unwrap()).unwrap())
            .await
            .unwrap();

        // Expect initial Resize(80x24).
        let init_resize = Stream1Message::decode(&read_one_payload(&mut recv1).await).unwrap();
        assert!(matches!(
            init_resize,
            Stream1Message::Resize {
                cols: 80,
                rows: 24,
                ..
            }
        ));

        // Send Stream 1 UTF-8 chunk with an incomplete multi-byte char split across two frames,
        // while concurrently streaming the large OSC 52 payload on an independent QUIC uni-stream.
        let jp_bytes = "日本語出力テスト\r\n".as_bytes();
        let split_at = 4; // splits inside 2nd Japanese UTF-8 char (3 bytes each)
        let out_a = Stream1Message::PtyOutput {
            seq: 0,
            is_catchup: false,
            data: jp_bytes[..split_at].to_vec(),
        };
        send1
            .write_all(&encode_frame(StreamId::Primary, &out_a.encode().unwrap()).unwrap())
            .await
            .unwrap();

        let mut uni = conn1.open_uni().await.unwrap();
        let total_len = b64_payload.len() as u32;
        let mut offset = 0usize;
        while offset < b64_payload.len() {
            let end = (offset + OSC52_CHUNK_MAX_BYTES).min(b64_payload.len());
            let chunk = Stream2Message::Osc52Chunk {
                transfer_id: 1,
                offset: offset as u32,
                total_len,
                data: b64_payload[offset..end].to_vec(),
            };
            uni.write_all(&encode_frame(StreamId::Clipboard, &chunk.encode().unwrap()).unwrap())
                .await
                .unwrap();
            offset = end;
        }
        uni.finish().unwrap();

        let out_b = Stream1Message::PtyOutput {
            seq: split_at as u64,
            is_catchup: false,
            data: jp_bytes[split_at..].to_vec(),
        };
        send1
            .write_all(&encode_frame(StreamId::Primary, &out_b.encode().unwrap()).unwrap())
            .await
            .unwrap();

        // Wait until client finishes receiving the entire 256 KiB Stream 2 uni-stream before
        // triggering resize & simulated drop (so conn1.close() doesn't abort in-flight QUIC packets).
        tokio::time::timeout(Duration::from_secs(3), osc52_seen_srv.notified())
            .await
            .expect("client must receive complete Stream 2 OSC 52 before drop");

        // Trigger event-driven resize (120x40) and update simulated TIOCGWINSZ size.
        *sim_size_srv.lock().unwrap() = TerminalSize {
            cols: 120,
            rows: 40,
        };
        resize_tx_srv
            .send(TerminalSize {
                cols: 120,
                rows: 40,
            })
            .unwrap();
        let live_resize = Stream1Message::decode(&read_one_payload(&mut recv1).await).unwrap();
        assert!(matches!(
            live_resize,
            Stream1Message::Resize {
                cols: 120,
                rows: 40,
                ..
            }
        ));

        // Simulate abrupt network drop (close QUIC stream cleanly -> triggers client reconnect).
        send1.finish().unwrap();
        conn1.close(0u32.into(), b"simulate_drop");

        // --- Connection 2: automatic AuthReconnect + Catchup + Resize(120x40) + SessionExited(0) ---
        let conn2 = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send2, mut recv2) = conn2.accept_bi().await.unwrap();
        recv2.read_exact(&mut hello).await.unwrap();
        send2
            .write_all(
                &VersionAck {
                    accepted: true,
                    server_version: 1,
                }
                .encode(),
            )
            .await
            .unwrap();
        let r1 = Stream1Message::decode(&read_one_payload(&mut recv2).await).unwrap();
        assert!(matches!(
            r1,
            Stream1Message::AuthReconnect {
                session_id: 42,
                key_generation: 1,
                ..
            }
        ));
        let ch = Stream1Message::AuthChallenge {
            nonce: [0x11; 32],
            session_id: 42,
            key_generation: 1,
        };
        send2
            .write_all(&encode_frame(StreamId::Primary, &ch.encode().unwrap()).unwrap())
            .await
            .unwrap();
        let _proof = read_one_payload(&mut recv2).await;

        for m in [
            Stream1Message::InputAck {
                last_applied_input_seq: 0,
            },
            Stream1Message::PtyOutput {
                seq: jp_bytes.len() as u64,
                is_catchup: true,
                data: b"RECONNECTED_OK".to_vec(),
            },
            Stream1Message::CatchupEnd {
                ctrl_seq: 1,
                head_seq: jp_bytes.len() as u64 + 14,
            },
        ] {
            send2
                .write_all(&encode_frame(StreamId::Primary, &m.encode().unwrap()).unwrap())
                .await
                .unwrap();
        }

        // Client MUST re-send latest Resize(120x40) AFTER CatchupEnd.
        let post_resize = Stream1Message::decode(&read_one_payload(&mut recv2).await).unwrap();
        assert!(matches!(
            post_resize,
            Stream1Message::Resize {
                cols: 120,
                rows: 40,
                ..
            }
        ));

        let exit_msg = Stream1Message::SessionExited {
            ctrl_seq: 2,
            exit_code: 0,
        };
        send2
            .write_all(&encode_frame(StreamId::Primary, &exit_msg.encode().unwrap()).unwrap())
            .await
            .unwrap();
        send2.finish().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let (_input_tx, input_rx) = mpsc::unbounded_channel();
    let cfg = FallbackConfig {
        quic_timeout: Duration::from_secs(2),
        tcp_tls_timeout: Duration::from_secs(2),
        tcp_auth_timeout: Duration::from_secs(2),
        dead_timeout: Duration::from_secs(5),
    };
    let mut rendered = Vec::new();
    let expected_len = expected_osc52.len();
    let mut notified_osc = false;
    let (code, kind) = run_resilient_session_with_resize(
        addr,
        pin,
        SecretBytes::new(vec![7; 16]),
        false,
        cfg,
        input_rx,
        Some(resize_rx),
        |chunk| {
            rendered.extend_from_slice(chunk);
            if !notified_osc && chunk.len() >= expected_len {
                notified_osc = true;
                osc52_seen.notify_one();
            }
            Ok(())
        },
        || Some(*current_sim_size.lock().unwrap()),
        |_| {},
    )
    .await
    .expect("Unix L->L QUIC session with OSC 52 and reconnect must succeed");

    assert_eq!(code, 0);
    assert_eq!(kind, TransportKind::Quic);

    // Verify large OSC 52 sequence appeared intact with zero Stream 1 bytes interleaved inside it.
    let osc_pos = rendered
        .windows(expected_osc52.len())
        .position(|w| w == expected_osc52.as_slice())
        .expect("complete unbroken OSC 52 passthrough sequence must appear in stdout");
    // Strip the intact OSC 52 block and confirm all Stream 1 UTF-8 bytes are completely intact.
    let mut stream1_only = Vec::new();
    stream1_only.extend_from_slice(&rendered[..osc_pos]);
    stream1_only.extend_from_slice(&rendered[osc_pos + expected_osc52.len()..]);
    let stream1_text = String::from_utf8(stream1_only).expect("Stream 1 must remain valid UTF-8");
    assert!(
        stream1_text.contains("日本語出力テスト\r\n"),
        "missing Stream 1 UTF-8: {stream1_text:?}"
    );
    assert!(
        stream1_text.contains("RECONNECTED_OK"),
        "missing reconnect catchup: {stream1_text:?}"
    );

    srv.await.unwrap();
}
