use hsl_server::ringbuf::{DEFAULT_RING_CAPACITY, GAP_RECOVERY_SEQ, OutputRingBuffer, ReadChunk};

#[test]
fn ringbuf_basic_sequential_and_wraparound_gap() {
    assert_eq!(DEFAULT_RING_CAPACITY, 32 * 1024 * 1024);

    let mut rb = OutputRingBuffer::with_capacity(8);
    assert_eq!(rb.read_from(0, 16), ReadChunk::Empty);

    rb.push(b"abcd");
    assert_eq!(
        rb.read_from(0, 2),
        ReadChunk::Data {
            seq: 0,
            data: b"ab".to_vec()
        }
    );
    assert_eq!(
        rb.read_from(2, 16),
        ReadChunk::Data {
            seq: 2,
            data: b"cd".to_vec()
        }
    );

    // Overwrite oldest 2 bytes ("ab") by pushing 6 more bytes ("efghij").
    rb.push(b"efghij");
    assert_eq!(rb.head_seq(), 10);
    assert_eq!(rb.oldest_seq(), 2);

    assert_eq!(
        rb.read_from(0, 16),
        ReadChunk::Gap {
            next_seq: 2,
            dropped_bytes: 2,
            recovery_prefix: GAP_RECOVERY_SEQ,
        }
    );
    assert_eq!(
        rb.read_from(2, 16),
        ReadChunk::Data {
            seq: 2,
            data: b"cdefghij".to_vec()
        }
    );
}

#[test]
fn ringbuf_gap_aligns_to_utf8_boundary() {
    let mut rb = OutputRingBuffer::with_capacity(6);
    // "あ" = [0xE3, 0x81, 0x82] (3 bytes), "い" = [0xE3, 0x81, 0x84] (3 bytes)
    // "ab" pushes out the first 2 bytes of "あ", leaving continuation byte 0x82 at oldest_seq=2.
    rb.push("あい".as_bytes());
    rb.push(b"ab");
    assert_eq!(rb.oldest_seq(), 2);

    match rb.read_from(0, 16) {
        ReadChunk::Gap {
            next_seq,
            dropped_bytes,
            recovery_prefix,
        } => {
            assert_eq!(next_seq, 3, "must skip trailing 0x82 continuation byte");
            assert_eq!(dropped_bytes, 3);
            assert_eq!(recovery_prefix, GAP_RECOVERY_SEQ);
        }
        other => panic!("expected Gap, got {other:?}"),
    }

    match rb.read_from(3, 16) {
        ReadChunk::Data { seq, data } => {
            assert_eq!(seq, 3);
            assert_eq!(std::str::from_utf8(&data).expect("valid utf8"), "いab");
        }
        other => panic!("expected Data, got {other:?}"),
    }
}

#[test]
fn ringbuf_oversized_push_and_32mib_wrap() {
    let mut small = OutputRingBuffer::with_capacity(4);
    small.push(b"0123456789");
    assert_eq!(small.oldest_seq(), 6);
    assert_eq!(
        small.read_from(6, 10),
        ReadChunk::Data {
            seq: 6,
            data: b"6789".to_vec()
        }
    );

    let mut full = OutputRingBuffer::new();
    let chunk = vec![b'x'; 1024 * 1024]; // 1 MiB
    for _ in 0..33 {
        full.push(&chunk);
    }
    assert_eq!(full.head_seq(), 33 * 1024 * 1024);
    assert_eq!(full.oldest_seq(), 1024 * 1024);
    assert_eq!(
        full.read_from(0, 16),
        ReadChunk::Gap {
            next_seq: 1024 * 1024,
            dropped_bytes: 1024 * 1024,
            recovery_prefix: GAP_RECOVERY_SEQ,
        }
    );
}

#[cfg(unix)]
mod quic_e2e {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use hsl_proto::{
        CertPin, Stream1Message, StreamId, VersionAck, VersionHello, build_pinned_client_config,
        encode_frame,
    };
    use hsl_server::cert::generate_ephemeral_cert;
    use hsl_server::pty::PtyLaunch;
    use hsl_server::quic::{build_quinn_server_config, handle_connection, read_frame_async};
    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Endpoint};

    async fn spawn_test_server(
        launch: PtyLaunch,
    ) -> (SocketAddr, CertPin, tokio::task::JoinHandle<()>) {
        let generated = generate_ephemeral_cert().expect("generate ephemeral cert");
        let pin = generated.pin;
        let server_cfg = build_quinn_server_config(generated.tls_config).expect("quinn cfg");
        let endpoint =
            Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).expect("bind loopback");
        let addr = endpoint.local_addr().expect("local addr");

        let handle = tokio::spawn(async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(conn) = incoming.await
            {
                let _ = handle_connection(conn, launch).await;
            }
        });

        (addr, pin, handle)
    }

    fn make_client_endpoint(pin: CertPin) -> Endpoint {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = build_pinned_client_config(pin, provider).expect("client tls cfg");
        let quic_tls = QuicClientConfig::try_from(tls_cfg).expect("quic tls cfg");
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client ep");
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic_tls)));
        endpoint
    }

    async fn run_command_over_quic(program: &str, args: &[&str]) -> (i32, Vec<u8>) {
        let launch = PtyLaunch::Command {
            program: program.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
        };
        let (addr, pin, server_task) = spawn_test_server(launch).await;
        let client_ep = make_client_endpoint(pin);
        let conn = client_ep
            .connect(addr, "hsl.local")
            .expect("connect")
            .await
            .expect("handshake");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");

        send.write_all(&VersionHello::current().encode())
            .await
            .expect("send hello");
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        recv.read_exact(&mut ack_buf).await.expect("read ack");
        assert!(VersionAck::decode(&ack_buf).expect("decode ack").accepted);

        let mut output = Vec::new();
        let mut exit_code = -1;
        while let Some(frame) = read_frame_async(&mut recv).await.expect("read frame") {
            assert_eq!(frame.stream, StreamId::Primary);
            match Stream1Message::decode(&frame.payload).expect("decode msg") {
                Stream1Message::PtyOutput { data, .. } => output.extend_from_slice(&data),
                Stream1Message::SessionExited {
                    exit_code: code, ..
                } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }

        conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        (exit_code, output)
    }

    #[tokio::test]
    async fn e2e_exit_code_propagation() {
        let (code, _out) = run_command_over_quic("/bin/sh", &["-c", "exit 42"]).await;
        assert_eq!(code, 42);
    }

    #[tokio::test]
    async fn e2e_yes_pipe_head_terminates_cleanly() {
        let (code, out) = tokio::time::timeout(
            Duration::from_secs(10),
            run_command_over_quic("/bin/sh", &["-c", "yes | head -n 5000"]),
        )
        .await
        .expect("yes | head must not hang or run away");

        assert_eq!(code, 0);
        let line_count = out.iter().filter(|&&b| b == b'\n').count();
        assert_eq!(line_count, 5000, "expected exactly 5000 lines");
    }

    #[tokio::test]
    async fn e2e_interactive_input_and_exit() {
        let launch = PtyLaunch::Command {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "read line; echo GOT:$line; exit 7".to_string(),
            ],
        };
        let (addr, pin, server_task) = spawn_test_server(launch).await;
        let client_ep = make_client_endpoint(pin);
        let conn = client_ep
            .connect(addr, "hsl.local")
            .expect("connect")
            .await
            .expect("handshake");
        let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");

        send.write_all(&VersionHello::current().encode())
            .await
            .expect("send hello");
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        recv.read_exact(&mut ack_buf).await.expect("read ack");

        let input = Stream1Message::Input {
            input_seq: 1,
            data: b"hello-hsl\n".to_vec(),
        };
        let wire =
            encode_frame(StreamId::Primary, &input.encode().expect("encode")).expect("frame");
        send.write_all(&wire).await.expect("write input");

        let output = Arc::new(Mutex::new(Vec::new()));
        let mut exit_code = -1;
        while let Some(frame) = read_frame_async(&mut recv).await.expect("read frame") {
            match Stream1Message::decode(&frame.payload).expect("decode") {
                Stream1Message::PtyOutput { data, .. } => {
                    output.lock().unwrap().extend_from_slice(&data);
                }
                Stream1Message::SessionExited {
                    exit_code: code, ..
                } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }

        let text = String::from_utf8_lossy(&output.lock().unwrap()).into_owned();
        assert!(
            text.contains("GOT:hello-hsl"),
            "unexpected output: {text:?}"
        );
        assert_eq!(exit_code, 7);

        conn.close(0u32.into(), b"done");
        client_ep.wait_idle().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn e2e_wrong_pin_is_rejected() {
        let (addr, _pin, server_task) = spawn_test_server(PtyLaunch::Command {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exit 0".to_string()],
        })
        .await;

        let wrong_pin = CertPin::new([0xff; 32]);
        let client_ep = make_client_endpoint(wrong_pin);
        let res = client_ep.connect(addr, "hsl.local").expect("connect").await;
        assert!(res.is_err(), "wrong SHA-256 pin MUST fail QUIC handshake");
        server_task.abort();
    }
}
