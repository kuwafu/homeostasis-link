use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hsl_proto::{
    CertPin, FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, PROTOCOL_VERSION, SecretBytes,
    Stream1Message, StreamId, VersionAck, VersionHello, build_pinned_client_config, encode_frame,
};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, RecvStream, SendStream, TransportConfig};
use tokio::sync::mpsc;

use crate::batch::OutputBatcher;
use crate::error::ClientError;
use crate::escape::{EscapeFilter, EscapeOutcome};
use crate::terminal::{RESIZE_POLL_INTERVAL, TerminalSize};

/// Parse a 64-character hexadecimal SHA-256 certificate pin (case-insensitive).
pub fn parse_pin_hex(hex: &str) -> Result<CertPin, ClientError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(ClientError::InvalidPin(
            "expected 64-character SHA-256 hex string",
        ));
    }
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let hi = hex_nibble(trimmed.as_bytes()[i * 2])
            .ok_or(ClientError::InvalidPin("invalid hex character"))?;
        let lo = hex_nibble(trimmed.as_bytes()[i * 2 + 1])
            .ok_or(ClientError::InvalidPin("invalid hex character"))?;
        *slot = (hi << 4) | lo;
    }
    Ok(CertPin::new(bytes))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Build a `quinn::ClientConfig` enforcing TLS 1.3 SHA-256 pinning, fixed ALPN,
/// `max_early_data_size = 0`, `initial_mtu = 1200`, and disabled PMTUD.
pub fn build_quinn_client_config(pin: CertPin) -> Result<QuinnClientConfig, ClientError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = build_pinned_client_config(pin, provider)?;
    let quic_tls = QuicClientConfig::try_from(tls_cfg)?;
    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_tls));

    let mut transport = TransportConfig::default();
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(None);
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    transport.max_idle_timeout(Some(Duration::from_secs(15).try_into()?));
    client_cfg.transport_config(Arc::new(transport));

    Ok(client_cfg)
}

async fn write_frame_async(
    send: &mut SendStream,
    stream: StreamId,
    payload: &[u8],
) -> Result<(), ClientError> {
    let encoded = encode_frame(stream, payload)?;
    send.write_all(&encoded).await?;
    Ok(())
}

async fn read_frame_async(recv: &mut RecvStream) -> Result<Option<Frame>, ClientError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(ClientError::ReadExact(e)),
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ClientError::Proto(hsl_proto::ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_PAYLOAD_LEN,
        }));
    }
    let stream = StreamId::from_u8(header[4])?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(Some(Frame { stream, payload }))
}

/// Open a QUIC connection, negotiate protocol version, and relay terminal I/O until exit.
///
/// Returns the remote process exit code carried by `Stream1Message::SessionExited`.
pub async fn run_quic_session<FWrite, FSize>(
    addr: SocketAddr,
    pin: CertPin,
    input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    write_out: FWrite,
    get_size: FSize,
) -> Result<i32, ClientError>
where
    FWrite: FnMut(&[u8]) -> std::io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
{
    run_quic_session_with_resize(addr, pin, input_rx, None, write_out, get_size).await
}

/// Same as [`run_quic_session`], with optional event-driven `resize_rx` (`SIGWINCH` on Unix).
pub async fn run_quic_session_with_resize<FWrite, FSize>(
    addr: SocketAddr,
    pin: CertPin,
    input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    resize_rx: Option<mpsc::UnboundedReceiver<TerminalSize>>,
    write_out: FWrite,
    get_size: FSize,
) -> Result<i32, ClientError>
where
    FWrite: FnMut(&[u8]) -> std::io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
{
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("valid ipv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(build_quinn_client_config(pin)?);

    // Dummy SNI is permitted because identity is verified by SHA-256 cert pin + TLS 1.3 signature.
    let conn = endpoint.connect(addr, "hsl.local")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    // 1. Protocol version negotiation.
    let hello = VersionHello::current();
    send.write_all(&hello.encode()).await?;
    let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
    recv.read_exact(&mut ack_buf).await?;
    let ack = VersionAck::decode(&ack_buf)?;
    if !ack.accepted {
        return Err(ClientError::ProtocolRejected {
            server_version: ack.server_version,
            client_version: PROTOCOL_VERSION,
        });
    }

    relay_loop(
        conn, endpoint, send, recv, input_rx, resize_rx, write_out, get_size,
    )
    .await
}

/// Open a QUIC connection, negotiate version, authenticate via one-time token, and relay I/O.
pub async fn run_authenticated_quic_session<FWrite, FSize>(
    addr: SocketAddr,
    pin: CertPin,
    token: SecretBytes,
    force: bool,
    input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    write_out: FWrite,
    get_size: FSize,
) -> Result<i32, ClientError>
where
    FWrite: FnMut(&[u8]) -> std::io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
{
    let bind_addr: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("valid ipv6 unspecified")
    } else {
        "0.0.0.0:0".parse().expect("valid ipv4 unspecified")
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(build_quinn_client_config(pin)?);

    let conn = endpoint.connect(addr, "hsl.local")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    // 1. Version negotiation.
    send.write_all(&VersionHello::current().encode()).await?;
    let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
    recv.read_exact(&mut ack_buf).await?;
    let ack = VersionAck::decode(&ack_buf)?;
    if !ack.accepted {
        return Err(ClientError::ProtocolRejected {
            server_version: ack.server_version,
            client_version: PROTOCOL_VERSION,
        });
    }

    // 2. Authenticate with one-time bootstrap token (never logged or passed via argv).
    let auth_msg = Stream1Message::AuthToken { token, force };
    write_frame_async(&mut send, StreamId::Primary, &auth_msg.encode()?).await?;
    let Some(frame) = read_frame_async(&mut recv).await? else {
        return Err(ClientError::AuthRejected(
            hsl_proto::DisconnectReason::AuthRejected,
        ));
    };
    match Stream1Message::decode(&frame.payload)? {
        Stream1Message::AuthAccepted { .. } => {}
        Stream1Message::AuthRejected { reason } => {
            conn.close(0u32.into(), b"auth_rejected");
            endpoint.wait_idle().await;
            return Err(ClientError::AuthRejected(reason));
        }
        _ => {
            return Err(ClientError::AuthRejected(
                hsl_proto::DisconnectReason::InvalidMessage,
            ));
        }
    }

    relay_loop(
        conn, endpoint, send, recv, input_rx, None, write_out, get_size,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_loop<FWrite, FSize>(
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    mut send: SendStream,
    mut recv: RecvStream,
    mut input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut resize_rx: Option<mpsc::UnboundedReceiver<TerminalSize>>,
    mut write_out: FWrite,
    mut get_size: FSize,
) -> Result<i32, ClientError>
where
    FWrite: FnMut(&[u8]) -> std::io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
{
    // Send initial terminal size.
    let mut ctrl_seq: u64 = 0;
    let mut last_size = get_size();
    if let Some(size) = last_size {
        ctrl_seq += 1;
        let msg = Stream1Message::Resize {
            ctrl_seq,
            cols: size.cols,
            rows: size.rows,
        };
        write_frame_async(&mut send, StreamId::Primary, &msg.encode()?).await?;
    }

    // Dedicated reader task ensures `read_frame_async` is never dropped mid-frame inside `select!`.
    let (s1_tx, mut s1_rx) = mpsc::channel::<Result<Option<Frame>, ClientError>>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_frame_async(&mut recv).await;
            let stop = !matches!(res, Ok(Some(_)));
            if s1_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    // Relay loop: Leading-edge 16 ms UTF-8 batching, deferred `Enter -> ~.` FSM, srWindow polling.
    let mut input_seq: u64 = 0;
    let mut batcher = OutputBatcher::new();
    let mut escape = EscapeFilter::new();
    let mut resize_tick = tokio::time::interval(RESIZE_POLL_INTERVAL);
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut exit_code: i32 = 0;
    let mut loop_err: Option<ClientError> = None;

    loop {
        let flush_sleep = async {
            match batcher.next_deadline() {
                Some(deadline) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        let poll_resize = resize_rx.is_none();
        tokio::select! {
            maybe_frame = s1_rx.recv() => {
                let frame_res = match maybe_frame {
                    Some(res) => res,
                    None => Ok(None),
                };
                match frame_res {
                    Ok(Some(frame)) if frame.stream == StreamId::Primary => {
                        match Stream1Message::decode(&frame.payload)? {
                            Stream1Message::PtyOutput { data, .. } => {
                                if let Some(chunk) = batcher.push(&data, Instant::now()) {
                                    write_out(&chunk)?;
                                }
                            }
                            Stream1Message::SessionExited { exit_code: code, .. } => {
                                exit_code = code;
                                if let Some(rest) = batcher.flush_all(Instant::now()) {
                                    write_out(&rest)?;
                                }
                                let _ = send.finish();
                                conn.close(0u32.into(), b"exit");
                                break;
                            }
                            Stream1Message::Disconnect { .. } => {
                                if let Some(rest) = batcher.flush_all(Instant::now()) {
                                    write_out(&rest)?;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        if let Some(rest) = batcher.flush_all(Instant::now()) {
                            write_out(&rest)?;
                        }
                        break;
                    }
                    Err(err) => {
                        loop_err = Some(err);
                        break;
                    }
                }
            }
            () = flush_sleep => {
                if let Some(chunk) = batcher.flush_if_due(Instant::now()) {
                    write_out(&chunk)?;
                }
            }
            maybe_input = input_rx.recv() => {
                match maybe_input {
                    Some(data) if !data.is_empty() => {
                        match escape.feed(&data) {
                            EscapeOutcome::Forward(bytes) => {
                                if !bytes.is_empty() {
                                    input_seq += 1;
                                    let msg = Stream1Message::Input { input_seq, data: bytes };
                                    write_frame_async(&mut send, StreamId::Primary, &msg.encode()?).await?;
                                }
                            }
                            EscapeOutcome::Disconnect { forward_before_disconnect } => {
                                if !forward_before_disconnect.is_empty() {
                                    input_seq += 1;
                                    let msg = Stream1Message::Input {
                                        input_seq,
                                        data: forward_before_disconnect,
                                    };
                                    let _ = write_frame_async(&mut send, StreamId::Primary, &msg.encode()?).await;
                                }
                                let _ = send.finish();
                                conn.close(0u32.into(), b"escape");
                                break;
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        let _ = send.finish();
                        break;
                    }
                }
            }
            maybe_resize = async {
                match resize_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_resize {
                    Some(size) if Some(size) != last_size => {
                        last_size = Some(size);
                        ctrl_seq += 1;
                        let msg = Stream1Message::Resize {
                            ctrl_seq,
                            cols: size.cols,
                            rows: size.rows,
                        };
                        write_frame_async(&mut send, StreamId::Primary, &msg.encode()?).await?;
                    }
                    Some(_) => {}
                    None => {
                        resize_rx = None;
                    }
                }
            }
            _ = async {
                if poll_resize {
                    resize_tick.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let current = get_size();
                if current.is_some() && current != last_size {
                    last_size = current;
                    if let Some(size) = current {
                        ctrl_seq += 1;
                        let msg = Stream1Message::Resize {
                            ctrl_seq,
                            cols: size.cols,
                            rows: size.rows,
                        };
                        write_frame_async(&mut send, StreamId::Primary, &msg.encode()?).await?;
                    }
                }
            }
        }
    }

    reader_task.abort();
    endpoint.wait_idle().await;
    if let Some(err) = loop_err {
        return Err(err);
    }
    Ok(exit_code)
}
