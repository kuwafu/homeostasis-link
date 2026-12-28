use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hsl_proto::{
    CertPin, DEFAULT_OSC52_TIMEOUT, DisconnectReason, FRAME_HEADER_LEN, Frame,
    MAX_FRAME_PAYLOAD_LEN, Osc52Demux, Osc52Event, PROTOCOL_VERSION, SecretBytes, SecretKey32,
    Stream1Message, Stream2Message, StreamId, VersionAck, VersionHello, build_pinned_client_config,
    encode_frame, sign_challenge,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::batch::OutputBatcher;
use crate::catchup::{CatchupQueryFilter, sanitize_control_chars};
use crate::clipboard::{Osc52Reassembler, deliver_clipboard_output};
use crate::error::ClientError;
use crate::escape::{EscapeFilter, EscapeOutcome};
use crate::health::{
    DEAD_TIMEOUT, PendingInputBuffer, PendingPushError, ReconnectBackoff, SleepDetector,
    adaptive_keepalive_interval,
};
use crate::quic::build_quinn_client_config;
use crate::roaming::{bind_ephemeral_udp, rebind_quic_endpoint};
use crate::terminal::{RESIZE_POLL_INTERVAL, TerminalSize};

/// Default QUIC no-response window before explicit cancel and serial TLS-TCP fallback (2.5 s).
pub const QUIC_FALLBACK_TIMEOUT: Duration = Duration::from_millis(2500);

/// Local synthetic recovery sequence emitted after `OutputGap` (never counted in `last_received_seq`).
const GAP_RECOVERY_SEQ: &[u8] = b"\x18\x1b\\\x1b[0m";

/// First fallback timeout stage: TLS 1.3 handshake over TCP (5 s).
pub const TCP_TLS_TIMEOUT: Duration = Duration::from_secs(5);

/// Second fallback timeout stage: version negotiation + auth completion (4 s).
pub const TCP_AUTH_TIMEOUT: Duration = Duration::from_secs(4);

/// Transport selected for the active connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Quic,
    TcpTls,
}

/// Configurable timeouts for serial fallback (tests may supply shorter values).
#[derive(Debug, Clone, Copy)]
pub struct FallbackConfig {
    pub quic_timeout: Duration,
    pub tcp_tls_timeout: Duration,
    pub tcp_auth_timeout: Duration,
    pub dead_timeout: Duration,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            quic_timeout: QUIC_FALLBACK_TIMEOUT,
            tcp_tls_timeout: TCP_TLS_TIMEOUT,
            tcp_auth_timeout: TCP_AUTH_TIMEOUT,
            dead_timeout: DEAD_TIMEOUT,
        }
    }
}

/// Returns `true` only when the server's disconnect reason permits automatic reconnection.
///
/// Fatal codes such as `REPLACED_BY_NEW_CLIENT`, `TLS_PIN_MISMATCH`, `AUTH_REJECTED`, and
/// `NOT_FOUND` always return `false` to prevent ping-pong reconnect loops.
pub const fn should_reconnect(reason: DisconnectReason) -> bool {
    reason.is_retryable()
}

/// Active transport stream pair plus transport metadata.
pub enum ConnectedStream {
    Quic {
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    TcpTls {
        stream: Box<tokio_rustls::client::TlsStream<TcpStream>>,
    },
}

impl ConnectedStream {
    pub fn kind(&self) -> TransportKind {
        match self {
            Self::Quic { .. } => TransportKind::Quic,
            Self::TcpTls { .. } => TransportKind::TcpTls,
        }
    }
}

fn ensure_connectable_addr(addr: SocketAddr) -> Result<(), ClientError> {
    if addr.ip().is_unspecified() {
        return Err(ClientError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to connect to unspecified address {addr} (specify a concrete IP/host)"
            ),
        )));
    }
    Ok(())
}

/// Serial late fallback:
/// 1. Try QUIC (UDP) up to `cfg.quic_timeout` (default 2.5 s).
/// 2. On timeout or failure, explicitly cancel/close the QUIC attempt.
/// 3. Connect via plain TLS 1.3 over TCP (`TCP_NODELAY` enabled, SHA-256 pin + ALPN + TLS 1.3).
pub async fn connect_serial_fallback(
    addr: SocketAddr,
    pin: CertPin,
    cfg: FallbackConfig,
) -> Result<ConnectedStream, ClientError> {
    ensure_connectable_addr(addr)?;
    // Stage 1: QUIC primary attempt.
    let udp = bind_ephemeral_udp(addr)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        udp,
        quinn::default_runtime().expect("tokio runtime"),
    )?;
    let mut ep = endpoint;
    ep.set_default_client_config(build_quinn_client_config(pin)?);

    let quic_attempt = tokio::time::timeout(cfg.quic_timeout, async {
        let conn = ep.connect(addr, "hsl.local")?.await?;
        let (send, recv) = conn.open_bi().await?;
        Ok::<_, ClientError>((conn, send, recv))
    })
    .await;

    if let Ok(Ok((conn, send, recv))) = quic_attempt {
        return Ok(ConnectedStream::Quic {
            endpoint: ep,
            conn,
            send,
            recv,
        });
    }

    // Explicit cancellation of QUIC attempt BEFORE starting serial TCP fallback.
    ep.close(0u32.into(), b"fallback_to_tcp");
    drop(ep);

    // Stage 2: Serial TLS 1.3 over TCP fallback (no WebSocket).
    connect_tcp_tls_fallback(addr, pin, cfg).await
}

/// Connect via plain TLS 1.3 over TCP with a SINGLE shared deadline covering both
/// TCP connect and TLS handshake (`cfg.tcp_tls_timeout`).
pub async fn connect_tcp_tls_fallback(
    addr: SocketAddr,
    pin: CertPin,
    cfg: FallbackConfig,
) -> Result<ConnectedStream, ClientError> {
    ensure_connectable_addr(addr)?;
    let deadline = tokio::time::Instant::now() + cfg.tcp_tls_timeout;
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            ClientError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect timeout",
            ))
        })??;
    tcp.set_nodelay(true)?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = Arc::new(build_pinned_client_config(pin, provider)?);
    let connector = TlsConnector::from(tls_cfg);
    let sni = ServerName::try_from("hsl.local").expect("valid dummy sni");
    let tls_stream = tokio::time::timeout_at(deadline, connector.connect(sni, tcp))
        .await
        .map_err(|_| {
            ClientError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timeout",
            ))
        })??;

    Ok(ConnectedStream::TcpTls {
        stream: Box::new(tls_stream),
    })
}

/// Rebind an existing QUIC endpoint to a fresh ephemeral port and attempt reconnection.
/// On failure, explicitly closes the endpoint so the caller can fall back serially to TLS-TCP.
async fn try_rebind_and_reconnect_quic(
    endpoint: quinn::Endpoint,
    addr: SocketAddr,
    cfg: FallbackConfig,
) -> Result<ConnectedStream, ClientError> {
    if let Err(err) = rebind_quic_endpoint(&endpoint, addr) {
        endpoint.close(0u32.into(), b"rebind_failed");
        return Err(err);
    }

    let attempt = tokio::time::timeout(cfg.quic_timeout, async {
        let conn = endpoint.connect(addr, "hsl.local")?.await?;
        let (send, recv) = conn.open_bi().await?;
        Ok::<_, ClientError>((conn, send, recv))
    })
    .await;

    if let Ok(Ok((conn, send, recv))) = attempt {
        return Ok(ConnectedStream::Quic {
            endpoint,
            conn,
            send,
            recv,
        });
    }

    endpoint.close(0u32.into(), b"rebind_timeout_fallback_to_tcp");
    Err(ClientError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "QUIC rebind reconnect timed out",
    )))
}

async fn write_frame_io<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream: StreamId,
    payload: &[u8],
) -> Result<(), ClientError> {
    let encoded = encode_frame(stream, payload)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame_io<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>, ClientError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ClientError::Io(err)),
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
    reader.read_exact(&mut payload).await?;
    Ok(Some(Frame { stream, payload }))
}

/// Persistent reconnect credentials held strictly in memory (`ZeroizeOnDrop`).
pub struct ReconnectCredentials {
    pub session_id: u64,
    pub key_generation: u64,
    pub conn_seq: u64,
    pub reconnect_key: SecretKey32,
}

/// Run a resilient session supporting initial token auth, serial QUIC->TCP fallback,
/// strict-order reconnect (`auth -> IS_CATCHUP + CatchupEnd -> TIOCSWINSZ`),
/// `input_seq` ACK replay deduplication, adaptive keepalive, sleep wake detection,
/// and fatal disconnect termination without ping-pong loops.
#[allow(clippy::too_many_arguments)]
pub async fn run_resilient_session<FWrite, FSize, FKitty>(
    addr: SocketAddr,
    pin: CertPin,
    initial_token: SecretBytes,
    force: bool,
    cfg: FallbackConfig,
    input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    write_out: FWrite,
    get_size: FSize,
    on_kitty: FKitty,
) -> Result<(i32, TransportKind), ClientError>
where
    FWrite: FnMut(&[u8]) -> io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
    FKitty: FnMut(bool),
{
    run_resilient_session_with_resize(
        addr,
        pin,
        initial_token,
        force,
        cfg,
        input_rx,
        None,
        write_out,
        get_size,
        on_kitty,
    )
    .await
}

/// Same as [`run_resilient_session`], accepting an optional event-driven `resize_rx`
/// (used on Unix via `SIGWINCH` -> `TIOCGWINSZ`; when `None`, falls back to periodic polling).
#[allow(clippy::too_many_arguments)]
pub async fn run_resilient_session_with_resize<FWrite, FSize, FKitty>(
    addr: SocketAddr,
    pin: CertPin,
    initial_token: SecretBytes,
    force: bool,
    cfg: FallbackConfig,
    mut input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut resize_rx: Option<mpsc::UnboundedReceiver<TerminalSize>>,
    mut write_out: FWrite,
    mut get_size: FSize,
    mut on_kitty: FKitty,
) -> Result<(i32, TransportKind), ClientError>
where
    FWrite: FnMut(&[u8]) -> io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
    FKitty: FnMut(bool),
{
    let mut creds: Option<ReconnectCredentials> = None;
    let mut token_opt = Some(initial_token);
    let mut pending_inputs = PendingInputBuffer::new();
    let mut catchup_filter = CatchupQueryFilter::new();
    let mut escape = EscapeFilter::new();
    let mut backoff = ReconnectBackoff::default();
    let mut sleep_detector = SleepDetector::now();
    let mut disconnected_at: Option<Instant> = None;
    let mut last_received_seq: u64 = 0;
    let mut prev_quic_ep: Option<quinn::Endpoint> = None;

    let result = loop {
        // On QUIC stall, try rebind() onto a fresh ephemeral port before falling back to TLS-TCP.
        let connect_res = if let Some(ep) = prev_quic_ep.take() {
            match try_rebind_and_reconnect_quic(ep, addr, cfg).await {
                Ok(s) => Ok(s),
                Err(_) => connect_tcp_tls_fallback(addr, pin, cfg).await,
            }
        } else {
            connect_serial_fallback(addr, pin, cfg).await
        };

        let stream = match connect_res {
            Ok(s) => s,
            Err(err) => {
                if creds.is_none() {
                    break Err(err);
                }
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    pending_inputs.confirm_dead();
                    break Err(err);
                }
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        let last_kind = stream.kind();

        let (step_result, maybe_quic_ep) = match stream {
            ConnectedStream::Quic {
                endpoint,
                conn,
                send,
                recv,
            } => {
                let res = drive_stream(
                    recv,
                    send,
                    Some(conn.clone()),
                    &mut creds,
                    &mut token_opt,
                    force,
                    cfg,
                    &mut pending_inputs,
                    &mut catchup_filter,
                    &mut escape,
                    &mut sleep_detector,
                    &mut disconnected_at,
                    &mut backoff,
                    &mut last_received_seq,
                    &mut input_rx,
                    &mut resize_rx,
                    &mut write_out,
                    &mut get_size,
                    &mut on_kitty,
                )
                .await;
                conn.close(0u32.into(), b"closing");
                (res, Some(endpoint))
            }
            ConnectedStream::TcpTls { stream } => {
                let (reader, writer) = tokio::io::split(*stream);
                let res = drive_stream(
                    reader,
                    writer,
                    None,
                    &mut creds,
                    &mut token_opt,
                    force,
                    cfg,
                    &mut pending_inputs,
                    &mut catchup_filter,
                    &mut escape,
                    &mut sleep_detector,
                    &mut disconnected_at,
                    &mut backoff,
                    &mut last_received_seq,
                    &mut input_rx,
                    &mut resize_rx,
                    &mut write_out,
                    &mut get_size,
                    &mut on_kitty,
                )
                .await;
                (res, None)
            }
        };

        match step_result {
            Ok(StepOutcome::Exited(code)) => {
                if let Some(ep) = maybe_quic_ep {
                    ep.close(0u32.into(), b"exited");
                    ep.wait_idle().await;
                }
                break Ok((code, last_kind));
            }
            Ok(StepOutcome::Disconnected(reason)) => {
                if !should_reconnect(reason) {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"fatal_disconnect");
                        ep.wait_idle().await;
                    }
                    break Err(ClientError::AuthRejected(reason));
                }
                // Retryable disconnect (e.g., NetworkTimeout): keep pending inputs until Dead.
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"dead_timeout");
                        ep.wait_idle().await;
                    }
                    pending_inputs.confirm_dead();
                    break Err(ClientError::AuthRejected(DisconnectReason::NetworkTimeout));
                }
                // Preserve QUIC endpoint so the next loop attempts rebind() before TCP fallback.
                prev_quic_ep = maybe_quic_ep;
                tokio::time::sleep(backoff.next_delay()).await;
            }
            Err(err) => {
                if matches!(err, ClientError::LocalOutput(_)) {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"local_output_error");
                        ep.wait_idle().await;
                    }
                    break Err(err);
                }
                if let ClientError::AuthRejected(reason) = &err
                    && !should_reconnect(*reason)
                {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"auth_rejected");
                        ep.wait_idle().await;
                    }
                    break Err(err);
                }
                if creds.is_none() || pending_inputs.is_dead() {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"fatal_error");
                        ep.wait_idle().await;
                    }
                    break Err(err);
                }
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    if let Some(ep) = maybe_quic_ep {
                        ep.close(0u32.into(), b"dead_timeout");
                        ep.wait_idle().await;
                    }
                    pending_inputs.confirm_dead();
                    break Err(err);
                }
                prev_quic_ep = maybe_quic_ep;
                tokio::time::sleep(backoff.next_delay()).await;
            }
        }
    };

    if let Some(ep) = prev_quic_ep {
        ep.close(0u32.into(), b"session_end");
    }
    result
}

enum StepOutcome {
    Exited(i32),
    Disconnected(DisconnectReason),
}

fn handle_stream2_frame<FWrite>(
    frame: Frame,
    osc52_reassembler: &mut Osc52Reassembler,
    batcher: &mut OutputBatcher,
    write_out: &mut FWrite,
) -> Result<(), ClientError>
where
    FWrite: FnMut(&[u8]) -> io::Result<()>,
{
    match Stream2Message::decode(&frame.payload) {
        Ok(s2_msg) => match osc52_reassembler.feed(s2_msg) {
            Ok(Some(text)) => {
                // Flush complete UTF-8 Stream 1 output before emitting Unix OSC 52 passthrough
                // so Stream 1 and Stream 2 stay serialized without splitting UTF-8 sequences.
                if let Some(chunk) = batcher.flush_utf8_now(Instant::now()) {
                    write_out(&chunk).map_err(ClientError::LocalOutput)?;
                }
                if let Err(err) = deliver_clipboard_output(&text, write_out) {
                    eprintln!("hsl: warning: {err}");
                }
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("hsl: warning: {err}");
            }
        },
        Err(err) => {
            eprintln!("hsl: warning: invalid Stream 2 message: {err}");
        }
    }
    Ok(())
}

fn warn_client_osc52_event(ev: Osc52Event) {
    match ev {
        Osc52Event::ReadBlocked => {
            eprintln!("hsl: warning: blocked OSC 52 Read(?) on Stream 1");
        }
        Osc52Event::Write { .. } => {
            eprintln!("hsl: warning: dropped unexpected OSC 52 Write on Stream 1");
        }
        Osc52Event::WriteOverflow { max_bytes } => {
            eprintln!(
                "hsl: warning: dropped oversized OSC 52 Write on Stream 1 (limit {max_bytes} bytes)"
            );
        }
        Osc52Event::TruncatedWarning => {
            eprintln!("hsl: warning: dropped unterminated OSC 52 sequence on Stream 1");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_stream<R, W, FWrite, FSize, FKitty>(
    mut reader: R,
    mut writer: W,
    quic_conn: Option<quinn::Connection>,
    creds: &mut Option<ReconnectCredentials>,
    token_opt: &mut Option<SecretBytes>,
    force: bool,
    cfg: FallbackConfig,
    pending_inputs: &mut PendingInputBuffer,
    catchup_filter: &mut CatchupQueryFilter,
    escape: &mut EscapeFilter,
    sleep_detector: &mut SleepDetector,
    disconnected_at: &mut Option<Instant>,
    backoff: &mut ReconnectBackoff,
    last_received_seq: &mut u64,
    input_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    resize_rx: &mut Option<mpsc::UnboundedReceiver<TerminalSize>>,
    write_out: &mut FWrite,
    get_size: &mut FSize,
    on_kitty: &mut FKitty,
) -> Result<StepOutcome, ClientError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
    FWrite: FnMut(&[u8]) -> io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
    FKitty: FnMut(bool),
{
    // Stage 1: Version negotiation + auth under auth timeout.
    let is_reconnect = creds.is_some();
    let mut expect_catchup = false;
    let auth_res = tokio::time::timeout(cfg.tcp_auth_timeout, async {
        writer.write_all(&VersionHello::current().encode()).await?;
        writer.flush().await?;
        let mut ack_buf = [0u8; VersionAck::WIRE_LEN];
        reader.read_exact(&mut ack_buf).await?;
        let ack = VersionAck::decode(&ack_buf)?;
        if !ack.accepted {
            return Err(ClientError::ProtocolRejected {
                server_version: ack.server_version,
                client_version: PROTOCOL_VERSION,
            });
        }

        if let Some(c) = creds.as_mut() {
            // Reconnect: challenge-response proof bound to reconnect_key + incremented conn_seq
            // + client-reported `last_received_seq` so server catchup starts without gaps.
            c.conn_seq += 1;
            let init = Stream1Message::AuthReconnect {
                session_id: c.session_id,
                key_generation: c.key_generation,
                conn_seq: c.conn_seq,
                last_received_seq: *last_received_seq,
                proof: [0u8; 32],
            };
            write_frame_io(&mut writer, StreamId::Primary, &init.encode()?).await?;

            let Some(ch_frame) = read_frame_io(&mut reader).await? else {
                return Err(ClientError::AuthRejected(DisconnectReason::AuthRejected));
            };
            let nonce = match Stream1Message::decode(&ch_frame.payload)? {
                Stream1Message::AuthChallenge { nonce, .. } => nonce,
                Stream1Message::AuthRejected { reason } => {
                    return Err(ClientError::AuthRejected(reason));
                }
                _ => return Err(ClientError::AuthRejected(DisconnectReason::InvalidMessage)),
            };
            let proof = sign_challenge(
                &c.reconnect_key,
                &nonce,
                c.session_id,
                c.key_generation,
                c.conn_seq,
            );
            let reply = Stream1Message::AuthReconnect {
                session_id: c.session_id,
                key_generation: c.key_generation,
                conn_seq: c.conn_seq,
                last_received_seq: *last_received_seq,
                proof,
            };
            write_frame_io(&mut writer, StreamId::Primary, &reply.encode()?).await?;

            let Some(ack_frame) = read_frame_io(&mut reader).await? else {
                return Err(ClientError::AuthRejected(DisconnectReason::AuthRejected));
            };
            match Stream1Message::decode(&ack_frame.payload)? {
                Stream1Message::InputAck {
                    last_applied_input_seq,
                } => {
                    pending_inputs.ack(last_applied_input_seq);
                }
                Stream1Message::AuthRejected { reason } => {
                    return Err(ClientError::AuthRejected(reason));
                }
                _ => return Err(ClientError::AuthRejected(DisconnectReason::InvalidMessage)),
            }
        } else {
            let token = token_opt
                .take()
                .ok_or(ClientError::AuthRejected(DisconnectReason::AuthRejected))?;
            let auth = Stream1Message::AuthToken { token, force };
            write_frame_io(&mut writer, StreamId::Primary, &auth.encode()?).await?;
            let Some(frame) = read_frame_io(&mut reader).await? else {
                return Err(ClientError::AuthRejected(DisconnectReason::AuthRejected));
            };
            match Stream1Message::decode(&frame.payload)? {
                Stream1Message::AuthAccepted {
                    session_id,
                    key_generation,
                    conn_seq,
                    expect_catchup: ec,
                    reconnect_key,
                } => {
                    expect_catchup = ec;
                    *creds = Some(ReconnectCredentials {
                        session_id,
                        key_generation,
                        conn_seq,
                        reconnect_key,
                    });
                }
                Stream1Message::AuthRejected { reason } => {
                    return Err(ClientError::AuthRejected(reason));
                }
                _ => return Err(ClientError::AuthRejected(DisconnectReason::InvalidMessage)),
            }
        }
        Ok::<(), ClientError>(())
    })
    .await;

    match auth_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(ClientError::AuthRejected(DisconnectReason::NetworkTimeout)),
    }

    let mut ctrl_seq: u64 = 0;
    let mut batcher = OutputBatcher::new();
    let mut client_osc52_guard = Osc52Demux::new();
    let mut osc52_reassembler = Osc52Reassembler::new();
    let mut last_size = get_size();
    let mut catchup_complete = !(is_reconnect || expect_catchup);

    // On initial connect (no catchup phase), reset health timers and send Resize immediately.
    if catchup_complete {
        *disconnected_at = None;
        backoff.reset();
        if let Some(size) = last_size {
            ctrl_seq += 1;
            let msg = Stream1Message::Resize {
                ctrl_seq,
                cols: size.cols,
                rows: size.rows,
            };
            write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
        }
    } else if expect_catchup {
        catchup_filter.set_active(true);
    }

    // Dedicated Stream 1 reader task so `read_frame_io` is NEVER dropped mid-frame inside `select!`.
    let (s1_tx, mut s1_rx) = mpsc::channel::<Result<Option<Frame>, ClientError>>(64);
    let s1_task = tokio::spawn(async move {
        loop {
            let res = read_frame_io(&mut reader).await;
            let stop = !matches!(res, Ok(Some(_)));
            if s1_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    // Spawn independent unidirectional Stream 2 reader for QUIC connections.
    // Reads accepted uni-streams serially to preserve strict chunk ordering and clean abort().
    let (mut s2_rx, s2_task) = if let Some(conn) = quic_conn {
        let (tx, rx) = mpsc::channel::<Frame>(64);
        let task = tokio::spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                while let Ok(Some(frame)) = read_frame_io(&mut uni).await {
                    if frame.stream == StreamId::Clipboard && tx.send(frame).await.is_err() {
                        return;
                    }
                }
            }
        });
        (Some(rx), Some(task))
    } else {
        (None, None)
    };

    let mut resize_tick = tokio::time::interval(RESIZE_POLL_INTERVAL);
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let health_interval =
        (cfg.dead_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(1));
    let mut health_tick = tokio::time::interval(health_interval);
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_traffic = Instant::now();
    let mut last_ping = Instant::now();

    let outcome = loop {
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
            maybe_s1 = s1_rx.recv() => {
                let frame_res = maybe_s1.unwrap_or(Ok(None));
                match frame_res {
                    Ok(Some(frame)) if frame.stream == StreamId::Primary => {
                        last_traffic = Instant::now();
                        match Stream1Message::decode(&frame.payload)? {
                            Stream1Message::PtyOutput { seq, is_catchup, data } => {
                                let end_seq = seq.saturating_add(data.len() as u64);
                                if end_seq > *last_received_seq {
                                    *last_received_seq = end_seq;
                                }
                                // Client-side second line of defense: strip any OSC 52 Read(?)
                                // (raw, C1, tmux, or screen DCS) and never pass raw OSC 52 to terminal.
                                let guarded = client_osc52_guard.feed(&data, Instant::now());
                                for ev in guarded.events {
                                    warn_client_osc52_event(ev);
                                }
                                if is_catchup && !catchup_filter.is_active() {
                                    catchup_filter.set_active(true);
                                }
                                let filtered = catchup_filter.filter(&guarded.passthrough);
                                let clean = sanitize_control_chars(&filtered);
                                if let Some(chunk) = batcher.push(&clean, Instant::now()) {
                                    write_out(&chunk).map_err(ClientError::LocalOutput)?;
                                }
                            }
                            Stream1Message::OutputGap { next_seq, dropped_bytes, is_catchup, .. } => {
                                if next_seq > *last_received_seq {
                                    *last_received_seq = next_seq;
                                }
                                eprintln!(
                                    "hsl: warning: output gap detected ({dropped_bytes} bytes dropped); resetting parser state"
                                );
                                client_osc52_guard.reset();
                                catchup_filter.reset();
                                batcher.reset();
                                // Emit synthetic CAN/ST/SGR0 reset locally without advancing `last_received_seq`.
                                write_out(GAP_RECOVERY_SEQ).map_err(ClientError::LocalOutput)?;
                                if is_catchup && !catchup_filter.is_active() {
                                    catchup_filter.set_active(true);
                                }
                            }
                            Stream1Message::CatchupEnd { head_seq, .. } => {
                                if head_seq > *last_received_seq {
                                    *last_received_seq = head_seq;
                                }
                                let rem = catchup_filter.set_active(false);
                                if !rem.is_empty() {
                                    let clean_rem = sanitize_control_chars(&rem);
                                    if let Some(chunk) = batcher.push(&clean_rem, Instant::now()) {
                                        write_out(&chunk).map_err(ClientError::LocalOutput)?;
                                    }
                                }
                                // Strict order step 3: ONLY AFTER CatchupEnd do we mark the
                                // reconnect healthy, send TIOCSWINSZ, and replay unacked inputs.
                                catchup_complete = true;
                                *disconnected_at = None;
                                backoff.reset();
                                if let Some(size) = last_size {
                                    ctrl_seq += 1;
                                    let msg = Stream1Message::Resize {
                                        ctrl_seq,
                                        cols: size.cols,
                                        rows: size.rows,
                                    };
                                    write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                                }
                                for (seq, data) in pending_inputs.unacked() {
                                    let msg = Stream1Message::Input {
                                        input_seq: seq,
                                        data,
                                    };
                                    write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                                }
                            }
                            Stream1Message::InputAck { last_applied_input_seq } => {
                                pending_inputs.ack(last_applied_input_seq);
                            }
                            Stream1Message::KittyModePush { active, .. } => {
                                on_kitty(active);
                            }
                            Stream1Message::SessionExited { exit_code, .. } => {
                                if let Some(rest) = batcher.flush_all(Instant::now()) {
                                    write_out(&rest).map_err(ClientError::LocalOutput)?;
                                }
                                break Ok(StepOutcome::Exited(exit_code));
                            }
                            Stream1Message::Disconnect { reason, .. } => {
                                if let Some(rest) = batcher.flush_all(Instant::now()) {
                                    write_out(&rest).map_err(ClientError::LocalOutput)?;
                                }
                                break Ok(StepOutcome::Disconnected(reason));
                            }
                            _ => {}
                        }
                    }
                    Ok(Some(frame)) if frame.stream == StreamId::Clipboard => {
                        last_traffic = Instant::now();
                        handle_stream2_frame(
                            frame,
                            &mut osc52_reassembler,
                            &mut batcher,
                            write_out,
                        )?;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        if let Some(rest) = batcher.flush_all(Instant::now()) {
                            write_out(&rest).map_err(ClientError::LocalOutput)?;
                        }
                        break Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
                    }
                    Err(err) => break Err(err),
                }
            }
            maybe_s2 = async {
                match s2_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match maybe_s2 {
                    Some(frame) => {
                        last_traffic = Instant::now();
                        handle_stream2_frame(
                            frame,
                            &mut osc52_reassembler,
                            &mut batcher,
                            write_out,
                        )?;
                    }
                    None => {
                        // Uni-stream task ended; disable arm to avoid busy-polling None.
                        s2_rx = None;
                    }
                }
            }
            () = flush_sleep => {
                if let Some(chunk) = batcher.flush_if_due(Instant::now()) {
                    write_out(&chunk).map_err(ClientError::LocalOutput)?;
                }
            }
            maybe_input = input_rx.recv() => {
                match maybe_input {
                    Some(data) if !data.is_empty() && !pending_inputs.is_dead() => {
                        // Do NOT update `last_traffic` on local input; only server frames prove link liveness.
                        match escape.feed(&data) {
                            EscapeOutcome::Forward(bytes) => {
                                match pending_inputs.push(bytes.clone()) {
                                    Ok(Some(seq)) => {
                                        // Hold normal input until CatchupEnd completes so we never
                                        // send out-of-order seq numbers ahead of unacked replays.
                                        if catchup_complete {
                                            let msg = Stream1Message::Input {
                                                input_seq: seq,
                                                data: bytes,
                                            };
                                            write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(PendingPushError::Overflow) => {
                                        eprintln!(
                                            "hsl: warning: pending input buffer overflow; halting input and closing session"
                                        );
                                        pending_inputs.confirm_dead();
                                        break Err(ClientError::Io(io::Error::other(
                                            "pending input buffer overflow",
                                        )));
                                    }
                                    Err(PendingPushError::Dead) => {}
                                }
                            }
                            EscapeOutcome::Disconnect { forward_before_disconnect } => {
                                // Emergency `Enter -> ~.` works even while `!catchup_complete`.
                                if catchup_complete
                                    && let Ok(Some(seq)) =
                                        pending_inputs.push(forward_before_disconnect.clone())
                                {
                                    let msg = Stream1Message::Input {
                                        input_seq: seq,
                                        data: forward_before_disconnect,
                                    };
                                    let _ = write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await;
                                }
                                break Ok(StepOutcome::Exited(0));
                            }
                        }
                    }
                    Some(_) => {}
                    None => break Ok(StepOutcome::Exited(0)),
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
                        if catchup_complete {
                            ctrl_seq += 1;
                            let msg = Stream1Message::Resize {
                                ctrl_seq,
                                cols: size.cols,
                                rows: size.rows,
                            };
                            write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                        }
                    }
                    Some(_) => {}
                    None => {
                        // Signal watcher ended; disable arm to avoid busy-polling None.
                        *resize_rx = None;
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
                if catchup_complete {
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
                            write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                        }
                    }
                }
            }
            _ = health_tick.tick() => {
                let now = Instant::now();
                if let Some(ev) = client_osc52_guard.flush_if_timed_out(now, DEFAULT_OSC52_TIMEOUT) {
                    warn_client_osc52_event(ev);
                }
                if sleep_detector.check_wake(now, std::time::SystemTime::now()) {
                    // System woke from sleep: force immediate reconnect probe.
                    break Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
                }
                let idle = now.saturating_duration_since(last_traffic);
                if idle >= cfg.dead_timeout {
                    break Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
                }
                let interval = adaptive_keepalive_interval(idle);
                if now.saturating_duration_since(last_ping) >= interval {
                    last_ping = now;
                    ctrl_seq += 1;
                    let ping = Stream1Message::KeepalivePing { ctrl_seq };
                    write_frame_io(&mut writer, StreamId::Primary, &ping.encode()?).await?;
                }
            }
        }
    };

    s1_task.abort();
    if let Some(task) = s2_task {
        task.abort();
    }
    outcome
}
