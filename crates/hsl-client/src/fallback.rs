use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hsl_proto::{
    CertPin, DisconnectReason, FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, Osc52Demux,
    Osc52Event, PROTOCOL_VERSION, SecretBytes, SecretKey32, Stream1Message, Stream2Message,
    StreamId, VersionAck, VersionHello, build_pinned_client_config, encode_frame, sign_challenge,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::batch::OutputBatcher;
use crate::catchup::CatchupQueryFilter;
use crate::clipboard::{Osc52Reassembler, write_clipboard_text};
use crate::error::ClientError;
use crate::escape::{EscapeFilter, EscapeOutcome};
use crate::health::{
    DEAD_TIMEOUT, PendingInputBuffer, ReconnectBackoff, SleepDetector, adaptive_keepalive_interval,
};
use crate::quic::build_quinn_client_config;
use crate::roaming::bind_ephemeral_udp;
use crate::terminal::{RESIZE_POLL_INTERVAL, TerminalSize};

/// Default QUIC no-response window before explicit cancel and serial TLS-TCP fallback (2.5 s).
pub const QUIC_FALLBACK_TIMEOUT: Duration = Duration::from_millis(2500);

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

/// Serial late fallback:
/// 1. Try QUIC (UDP) up to `cfg.quic_timeout` (default 2.5 s).
/// 2. On timeout or failure, explicitly cancel/close the QUIC attempt.
/// 3. Connect via plain TLS 1.3 over TCP (`TCP_NODELAY` enabled, SHA-256 pin + ALPN + TLS 1.3).
pub async fn connect_serial_fallback(
    addr: SocketAddr,
    pin: CertPin,
    cfg: FallbackConfig,
) -> Result<ConnectedStream, ClientError> {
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
    let tcp = tokio::time::timeout(cfg.tcp_tls_timeout, TcpStream::connect(addr))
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
    let tls_stream = tokio::time::timeout(cfg.tcp_tls_timeout, connector.connect(sni, tcp))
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
    mut input_rx: mpsc::UnboundedReceiver<Vec<u8>>,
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

    loop {
        let stream = match connect_serial_fallback(addr, pin, cfg).await {
            Ok(s) => s,
            Err(err) => {
                if creds.is_none() {
                    return Err(err);
                }
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    pending_inputs.confirm_dead();
                    return Err(err);
                }
                tokio::time::sleep(backoff.next_delay()).await;
                continue;
            }
        };
        let last_kind = stream.kind();

        let step_result = match stream {
            ConnectedStream::Quic {
                endpoint,
                conn,
                send,
                recv,
            } => {
                let res = drive_stream(
                    recv,
                    send,
                    &mut creds,
                    &mut token_opt,
                    force,
                    cfg,
                    &mut pending_inputs,
                    &mut catchup_filter,
                    &mut escape,
                    &mut sleep_detector,
                    &mut input_rx,
                    &mut write_out,
                    &mut get_size,
                    &mut on_kitty,
                )
                .await;
                conn.close(0u32.into(), b"closing");
                endpoint.wait_idle().await;
                res
            }
            ConnectedStream::TcpTls { stream } => {
                let (reader, writer) = tokio::io::split(*stream);
                drive_stream(
                    reader,
                    writer,
                    &mut creds,
                    &mut token_opt,
                    force,
                    cfg,
                    &mut pending_inputs,
                    &mut catchup_filter,
                    &mut escape,
                    &mut sleep_detector,
                    &mut input_rx,
                    &mut write_out,
                    &mut get_size,
                    &mut on_kitty,
                )
                .await
            }
        };

        match step_result {
            Ok(StepOutcome::Exited(code)) => return Ok((code, last_kind)),
            Ok(StepOutcome::Disconnected(reason)) => {
                if !should_reconnect(reason) {
                    return Err(ClientError::AuthRejected(reason));
                }
                // Retryable disconnect (e.g., NetworkTimeout): keep pending inputs until Dead.
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    pending_inputs.confirm_dead();
                    return Err(ClientError::AuthRejected(DisconnectReason::NetworkTimeout));
                }
                tokio::time::sleep(backoff.next_delay()).await;
            }
            Err(err) => {
                if let ClientError::AuthRejected(reason) = &err
                    && !should_reconnect(*reason)
                {
                    return Err(err);
                }
                if creds.is_none() {
                    return Err(err);
                }
                let since = disconnected_at.get_or_insert_with(Instant::now).elapsed();
                if since >= cfg.dead_timeout {
                    pending_inputs.confirm_dead();
                    return Err(err);
                }
                tokio::time::sleep(backoff.next_delay()).await;
            }
        }
    }
}

enum StepOutcome {
    Exited(i32),
    Disconnected(DisconnectReason),
}

#[allow(clippy::too_many_arguments)]
async fn drive_stream<R, W, FWrite, FSize, FKitty>(
    mut reader: R,
    mut writer: W,
    creds: &mut Option<ReconnectCredentials>,
    token_opt: &mut Option<SecretBytes>,
    force: bool,
    cfg: FallbackConfig,
    pending_inputs: &mut PendingInputBuffer,
    catchup_filter: &mut CatchupQueryFilter,
    escape: &mut EscapeFilter,
    sleep_detector: &mut SleepDetector,
    input_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    write_out: &mut FWrite,
    get_size: &mut FSize,
    on_kitty: &mut FKitty,
) -> Result<StepOutcome, ClientError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    FWrite: FnMut(&[u8]) -> io::Result<()>,
    FSize: FnMut() -> Option<TerminalSize>,
    FKitty: FnMut(bool),
{
    // Stage 1: Version negotiation + auth under auth timeout.
    let is_reconnect = creds.is_some();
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
            // Reconnect: challenge-response proof bound to reconnect_key + incremented conn_seq.
            c.conn_seq += 1;
            let init = Stream1Message::AuthReconnect {
                session_id: c.session_id,
                key_generation: c.key_generation,
                conn_seq: c.conn_seq,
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
                    reconnect_key,
                } => {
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
    let mut catchup_complete = !is_reconnect;

    // On initial connect (no catchup phase), send Resize immediately.
    if catchup_complete && let Some(size) = last_size {
        ctrl_seq += 1;
        let msg = Stream1Message::Resize {
            ctrl_seq,
            cols: size.cols,
            rows: size.rows,
        };
        write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
    }

    let mut resize_tick = tokio::time::interval(RESIZE_POLL_INTERVAL);
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut health_tick = tokio::time::interval(Duration::from_secs(1));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_traffic = Instant::now();
    let mut last_ping = Instant::now();

    loop {
        let flush_sleep = async {
            match batcher.next_deadline() {
                Some(deadline) => {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                }
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            frame_res = read_frame_io(&mut reader) => {
                match frame_res? {
                    Some(frame) if frame.stream == StreamId::Primary => {
                        last_traffic = Instant::now();
                        match Stream1Message::decode(&frame.payload)? {
                            Stream1Message::PtyOutput { is_catchup, data, .. } => {
                                // Client-side second line of defense: strip any OSC 52 Read(?)
                                // (raw or tmux-DCS-wrapped) and never pass raw OSC 52 to terminal.
                                let guarded = client_osc52_guard.feed(&data, Instant::now());
                                for ev in guarded.events {
                                    if matches!(ev, Osc52Event::ReadBlocked) {
                                        eprintln!("hsl: warning: blocked OSC 52 Read(?) on Stream 1");
                                    }
                                }
                                if is_catchup && !catchup_filter.is_active() {
                                    catchup_filter.set_active(true);
                                }
                                let filtered = catchup_filter.filter(&guarded.passthrough);
                                if let Some(chunk) = batcher.push(&filtered, Instant::now()) {
                                    write_out(&chunk)?;
                                }
                            }
                            Stream1Message::CatchupEnd { .. } => {
                                let rem = catchup_filter.set_active(false);
                                if !rem.is_empty()
                                    && let Some(chunk) = batcher.push(&rem, Instant::now())
                                {
                                    write_out(&chunk)?;
                                }
                                // Strict order step 3: ONLY AFTER CatchupEnd do we send TIOCSWINSZ
                                // and replay unacknowledged inputs.
                                catchup_complete = true;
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
                                    write_out(&rest)?;
                                }
                                return Ok(StepOutcome::Exited(exit_code));
                            }
                            Stream1Message::Disconnect { reason, .. } => {
                                if let Some(rest) = batcher.flush_all(Instant::now()) {
                                    write_out(&rest)?;
                                }
                                return Ok(StepOutcome::Disconnected(reason));
                            }
                            _ => {}
                        }
                    }
                    Some(frame) if frame.stream == StreamId::Clipboard => {
                        last_traffic = Instant::now();
                        match Stream2Message::decode(&frame.payload) {
                            Ok(s2_msg) => match osc52_reassembler.feed(s2_msg) {
                                Ok(Some(text)) => {
                                    if let Err(err) = write_clipboard_text(&text) {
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
                    }
                    Some(_) => {}
                    None => {
                        if let Some(rest) = batcher.flush_all(Instant::now()) {
                            write_out(&rest)?;
                        }
                        return Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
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
                    Some(data) if !data.is_empty() && !pending_inputs.is_dead() => {
                        last_traffic = Instant::now();
                        match escape.feed(&data) {
                            EscapeOutcome::Forward(bytes) => {
                                if let Some(seq) = pending_inputs.push(bytes.clone()) {
                                    let msg = Stream1Message::Input { input_seq: seq, data: bytes };
                                    write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                                }
                            }
                            EscapeOutcome::Disconnect { forward_before_disconnect } => {
                                if let Some(seq) = pending_inputs.push(forward_before_disconnect.clone()) {
                                    let msg = Stream1Message::Input {
                                        input_seq: seq,
                                        data: forward_before_disconnect,
                                    };
                                    let _ = write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await;
                                }
                                return Ok(StepOutcome::Exited(0));
                            }
                        }
                    }
                    Some(_) => {}
                    None => return Ok(StepOutcome::Exited(0)),
                }
            }
            _ = resize_tick.tick() => {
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
                if sleep_detector.check_wake(now, std::time::SystemTime::now()) {
                    // System woke from sleep: force immediate reconnect probe.
                    return Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
                }
                let idle = now.saturating_duration_since(last_traffic);
                if idle >= cfg.dead_timeout {
                    return Ok(StepOutcome::Disconnected(DisconnectReason::NetworkTimeout));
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
    }
}
