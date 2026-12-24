use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hsl_proto::{
    DEFAULT_OSC52_TIMEOUT, DisconnectReason, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Osc52Demux,
    Osc52Event, PROTOCOL_VERSION, Stream1Message, Stream2Message, StreamId, VersionAck,
    VersionHello, encode_frame, negotiate_version,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::daemon::DaemonState;
use crate::error::ServerError;
use crate::kitty::KittyTracker;
use crate::limits::UnauthConnGuard;
use crate::pty::{PtyLaunch, PtySession};
use crate::ringbuf::{OutputRingBuffer, ReadChunk};
use crate::tcp::{TcpFrameTxQueue, read_frame_io, write_frame_io};

const MAX_PTY_CHUNK_BYTES: usize = 32 * 1024;

/// Bounded Stream 2 queue capacity (1024 * 16 KiB = 16 MiB max buffered per live connection).
pub const OSC52_CHANNEL_CAP: usize = 1024;

/// Persistent PTY + 32 MiB ring buffer + sequence state surviving across reconnects
/// and QUIC -> TLS-TCP transport switches.
///
/// Enforces the strict serial pipeline:
/// `PTY Master -> Osc52Demux -> OutputRingBuffer -> Stream 1`
/// (with extracted OSC 52 Writes routed unidirectionally to Stream 2 only while attached).
pub struct LiveSessionRuntime {
    pub session_id: u64,
    pub pty: Arc<PtySession>,
    pub ring: Arc<Mutex<OutputRingBuffer>>,
    pub notify: Arc<Notify>,
    pub kitty: Arc<Mutex<KittyTracker>>,
    pub last_applied_input_seq: AtomicU64,
    pub sent_cursor: AtomicU64,
    pub next_transfer_id: AtomicU64,
    /// Active bounded Stream 2 sink while attached; `None` while detached (drops OSC 52 writes).
    osc52_tx: Arc<Mutex<Option<mpsc::Sender<Stream2Message>>>>,
    pub exit_rx: watch::Receiver<Option<i32>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl LiveSessionRuntime {
    /// Spawn a new persistent PTY session feeding the strict serial
    /// `PTY -> Osc52Demux -> OutputRingBuffer` pipeline.
    pub fn spawn(session_id: u64, launch: &PtyLaunch) -> Result<Arc<Self>, ServerError> {
        let pty = Arc::new(PtySession::spawn(launch, 80, 24)?);
        let master = pty.master_handle();
        let ring = Arc::new(Mutex::new(OutputRingBuffer::new()));
        let notify = Arc::new(Notify::new());
        let kitty = Arc::new(Mutex::new(KittyTracker::new()));
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);

        let rt_ref: Arc<Mutex<Option<mpsc::Sender<Stream2Message>>>> = Arc::new(Mutex::new(None));
        let transfer_counter = Arc::new(AtomicU64::new(1));

        let reader_master = Arc::clone(&master);
        let reader_ring = Arc::clone(&ring);
        let reader_notify = Arc::clone(&notify);
        let reader_pty = Arc::clone(&pty);
        let reader_osc52 = Arc::clone(&rt_ref);
        let reader_tid = Arc::clone(&transfer_counter);
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let mut demux = Osc52Demux::new();
            loop {
                tokio::select! {
                    read_res = PtySession::read(&reader_master, &mut buf) => {
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => {
                                let demux_out = demux.feed(&buf[..n], Instant::now());
                                if !demux_out.passthrough.is_empty() {
                                    if let Ok(mut rb) = reader_ring.lock() {
                                        rb.push(&demux_out.passthrough);
                                    }
                                    reader_notify.notify_waiters();
                                }
                                for event in demux_out.events {
                                    dispatch_osc52_event(
                                        event,
                                        &reader_osc52,
                                        &reader_tid,
                                    );
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(ev) = demux.flush_if_timed_out(Instant::now(), DEFAULT_OSC52_TIMEOUT) {
                            dispatch_osc52_event(ev, &reader_osc52, &reader_tid);
                        }
                    }
                }
            }
            let code = tokio::task::spawn_blocking(move || reader_pty.reap_after_eio())
                .await
                .unwrap_or(1);
            let _ = exit_tx.send(Some(code));
            reader_notify.notify_waiters();
        });

        Ok(Arc::new(Self {
            session_id,
            pty,
            ring,
            notify,
            kitty,
            last_applied_input_seq: AtomicU64::new(0),
            sent_cursor: AtomicU64::new(0),
            next_transfer_id: AtomicU64::new(1),
            osc52_tx: rt_ref,
            exit_rx,
            reader_task,
        }))
    }

    /// Attach a bounded Stream 2 receiver for the duration of an active client connection.
    pub fn attach_osc52_sink(&self, tx: mpsc::Sender<Stream2Message>) {
        *self
            .osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
    }

    /// Detach the Stream 2 sink so OSC 52 writes during disconnect are dropped immediately.
    pub fn detach_osc52_sink(&self) {
        *self
            .osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Forcefully terminate the underlying PTY process group.
    pub fn terminate(&self) {
        self.reader_task.abort();
        let _ = self.pty.terminate_and_reap();
    }

    /// Current head byte offset in the ring buffer.
    pub fn head_seq(&self) -> u64 {
        self.ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .head_seq()
    }
}

/// Chunk an OSC 52 Base64 payload into `<= 16 KiB` Stream 2 messages.
pub fn chunk_osc52_write(transfer_id: u64, payload: &[u8]) -> Vec<Stream2Message> {
    let total_len = payload.len() as u32;
    if payload.is_empty() {
        return vec![Stream2Message::Osc52Chunk {
            transfer_id,
            offset: 0,
            total_len: 0,
            data: Vec::new(),
        }];
    }
    let mut chunks = Vec::with_capacity(payload.len().div_ceil(OSC52_CHUNK_MAX_BYTES));
    let mut offset: usize = 0;
    while offset < payload.len() {
        let end = (offset + OSC52_CHUNK_MAX_BYTES).min(payload.len());
        chunks.push(Stream2Message::Osc52Chunk {
            transfer_id,
            offset: offset as u32,
            total_len,
            data: payload[offset..end].to_vec(),
        });
        offset = end;
    }
    chunks
}

/// Dispatch one [`Osc52Event`] onto the Stream 2 channel without blocking the PTY reader.
///
/// Reserves the final slot (`capacity() <= 1`) so an `Osc52Abort` notification is guaranteed
/// to be enqueued when the bounded Stream 2 queue reaches capacity.
pub fn dispatch_osc52_event(
    event: Osc52Event,
    sink: &Mutex<Option<mpsc::Sender<Stream2Message>>>,
    tid_counter: &AtomicU64,
) {
    match event {
        Osc52Event::Write { payload } => {
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                for msg in chunk_osc52_write(tid, &payload) {
                    if tx.capacity() <= 1 {
                        eprintln!(
                            "hsl-server: warning: Stream 2 queue full; aborting OSC 52 transfer {tid}"
                        );
                        let _ = tx.try_send(Stream2Message::Osc52Abort {
                            transfer_id: tid,
                            reason: Osc52AbortReason::SizeLimitExceeded,
                        });
                        break;
                    }
                    if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(msg) {
                        eprintln!(
                            "hsl-server: warning: Stream 2 queue full; aborting OSC 52 transfer {tid}"
                        );
                        break;
                    }
                }
            }
            // Detached: intentionally drop without buffering so old copies never overwrite later.
        }
        Osc52Event::WriteOverflow { max_bytes } => {
            eprintln!(
                "hsl-server: warning: OSC 52 write exceeded limit ({max_bytes} bytes); aborted"
            );
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                let _ = tx.try_send(Stream2Message::Osc52Abort {
                    transfer_id: tid,
                    reason: Osc52AbortReason::SizeLimitExceeded,
                });
            }
        }
        Osc52Event::ReadBlocked => {
            eprintln!("hsl-server: warning: blocked OSC 52 Read(?) query at PTY boundary");
        }
        Osc52Event::TruncatedWarning => {
            eprintln!("hsl-server: warning: dropped unterminated OSC 52 sequence and recovered");
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                let _ = tx.try_send(Stream2Message::Osc52Abort {
                    transfer_id: tid,
                    reason: Osc52AbortReason::MissingTerminator,
                });
            }
        }
    }
}

/// Handle a Phase 3/4 authenticated stream over either QUIC or TLS-over-TCP.
///
/// `unauth_guard`, if provided, is dropped immediately after authentication finishes so
/// authenticated sessions never consume unauthenticated connection slots.
pub async fn handle_stream_session<R, W>(
    mut reader: R,
    mut writer: W,
    state: Arc<DaemonState>,
    peer_ip: IpAddr,
    auth_timeout: Duration,
    launch: PtyLaunch,
    unauth_guard: Option<UnauthConnGuard>,
) -> Result<(), ServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let auth_outcome = tokio::time::timeout(
        auth_timeout,
        negotiate_and_authenticate(&mut reader, &mut writer, &state, peer_ip, &launch),
    )
    .await;

    // Release unauthenticated slot immediately once authentication completes (success or failure).
    drop(unauth_guard);

    let (runtime, conn_seq, is_reconnect, kick_rx) = match auth_outcome {
        Ok(Ok(ok)) => ok,
        Ok(Err(err)) => {
            state
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_failure(peer_ip, Instant::now());
            return Err(err);
        }
        Err(_elapsed) => {
            state
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_failure(peer_ip, Instant::now());
            return Err(ServerError::AuthTimeout);
        }
    };

    state
        .rate_limiter
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .record_success(peer_ip);

    let session_id = runtime.session_id;
    let res = relay_live_session(Arc::clone(&runtime), reader, writer, is_reconnect, kick_rx).await;

    let pty_exited = runtime.exit_rx.borrow().is_some();
    if pty_exited {
        let removed = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_if_current(session_id, conn_seq);
        if removed {
            state
                .runtimes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&session_id);
        }
    } else {
        state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_detached(session_id, conn_seq);
    }
    res
}

async fn negotiate_and_authenticate<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &Arc<DaemonState>,
    _peer_ip: IpAddr,
    launch: &PtyLaunch,
) -> Result<
    (
        Arc<LiveSessionRuntime>,
        u64,
        bool,
        oneshot::Receiver<DisconnectReason>,
    ),
    ServerError,
>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut hello_buf = [0u8; VersionHello::WIRE_LEN];
    reader.read_exact(&mut hello_buf).await?;
    let hello = VersionHello::decode(&hello_buf)?;
    let ack = match negotiate_version(hello) {
        Ok(ack) => ack,
        Err(err) => {
            let reject = VersionAck {
                accepted: false,
                server_version: PROTOCOL_VERSION,
            };
            let _ = writer.write_all(&reject.encode()).await;
            let _ = writer.flush().await;
            return Err(ServerError::Proto(err));
        }
    };
    writer.write_all(&ack.encode()).await?;
    writer.flush().await?;

    let Some(frame) = read_frame_io(reader).await? else {
        return Err(ServerError::StreamClosed);
    };
    if frame.stream != StreamId::Primary {
        return Err(ServerError::AuthRejected(DisconnectReason::InvalidMessage));
    }

    match Stream1Message::decode(&frame.payload)? {
        Stream1Message::AuthToken { token, force } => {
            let auth_res = state
                .auth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .consume_token(&token, Instant::now());
            let (target_session, token_force) = match auth_res {
                Ok(v) => v,
                Err(reason) => {
                    send_auth_reject(writer, reason).await?;
                    return Err(ServerError::AuthRejected(reason));
                }
            };

            // Never allow client-claimed `force: true` to escalate a non-force token.
            if force && !token_force {
                send_auth_reject(writer, DisconnectReason::AuthRejected).await?;
                return Err(ServerError::AuthRejected(DisconnectReason::AuthRejected));
            }

            let new_key = state
                .auth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .generate_reconnect_key();

            let (grant, is_reconnect) = match target_session {
                None => {
                    let grant = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .create_session(new_key);
                    let g = match grant {
                        Ok(g) => g,
                        Err(err) => {
                            send_auth_reject(writer, DisconnectReason::SessionConflict).await?;
                            return Err(err);
                        }
                    };
                    let runtime = LiveSessionRuntime::spawn(g.session_id, launch)?;
                    state
                        .runtimes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(g.session_id, Arc::clone(&runtime));
                    (g, false)
                }
                Some(sid) => {
                    let g = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .attach_with_token(sid, token_force, new_key);
                    match g {
                        Ok(g) => (g, true),
                        Err(reason) => {
                            send_auth_reject(writer, reason).await?;
                            return Err(ServerError::AuthRejected(reason));
                        }
                    }
                }
            };

            let runtime = state
                .runtimes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&grant.session_id)
                .cloned()
                .ok_or(ServerError::AuthRejected(DisconnectReason::NotFound))?;

            let accepted = Stream1Message::AuthAccepted {
                session_id: grant.session_id,
                key_generation: grant.key_generation,
                conn_seq: grant.conn_seq,
                reconnect_key: grant.reconnect_key,
            };
            write_frame_io(writer, StreamId::Primary, &accepted.encode()?).await?;
            Ok((runtime, grant.conn_seq, is_reconnect, grant.kick_rx))
        }
        Stream1Message::AuthReconnect {
            session_id,
            key_generation,
            conn_seq,
            ..
        } => {
            let nonce = state
                .auth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .generate_nonce();
            let challenge = Stream1Message::AuthChallenge {
                nonce,
                session_id,
                key_generation,
            };
            write_frame_io(writer, StreamId::Primary, &challenge.encode()?).await?;

            let Some(proof_frame) = read_frame_io(reader).await? else {
                return Err(ServerError::StreamClosed);
            };
            let (p_sid, p_gen, p_seq, proof) = match Stream1Message::decode(&proof_frame.payload)? {
                Stream1Message::AuthReconnect {
                    session_id,
                    key_generation,
                    conn_seq,
                    proof,
                } => (session_id, key_generation, conn_seq, proof),
                _ => {
                    send_auth_reject(writer, DisconnectReason::AuthRejected).await?;
                    return Err(ServerError::AuthRejected(DisconnectReason::AuthRejected));
                }
            };
            if p_sid != session_id || p_gen != key_generation || p_seq < conn_seq {
                send_auth_reject(writer, DisconnectReason::AuthRejected).await?;
                return Err(ServerError::AuthRejected(DisconnectReason::AuthRejected));
            }

            let kick_res = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reconnect_with_proof(p_sid, p_gen, p_seq, &nonce, &proof);
            let kick_rx = match kick_res {
                Ok(rx) => rx,
                Err(reason) => {
                    send_auth_reject(writer, reason).await?;
                    return Err(ServerError::AuthRejected(reason));
                }
            };

            let runtime = state
                .runtimes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&p_sid)
                .cloned()
                .ok_or(ServerError::AuthRejected(DisconnectReason::NotFound))?;

            let last_ack = runtime.last_applied_input_seq.load(Ordering::SeqCst);
            let ack_msg = Stream1Message::InputAck {
                last_applied_input_seq: last_ack,
            };
            write_frame_io(writer, StreamId::Primary, &ack_msg.encode()?).await?;
            Ok((runtime, p_seq, true, kick_rx))
        }
        _ => {
            send_auth_reject(writer, DisconnectReason::AuthRejected).await?;
            Err(ServerError::AuthRejected(DisconnectReason::AuthRejected))
        }
    }
}

async fn send_auth_reject<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reason: DisconnectReason,
) -> Result<(), ServerError> {
    let reject = Stream1Message::AuthRejected { reason };
    let _ = write_frame_io(writer, StreamId::Primary, &reject.encode()?).await;
    Ok(())
}

async fn relay_live_session<R, W>(
    runtime: Arc<LiveSessionRuntime>,
    mut reader: R,
    mut writer: W,
    is_reconnect: bool,
    mut kick_rx: oneshot::Receiver<DisconnectReason>,
) -> Result<(), ServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut ctrl_seq: u64 = 0;
    let mut cursor = runtime.sent_cursor.load(Ordering::SeqCst);

    // Stage 2 (strict order): IS_CATCHUP delta resend + CatchupEnd BEFORE any TIOCSWINSZ.
    // Because Osc52Demux runs BEFORE OutputRingBuffer, catchup contains zero OSC 52 bytes.
    if is_reconnect {
        let target_head = runtime.head_seq();
        while cursor < target_head {
            let chunk = {
                let rb = runtime
                    .ring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rb.read_from(
                    cursor,
                    MAX_PTY_CHUNK_BYTES.min((target_head - cursor) as usize),
                )
            };
            match chunk {
                ReadChunk::Data { seq, data } => {
                    cursor = seq + data.len() as u64;
                    let msg = Stream1Message::PtyOutput {
                        seq,
                        is_catchup: true,
                        data,
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
                }
                ReadChunk::Gap {
                    next_seq,
                    dropped_bytes,
                    recovery_prefix,
                } => {
                    cursor = next_seq;
                    ctrl_seq += 1;
                    let gap = Stream1Message::OutputGap {
                        ctrl_seq,
                        next_seq,
                        dropped_bytes,
                        is_catchup: true,
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &gap.encode()?).await?;
                    let reset = Stream1Message::PtyOutput {
                        seq: next_seq,
                        is_catchup: true,
                        data: recovery_prefix.to_vec(),
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &reset.encode()?).await?;
                }
                ReadChunk::Empty => break,
            }
        }
        ctrl_seq += 1;
        let end = Stream1Message::CatchupEnd {
            ctrl_seq,
            head_seq: target_head,
        };
        write_frame_io(&mut writer, StreamId::Primary, &end.encode()?).await?;
        runtime.sent_cursor.store(cursor, Ordering::SeqCst);

        let kitty_active = runtime
            .kitty
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_active();
        if kitty_active {
            ctrl_seq += 1;
            let kmsg = Stream1Message::KittyModePush {
                ctrl_seq,
                active: true,
            };
            write_frame_io(&mut writer, StreamId::Primary, &kmsg.encode()?).await?;
        }
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Stream1Message>();
    let (osc52_tx, mut osc52_rx) = mpsc::channel::<Stream2Message>(OSC52_CHANNEL_CAP);
    runtime.attach_osc52_sink(osc52_tx);

    // Stage 3: Priority-interleaved downlink (Stream 1 always drains before one Stream 2 chunk).
    let dl_rt = Arc::clone(&runtime);
    let mut exit_rx = runtime.exit_rx.clone();
    let mut writer_task = tokio::spawn(async move {
        let mut tx_queue = TcpFrameTxQueue::new();
        loop {
            while let Ok(msg) = ctrl_rx.try_recv() {
                tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &msg.encode()?)?);
            }

            let chunk = {
                let rb = dl_rt
                    .ring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rb.read_from(cursor, MAX_PTY_CHUNK_BYTES)
            };
            match chunk {
                ReadChunk::Data { seq, data } => {
                    cursor = seq + data.len() as u64;
                    dl_rt.sent_cursor.store(cursor, Ordering::SeqCst);
                    let kitty_change = dl_rt
                        .kitty
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .observe(&data);
                    if let Some(active) = kitty_change {
                        ctrl_seq += 1;
                        let kmsg = Stream1Message::KittyModePush { ctrl_seq, active };
                        tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &kmsg.encode()?)?);
                    }
                    let msg = Stream1Message::PtyOutput {
                        seq,
                        is_catchup: false,
                        data,
                    };
                    tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &msg.encode()?)?);
                }
                ReadChunk::Gap {
                    next_seq,
                    dropped_bytes,
                    recovery_prefix,
                } => {
                    cursor = next_seq;
                    dl_rt.sent_cursor.store(cursor, Ordering::SeqCst);
                    ctrl_seq += 1;
                    let gap = Stream1Message::OutputGap {
                        ctrl_seq,
                        next_seq,
                        dropped_bytes,
                        is_catchup: false,
                    };
                    tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &gap.encode()?)?);
                    let reset = Stream1Message::PtyOutput {
                        seq: next_seq,
                        is_catchup: false,
                        data: recovery_prefix.to_vec(),
                    };
                    tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &reset.encode()?)?);
                }
                ReadChunk::Empty => {}
            }

            // Enqueue at most one pending Stream 2 chunk if available.
            if let Ok(s2) = osc52_rx.try_recv() {
                tx_queue.enqueue_secondary(encode_frame(StreamId::Clipboard, &s2.encode()?)?);
            }

            // Drain Stream 1 first; insert one Stream 2 chunk only when Stream 1 is empty.
            if let Some(frame_bytes) = tx_queue.pop_next(true) {
                writer.write_all(&frame_bytes).await?;
                writer.flush().await?;
                continue;
            }

            let exited_code = *exit_rx.borrow();
            if let Some(exit_code) = exited_code {
                ctrl_seq += 1;
                let exited = Stream1Message::SessionExited {
                    ctrl_seq,
                    exit_code,
                };
                let _ = write_frame_io(&mut writer, StreamId::Primary, &exited.encode()?).await;
                return Ok::<(), ServerError>(());
            }

            tokio::select! {
                maybe_ctrl = ctrl_rx.recv() => {
                    if let Some(msg) = maybe_ctrl {
                        tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &msg.encode()?)?);
                    }
                }
                maybe_s2 = osc52_rx.recv() => {
                    if let Some(s2) = maybe_s2 {
                        tx_queue.enqueue_secondary(encode_frame(StreamId::Clipboard, &s2.encode()?)?);
                    }
                }
                kick = &mut kick_rx => {
                    let reason = kick.unwrap_or(DisconnectReason::ReplacedByNewClient);
                    ctrl_seq += 1;
                    let dc = Stream1Message::Disconnect { ctrl_seq, reason };
                    let _ = write_frame_io(&mut writer, StreamId::Primary, &dc.encode()?).await;
                    return Err(ServerError::AuthRejected(reason));
                }
                () = dl_rt.notify.notified() => {}
                _ = exit_rx.changed() => {}
            }
        }
    });

    let ul_rt = Arc::clone(&runtime);
    let master = runtime.pty.master_handle();
    let mut uplink_task = tokio::spawn(async move {
        while let Some(frame) = read_frame_io(&mut reader).await? {
            if frame.stream != StreamId::Primary {
                continue;
            }
            match Stream1Message::decode(&frame.payload)? {
                Stream1Message::Input { input_seq, data } => {
                    let prev = ul_rt.last_applied_input_seq.load(Ordering::SeqCst);
                    if input_seq > prev {
                        if PtySession::write_all(&master, &data).await.is_err() {
                            break;
                        }
                        ul_rt
                            .last_applied_input_seq
                            .store(input_seq, Ordering::SeqCst);
                        let _ = ctrl_tx.send(Stream1Message::InputAck {
                            last_applied_input_seq: input_seq,
                        });
                    } else {
                        let _ = ctrl_tx.send(Stream1Message::InputAck {
                            last_applied_input_seq: prev,
                        });
                    }
                }
                Stream1Message::Resize { cols, rows, .. } => {
                    let _ = ul_rt.pty.resize(cols, rows);
                }
                Stream1Message::KeepalivePing { ctrl_seq } => {
                    let _ = ctrl_tx.send(Stream1Message::KeepalivePong { ctrl_seq });
                }
                Stream1Message::Disconnect { .. } => break,
                _ => {}
            }
        }
        Ok::<(), ServerError>(())
    });

    let res = tokio::select! {
        res = &mut writer_task => {
            uplink_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
        res = &mut uplink_task => {
            writer_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
    };
    runtime.detach_osc52_sink();
    res
}
