use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hsl_proto::{
    DisconnectReason, PROTOCOL_VERSION, Stream1Message, StreamId, VersionAck, VersionHello,
    negotiate_version,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::daemon::DaemonState;
use crate::error::ServerError;
use crate::kitty::KittyTracker;
use crate::pty::{PtyLaunch, PtySession};
use crate::ringbuf::{OutputRingBuffer, ReadChunk};
use crate::tcp::{read_frame_io, write_frame_io};

const MAX_PTY_CHUNK_BYTES: usize = 32 * 1024;

/// Persistent PTY + 32 MiB ring buffer + sequence state surviving across reconnects
/// and QUIC -> TLS-TCP transport switches.
pub struct LiveSessionRuntime {
    pub session_id: u64,
    pub pty: Arc<PtySession>,
    pub ring: Arc<Mutex<OutputRingBuffer>>,
    pub notify: Arc<Notify>,
    pub kitty: Arc<Mutex<KittyTracker>>,
    pub last_applied_input_seq: AtomicU64,
    pub sent_cursor: AtomicU64,
    pub exit_rx: watch::Receiver<Option<i32>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl LiveSessionRuntime {
    /// Spawn a new persistent PTY session with its background reader feeding the 32 MiB ring buffer.
    pub fn spawn(session_id: u64, launch: &PtyLaunch) -> Result<Arc<Self>, ServerError> {
        let pty = Arc::new(PtySession::spawn(launch, 80, 24)?);
        let master = pty.master_handle();
        let ring = Arc::new(Mutex::new(OutputRingBuffer::new()));
        let notify = Arc::new(Notify::new());
        let kitty = Arc::new(Mutex::new(KittyTracker::new()));
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);

        let reader_master = Arc::clone(&master);
        let reader_ring = Arc::clone(&ring);
        let reader_notify = Arc::clone(&notify);
        let reader_pty = Arc::clone(&pty);
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match PtySession::read(&reader_master, &mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut rb) = reader_ring.lock() {
                            rb.push(&buf[..n]);
                        }
                        reader_notify.notify_waiters();
                    }
                    Err(_) => break,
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
            exit_rx,
            reader_task,
        }))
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

/// Handle a Phase 3 authenticated stream over either QUIC or TLS-over-TCP.
///
/// Strictly enforces:
/// 1. Protocol version negotiation
/// 2. Token auth OR challenge-response reconnect auth (`reconnect_key` + `conn_seq`)
/// 3. `IS_CATCHUP` delta resend + `CatchupEnd`
/// 4. Only then applies `TIOCSWINSZ` resize frames
pub async fn handle_stream_session<R, W>(
    mut reader: R,
    mut writer: W,
    state: Arc<DaemonState>,
    peer_ip: IpAddr,
    auth_timeout: Duration,
    launch: PtyLaunch,
) -> Result<(), ServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Stage 1: Version negotiation + authentication under strict auth timeout.
    let auth_outcome = tokio::time::timeout(
        auth_timeout,
        negotiate_and_authenticate(&mut reader, &mut writer, &state, peer_ip, &launch),
    )
    .await;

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
    let res = relay_live_session(runtime, reader, writer, is_reconnect, kick_rx).await;

    state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .mark_detached(session_id, conn_seq);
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
                        .attach_with_token(sid, token_force || force, new_key);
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
            // Reconnect challenge flow:
            // Client initiates reconnect request -> Server issues fresh nonce -> Client replies with proof.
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

    // Stage 2 (strict order): IS_CATCHUP delta resend + CatchupEnd BEFORE any TIOCSWINSZ.
    let mut cursor = if is_reconnect {
        // Start from the oldest retained byte or previous cursor so client receives clean catchup.
        runtime.sent_cursor.load(Ordering::SeqCst)
    } else {
        runtime.sent_cursor.load(Ordering::SeqCst)
    };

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

        // Re-sync Kitty mode if push was observed previously.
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

    // Channel for uplink -> writer control replies (InputAck, KeepalivePong).
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Stream1Message>();

    // Stage 3: Live downlink + uplink relay (TIOCSWINSZ is only accepted now, after CatchupEnd).
    let dl_rt = Arc::clone(&runtime);
    let mut exit_rx = runtime.exit_rx.clone();
    let mut writer_task = tokio::spawn(async move {
        loop {
            while let Ok(msg) = ctrl_rx.try_recv() {
                write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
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
                        write_frame_io(&mut writer, StreamId::Primary, &kmsg.encode()?).await?;
                    }

                    let msg = Stream1Message::PtyOutput {
                        seq,
                        is_catchup: false,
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
                    dl_rt.sent_cursor.store(cursor, Ordering::SeqCst);
                    ctrl_seq += 1;
                    let gap = Stream1Message::OutputGap {
                        ctrl_seq,
                        next_seq,
                        dropped_bytes,
                        is_catchup: false,
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &gap.encode()?).await?;
                    let reset = Stream1Message::PtyOutput {
                        seq: next_seq,
                        is_catchup: false,
                        data: recovery_prefix.to_vec(),
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &reset.encode()?).await?;
                }
                ReadChunk::Empty => {
                    let exited_code = *exit_rx.borrow();
                    if let Some(exit_code) = exited_code {
                        ctrl_seq += 1;
                        let exited = Stream1Message::SessionExited {
                            ctrl_seq,
                            exit_code,
                        };
                        let _ =
                            write_frame_io(&mut writer, StreamId::Primary, &exited.encode()?).await;
                        return Ok::<(), ServerError>(());
                    }
                    tokio::select! {
                        maybe_ctrl = ctrl_rx.recv() => {
                            if let Some(msg) = maybe_ctrl {
                                write_frame_io(&mut writer, StreamId::Primary, &msg.encode()?).await?;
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
                        // Duplicate/replayed input_seq: DO NOT apply twice; re-send ACK.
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

    tokio::select! {
        res = &mut writer_task => {
            uplink_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
        res = &mut uplink_task => {
            writer_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
    }
}
