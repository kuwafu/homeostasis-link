use std::sync::{Arc, Mutex};
use std::time::Duration;

use hsl_proto::{
    DisconnectReason, FRAME_HEADER_LEN, Frame, MAX_FRAME_PAYLOAD_LEN, PROTOCOL_VERSION,
    Stream1Message, StreamId, VersionAck, VersionHello, encode_frame, negotiate_version,
};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{
    Connection, RecvStream, SendStream, ServerConfig as QuinnServerConfig, TransportConfig,
};
use rustls::ServerConfig as RustlsServerConfig;
use tokio::sync::{Notify, watch};

use crate::error::ServerError;
#[cfg(unix)]
use crate::pty::{PtyLaunch, PtySession};
use crate::ringbuf::{OutputRingBuffer, ReadChunk};

/// Default listen port per SPEC.md.
pub const DEFAULT_LISTEN_PORT: u16 = 49222;

/// Maximum PTY payload bytes placed inside a single `PtyOutput` frame.
const MAX_PTY_CHUNK_BYTES: usize = 32 * 1024;

/// Build a `quinn::ServerConfig` enforcing `initial_mtu = 1200`, disabled PMTUD,
/// adaptive-base keepalive (2s), and 15s idle timeout.
pub fn build_quinn_server_config(
    mut tls_config: RustlsServerConfig,
) -> Result<QuinnServerConfig, ServerError> {
    // Ensure 0-RTT early data is strictly disabled even if caller built ServerConfig directly.
    tls_config.max_early_data_size = 0;

    let quic_tls = QuicServerConfig::try_from(tls_config)?;
    let mut server_config = QuinnServerConfig::with_crypto(Arc::new(quic_tls));

    let mut transport = TransportConfig::default();
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(None);
    transport.keep_alive_interval(Some(Duration::from_secs(2)));
    transport.max_idle_timeout(Some(Duration::from_secs(15).try_into()?));
    server_config.transport_config(Arc::new(transport));

    Ok(server_config)
}

/// Write a length-prefixed frame to a QUIC send stream.
pub async fn write_frame_async(
    send: &mut SendStream,
    stream: StreamId,
    payload: &[u8],
) -> Result<(), ServerError> {
    let encoded = encode_frame(stream, payload)?;
    send.write_all(&encoded).await?;
    Ok(())
}

/// Read a length-prefixed frame from a QUIC receive stream, checking length before allocation.
pub async fn read_frame_async(recv: &mut RecvStream) -> Result<Option<Frame>, ServerError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match recv.read_exact(&mut header).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(ServerError::ReadExact(e)),
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ServerError::Proto(hsl_proto::ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_PAYLOAD_LEN,
        }));
    }
    let stream = StreamId::from_u8(header[4])?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await?;
    Ok(Some(Frame { stream, payload }))
}

/// Handle a single Phase 1 QUIC connection (version negotiation + one PTY session).
#[cfg(unix)]
pub async fn handle_connection(conn: Connection, launch: PtyLaunch) -> Result<(), ServerError> {
    let (mut send, mut recv) = conn.accept_bi().await?;

    // 1. Protocol version negotiation.
    let mut hello_buf = [0u8; VersionHello::WIRE_LEN];
    recv.read_exact(&mut hello_buf).await?;
    let hello = VersionHello::decode(&hello_buf)?;
    let ack = match negotiate_version(hello) {
        Ok(ack) => ack,
        Err(err) => {
            let reject = VersionAck {
                accepted: false,
                server_version: PROTOCOL_VERSION,
            };
            let _ = send.write_all(&reject.encode()).await;
            let _ = send.finish();
            return Err(ServerError::Proto(err));
        }
    };
    send.write_all(&ack.encode()).await?;

    // 2. Spawn PTY session (defaults 80x24; client sends Resize immediately on connect).
    let pty = Arc::new(PtySession::spawn(&launch, 80, 24)?);
    let master = pty.master_handle();
    let ring = Arc::new(Mutex::new(OutputRingBuffer::new()));
    let notify = Arc::new(Notify::new());
    let (exit_tx, mut exit_rx) = watch::channel::<Option<i32>>(None);

    // 3. Task: non-blocking PTY master -> 32 MiB ring buffer.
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
                    reader_notify.notify_one();
                }
                Err(_) => break,
            }
        }
        let code = tokio::task::spawn_blocking(move || reader_pty.reap_after_eio())
            .await
            .unwrap_or(1);
        let _ = exit_tx.send(Some(code));
        reader_notify.notify_one();
    });

    // 4. Task: ring buffer cursor -> Stream 1 downlink.
    let writer_ring = Arc::clone(&ring);
    let writer_notify = Arc::clone(&notify);
    let writer_task = tokio::spawn(async move {
        let mut cursor: u64 = 0;
        let mut ctrl_seq: u64 = 0;
        let mut send = send;

        loop {
            let chunk = {
                let rb = writer_ring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rb.read_from(cursor, MAX_PTY_CHUNK_BYTES)
            };

            match chunk {
                ReadChunk::Data { seq, data } => {
                    cursor = seq + data.len() as u64;
                    let msg = Stream1Message::PtyOutput {
                        seq,
                        is_catchup: false,
                        data,
                    };
                    let payload = msg.encode()?;
                    write_frame_async(&mut send, StreamId::Primary, &payload).await?;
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
                        is_catchup: false,
                    };
                    write_frame_async(&mut send, StreamId::Primary, &gap.encode()?).await?;
                    let reset = Stream1Message::PtyOutput {
                        seq: next_seq,
                        is_catchup: false,
                        data: recovery_prefix.to_vec(),
                    };
                    write_frame_async(&mut send, StreamId::Primary, &reset.encode()?).await?;
                }
                ReadChunk::Empty => {
                    let exited_code = *exit_rx.borrow();
                    if let Some(exit_code) = exited_code {
                        ctrl_seq += 1;
                        let exited = Stream1Message::SessionExited {
                            ctrl_seq,
                            exit_code,
                        };
                        let _ = write_frame_async(&mut send, StreamId::Primary, &exited.encode()?)
                            .await;
                        let _ = send.finish();
                        return Ok::<(), ServerError>(());
                    }
                    tokio::select! {
                        () = writer_notify.notified() => {}
                        _ = exit_rx.changed() => {}
                    }
                }
            }
        }
    });

    // 5. Task: Stream 1 uplink -> PTY master / TIOCSWINSZ.
    let mut last_input_seq: u64 = 0;
    let uplink_pty = Arc::clone(&pty);
    let uplink_master = Arc::clone(&master);
    let uplink_task = tokio::spawn(async move {
        while let Some(frame) = read_frame_async(&mut recv).await? {
            if frame.stream != StreamId::Primary {
                continue;
            }
            let msg = Stream1Message::decode(&frame.payload)?;
            match msg {
                Stream1Message::Input { input_seq, data } => {
                    if input_seq > last_input_seq {
                        last_input_seq = input_seq;
                        if PtySession::write_all(&uplink_master, &data).await.is_err() {
                            break;
                        }
                    }
                }
                Stream1Message::Resize { cols, rows, .. } => {
                    let _ = uplink_pty.resize(cols, rows);
                }
                Stream1Message::Disconnect { reason, .. } => {
                    if matches!(reason, DisconnectReason::SessionEnded) {
                        break;
                    }
                    break;
                }
                Stream1Message::KeepalivePing { .. } => {}
                _ => {}
            }
        }
        Ok::<(), ServerError>(())
    });

    // Coordinate shutdown: whichever side finishes first drives clean teardown.
    let mut writer_task = writer_task;
    let mut uplink_task = uplink_task;
    let result = tokio::select! {
        res = &mut writer_task => {
            // Shell exited and SessionExited was flushed; allow client to drain and close.
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut uplink_task).await;
            uplink_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
        res = &mut uplink_task => {
            // Client disconnected first; terminate PTY group and drain reader/writer.
            if !reader_task.is_finished() {
                let pty_kill = Arc::clone(&pty);
                let _ = tokio::task::spawn_blocking(move || pty_kill.terminate_and_reap()).await;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), &mut writer_task).await;
            writer_task.abort();
            res.unwrap_or_else(|_| Ok(()))
        }
    };

    if !reader_task.is_finished() {
        let pty_kill = Arc::clone(&pty);
        let _ = tokio::task::spawn_blocking(move || pty_kill.terminate_and_reap()).await;
    }
    let _ = reader_task.await;
    result
}
