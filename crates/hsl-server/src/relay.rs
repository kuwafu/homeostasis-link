use std::collections::VecDeque;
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

use crate::daemon::{DaemonState, reap_exited_detached};
use crate::error::ServerError;
use crate::kitty::KittyTracker;
use crate::limits::UnauthConnGuard;
use crate::pty::{PtyLaunch, PtySession};
use crate::quic::write_frame_async;
use crate::ringbuf::{OutputRingBuffer, ReadChunk};
use crate::state::RotatingLogger;
use crate::tcp::{
    LowatProbe, TCP_IDLE_READ_TIMEOUT, TCP_WRITE_TIMEOUT, TcpFrameTxQueue, read_frame_io,
    write_frame_io,
};

const MAX_PTY_CHUNK_BYTES: usize = 32 * 1024;
const MAX_SUPPRESSED_TIDS: usize = 64;
const OSC52_WARN_THROTTLE: Duration = Duration::from_secs(5);

/// Optional transport-specific hooks passed into [`handle_stream_session_with_extras`].
#[derive(Default)]
pub struct StreamExtras {
    /// When set (QUIC connections), Stream 2 travels on an independent unidirectional stream.
    pub quic_conn: Option<quinn::Connection>,
    /// When set (TCP fallback connections), gates Stream 2 interleaving on kernel LOWAT headroom.
    pub lowat_probe: Option<LowatProbe>,
    /// When set (daemon mode), warnings route to the rotating daemon log instead of `/dev/null`.
    pub logger: Option<RotatingLogger>,
    /// Optional override for downlink write timeout (defaults to `TCP_WRITE_TIMEOUT`).
    pub write_timeout: Option<Duration>,
    /// Optional override for TCP uplink idle read timeout (defaults to `TCP_IDLE_READ_TIMEOUT` when non-QUIC).
    pub idle_read_timeout: Option<Duration>,
}

/// Tracks failed Stream 2 transfers on QUIC uni-streams so trailing chunks of a broken
/// transfer are skipped and one `Osc52Abort` is emitted when a new uni-stream opens.
#[derive(Debug, Default)]
pub struct S2SendState {
    failed_tid: Option<u64>,
    pending_abort_tid: Option<u64>,
}

impl S2SendState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `false` if `msg` belongs to a transfer that already failed on a broken uni-stream.
    pub fn should_send(&mut self, msg: &Stream2Message) -> bool {
        match msg {
            Stream2Message::Osc52Chunk {
                transfer_id,
                offset,
                ..
            } => {
                if self.failed_tid == Some(*transfer_id) {
                    return false;
                }
                if *offset == 0 && self.failed_tid.is_some() {
                    self.failed_tid = None;
                }
                true
            }
            Stream2Message::Osc52Abort { transfer_id, .. } => {
                if self.failed_tid == Some(*transfer_id) {
                    self.failed_tid = None;
                    return false;
                }
                true
            }
        }
    }

    /// Record a write failure on the current uni-stream so remaining chunks are skipped.
    pub fn on_write_failed(&mut self, msg: &Stream2Message) {
        if let Stream2Message::Osc52Chunk { transfer_id, .. } = msg {
            self.failed_tid = Some(*transfer_id);
            self.pending_abort_tid = Some(*transfer_id);
        }
    }

    /// Take the single pending `Osc52Abort` to send once a replacement uni-stream opens.
    pub fn take_pending_abort(&mut self) -> Option<Stream2Message> {
        self.pending_abort_tid
            .take()
            .map(|transfer_id| Stream2Message::Osc52Abort {
                transfer_id,
                reason: Osc52AbortReason::Disconnected,
            })
    }
}

/// Bounded state tracking aborted/suppressed OSC 52 transfers and warning throttling.
#[derive(Debug, Default)]
pub struct Osc52DispatchState {
    suppressed_tids: VecDeque<u64>,
    last_warn_at: Option<Instant>,
    suppressed_warns: u64,
    queue_full_active: bool,
}

impl Osc52DispatchState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record `tid` as aborted/suppressed. Returns `true` if newly recorded, `false` if already present.
    pub fn mark_aborted(&mut self, tid: u64) -> bool {
        if self.suppressed_tids.contains(&tid) {
            return false;
        }
        if self.suppressed_tids.len() >= MAX_SUPPRESSED_TIDS {
            self.suppressed_tids.pop_front();
        }
        self.suppressed_tids.push_back(tid);
        true
    }

    pub fn is_aborted(&self, tid: u64) -> bool {
        self.suppressed_tids.contains(&tid)
    }

    pub fn suppressed_warn_count(&self) -> u64 {
        self.suppressed_warns
    }

    fn log_throttled(&mut self, logger: Option<&RotatingLogger>, msg: &str, now: Instant) {
        if let Some(prev) = self.last_warn_at
            && now.saturating_duration_since(prev) < OSC52_WARN_THROTTLE
        {
            self.suppressed_warns = self.suppressed_warns.saturating_add(1);
            return;
        }
        let extra = std::mem::take(&mut self.suppressed_warns);
        self.last_warn_at = Some(now);
        if extra > 0 {
            log_warn(
                logger,
                &format!("{msg} (suppressed {extra} similar warnings)"),
            );
        } else {
            log_warn(logger, msg);
        }
    }
}

fn log_warn(logger: Option<&RotatingLogger>, msg: &str) {
    if let Some(l) = logger {
        l.log_line(msg);
    } else {
        eprintln!("{msg}");
    }
}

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
    /// `(key_generation, conn_seq)` owner of `osc52_tx` so stale disconnects never wipe a newer sink.
    osc52_owner: Mutex<Option<(u64, u64)>>,
    pub exit_rx: watch::Receiver<Option<i32>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl LiveSessionRuntime {
    /// Spawn a new persistent PTY session feeding the strict serial
    /// `PTY -> Osc52Demux -> OutputRingBuffer` pipeline (manual/test mode logs to stderr).
    pub fn spawn(session_id: u64, launch: &PtyLaunch) -> Result<Arc<Self>, ServerError> {
        Self::spawn_with_logger(session_id, launch, None)
    }

    /// Spawn a new persistent PTY session routing warnings to `logger` when running as daemon.
    pub fn spawn_with_logger(
        session_id: u64,
        launch: &PtyLaunch,
        logger: Option<RotatingLogger>,
    ) -> Result<Arc<Self>, ServerError> {
        let pty = Arc::new(PtySession::spawn(launch, 80, 24)?);
        let master = pty.master_handle();
        let ring = Arc::new(Mutex::new(OutputRingBuffer::new()));
        let notify = Arc::new(Notify::new());
        let kitty = Arc::new(Mutex::new(KittyTracker::new()));
        let (exit_tx, exit_rx) = watch::channel::<Option<i32>>(None);

        let rt_ref: Arc<Mutex<Option<mpsc::Sender<Stream2Message>>>> = Arc::new(Mutex::new(None));
        let transfer_counter = Arc::new(AtomicU64::new(1));

        let reader_master = master.clone();
        let reader_ring = Arc::clone(&ring);
        let reader_notify = Arc::clone(&notify);
        let reader_pty = Arc::clone(&pty);
        let reader_osc52 = Arc::clone(&rt_ref);
        let reader_tid = Arc::clone(&transfer_counter);
        let reader_logger = logger.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            let mut demux = Osc52Demux::new();
            let mut dispatch_state = Osc52DispatchState::new();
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
                                    dispatch_osc52_event_with_state(
                                        event,
                                        &reader_osc52,
                                        &reader_tid,
                                        &mut dispatch_state,
                                        reader_logger.as_ref(),
                                    );
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(ev) = demux.flush_if_timed_out(Instant::now(), DEFAULT_OSC52_TIMEOUT) {
                            dispatch_osc52_event_with_state(
                                ev,
                                &reader_osc52,
                                &reader_tid,
                                &mut dispatch_state,
                                reader_logger.as_ref(),
                            );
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
            osc52_owner: Mutex::new(None),
            exit_rx,
            reader_task,
        }))
    }

    /// Attach a bounded Stream 2 receiver for the duration of an active client connection.
    pub fn attach_osc52_sink(&self, tx: mpsc::Sender<Stream2Message>) {
        self.attach_osc52_sink_owned(0, 0, tx);
    }

    /// Attach a bounded Stream 2 receiver tagged with `(key_generation, conn_seq)` ownership.
    pub fn attach_osc52_sink_owned(
        &self,
        key_generation: u64,
        conn_seq: u64,
        tx: mpsc::Sender<Stream2Message>,
    ) {
        let mut sink = self
            .osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut owner = self
            .osc52_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *sink = Some(tx);
        *owner = Some((key_generation, conn_seq));
    }

    /// Detach the Stream 2 sink unconditionally (helper for tests/legacy callers).
    pub fn detach_osc52_sink(&self) {
        let mut sink = self
            .osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut owner = self
            .osc52_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *sink = None;
        *owner = None;
    }

    /// Detach the Stream 2 sink ONLY if `(key_generation, conn_seq)` still owns it.
    pub fn detach_osc52_sink_owned(&self, key_generation: u64, conn_seq: u64) -> bool {
        let mut sink = self
            .osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut owner = self
            .osc52_owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *owner == Some((key_generation, conn_seq)) {
            *sink = None;
            *owner = None;
            return true;
        }
        false
    }

    /// Check whether a Stream 2 sink is currently attached (used by tests).
    pub fn has_osc52_sink(&self) -> bool {
        self.osc52_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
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

/// Dispatch one [`Osc52Event`] using a fresh transient state (convenience wrapper).
pub fn dispatch_osc52_event(
    event: Osc52Event,
    sink: &Mutex<Option<mpsc::Sender<Stream2Message>>>,
    tid_counter: &AtomicU64,
) {
    let mut state = Osc52DispatchState::new();
    dispatch_osc52_event_with_state(event, sink, tid_counter, &mut state, None);
}

/// Emit at most one `Osc52Abort` for `tid` and record it as suppressed.
pub fn dispatch_osc52_abort_once(
    tid: u64,
    reason: Osc52AbortReason,
    sink: &Mutex<Option<mpsc::Sender<Stream2Message>>>,
    state: &mut Osc52DispatchState,
    logger: Option<&RotatingLogger>,
) {
    if !state.mark_aborted(tid) {
        return;
    }
    state.log_throttled(
        logger,
        &format!("hsl-server: warning: aborting OSC 52 transfer {tid} ({reason:?})"),
        Instant::now(),
    );
    let guard = sink
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(tx) = guard.as_ref() {
        let _ = tx.try_send(Stream2Message::Osc52Abort {
            transfer_id: tid,
            reason,
        });
    }
}

/// Dispatch one [`Osc52Event`] onto the Stream 2 channel without blocking the PTY reader.
///
/// - Reserves the final slot (`capacity() <= 1`) so an `Osc52Abort` notification is guaranteed
///   to be enqueued when the bounded Stream 2 queue reaches capacity.
/// - Tracks suppressed/aborted transfer IDs and throttles warnings to prevent abort/log storms.
pub fn dispatch_osc52_event_with_state(
    event: Osc52Event,
    sink: &Mutex<Option<mpsc::Sender<Stream2Message>>>,
    tid_counter: &AtomicU64,
    state: &mut Osc52DispatchState,
    logger: Option<&RotatingLogger>,
) {
    let now = Instant::now();
    match event {
        Osc52Event::Write { payload } => {
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                if tx.capacity() > 1 {
                    state.queue_full_active = false;
                } else if state.queue_full_active {
                    state.log_throttled(
                        logger,
                        "hsl-server: warning: Stream 2 queue still full; suppressing OSC 52 write",
                        now,
                    );
                    return;
                }

                let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                for msg in chunk_osc52_write(tid, &payload) {
                    if state.is_aborted(tid) {
                        break;
                    }
                    if tx.capacity() <= 1 {
                        if state.mark_aborted(tid) {
                            state.queue_full_active = true;
                            state.log_throttled(
                                logger,
                                &format!(
                                    "hsl-server: warning: Stream 2 queue full; aborting OSC 52 transfer {tid}"
                                ),
                                now,
                            );
                            let _ = tx.try_send(Stream2Message::Osc52Abort {
                                transfer_id: tid,
                                reason: Osc52AbortReason::SizeLimitExceeded,
                            });
                        }
                        break;
                    }
                    match tx.try_send(msg) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            if state.mark_aborted(tid) {
                                state.queue_full_active = true;
                                state.log_throttled(
                                    logger,
                                    &format!(
                                        "hsl-server: warning: Stream 2 queue full; aborting OSC 52 transfer {tid}"
                                    ),
                                    now,
                                );
                            }
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            state.log_throttled(
                                logger,
                                "hsl-server: warning: Stream 2 channel closed; OSC 52 write dropped",
                                now,
                            );
                            break;
                        }
                    }
                }
            }
            // Detached: intentionally drop without buffering so old copies never overwrite later.
        }
        Osc52Event::WriteOverflow { max_bytes } => {
            state.log_throttled(
                logger,
                &format!(
                    "hsl-server: warning: OSC 52 write exceeded limit ({max_bytes} bytes); aborted"
                ),
                now,
            );
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                if tx.capacity() > 1 {
                    state.queue_full_active = false;
                }
                if !state.queue_full_active {
                    let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                    if state.mark_aborted(tid)
                        && let Err(mpsc::error::TrySendError::Closed(_)) =
                            tx.try_send(Stream2Message::Osc52Abort {
                                transfer_id: tid,
                                reason: Osc52AbortReason::SizeLimitExceeded,
                            })
                    {
                        state.log_throttled(
                            logger,
                            "hsl-server: warning: Stream 2 channel closed; Osc52Abort dropped",
                            now,
                        );
                    }
                }
            }
        }
        Osc52Event::ReadBlocked => {
            state.log_throttled(
                logger,
                "hsl-server: warning: blocked OSC 52 Read(?) query at PTY boundary",
                now,
            );
        }
        Osc52Event::TruncatedWarning => {
            state.log_throttled(
                logger,
                "hsl-server: warning: dropped unterminated OSC 52 sequence and recovered",
                now,
            );
            let guard = sink
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tx) = guard.as_ref() {
                if tx.capacity() > 1 {
                    state.queue_full_active = false;
                }
                if !state.queue_full_active {
                    let tid = tid_counter.fetch_add(1, Ordering::Relaxed);
                    if state.mark_aborted(tid)
                        && let Err(mpsc::error::TrySendError::Closed(_)) =
                            tx.try_send(Stream2Message::Osc52Abort {
                                transfer_id: tid,
                                reason: Osc52AbortReason::MissingTerminator,
                            })
                    {
                        state.log_throttled(
                            logger,
                            "hsl-server: warning: Stream 2 channel closed; Osc52Abort dropped",
                            now,
                        );
                    }
                }
            }
        }
    }
}

/// Handle a Phase 3/4 authenticated stream with default multiplexed Stream 2 & stderr warnings.
pub async fn handle_stream_session<R, W>(
    reader: R,
    writer: W,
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
    handle_stream_session_with_extras(
        reader,
        writer,
        state,
        peer_ip,
        auth_timeout,
        launch,
        unauth_guard,
        StreamExtras::default(),
    )
    .await
}

/// Handle a Phase 3/4 authenticated stream over either QUIC (independent uni-stream Stream 2)
/// or TLS-over-TCP (priority-interleaved Stream 2 gated on LOWAT headroom).
///
/// `unauth_guard`, if provided, is dropped immediately after authentication finishes so
/// authenticated sessions never consume unauthenticated connection slots.
#[allow(clippy::too_many_arguments)]
pub async fn handle_stream_session_with_extras<R, W>(
    mut reader: R,
    mut writer: W,
    state: Arc<DaemonState>,
    peer_ip: IpAddr,
    auth_timeout: Duration,
    launch: PtyLaunch,
    unauth_guard: Option<UnauthConnGuard>,
    extras: StreamExtras,
) -> Result<(), ServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let auth_outcome = tokio::time::timeout(
        auth_timeout,
        negotiate_and_authenticate(
            &mut reader,
            &mut writer,
            &state,
            peer_ip,
            &launch,
            extras.logger.clone(),
        ),
    )
    .await;

    // Release unauthenticated slot immediately once authentication completes (success or failure).
    drop(unauth_guard);

    let (runtime, key_generation, conn_seq, is_reconnect, client_last_received_seq, kick_rx) =
        match auth_outcome {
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
    let res = relay_live_session(
        Arc::clone(&state),
        Arc::clone(&runtime),
        key_generation,
        conn_seq,
        reader,
        writer,
        is_reconnect,
        client_last_received_seq,
        kick_rx,
        extras,
    )
    .await;

    let pty_exited = runtime.exit_rx.borrow().is_some();
    if pty_exited {
        let removed = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_if_current(session_id, key_generation, conn_seq);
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
            .mark_detached(session_id, key_generation, conn_seq);
    }
    res
}

async fn negotiate_and_authenticate<R, W>(
    reader: &mut R,
    writer: &mut W,
    state: &Arc<DaemonState>,
    _peer_ip: IpAddr,
    launch: &PtyLaunch,
    logger: Option<RotatingLogger>,
) -> Result<
    (
        Arc<LiveSessionRuntime>,
        u64,
        u64,
        bool,
        Option<u64>,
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
                    // Reap detached sessions whose PTY already exited naturally (never live sessions).
                    reap_exited_detached(state);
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
                    let runtime =
                        LiveSessionRuntime::spawn_with_logger(g.session_id, launch, logger)?;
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

            if is_reconnect {
                // Fresh `AuthToken` attach starts a new client `PendingInputBuffer` at input_seq = 0.
                runtime.last_applied_input_seq.store(0, Ordering::SeqCst);
            }

            let accepted = Stream1Message::AuthAccepted {
                session_id: grant.session_id,
                key_generation: grant.key_generation,
                conn_seq: grant.conn_seq,
                expect_catchup: is_reconnect,
                reconnect_key: grant.reconnect_key,
            };
            write_frame_io(writer, StreamId::Primary, &accepted.encode()?).await?;
            Ok((
                runtime,
                grant.key_generation,
                grant.conn_seq,
                is_reconnect,
                None,
                grant.kick_rx,
            ))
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
            let (p_sid, p_gen, p_seq, p_last_recv_seq, proof) =
                match Stream1Message::decode(&proof_frame.payload)? {
                    Stream1Message::AuthReconnect {
                        session_id,
                        key_generation,
                        conn_seq,
                        last_received_seq,
                        proof,
                    } => (
                        session_id,
                        key_generation,
                        conn_seq,
                        last_received_seq,
                        proof,
                    ),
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
            Ok((runtime, p_gen, p_seq, true, Some(p_last_recv_seq), kick_rx))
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

async fn write_frame_interruptible<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_bytes: &[u8],
    kick_rx: &mut oneshot::Receiver<DisconnectReason>,
    write_timeout: Duration,
    exit_rx: &watch::Receiver<Option<i32>>,
) -> Result<Option<(DisconnectReason, bool)>, ServerError> {
    let mut written = 0usize;
    let write_fut = async {
        while written < frame_bytes.len() {
            let n = writer.write(&frame_bytes[written..]).await?;
            if n == 0 {
                return Err(ServerError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write frame bytes",
                )));
            }
            written += n;
        }
        writer.flush().await?;
        Ok::<(), ServerError>(())
    };
    let (reason, mid_frame) = tokio::select! {
        res = write_fut => {
            res?;
            return Ok(None);
        }
        kick = &mut *kick_rx => {
            match kick {
                Ok(reason) => (reason, written > 0 && written < frame_bytes.len()),
                Err(_) if exit_rx.borrow().is_none() => {
                    (DisconnectReason::ReplacedByNewClient, written > 0 && written < frame_bytes.len())
                }
                Err(_) => return Ok(None),
            }
        }
        () = tokio::time::sleep(write_timeout) => {
            return Err(ServerError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "downlink write timeout",
            )));
        }
    };

    // If kicked mid-frame, allow a brief grace period to finish the current frame so the
    // following Disconnect control frame lands on a clean framing boundary.
    let frame_clean = if mid_frame {
        matches!(
            tokio::time::timeout(Duration::from_millis(20), async {
                writer.write_all(&frame_bytes[written..]).await?;
                writer.flush().await
            },)
            .await,
            Ok(Ok(()))
        )
    } else {
        true
    };
    Ok(Some((reason, frame_clean)))
}

async fn try_send_disconnect<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ctrl_seq: &mut u64,
    reason: DisconnectReason,
) {
    *ctrl_seq += 1;
    let dc = Stream1Message::Disconnect {
        ctrl_seq: *ctrl_seq,
        reason,
    };
    if let Ok(encoded) = dc.encode() {
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            write_frame_io(writer, StreamId::Primary, &encoded),
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_live_session<R, W>(
    state: Arc<DaemonState>,
    runtime: Arc<LiveSessionRuntime>,
    key_generation: u64,
    conn_seq: u64,
    mut reader: R,
    mut writer: W,
    is_reconnect: bool,
    client_last_received_seq: Option<u64>,
    mut kick_rx: oneshot::Receiver<DisconnectReason>,
    extras: StreamExtras,
) -> Result<(), ServerError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let session_id = runtime.session_id;
    let is_tcp = extras.quic_conn.is_none();
    let write_timeout = extras.write_timeout.unwrap_or(TCP_WRITE_TIMEOUT);
    let idle_read_timeout = if is_tcp {
        Some(extras.idle_read_timeout.unwrap_or(TCP_IDLE_READ_TIMEOUT))
    } else {
        extras.idle_read_timeout
    };

    let mut ctrl_seq: u64 = 0;
    let target_head = runtime.head_seq();
    let mut cursor = if is_reconnect {
        client_last_received_seq
            .unwrap_or_else(|| runtime.sent_cursor.load(Ordering::SeqCst))
            .min(target_head)
    } else {
        runtime.sent_cursor.load(Ordering::SeqCst)
    };

    // Stage 2 (strict order): IS_CATCHUP delta resend + CatchupEnd BEFORE any TIOCSWINSZ.
    // Starts from client-reported `last_received_seq` (clamped safely to `target_head`)
    // so bytes in flight during drop are never lost and abnormal values never underflow.
    // Because Osc52Demux runs BEFORE OutputRingBuffer, catchup contains zero OSC 52 bytes.
    if is_reconnect {
        while cursor < target_head {
            let chunk = {
                let rb = runtime
                    .ring
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rb.read_from(
                    cursor,
                    MAX_PTY_CHUNK_BYTES.min(target_head.saturating_sub(cursor) as usize),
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
                    recovery_prefix: _,
                } => {
                    cursor = next_seq;
                    ctrl_seq += 1;
                    // Client emits the synthetic recovery sequence locally on OutputGap
                    // so `last_received_seq` never advances past real ring-buffer bytes.
                    let gap = Stream1Message::OutputGap {
                        ctrl_seq,
                        next_seq,
                        dropped_bytes,
                        is_catchup: true,
                    };
                    write_frame_io(&mut writer, StreamId::Primary, &gap.encode()?).await?;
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
        let still_owner = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_current(session_id, key_generation, conn_seq);
        if still_owner {
            runtime.sent_cursor.store(cursor, Ordering::SeqCst);
        }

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
    let (osc52_tx, osc52_rx) = mpsc::channel::<Stream2Message>(OSC52_CHANNEL_CAP);
    runtime.attach_osc52_sink_owned(key_generation, conn_seq, osc52_tx);

    let s2_logger = extras.logger.clone();
    // QUIC uses an independent unidirectional Stream 2 (zero QUIC-level HoLB with Stream 1).
    let (mut s2_task, mut mux_osc52_rx) = if let Some(conn) = extras.quic_conn {
        let mut rx = osc52_rx;
        let task_logger = s2_logger.clone();
        let task = tokio::spawn(async move {
            let mut uni_opt: Option<quinn::SendStream> = None;
            let mut s2_state = S2SendState::new();
            while let Some(msg) = rx.recv().await {
                if !s2_state.should_send(&msg) {
                    continue;
                }
                if uni_opt.is_none() {
                    match conn.open_uni().await {
                        Ok(mut u) => {
                            if let Some(abort_msg) = s2_state.take_pending_abort() {
                                let abort_enc = abort_msg.encode()?;
                                if let Err(err) =
                                    write_frame_async(&mut u, StreamId::Clipboard, &abort_enc).await
                                {
                                    log_warn(
                                        task_logger.as_ref(),
                                        &format!(
                                            "hsl-server: Stream 2 abort write failed on reopened stream: {err}"
                                        ),
                                    );
                                    continue;
                                }
                            }
                            uni_opt = Some(u);
                        }
                        Err(err) => {
                            log_warn(
                                task_logger.as_ref(),
                                &format!("hsl-server: Stream 2 open_uni failed: {err}"),
                            );
                            return Err(ServerError::Connection(err));
                        }
                    }
                }
                let encoded = msg.encode()?;
                let uni = uni_opt.as_mut().expect("just opened");
                if let Err(err) = write_frame_async(uni, StreamId::Clipboard, &encoded).await {
                    log_warn(
                        task_logger.as_ref(),
                        &format!(
                            "hsl-server: Stream 2 uni-stream write failed ({err}); skipping remainder of transfer"
                        ),
                    );
                    s2_state.on_write_failed(&msg);
                    uni_opt = None;
                }
            }
            if let Some(mut uni) = uni_opt {
                let _ = uni.finish();
            }
            Ok::<(), ServerError>(())
        });
        (Some(task), None)
    } else {
        (None, Some(osc52_rx))
    };

    let lowat_probe = extras.lowat_probe;

    // Stage 3: Downlink (Stream 1 always checked for kick first and always drains before Stream 2).
    let dl_state = Arc::clone(&state);
    let dl_rt = Arc::clone(&runtime);
    let mut exit_rx = runtime.exit_rx.clone();
    let mut writer_task = tokio::spawn(async move {
        let mut tx_queue = TcpFrameTxQueue::new();
        loop {
            // Check kick_rx at the top of EVERY iteration so --force / --kill / --shutdown
            // never starve behind continuous PTY output floods.
            match kick_rx.try_recv() {
                Ok(reason) => {
                    try_send_disconnect(&mut writer, &mut ctrl_seq, reason).await;
                    return Err(ServerError::AuthRejected(reason));
                }
                Err(oneshot::error::TryRecvError::Closed) if exit_rx.borrow().is_none() => {
                    let reason = DisconnectReason::ReplacedByNewClient;
                    try_send_disconnect(&mut writer, &mut ctrl_seq, reason).await;
                    return Err(ServerError::AuthRejected(reason));
                }
                _ => {}
            }

            // Enable notification BEFORE reading the ring buffer so `notify_waiters()`
            // can never race past us and cause a missed wakeup.
            let notified = dl_rt.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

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
                    if dl_state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_current(session_id, key_generation, conn_seq)
                    {
                        dl_rt.sent_cursor.store(cursor, Ordering::SeqCst);
                    }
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
                    recovery_prefix: _,
                } => {
                    cursor = next_seq;
                    if dl_state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_current(session_id, key_generation, conn_seq)
                    {
                        dl_rt.sent_cursor.store(cursor, Ordering::SeqCst);
                    }
                    ctrl_seq += 1;
                    // Client emits the synthetic recovery sequence locally on OutputGap
                    // so `last_received_seq` never advances past real ring-buffer bytes.
                    let gap = Stream1Message::OutputGap {
                        ctrl_seq,
                        next_seq,
                        dropped_bytes,
                        is_catchup: false,
                    };
                    tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &gap.encode()?)?);
                }
                ReadChunk::Empty => {}
            }

            // On multiplexed streams (TCP fallback / duplex), enqueue at most one pending Stream 2 chunk.
            if let Some(rx) = mux_osc52_rx.as_mut()
                && tx_queue.secondary_len() == 0
                && let Ok(s2) = rx.try_recv()
            {
                tx_queue.enqueue_secondary(encode_frame(StreamId::Clipboard, &s2.encode()?)?);
            }

            let lowat_ready = lowat_probe.as_ref().is_none_or(LowatProbe::is_lowat_ready);
            // Drain Stream 1 first; insert one Stream 2 chunk only when Stream 1 is empty AND LOWAT ready.
            if let Some(frame_bytes) = tx_queue.pop_next(lowat_ready) {
                if let Some((reason, frame_clean)) = write_frame_interruptible(
                    &mut writer,
                    &frame_bytes,
                    &mut kick_rx,
                    write_timeout,
                    &exit_rx,
                )
                .await?
                {
                    if frame_clean {
                        try_send_disconnect(&mut writer, &mut ctrl_seq, reason).await;
                    }
                    return Err(ServerError::AuthRejected(reason));
                }
                continue;
            }

            let exited_code = *exit_rx.borrow();
            if let Some(exit_code) = exited_code {
                ctrl_seq += 1;
                let exited = Stream1Message::SessionExited {
                    ctrl_seq,
                    exit_code,
                };
                if let Ok(encoded) = exited.encode() {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        write_frame_io(&mut writer, StreamId::Primary, &encoded),
                    )
                    .await;
                }
                return Ok::<(), ServerError>(());
            }

            let waiting_lowat =
                tx_queue.primary_is_empty() && tx_queue.secondary_len() > 0 && !lowat_ready;
            tokio::select! {
                maybe_ctrl = ctrl_rx.recv() => {
                    if let Some(msg) = maybe_ctrl {
                        tx_queue.enqueue_primary(encode_frame(StreamId::Primary, &msg.encode()?)?);
                    }
                }
                maybe_s2 = async {
                    match mux_osc52_rx.as_mut() {
                        Some(rx) if tx_queue.secondary_len() == 0 => rx.recv().await,
                        _ => std::future::pending().await,
                    }
                } => {
                    if let Some(s2) = maybe_s2 {
                        tx_queue.enqueue_secondary(encode_frame(StreamId::Clipboard, &s2.encode()?)?);
                    }
                }
                () = async {
                    match lowat_probe.as_ref() {
                        Some(probe) if waiting_lowat => probe.wait_ready().await,
                        _ => std::future::pending().await,
                    }
                } => {}
                kick = &mut kick_rx => {
                    let reason = kick.unwrap_or(DisconnectReason::ReplacedByNewClient);
                    try_send_disconnect(&mut writer, &mut ctrl_seq, reason).await;
                    return Err(ServerError::AuthRejected(reason));
                }
                () = &mut notified => {}
                _ = exit_rx.changed() => {}
            }
        }
    });

    let ul_state = Arc::clone(&state);
    let ul_rt = Arc::clone(&runtime);
    let master = runtime.pty.master_handle();
    let mut uplink_task = tokio::spawn(async move {
        loop {
            let next_frame = match idle_read_timeout {
                Some(dur) => match tokio::time::timeout(dur, read_frame_io(&mut reader)).await {
                    Ok(res) => res?,
                    Err(_elapsed) => {
                        return Err(ServerError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "uplink idle read timeout",
                        )));
                    }
                },
                None => read_frame_io(&mut reader).await?,
            };
            let Some(frame) = next_frame else {
                break;
            };
            if frame.stream != StreamId::Primary {
                continue;
            }
            match Stream1Message::decode(&frame.payload)? {
                Stream1Message::Input { input_seq, data } => {
                    // Only the active owner `(key_generation, conn_seq)` may touch PTY input or seq.
                    let is_owner = ul_state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_current(session_id, key_generation, conn_seq);
                    if !is_owner {
                        break;
                    }
                    let prev = ul_rt.last_applied_input_seq.load(Ordering::SeqCst);
                    if input_seq == prev + 1 {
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
                        // Duplicate (<= prev) OR gap (> prev + 1): never skip a missing seq.
                        let _ = ctrl_tx.send(Stream1Message::InputAck {
                            last_applied_input_seq: prev,
                        });
                    }
                }
                Stream1Message::Resize { cols, rows, .. } => {
                    let is_owner = ul_state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_current(session_id, key_generation, conn_seq);
                    if !is_owner {
                        break;
                    }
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
    runtime.detach_osc52_sink_owned(key_generation, conn_seq);
    if let Some(mut task) = s2_task.take() {
        if res.is_ok() {
            // Allow already-queued Stream 2 chunks to flush cleanly on normal exit.
            match tokio::time::timeout(Duration::from_millis(500), &mut task).await {
                Ok(Ok(Err(err))) => {
                    log_warn(
                        s2_logger.as_ref(),
                        &format!("hsl-server: Stream 2 task exited with error: {err}"),
                    );
                }
                Ok(Err(join_err)) => {
                    log_warn(
                        s2_logger.as_ref(),
                        &format!("hsl-server: Stream 2 task panicked: {join_err}"),
                    );
                }
                _ => {}
            }
        }
        task.abort();
    }
    res
}
