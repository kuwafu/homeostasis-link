use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hsl_proto::PROTOCOL_VERSION;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::auth::AuthStore;
use crate::cert::{format_pin_hex, generate_ephemeral_cert};
use crate::error::ServerError;
use crate::ipc::{
    BOOTSTRAP_READY_MAGIC, IpcRequest, IpcResponse, bind_ipc_listener, format_listen_addr,
    read_ipc_msg, send_ipc_request, write_ipc_msg,
};
use crate::limits::{AuthRateLimiter, DEFAULT_MAX_UNAUTH_QUIC, UnauthConnLimiter};
use crate::platform::{
    IpcListenerBackend, PlatformIpcConnection, install_daemon_signal_handlers,
    is_addr_not_available, remove_ipc_endpoint, spawn_detached_daemon_child,
};
use crate::pty::PtyLaunch;
use crate::quic::build_quinn_server_config;
use crate::relay::{LiveSessionRuntime, StreamExtras, handle_stream_session_with_extras};
use crate::session::SessionManager;
use crate::state::{
    DaemonLock, RotatingLogger, StatePaths, check_linger_warning, cleanup_stale_sock,
    detach_daemon_process,
};
use crate::tcp::{AUTH_WAIT_TIMEOUT, LowatProbe, TLS_HANDSHAKE_TIMEOUT, configure_tcp_socket};

/// Read/write timeout applied to local `daemon.sock` IPC connections.
pub const IPC_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// Brief backoff after a transient `accept()` error so accept loops stay alive.
pub const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Shared daemon state protected by lightweight synchronous mutexes.
pub struct DaemonState {
    pub auth: Mutex<AuthStore>,
    pub sessions: Mutex<SessionManager>,
    pub runtimes: Mutex<HashMap<u64, Arc<LiveSessionRuntime>>>,
    pub rate_limiter: Mutex<AuthRateLimiter>,
    pub unauth_tcp: UnauthConnLimiter,
    pub unauth_quic: UnauthConnLimiter,
    pub logger: RotatingLogger,
    pub addr_str: String,
    pub pin_hex: String,
    pub shutdown: Notify,
}

/// Bind a QUIC UDP endpoint, optionally retrying when an interface address (e.g. `tailscale0`)
/// is not yet available (`EADDRNOTAVAIL`).
pub fn bind_quic_endpoint_with_retry(
    quinn_cfg: quinn::ServerConfig,
    addr: SocketAddr,
    max_retries: usize,
    retry_delay: Duration,
) -> Result<quinn::Endpoint, ServerError> {
    let mut attempt = 0;
    loop {
        match quinn::Endpoint::server(quinn_cfg.clone(), addr) {
            Ok(ep) => return Ok(ep),
            Err(err) if is_addr_not_available(&err) && attempt < max_retries => {
                attempt += 1;
                std::thread::sleep(retry_delay);
            }
            Err(err) => return Err(ServerError::Io(err)),
        }
    }
}

/// Run the single-user daemon holding `daemon.lock`, `daemon.sock`, and one fixed QUIC port.
///
/// If `detach` is true, this should be invoked after calling [`detach_daemon_process`]
/// before starting the multi-threaded Tokio runtime.
pub async fn run_daemon(
    paths: StatePaths,
    lock: DaemonLock,
    addr: SocketAddr,
    retry_bind: bool,
) -> Result<(), ServerError> {
    let _lock = lock;
    let logger = RotatingLogger::new(paths.log_path.clone());
    check_linger_warning(&logger);

    let generated = generate_ephemeral_cert()?;
    let pin_hex = format_pin_hex(&generated.pin);
    let tcp_tls_config = Arc::new(generated.tls_config.clone());
    let quinn_cfg = build_quinn_server_config(generated.tls_config)?;
    let retries = if retry_bind { 10 } else { 0 };
    let endpoint =
        bind_quic_endpoint_with_retry(quinn_cfg, addr, retries, Duration::from_millis(500))?;
    let local_addr = endpoint.local_addr()?;
    let addr_str = format_listen_addr(local_addr);

    // Phase 3 fallback listener: plain TLS 1.3 over TCP on the SAME fixed port number.
    let tcp_listener = TcpListener::bind(local_addr).await?;
    let tls_acceptor = TlsAcceptor::from(tcp_tls_config);

    let ipc_listener = bind_ipc_listener(&paths.sock_path)?;

    logger.log_line(&format!(
        "daemon started listen={addr_str} (udp+tcp) protocol={PROTOCOL_VERSION}"
    ));

    let state = Arc::new(DaemonState {
        auth: Mutex::new(AuthStore::new()),
        sessions: Mutex::new(SessionManager::new()),
        runtimes: Mutex::new(HashMap::new()),
        rate_limiter: Mutex::new(AuthRateLimiter::default()),
        unauth_tcp: UnauthConnLimiter::default(),
        unauth_quic: UnauthConnLimiter::new(DEFAULT_MAX_UNAUTH_QUIC),
        logger,
        addr_str,
        pin_hex,
        shutdown: Notify::new(),
    });

    let sig_state = Arc::clone(&state);
    install_daemon_signal_handlers(move || {
        sig_state.shutdown.notify_waiters();
    });

    let ipc_state = Arc::clone(&state);
    let ipc_task = tokio::spawn(async move {
        loop {
            match ipc_listener.accept(IPC_IO_TIMEOUT).await {
                Ok(conn) => {
                    let st = Arc::clone(&ipc_state);
                    tokio::spawn(async move {
                        let _ = handle_ipc_connection(conn, st).await;
                    });
                }
                Err(err) => {
                    ipc_state
                        .logger
                        .log_line(&format!("IPC accept error: {err}"));
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    });

    let shutdown_endpoint = endpoint.clone();
    let quic_state = Arc::clone(&state);
    let quic_task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let st = Arc::clone(&quic_state);
            tokio::spawn(async move {
                let Some(unauth_guard) = st.unauth_quic.try_acquire() else {
                    return;
                };
                match tokio::time::timeout(AUTH_WAIT_TIMEOUT, incoming).await {
                    Ok(Ok(conn)) => {
                        let peer_ip = conn.remote_address().ip();
                        let allowed = st
                            .rate_limiter
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .allow(peer_ip, Instant::now());
                        if !allowed {
                            conn.close(1u32.into(), b"rate_limited");
                            return;
                        }
                        let accept_res =
                            tokio::time::timeout(AUTH_WAIT_TIMEOUT, conn.accept_bi()).await;
                        match accept_res {
                            Ok(Ok((send, recv))) => {
                                let extras = StreamExtras {
                                    quic_conn: Some(conn.clone()),
                                    lowat_probe: None,
                                    logger: Some(st.logger.clone()),
                                    ..StreamExtras::default()
                                };
                                let logger = st.logger.clone();
                                if let Err(err) = handle_stream_session_with_extras(
                                    recv,
                                    send,
                                    st,
                                    peer_ip,
                                    AUTH_WAIT_TIMEOUT,
                                    PtyLaunch::LoginShell,
                                    Some(unauth_guard),
                                    extras,
                                )
                                .await
                                {
                                    logger.log_line(&format!("QUIC session ended: {err}"));
                                }
                            }
                            _ => {
                                st.rate_limiter
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .record_failure(peer_ip, Instant::now());
                                conn.close(1u32.into(), b"auth_timeout");
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        st.logger.log_line(&format!("incoming QUIC error: {err}"));
                    }
                    Err(_) => {}
                }
            });
        }
    });

    let tcp_state = Arc::clone(&state);
    let tcp_task = tokio::spawn(async move {
        loop {
            let (stream, peer_addr) = match tcp_listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    tcp_state
                        .logger
                        .log_line(&format!("TCP accept error: {err}"));
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };
            let peer_ip = peer_addr.ip();
            let allowed = tcp_state
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .allow(peer_ip, Instant::now());
            if !allowed {
                continue;
            }
            let Some(unauth_guard) = tcp_state.unauth_tcp.try_acquire() else {
                continue;
            };
            if configure_tcp_socket(&stream).is_err() {
                continue;
            }
            let lowat_probe = LowatProbe::from_tcp(&stream).ok();
            let acceptor = tls_acceptor.clone();
            let st = Arc::clone(&tcp_state);
            tokio::spawn(async move {
                let tls_res =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                let tls_stream = match tls_res {
                    Ok(Ok(s)) => s,
                    _ => {
                        st.rate_limiter
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .record_failure(peer_ip, Instant::now());
                        return;
                    }
                };
                // `unauth_guard` is passed in and dropped immediately once authentication completes.
                let extras = StreamExtras {
                    quic_conn: None,
                    lowat_probe,
                    logger: Some(st.logger.clone()),
                    ..StreamExtras::default()
                };
                let logger = st.logger.clone();
                let (reader, writer) = tokio::io::split(tls_stream);
                if let Err(err) = handle_stream_session_with_extras(
                    reader,
                    writer,
                    st,
                    peer_ip,
                    AUTH_WAIT_TIMEOUT,
                    PtyLaunch::LoginShell,
                    Some(unauth_guard),
                    extras,
                )
                .await
                {
                    logger.log_line(&format!("TCP fallback session ended: {err}"));
                }
            });
        }
    });

    state.shutdown.notified().await;
    state.logger.log_line("daemon shutting down");
    ipc_task.abort();
    tcp_task.abort();
    shutdown_daemon(&state, Some(&shutdown_endpoint)).await;
    quic_task.abort();
    remove_ipc_endpoint(&paths.sock_path);
    Ok(())
}

/// Gracefully notify all attached clients with `Disconnect { ServerShutdown }`,
/// terminate & reap all live PTY runtimes, and close the QUIC endpoint.
pub async fn shutdown_daemon(state: &DaemonState, endpoint: Option<&quinn::Endpoint>) {
    let notified = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .shutdown_all();
    let runtimes: Vec<Arc<LiveSessionRuntime>> = state
        .runtimes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .drain()
        .map(|(_, rt)| rt)
        .collect();

    if notified > 0 {
        // Give writer_tasks a brief window to flush Disconnect { ServerShutdown } frames.
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    for rt in runtimes {
        let _ = tokio::task::spawn_blocking(move || rt.terminate()).await;
    }

    if let Some(ep) = endpoint {
        ep.close(0u32.into(), b"server_shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(1), ep.wait_idle()).await;
    }
}

async fn handle_ipc_connection(
    mut conn: PlatformIpcConnection,
    state: Arc<DaemonState>,
) -> Result<(), ServerError> {
    tokio::task::spawn_blocking(move || {
        let payload = read_ipc_msg(&mut conn)?;
        let req = IpcRequest::decode(&payload)?;
        let resp = process_ipc_request(&state, req);
        write_ipc_msg(&mut conn, &resp.encode())?;
        Ok::<(), ServerError>(())
    })
    .await
    .map_err(|_| ServerError::Ipc("IPC worker task panicked"))?
}

/// Reap PTY sessions that exited naturally while detached (`kick_tx.is_none()`).
///
/// Live sessions are never touched (no TTL auto-expiry per SPEC.md).
pub fn reap_exited_detached(state: &DaemonState) -> usize {
    let exited_ids: Vec<u64> = state
        .runtimes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(_, rt)| rt.exit_rx.borrow().is_some())
        .map(|(id, _)| *id)
        .collect();
    if exited_ids.is_empty() {
        return 0;
    }
    let mut reaped_ids = Vec::new();
    {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for sid in exited_ids {
            if sessions.remove_if_detached(sid) {
                reaped_ids.push(sid);
            }
        }
    }
    if reaped_ids.is_empty() {
        return 0;
    }
    let mut runtimes = state
        .runtimes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for sid in &reaped_ids {
        runtimes.remove(sid);
    }
    reaped_ids.len()
}

fn process_ipc_request(state: &DaemonState, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong {
            protocol_version: PROTOCOL_VERSION,
            addr: state.addr_str.clone(),
            pin_hex: state.pin_hex.clone(),
        },
        IpcRequest::IssueToken { session_id, force } => {
            reap_exited_detached(state);
            let token = state
                .auth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .issue_token(session_id, force, Instant::now());
            IpcResponse::TokenIssued {
                protocol_version: PROTOCOL_VERSION,
                addr: state.addr_str.clone(),
                pin_hex: state.pin_hex.clone(),
                token,
            }
        }
        IpcRequest::ListSessions => {
            reap_exited_detached(state);
            let items = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .list_sessions();
            IpcResponse::Sessions {
                protocol_version: PROTOCOL_VERSION,
                items,
            }
        }
        IpcRequest::KillSession { session_id } => {
            let found = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .kill_session(session_id);
            if let Some(rt) = state
                .runtimes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&session_id)
            {
                // Allow writer_task a brief window to flush Disconnect { SessionEnded }.
                std::thread::sleep(Duration::from_millis(100));
                rt.terminate();
            }
            IpcResponse::Killed { found }
        }
        IpcRequest::Shutdown => {
            state.shutdown.notify_waiters();
            IpcResponse::ShuttingDown
        }
    }
}

/// Prepare and detach the current process before creating the Tokio runtime.
pub fn prepare_detached_daemon(paths: &StatePaths) -> Result<DaemonLock, ServerError> {
    let lock = DaemonLock::acquire(paths)?;
    let _ = cleanup_stale_sock(paths, &lock)?;
    detach_daemon_process()?;
    Ok(lock)
}

/// Ensure the background daemon is running and speaks the matching protocol version.
pub fn ensure_daemon_running(
    paths: &StatePaths,
    listen_addr: SocketAddr,
    retry_bind: bool,
) -> Result<(), ServerError> {
    if let Ok(resp) = send_ipc_request(&paths.sock_path, &IpcRequest::Ping) {
        return check_ipc_version(&resp);
    }

    let exe = std::env::current_exe()?;
    spawn_detached_daemon_child(&exe, listen_addr, retry_bind)?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(resp) = send_ipc_request(&paths.sock_path, &IpcRequest::Ping) {
            return check_ipc_version(&resp);
        }
        if Instant::now() >= deadline {
            return Err(ServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for hsl-server daemon to start (check {})",
                    paths.log_path.display()
                ),
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn check_ipc_version(resp: &IpcResponse) -> Result<(), ServerError> {
    if let IpcResponse::Pong {
        protocol_version, ..
    } = resp
        && *protocol_version != PROTOCOL_VERSION
    {
        return Err(ServerError::Proto(
            hsl_proto::ProtoError::UnsupportedVersion {
                peer: *protocol_version,
                local: PROTOCOL_VERSION,
            },
        ));
    }
    Ok(())
}

/// Handle SSH `--bootstrap` protocol:
/// 1. Ensure daemon is alive & version-compatible
/// 2. Emit `HSL_READY_V1` magic line on stdout
/// 3. Read one command line from stdin (`NEW`, `ATTACH <id> [FORCE]`, `LIST`, `KILL <id>`, `SHUTDOWN`)
/// 4. Reply without passing any secrets via argv or logs.
pub fn run_bootstrap(
    paths: &StatePaths,
    listen_addr: SocketAddr,
    retry_bind: bool,
) -> Result<(), ServerError> {
    ensure_daemon_running(paths, listen_addr, retry_bind)?;

    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{BOOTSTRAP_READY_MAGIC}")?;
    stdout.flush()?;

    let stdin = io::stdin();
    let mut line = String::new();
    let mut reader = io::BufReader::new(stdin.lock());
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(());
    }
    // Drain nothing else; respond to the single control request.
    let parts: Vec<&str> = line.split_whitespace().collect();
    match parts.as_slice() {
        ["NEW"] => emit_token_response(&mut stdout, paths, None, false)?,
        ["ATTACH", id_str] => {
            let id = id_str
                .parse::<u64>()
                .map_err(|_| ServerError::Ipc("invalid session id"))?;
            emit_token_response(&mut stdout, paths, Some(id), false)?;
        }
        ["ATTACH", id_str, "FORCE"] => {
            let id = id_str
                .parse::<u64>()
                .map_err(|_| ServerError::Ipc("invalid session id"))?;
            emit_token_response(&mut stdout, paths, Some(id), true)?;
        }
        ["LIST"] => match send_ipc_request(&paths.sock_path, &IpcRequest::ListSessions)? {
            IpcResponse::Sessions { items, .. } => {
                writeln!(stdout, "OK {}", items.len())?;
                for item in items {
                    writeln!(
                        stdout,
                        "{}\t{}\t{}\t{}\t{}",
                        item.session_id,
                        item.created_at_secs,
                        item.attached,
                        item.key_generation,
                        item.conn_seq
                    )?;
                }
            }
            IpcResponse::Error { message } => writeln!(stdout, "ERR {message}")?,
            _ => return Err(ServerError::Ipc("unexpected IPC response")),
        },
        ["KILL", id_str] => {
            let id = id_str
                .parse::<u64>()
                .map_err(|_| ServerError::Ipc("invalid session id"))?;
            match send_ipc_request(
                &paths.sock_path,
                &IpcRequest::KillSession { session_id: id },
            )? {
                IpcResponse::Killed { found } => {
                    writeln!(stdout, "OK {}", if found { "found" } else { "missing" })?;
                }
                IpcResponse::Error { message } => writeln!(stdout, "ERR {message}")?,
                _ => return Err(ServerError::Ipc("unexpected IPC response")),
            }
        }
        ["SHUTDOWN"] => {
            let _ = send_ipc_request(&paths.sock_path, &IpcRequest::Shutdown)?;
            writeln!(stdout, "OK")?;
        }
        _ => {
            writeln!(stdout, "ERR unknown bootstrap command")?;
        }
    }
    stdout.flush()?;
    Ok(())
}

/// Format a secret token as lowercase hex inside a [`Zeroizing`] buffer.
pub fn format_token_hex(token: &hsl_proto::SecretBytes) -> Zeroizing<String> {
    let mut token_hex = Zeroizing::new(String::with_capacity(token.expose().len() * 2));
    for b in token.expose() {
        token_hex.push_str(&format!("{b:02x}"));
    }
    token_hex
}

/// Parse a non-unspecified, non-multicast server IP from `SSH_CONNECTION`
/// (3rd whitespace-separated field), canonicalizing IPv4-mapped IPv6 addresses.
fn parse_ssh_server_ip(ssh_connection: Option<&str>) -> Option<std::net::IpAddr> {
    ssh_connection
        .and_then(|s| s.split_whitespace().nth(2))
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
}

/// Choose the listen address for `hsl-server --bootstrap`.
///
/// - If `--listen` was explicitly provided (`explicit_listen = Some(...)`), always honor it.
/// - Otherwise, when invoked over remote SSH with a non-loopback, bindable server IP in
///   `SSH_CONNECTION` (3rd field, excluding unspecified / loopback / multicast / link-local IPv6),
///   bind strictly to that single interface IP instead of `0.0.0.0`.
/// - Otherwise, fall back to loopback `127.0.0.1:<default_port>`.
pub fn resolve_bootstrap_listen_addr(
    explicit_listen: Option<SocketAddr>,
    default_port: u16,
    ssh_connection: Option<&str>,
) -> SocketAddr {
    if let Some(addr) = explicit_listen {
        return addr;
    }
    if let Some(ip) = parse_ssh_server_ip(ssh_connection).filter(|ip| {
        if ip.is_loopback() {
            return false;
        }
        // Scope-less link-local IPv6 addresses (`fe80::/10`) cannot be bound without scope_id.
        if let std::net::IpAddr::V6(v6) = ip
            && v6.is_unicast_link_local()
        {
            return false;
        }
        true
    }) {
        return SocketAddr::new(ip, default_port);
    }
    SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        default_port,
    )
}

/// Rewrite an unspecified listen address (`0.0.0.0` / `::`) returned by the daemon using
/// `SSH_CONNECTION`'s server IP (3rd whitespace-separated field) when available and compatible.
pub fn resolve_bootstrap_addr(addr_str: &str, ssh_connection: Option<&str>) -> String {
    let Ok(addr) = addr_str.parse::<SocketAddr>() else {
        return addr_str.to_string();
    };
    if !addr.ip().is_unspecified() {
        return addr_str.to_string();
    }
    if let Some(ssh_ip) =
        parse_ssh_server_ip(ssh_connection).filter(|ip| !(addr.is_ipv4() && ip.is_ipv6()))
    {
        return SocketAddr::new(ssh_ip, addr.port()).to_string();
    }
    addr_str.to_string()
}

fn emit_token_response<W: Write>(
    out: &mut W,
    paths: &StatePaths,
    session_id: Option<u64>,
    force: bool,
) -> Result<(), ServerError> {
    let resp = send_ipc_request(
        &paths.sock_path,
        &IpcRequest::IssueToken { session_id, force },
    )?;
    match resp {
        IpcResponse::TokenIssued {
            addr,
            pin_hex,
            token,
            ..
        } => {
            let ssh_conn = std::env::var("SSH_CONNECTION").ok();
            let reply_addr = resolve_bootstrap_addr(&addr, ssh_conn.as_deref());
            let token_hex = format_token_hex(&token);
            writeln!(out, "OK {reply_addr} {pin_hex} {}", token_hex.as_str())?;
        }
        IpcResponse::Error { message } => writeln!(out, "ERR {message}")?,
        _ => return Err(ServerError::Ipc("unexpected IPC response")),
    }
    Ok(())
}

/// Helper to read all remaining bytes from a reader (kept tiny for tests).
pub fn read_all_bytes<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    Ok(out)
}
