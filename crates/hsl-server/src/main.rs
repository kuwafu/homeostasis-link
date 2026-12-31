use std::env;
use std::net::SocketAddr;

use hsl_server::cert::{format_pin_hex, generate_ephemeral_cert};
use hsl_server::quic::{DEFAULT_LISTEN_PORT, build_quinn_server_config, handle_connection};

enum CommandMode {
    /// Phase 1 manual single-process listener (`hsl-server [--listen <ADDR>]`).
    Manual {
        listen: Option<SocketAddr>,
    },
    /// Phase 2 background daemon (`hsl-server daemon [--listen <ADDR>] [--foreground] [--retry-bind]`).
    Daemon {
        listen: Option<SocketAddr>,
        foreground: bool,
        retry_bind: bool,
    },
    /// SSH bootstrap bridge (`hsl-server --bootstrap [--listen <ADDR>] [--retry-bind]`).
    Bootstrap {
        listen: Option<SocketAddr>,
        retry_bind: bool,
    },
    /// Local admin CLI via `daemon.sock`.
    List,
    Kill {
        session_id: u64,
    },
    Attach {
        session_id: u64,
        force: bool,
    },
    Shutdown,
}

fn parse_args() -> Result<CommandMode, String> {
    let mut args = env::args().skip(1).peekable();

    let mut is_daemon = false;
    let mut is_bootstrap = false;
    let mut foreground = false;
    let mut retry_bind = false;
    let mut listen_raw: Option<String> = None;
    let mut list = false;
    let mut shutdown = false;
    let mut kill_id: Option<u64> = None;
    let mut attach_id: Option<u64> = None;
    let mut force = false;

    if let Some(first) = args.peek()
        && first == "daemon"
    {
        is_daemon = true;
        args.next();
    }

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                listen_raw = Some(
                    args.next()
                        .ok_or_else(|| "--listen requires <ADDR:PORT>".to_string())?,
                );
            }
            "--foreground" => foreground = true,
            "--retry-bind" => retry_bind = true,
            "--bootstrap" => is_bootstrap = true,
            "--list" => list = true,
            "--shutdown" => shutdown = true,
            "--force" | "-d" => force = true,
            "--kill" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--kill requires <SESSION_ID>".to_string())?;
                kill_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid session id: {raw}"))?,
                );
            }
            "--attach" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--attach requires <SESSION_ID>".to_string())?;
                attach_id = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid session id: {raw}"))?,
                );
            }
            "-h" | "--help" => {
                println!(
                    "Usage:\n  hsl-server [--listen <ADDR:PORT>]\n  hsl-server daemon [--listen <ADDR:PORT>] [--foreground] [--retry-bind]\n  hsl-server --bootstrap [--listen <ADDR:PORT>]\n  hsl-server --list | --kill <ID> | --attach <ID> [--force|-d] | --shutdown"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let parse_opt_addr = |raw: Option<String>| -> Result<Option<SocketAddr>, String> {
        raw.map(|s| {
            s.parse::<SocketAddr>()
                .map_err(|e| format!("invalid --listen address '{s}': {e}"))
        })
        .transpose()
    };

    if is_daemon {
        Ok(CommandMode::Daemon {
            listen: parse_opt_addr(listen_raw)?,
            foreground,
            retry_bind,
        })
    } else if is_bootstrap {
        Ok(CommandMode::Bootstrap {
            listen: parse_opt_addr(listen_raw)?,
            retry_bind,
        })
    } else if list {
        Ok(CommandMode::List)
    } else if shutdown {
        Ok(CommandMode::Shutdown)
    } else if let Some(session_id) = kill_id {
        Ok(CommandMode::Kill { session_id })
    } else if let Some(session_id) = attach_id {
        Ok(CommandMode::Attach { session_id, force })
    } else {
        Ok(CommandMode::Manual {
            listen: parse_opt_addr(listen_raw)?,
        })
    }
}

fn main() {
    let mode = match parse_args() {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("hsl-server: {msg}");
            std::process::exit(2);
        }
    };

    if let Err(err) = dispatch(mode) {
        eprintln!("hsl-server: {err}");
        std::process::exit(1);
    }
}

fn dispatch(mode: CommandMode) -> Result<(), hsl_server::ServerError> {
    use hsl_server::config::{default_config_path, load_and_resolve_listen_addr};
    use hsl_server::daemon::{prepare_detached_daemon, run_bootstrap, run_daemon};
    use hsl_server::ipc::{IpcRequest, IpcResponse, send_ipc_request};
    use hsl_server::state::{DaemonLock, StatePaths, cleanup_stale_sock};

    match mode {
        CommandMode::Manual { listen } => {
            let conf_path = default_config_path();
            let listen = load_and_resolve_listen_addr(
                listen,
                conf_path.as_deref(),
                false,
                DEFAULT_LISTEN_PORT,
                None,
            )?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_manual(listen))
        }
        CommandMode::Daemon {
            listen,
            foreground,
            retry_bind,
        } => {
            let conf_path = default_config_path();
            let listen = load_and_resolve_listen_addr(
                listen,
                conf_path.as_deref(),
                false,
                DEFAULT_LISTEN_PORT,
                None,
            )?;
            let paths = StatePaths::default_user()?;
            let lock = if foreground {
                let l = DaemonLock::acquire(&paths)?;
                let _ = cleanup_stale_sock(&paths, &l)?;
                l
            } else {
                // Detach BEFORE creating the multi-threaded Tokio runtime.
                prepare_detached_daemon(&paths)?
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_daemon(paths, lock, listen, retry_bind))
        }
        CommandMode::Bootstrap { listen, retry_bind } => {
            let conf_path = default_config_path();
            let ssh_conn = env::var("SSH_CONNECTION").ok();
            let listen = load_and_resolve_listen_addr(
                listen,
                conf_path.as_deref(),
                true,
                DEFAULT_LISTEN_PORT,
                ssh_conn.as_deref(),
            )?;
            let paths = StatePaths::default_user()?;
            run_bootstrap(&paths, listen, retry_bind)
        }
        CommandMode::List => {
            let paths = StatePaths::default_user()?;
            match send_ipc_request(&paths.sock_path, &IpcRequest::ListSessions)? {
                IpcResponse::Sessions { items, .. } => {
                    for item in items {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            item.session_id,
                            item.created_at_secs,
                            item.attached,
                            item.key_generation,
                            item.conn_seq
                        );
                    }
                    Ok(())
                }
                IpcResponse::Error { message } => {
                    eprintln!("hsl-server: {message}");
                    Ok(())
                }
                _ => Err(hsl_server::ServerError::Ipc("unexpected IPC response")),
            }
        }
        CommandMode::Kill { session_id } => {
            let paths = StatePaths::default_user()?;
            match send_ipc_request(&paths.sock_path, &IpcRequest::KillSession { session_id })? {
                IpcResponse::Killed { found: true } => {
                    println!("killed session {session_id}");
                    Ok(())
                }
                IpcResponse::Killed { found: false } => {
                    Err(hsl_server::ServerError::InvalidState("session not found"))
                }
                IpcResponse::Error { message } => {
                    eprintln!("hsl-server: {message}");
                    Err(hsl_server::ServerError::Ipc("kill rejected"))
                }
                _ => Err(hsl_server::ServerError::Ipc("unexpected IPC response")),
            }
        }
        CommandMode::Attach { session_id, force } => {
            let paths = StatePaths::default_user()?;
            match send_ipc_request(
                &paths.sock_path,
                &IpcRequest::IssueToken {
                    session_id: Some(session_id),
                    force,
                },
            )? {
                IpcResponse::TokenIssued {
                    addr,
                    pin_hex,
                    token,
                    ..
                } => {
                    let token_hex = hsl_server::daemon::format_token_hex(&token);
                    println!("ready {addr} {pin_hex} {}", token_hex.as_str());
                    Ok(())
                }
                IpcResponse::Error { message } => {
                    eprintln!("hsl-server: {message}");
                    Err(hsl_server::ServerError::Ipc("attach rejected"))
                }
                _ => Err(hsl_server::ServerError::Ipc("unexpected IPC response")),
            }
        }
        CommandMode::Shutdown => {
            let paths = StatePaths::default_user()?;
            let _ = send_ipc_request(&paths.sock_path, &IpcRequest::Shutdown)?;
            Ok(())
        }
    }
}

async fn run_manual(addr: SocketAddr) -> Result<(), hsl_server::ServerError> {
    let generated = generate_ephemeral_cert()?;
    let pin_hex = format_pin_hex(&generated.pin);
    let quinn_cfg = build_quinn_server_config(generated.tls_config)?;
    let endpoint = quinn::Endpoint::server(quinn_cfg, addr)?;

    // Print listen address and SHA-256 certificate pin once to stdout.
    println!("hsl-server listening on {}", endpoint.local_addr()?);
    println!("pin: {pin_hex}");

    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    if let Err(err) =
                        handle_connection(conn, hsl_server::pty::PtyLaunch::LoginShell).await
                    {
                        eprintln!("hsl-server: session error: {err}");
                    }
                }
                Err(err) => {
                    eprintln!("hsl-server: incoming connection failed: {err}");
                }
            }
        });
    }

    Ok(())
}
