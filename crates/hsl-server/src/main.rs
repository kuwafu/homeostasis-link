use std::env;
use std::net::SocketAddr;

use hsl_server::cert::{format_pin_hex, generate_ephemeral_cert};
use hsl_server::quic::{DEFAULT_LISTEN_PORT, build_quinn_server_config, handle_connection};

fn parse_listen_addr() -> Result<SocketAddr, String> {
    let mut args = env::args().skip(1);
    let mut listen: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--listen requires a socket address".to_string())?;
                listen = Some(val);
            }
            "-h" | "--help" => {
                println!("Usage: hsl-server [--listen <ADDR:PORT>]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let raw = listen.unwrap_or_else(|| format!("127.0.0.1:{DEFAULT_LISTEN_PORT}"));
    raw.parse::<SocketAddr>()
        .map_err(|e| format!("invalid --listen address '{raw}': {e}"))
}

#[tokio::main]
async fn main() {
    let addr = match parse_listen_addr() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("hsl-server: {msg}");
            std::process::exit(2);
        }
    };

    if let Err(err) = run(addr).await {
        eprintln!("hsl-server: {err}");
        std::process::exit(1);
    }
}

#[cfg(unix)]
async fn run(addr: SocketAddr) -> Result<(), hsl_server::ServerError> {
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

#[cfg(not(unix))]
async fn run(_addr: SocketAddr) -> Result<(), hsl_server::ServerError> {
    Err(hsl_server::ServerError::InvalidState(
        "hsl-server is supported on Unix platforms only",
    ))
}
