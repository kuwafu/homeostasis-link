use std::env;
use std::net::SocketAddr;

use hsl_client::fallback::{FallbackConfig, run_resilient_session_with_resize};
use hsl_client::quic::{parse_pin_hex, run_quic_session_with_resize};
use hsl_client::ssh::{
    RemoteOs, parse_secret_hex, resolve_connect_addr, run_ssh_bootstrap_for_os,
    run_ssh_bootstrap_with_host_for_os,
};
use hsl_client::terminal::TerminalGuard;
use tokio::sync::mpsc;

enum CliMode {
    /// Phase 1 manual connection (`hsl --addr <ADDR> --pin <HEX>`).
    Manual { addr: SocketAddr, pin_hex: String },
    /// Phase 2 SSH-bootstrapped connection (`hsl <host> [--attach <ID>] [--force|-d] [--remote-os auto|unix|windows]`).
    Connect {
        host: String,
        attach: Option<u64>,
        force: bool,
        remote_os: RemoteOs,
    },
    /// Thin SSH wrapper for `hsl <host> --list`.
    List { host: String, remote_os: RemoteOs },
    /// Thin SSH wrapper for `hsl <host> --kill <ID>`.
    Kill {
        host: String,
        session_id: u64,
        remote_os: RemoteOs,
    },
}

fn parse_args() -> Result<CliMode, String> {
    let mut args = env::args().skip(1);
    let mut addr: Option<String> = None;
    let mut pin: Option<String> = None;
    let mut host: Option<String> = None;
    let mut list = false;
    let mut kill_id: Option<u64> = None;
    let mut attach_id: Option<u64> = None;
    let mut force = false;
    let mut remote_os = RemoteOs::Auto;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--addr" => {
                addr = Some(
                    args.next()
                        .ok_or_else(|| "--addr requires <ADDR:PORT>".to_string())?,
                );
            }
            "--pin" => {
                pin = Some(
                    args.next()
                        .ok_or_else(|| "--pin requires <SHA256_HEX>".to_string())?,
                );
            }
            "--list" => list = true,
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
            "--remote-os" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--remote-os requires <auto|unix|windows>".to_string())?;
                remote_os = raw.parse::<RemoteOs>()?;
            }
            "-h" | "--help" => {
                println!(
                    "Usage:\n  hsl --addr <ADDR:PORT> --pin <SHA256_HEX>\n  hsl <host> [--attach <ID>] [--force|-d] [--remote-os auto|unix|windows]\n  hsl <host> --list [--remote-os auto|unix|windows]\n  hsl <host> --kill <ID> [--remote-os auto|unix|windows]"
                );
                std::process::exit(0);
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown argument: {other}"));
            }
            positional => {
                if host.is_some() {
                    return Err(format!("unexpected argument: {positional}"));
                }
                host = Some(positional.to_string());
            }
        }
    }

    if let Some(addr_raw) = addr {
        let parsed_addr = addr_raw
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid --addr '{addr_raw}': {e}"))?;
        let pin_hex = pin.ok_or_else(|| "missing required --pin <SHA256_HEX>".to_string())?;
        return Ok(CliMode::Manual {
            addr: parsed_addr,
            pin_hex,
        });
    }

    let host = host.ok_or_else(|| "missing <host> (or --addr/--pin)".to_string())?;
    if list {
        Ok(CliMode::List { host, remote_os })
    } else if let Some(session_id) = kill_id {
        Ok(CliMode::Kill {
            host,
            session_id,
            remote_os,
        })
    } else {
        Ok(CliMode::Connect {
            host,
            attach: attach_id,
            force,
            remote_os,
        })
    }
}

#[tokio::main]
async fn main() {
    let mode = match parse_args() {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("hsl: {msg}");
            std::process::exit(2);
        }
    };

    match mode {
        CliMode::List { host, remote_os } => {
            match run_ssh_bootstrap_for_os(&host, "LIST", remote_os) {
                Ok(lines) => {
                    for line in lines.iter().skip(1) {
                        println!("{line}");
                    }
                }
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(1);
                }
            }
        }
        CliMode::Kill {
            host,
            session_id,
            remote_os,
        } => match run_ssh_bootstrap_for_os(&host, &format!("KILL {session_id}"), remote_os) {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
            }
            Err(err) => {
                eprintln!("hsl: {err}");
                std::process::exit(1);
            }
        },
        CliMode::Manual { addr, pin_hex } => {
            let pin = match parse_pin_hex(&pin_hex) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(2);
                }
            };
            run_interactive(SessionKind::Manual { addr, pin }).await;
        }
        CliMode::Connect {
            host,
            attach,
            force,
            remote_os,
        } => {
            let req = match (attach, force) {
                (None, _) => "NEW".to_string(),
                (Some(id), false) => format!("ATTACH {id}"),
                (Some(id), true) => format!("ATTACH {id} FORCE"),
            };
            let (resolved, lines) = match run_ssh_bootstrap_with_host_for_os(&host, &req, remote_os)
            {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(1);
                }
            };
            let Some(first) = lines.first() else {
                eprintln!("hsl: empty bootstrap response");
                std::process::exit(1);
            };
            let parts: Vec<&str> = first.split_whitespace().collect();
            if parts.len() != 4 || parts[0] != "OK" {
                if parts.first() == Some(&"ERR") {
                    eprintln!("hsl: bootstrap failed: {first}");
                } else {
                    eprintln!(
                        "hsl: bootstrap failed: malformed response (fields={})",
                        parts.len()
                    );
                }
                std::process::exit(1);
            }
            let raw_addr = match parts[1].parse::<SocketAddr>() {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("hsl: invalid server addr from bootstrap: {err}");
                    std::process::exit(1);
                }
            };
            let addr = match resolve_connect_addr(raw_addr, &host, &resolved) {
                Ok(a) => a,
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(1);
                }
            };
            let pin = match parse_pin_hex(parts[2]) {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(1);
                }
            };
            let token = match parse_secret_hex(parts[3]) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("hsl: {err}");
                    std::process::exit(1);
                }
            };

            run_interactive(SessionKind::Authenticated {
                addr,
                pin,
                token,
                force,
            })
            .await;
        }
    }
}

enum SessionKind {
    Manual {
        addr: SocketAddr,
        pin: hsl_proto::CertPin,
    },
    Authenticated {
        addr: SocketAddr,
        pin: hsl_proto::CertPin,
        token: hsl_proto::SecretBytes,
        force: bool,
    },
}

async fn run_interactive(kind: SessionKind) -> ! {
    let guard = match TerminalGuard::enter_raw() {
        Ok(g) => g,
        Err(err) => {
            eprintln!("hsl: {err}");
            std::process::exit(1);
        }
    };

    let (input_tx, input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    guard.spawn_input_reader(input_tx);
    let resize_rx = guard.spawn_resize_watcher();

    let result = match kind {
        SessionKind::Manual { addr, pin } => {
            run_quic_session_with_resize(
                addr,
                pin,
                input_rx,
                resize_rx,
                |chunk| guard.write_stdout(chunk),
                || guard.current_size(),
            )
            .await
        }
        SessionKind::Authenticated {
            addr,
            pin,
            token,
            force,
        } => run_resilient_session_with_resize(
            addr,
            pin,
            token,
            force,
            FallbackConfig::default(),
            input_rx,
            resize_rx,
            |chunk| guard.write_stdout(chunk),
            || guard.current_size(),
            |active| guard.set_kitty_pushed(active),
        )
        .await
        .map(|(code, _kind)| code),
    };

    // Strict restore order:
    // 1. restore input mode -> 2. emit VT disable sequence -> 3. restore output mode/CP_UTF8 -> 4. process::exit.
    guard.restore_and_disable_vt();
    match result {
        Ok(code) => std::process::exit(code),
        Err(hsl_client::ClientError::AuthRejected(hsl_proto::DisconnectReason::NetworkTimeout)) => {
            eprintln!(
                "hsl: connection lost (dead timeout confirmed; unsent input discarded). Re-run `hsl <host>` or `hsl <host> --attach <ID>` to reconnect."
            );
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("hsl: {err}");
            std::process::exit(1);
        }
    }
}
