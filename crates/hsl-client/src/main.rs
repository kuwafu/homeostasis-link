use std::env;
use std::net::SocketAddr;

use hsl_client::quic::{parse_pin_hex, run_quic_session};
use hsl_client::terminal::TerminalGuard;
use tokio::sync::mpsc;

struct CliArgs {
    addr: SocketAddr,
    pin_hex: String,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = env::args().skip(1);
    let mut addr: Option<String> = None;
    let mut pin: Option<String> = None;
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
            "-h" | "--help" => {
                println!("Usage: hsl --addr <ADDR:PORT> --pin <SHA256_HEX>");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let addr_raw = addr.ok_or_else(|| "missing required --addr <ADDR:PORT>".to_string())?;
    let parsed_addr = addr_raw
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid --addr '{addr_raw}': {e}"))?;
    let pin_hex = pin.ok_or_else(|| "missing required --pin <SHA256_HEX>".to_string())?;
    Ok(CliArgs {
        addr: parsed_addr,
        pin_hex,
    })
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("hsl: {msg}");
            std::process::exit(2);
        }
    };

    let pin = match parse_pin_hex(&args.pin_hex) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("hsl: {err}");
            std::process::exit(2);
        }
    };

    let guard = match TerminalGuard::enter_raw() {
        Ok(g) => g,
        Err(err) => {
            eprintln!("hsl: {err}");
            std::process::exit(1);
        }
    };

    let (input_tx, input_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    guard.spawn_input_reader(input_tx);

    let result = run_quic_session(
        args.addr,
        pin,
        input_rx,
        |chunk| guard.write_stdout(chunk),
        || guard.current_size(),
    )
    .await;

    // Order required by spec: restore console mode/CP_UTF8 -> emit VT disable -> process::exit.
    guard.restore_and_disable_vt();
    match result {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("hsl: {err}");
            std::process::exit(1);
        }
    }
}
