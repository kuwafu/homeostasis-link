use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hsl_proto::SecretBytes;

use crate::error::ClientError;

/// Magic readiness line emitted by `hsl-server --bootstrap` after daemon startup.
pub const BOOTSTRAP_READY_MAGIC: &str = "HSL_READY_V1";

/// Maximum stderr bytes retained in memory from `ssh` (remaining bytes are drained & discarded).
pub const MAX_SSH_STDERR_BYTES: usize = 64 * 1024;

/// Maximum time spent waiting for remote `hsl-server --bootstrap` to print `HSL_READY_V1`.
pub const BOOTSTRAP_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum `Include` nesting depth while scanning `~/.ssh/config` for BOMs.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Subset of fields parsed from `ssh.exe -G <host>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSshHost {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
}

/// Detect UTF-8 / UTF-16 BOM at the start of `~/.ssh/config` and any `Include`d files.
///
/// Generating a temporary BOM-stripped `-F` file is explicitly prohibited by SPEC.md.
pub fn check_ssh_config_no_bom(path: &Path) -> Result<(), ClientError> {
    let mut visited = HashSet::new();
    check_ssh_config_recursive(path, &mut visited, 0)
}

fn check_ssh_config_recursive(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<(), ClientError> {
    if depth > MAX_INCLUDE_DEPTH || !path.exists() {
        return Ok(());
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return Ok(());
    }

    let mut file = File::open(path)?;
    let mut prefix = [0u8; 3];
    let n = file.read(&mut prefix)?;
    if n >= 3 && prefix == [0xEF, 0xBB, 0xBF] {
        return Err(ClientError::SshConfigBom(path.display().to_string()));
    }
    if n >= 2 && (prefix[..2] == [0xFF, 0xFE] || prefix[..2] == [0xFE, 0xFF]) {
        return Err(ClientError::SshConfigBom(path.display().to_string()));
    }

    // Read remaining bytes (lossy UTF-8) to scan for `Include` directives.
    let mut raw = Vec::from(&prefix[..n]);
    let _ = file.read_to_end(&mut raw);
    let content = String::from_utf8_lossy(&raw);
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if !key.eq_ignore_ascii_case("include") {
            continue;
        }
        for pattern in parts {
            for target in expand_include_pattern(pattern.trim_matches('"'), base_dir) {
                check_ssh_config_recursive(&target, visited, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn expand_include_pattern(pattern: &str, base_dir: &Path) -> Vec<PathBuf> {
    let expanded = if let Some(rest) = pattern.strip_prefix("~/") {
        user_home_dir().map_or_else(|| PathBuf::from(pattern), |h| h.join(rest))
    } else {
        let p = Path::new(pattern);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        }
    };

    let Some(file_pat) = expanded.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if !file_pat.contains('*') && !file_pat.contains('?') {
        return vec![expanded];
    }
    let Some(dir) = expanded.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut matched = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && simple_glob_match(file_pat, name_str)
        {
            matched.push(entry.path());
        }
    }
    matched.sort();
    matched
}

fn simple_glob_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn user_home_dir() -> Option<PathBuf> {
    crate::platform::user_home_dir()
}

/// Locate the user's default `~/.ssh/config` path.
pub fn default_ssh_config_path() -> Option<PathBuf> {
    user_home_dir().map(|h| h.join(".ssh").join("config"))
}

/// Parse `ssh -G <host>` stdout with lossy UTF-8 fallback for non-UTF-8 locales/paths.
pub fn parse_ssh_g_output(raw: &[u8]) -> ResolvedSshHost {
    let text = String::from_utf8_lossy(raw);
    let mut resolved = ResolvedSshHost::default();
    for line in text.lines() {
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().map(str::trim) else {
            continue;
        };
        match key {
            "hostname" if !val.is_empty() => resolved.hostname = Some(val.to_string()),
            "user" if !val.is_empty() => resolved.user = Some(val.to_string()),
            "port" => resolved.port = val.parse::<u16>().ok(),
            "identityfile" if !val.is_empty() => resolved.identity_files.push(val.to_string()),
            _ => {}
        }
    }
    resolved
}

fn ssh_binary_name() -> &'static str {
    crate::platform::ssh_binary_name()
}

/// Delegate SSH host config resolution to `ssh.exe -G <host>` (with recursive BOM check first).
pub fn resolve_ssh_host(host: &str) -> Result<ResolvedSshHost, ClientError> {
    if let Some(cfg_path) = default_ssh_config_path() {
        check_ssh_config_no_bom(&cfg_path)?;
    }
    let output = Command::new(ssh_binary_name())
        .args([
            "-G",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            host,
        ])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClientError::SshFailed(stderr.trim().to_string()));
    }
    Ok(parse_ssh_g_output(&output.stdout))
}

/// Drain a pipe completely on a background thread while retaining at most `max_bytes`.
/// Prevents child processes from deadlocking when writing > 64 KiB to stderr.
pub fn drain_pipe_bounded<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(kept.len());
                    if rem > 0 {
                        let take = n.min(rem);
                        kept.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        kept
    })
}

/// Skip `.bashrc` / `motd` noise on stdout until the exact `HSL_READY_V1` magic line appears.
pub fn skip_noise_until_magic<R: BufRead>(reader: &mut R, magic: &str) -> Result<(), ClientError> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(ClientError::BootstrapMissingReady);
        }
        if line.trim_end_matches(['\r', '\n']) == magic {
            return Ok(());
        }
    }
}

/// Produce a clear user-facing message when the remote daemon speaks an incompatible protocol version.
pub fn version_mismatch_guidance(peer: u16, local: u16) -> String {
    format!(
        "protocol version mismatch (server={peer}, client={local}); stop or restart the remote hsl-server daemon (`hsl-server --shutdown`) and retry"
    )
}

/// Parse a lowercase/uppercase hex string into a [`SecretBytes`] wrapper.
pub fn parse_secret_hex(hex: &str) -> Result<SecretBytes, ClientError> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(ClientError::InvalidPin("hex length must be even"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i]).ok_or(ClientError::InvalidPin("invalid hex character"))?;
        let lo =
            hex_nibble(bytes[i + 1]).ok_or(ClientError::InvalidPin("invalid hex character"))?;
        out.push((hi << 4) | lo);
    }
    Ok(SecretBytes::new(out))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Remote server OS hint for SSH bootstrap invocation (`--remote-os auto|unix|windows`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemoteOs {
    /// Default: try `hsl-server --bootstrap` in 1 RTT; retry `hsl-server.exe --bootstrap` only
    /// when stderr unmistakably indicates a Windows shell command-not-found error.
    #[default]
    Auto,
    /// Force Unix invocation (`hsl-server --bootstrap`, 1 RTT, no fallback).
    Unix,
    /// Force Windows invocation (`hsl-server.exe --bootstrap`, works on both cmd.exe & PowerShell).
    Windows,
}

impl std::str::FromStr for RemoteOs {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "unix" | "linux" => Ok(Self::Unix),
            "windows" | "win" => Ok(Self::Windows),
            other => Err(format!(
                "invalid --remote-os '{other}' (expected auto, unix, or windows)"
            )),
        }
    }
}

/// Build the remote bootstrap command argv (zero shell quoting/metacharacters so it works
/// cleanly across POSIX sh/bash/zsh, Windows `cmd.exe`, and PowerShell).
pub const fn bootstrap_remote_command(remote_os: RemoteOs) -> [&'static str; 2] {
    match remote_os {
        RemoteOs::Windows => ["hsl-server.exe", "--bootstrap"],
        RemoteOs::Auto | RemoteOs::Unix => ["hsl-server", "--bootstrap"],
    }
}

/// Detect stderr patterns indicating that a Windows OpenSSH remote shell (`cmd.exe` or PowerShell)
/// failed to resolve bare `hsl-server` without `.exe`. Never matches standard Unix `command not found`.
pub fn looks_like_windows_cmd_not_found(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("is not recognized as an internal or external command")
        || lower.contains("is not recognized as the name of a cmdlet")
        || lower.contains("commandnotfoundexception")
        || stderr.contains("内部コマンドまたは外部コマンド")
}

/// Execute one SSH bootstrap command via `ssh -T <host> hsl-server --bootstrap` (`RemoteOs::Auto`).
///
/// Waits for [`BOOTSTRAP_READY_MAGIC`] (skipping `.bashrc`/`motd` noise) under a bounded
/// startup timeout while concurrently draining stderr (capped at [`MAX_SSH_STDERR_BYTES`])
/// so large stderr output can never deadlock the 64 KiB OS pipe. Secrets are never placed on argv.
pub fn run_ssh_bootstrap(host: &str, request_line: &str) -> Result<Vec<String>, ClientError> {
    run_ssh_bootstrap_for_os(host, request_line, RemoteOs::Auto)
}

/// Execute one SSH bootstrap command with an explicit [`RemoteOs`] strategy.
pub fn run_ssh_bootstrap_for_os(
    host: &str,
    request_line: &str,
    remote_os: RemoteOs,
) -> Result<Vec<String>, ClientError> {
    let (_resolved, lines) = run_ssh_bootstrap_with_host_for_os(host, request_line, remote_os)?;
    Ok(lines)
}

/// Same as [`run_ssh_bootstrap`], returning `ssh -G` resolved host metadata (`RemoteOs::Auto`).
pub fn run_ssh_bootstrap_with_host(
    host: &str,
    request_line: &str,
) -> Result<(ResolvedSshHost, Vec<String>), ClientError> {
    run_ssh_bootstrap_with_host_for_os(host, request_line, RemoteOs::Auto)
}

/// Same as [`run_ssh_bootstrap_with_host`], with explicit [`RemoteOs`] selection.
pub fn run_ssh_bootstrap_with_host_for_os(
    host: &str,
    request_line: &str,
    remote_os: RemoteOs,
) -> Result<(ResolvedSshHost, Vec<String>), ClientError> {
    let resolved = resolve_ssh_host(host)?;
    let primary_cmd = bootstrap_remote_command(remote_os);

    match run_ssh_bootstrap_once(host, request_line, primary_cmd) {
        Ok(lines) => Ok((resolved, lines)),
        Err(ClientError::SshFailed(stderr))
            if remote_os == RemoteOs::Auto && looks_like_windows_cmd_not_found(&stderr) =>
        {
            let lines = run_ssh_bootstrap_once(
                host,
                request_line,
                bootstrap_remote_command(RemoteOs::Windows),
            )?;
            Ok((resolved, lines))
        }
        Err(err) => Err(err),
    }
}

fn run_ssh_bootstrap_once(
    host: &str,
    request_line: &str,
    remote_cmd: [&str; 2],
) -> Result<Vec<String>, ClientError> {
    let mut child = Command::new(ssh_binary_name())
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            host,
            remote_cmd[0],
            remote_cmd[1],
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let child_stdout = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| ClientError::SshFailed("missing ssh stdout pipe".to_string()))?,
    );
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| ClientError::SshFailed("missing ssh stdin pipe".to_string()))?;
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| drain_pipe_bounded(s, MAX_SSH_STDERR_BYTES));

    // Wait for HSL_READY_V1 on a helper thread so we can enforce BOOTSTRAP_READY_TIMEOUT.
    let (ready_tx, ready_rx) = mpsc::channel();
    let stdout_thread = thread::spawn(move || {
        let mut r = child_stdout;
        let res = skip_noise_until_magic(&mut r, BOOTSTRAP_READY_MAGIC);
        let _ = ready_tx.send(res);
        r
    });

    let ready_res = match ready_rx.recv_timeout(BOOTSTRAP_READY_TIMEOUT) {
        Ok(r) => r,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let stderr_text = join_stderr(stderr_handle);
            let msg = if stderr_text.is_empty() {
                "timed out waiting for remote hsl-server bootstrap readiness".to_string()
            } else {
                format!("bootstrap readiness timeout: {stderr_text}")
            };
            return Err(ClientError::SshFailed(msg));
        }
    };

    let mut child_stdout = stdout_thread
        .join()
        .unwrap_or_else(|_| panic!("bootstrap stdout reader panicked"));

    if let Err(err) = ready_res {
        let _ = child.wait();
        let stderr_text = join_stderr(stderr_handle);
        if !stderr_text.is_empty() {
            return Err(ClientError::SshFailed(stderr_text));
        }
        return Err(err);
    }

    writeln!(child_stdin, "{request_line}")?;
    child_stdin.flush()?;
    drop(child_stdin);

    let mut lines = Vec::new();
    let mut line = String::new();
    while child_stdout.read_line(&mut line)? > 0 {
        lines.push(line.trim_end_matches(['\r', '\n']).to_string());
        line.clear();
    }

    let status = child.wait()?;
    let stderr_text = join_stderr(stderr_handle);
    if !status.success() && lines.is_empty() {
        return Err(ClientError::SshFailed(stderr_text));
    }
    Ok(lines)
}

fn is_loopback_target(target: &str) -> bool {
    if target.eq_ignore_ascii_case("localhost") {
        return true;
    }
    target
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Resolve the server address returned by bootstrap into a connectable remote [`SocketAddr`].
///
/// - Unspecified addresses (`0.0.0.0` / `::`) are NEVER passed to `connect()` (Winsock raises
///   `WSAEADDRNOTAVAIL` / `os error 10049`); they are replaced with the SSH target IP resolved
///   from `ssh -G`'s `hostname` (falling back to `ssh_host`).
/// - Loopback addresses (`127.0.0.1` / `::1`) returned for a non-loopback SSH host are rejected
///   with an actionable error instead of connecting to the client's own loopback (`10061`).
pub fn resolve_connect_addr(
    server_addr: SocketAddr,
    ssh_host: &str,
    resolved: &ResolvedSshHost,
) -> Result<SocketAddr, ClientError> {
    let target_host = resolved
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ssh_host);

    if server_addr.ip().is_unspecified() {
        let port = server_addr.port();
        let candidates: Vec<SocketAddr> = if let Ok(ip) = target_host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip.to_canonical(), port)]
        } else {
            (target_host, port)
                .to_socket_addrs()
                .map_err(|e| {
                    ClientError::SshFailed(format!(
                        "server returned unspecified address {server_addr} and failed to resolve SSH host '{target_host}': {e}"
                    ))
                })?
                .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
                .collect()
        };

        let non_unspec: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|a| !a.ip().is_unspecified())
            .collect();
        let chosen = if server_addr.is_ipv4() {
            non_unspec.iter().copied().find(SocketAddr::is_ipv4)
        } else {
            non_unspec
                .iter()
                .copied()
                .find(SocketAddr::is_ipv6)
                .or_else(|| non_unspec.first().copied())
        };
        return chosen.ok_or_else(|| {
            ClientError::SshFailed(format!(
                "server returned unspecified address {server_addr} and no compatible IP was resolved for SSH host '{target_host}'"
            ))
        });
    }

    if server_addr.ip().is_loopback() && !is_loopback_target(target_host) {
        return Err(ClientError::SshFailed(format!(
            "remote hsl-server is listening on loopback {server_addr}, which is unreachable from '{target_host}'; restart remote daemon with `--listen <interface-ip>:{}` (e.g. tailscale0) or `--listen 0.0.0.0:{}`",
            server_addr.port(),
            server_addr.port()
        )));
    }

    Ok(server_addr)
}

fn join_stderr(handle: Option<thread::JoinHandle<Vec<u8>>>) -> String {
    match handle.and_then(|h| h.join().ok()) {
        Some(bytes) => String::from_utf8_lossy(&bytes).trim().to_string(),
        None => String::new(),
    }
}
