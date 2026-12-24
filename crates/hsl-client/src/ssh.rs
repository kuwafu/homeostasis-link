use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hsl_proto::SecretBytes;

use crate::error::ClientError;

/// Magic readiness line emitted by `hsl-server --bootstrap` after daemon startup.
pub const BOOTSTRAP_READY_MAGIC: &str = "HSL_READY_V1";

/// Subset of fields parsed from `ssh.exe -G <host>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSshHost {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
}

/// Detect UTF-8 / UTF-16 BOM at the start of `~/.ssh/config` and refuse to proceed.
///
/// Generating a temporary BOM-stripped `-F` file is explicitly prohibited by SPEC.md.
pub fn check_ssh_config_no_bom(path: &Path) -> Result<(), ClientError> {
    if !path.exists() {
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
    Ok(())
}

/// Locate the user's default `~/.ssh/config` path.
pub fn default_ssh_config_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    home.map(|h| PathBuf::from(h).join(".ssh").join("config"))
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
    if cfg!(windows) { "ssh.exe" } else { "ssh" }
}

/// Delegate SSH host config resolution to `ssh.exe -G <host>` (with BOM check first).
pub fn resolve_ssh_host(host: &str) -> Result<ResolvedSshHost, ClientError> {
    if let Some(cfg_path) = default_ssh_config_path() {
        check_ssh_config_no_bom(&cfg_path)?;
    }
    let output = Command::new(ssh_binary_name())
        .args(["-G", "--", host])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ClientError::SshFailed(stderr.trim().to_string()));
    }
    Ok(parse_ssh_g_output(&output.stdout))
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

/// Execute one SSH bootstrap command via `ssh.exe -T <host> hsl-server --bootstrap`.
///
/// Waits for [`BOOTSTRAP_READY_MAGIC`] (skipping `.bashrc`/`motd` noise) before writing
/// the request line to stdin. Secrets are never placed on argv.
pub fn run_ssh_bootstrap(host: &str, request_line: &str) -> Result<Vec<String>, ClientError> {
    let _resolved = resolve_ssh_host(host)?;

    let mut child = Command::new(ssh_binary_name())
        .args(["-T", "--", host, "hsl-server", "--bootstrap"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut child_stdout = BufReader::new(
        child
            .stdout
            .take()
            .ok_or_else(|| ClientError::SshFailed("missing ssh stdout pipe".to_string()))?,
    );
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| ClientError::SshFailed("missing ssh stdin pipe".to_string()))?;

    if let Err(err) = skip_noise_until_magic(&mut child_stdout, BOOTSTRAP_READY_MAGIC) {
        let mut stderr_text = String::new();
        if let Some(mut s) = child.stderr.take() {
            let _ = s.read_to_string(&mut stderr_text);
        }
        let _ = child.wait();
        if !stderr_text.trim().is_empty() {
            return Err(ClientError::SshFailed(stderr_text.trim().to_string()));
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
    if !status.success() && lines.is_empty() {
        let mut stderr_text = String::new();
        if let Some(mut s) = child.stderr.take() {
            let _ = s.read_to_string(&mut stderr_text);
        }
        return Err(ClientError::SshFailed(stderr_text.trim().to_string()));
    }
    Ok(lines)
}
