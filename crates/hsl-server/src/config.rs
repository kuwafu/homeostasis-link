//! Persistent per-user server configuration (`server.conf`) loader and listen-address resolver.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::daemon::resolve_bootstrap_listen_addr;
use crate::error::ServerError;

/// Parsed configuration loaded from `server.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerConfig {
    pub listen: Option<SocketAddr>,
}

/// Resolve the Unix `server.conf` path from environment variables:
/// `$XDG_CONFIG_HOME/hsl/server.conf` if set and non-empty, otherwise `$HOME/.config/hsl/server.conf`.
pub fn unix_config_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("hsl").join("server.conf"));
    }
    home.filter(|s| !s.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("hsl")
            .join("server.conf")
    })
}

/// Resolve the Windows `server.conf` path from `%LOCALAPPDATA%`:
/// `%LOCALAPPDATA%\hsl\server.conf`.
pub fn windows_config_path(local_app_data: Option<&OsStr>) -> Option<PathBuf> {
    local_app_data
        .filter(|s| !s.is_empty())
        .map(|dir| PathBuf::from(dir).join("hsl").join("server.conf"))
}

/// Resolve the platform default path to `server.conf`.
pub fn default_config_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let xdg = env::var_os("XDG_CONFIG_HOME");
        let home = env::var_os("HOME");
        unix_config_path(xdg.as_deref(), home.as_deref())
    }
    #[cfg(windows)]
    {
        let local = env::var_os("LOCALAPPDATA");
        windows_config_path(local.as_deref())
    }
}

/// Parse `server.conf` contents (`key = value` lines, blank lines, `#` comments, CRLF allowed).
///
/// Rejects UTF-8 BOM, malformed lines, unknown keys, duplicate keys, and invalid `SocketAddr` values
/// with a 1-indexed line number and descriptive reason.
pub fn parse_server_config(contents: &str) -> Result<ServerConfig, String> {
    if contents.starts_with('\u{feff}') {
        return Err(
            "line 1: UTF-8 BOM is not allowed; save server.conf as UTF-8 without BOM".to_string(),
        );
    }

    let mut cfg = ServerConfig::default();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!("line {line_no}: expected 'key = value'"));
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() {
            return Err(format!("line {line_no}: empty config key"));
        }
        if val.is_empty() {
            return Err(format!("line {line_no}: empty value for key '{key}'"));
        }
        match key {
            "listen" => {
                if cfg.listen.is_some() {
                    return Err(format!("line {line_no}: duplicate config key 'listen'"));
                }
                let addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("line {line_no}: invalid listen address '{val}': {e}"))?;
                cfg.listen = Some(addr);
            }
            other => {
                return Err(format!("line {line_no}: unknown config key '{other}'"));
            }
        }
    }
    Ok(cfg)
}

/// Load and parse `server.conf` from `path`.
///
/// If the file does not exist (`NotFound`), returns `Ok(ServerConfig::default())`.
/// Any syntax/validation error or other I/O error is returned with the path and reason.
pub fn load_server_config(path: &Path) -> Result<ServerConfig, ServerError> {
    match fs::read_to_string(path) {
        Ok(contents) => parse_server_config(&contents).map_err(|message| ServerError::Config {
            path: path.to_path_buf(),
            message,
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(ServerConfig::default()),
        Err(err) => Err(ServerError::Config {
            path: path.to_path_buf(),
            message: format!("failed to read file: {err}"),
        }),
    }
}

/// Load `server.conf` from the platform default path, returning defaults if the path or file is absent.
pub fn load_default_server_config() -> Result<ServerConfig, ServerError> {
    match default_config_path() {
        Some(path) => load_server_config(&path),
        None => Ok(ServerConfig::default()),
    }
}

/// Resolve the effective listen address, loading `server.conf` only when `--listen` is omitted.
///
/// - When `explicit_listen` is `Some(addr)`, `server.conf` is NOT read so operators can override
///   or troubleshoot a broken/unreadable config file without being blocked.
/// - When `explicit_listen` is `None`, `config_path` (if `Some`) is loaded via [`load_server_config`]
///   and any syntax/permission error is surfaced verbatim.
pub fn load_and_resolve_listen_addr(
    explicit_listen: Option<SocketAddr>,
    config_path: Option<&Path>,
    is_bootstrap: bool,
    default_port: u16,
    ssh_connection: Option<&str>,
) -> Result<SocketAddr, ServerError> {
    if let Some(addr) = explicit_listen {
        return Ok(addr);
    }
    let cfg = match config_path {
        Some(path) => load_server_config(path)?,
        None => ServerConfig::default(),
    };
    Ok(resolve_listen_addr(
        None,
        cfg.listen,
        is_bootstrap,
        default_port,
        ssh_connection,
    ))
}

/// Resolve the server listen address with strict precedence:
/// 1. Explicit CLI `--listen <addr>`
/// 2. Persistent `server.conf` `listen = <addr>`
/// 3. (`--bootstrap` only) `SSH_CONNECTION` server interface IP (never `0.0.0.0` / `::`)
/// 4. Loopback default `127.0.0.1:<default_port>`
pub fn resolve_listen_addr(
    explicit_listen: Option<SocketAddr>,
    config_listen: Option<SocketAddr>,
    is_bootstrap: bool,
    default_port: u16,
    ssh_connection: Option<&str>,
) -> SocketAddr {
    if let Some(addr) = explicit_listen {
        return addr;
    }
    if let Some(addr) = config_listen {
        return addr;
    }
    if is_bootstrap {
        return resolve_bootstrap_listen_addr(None, default_port, ssh_connection);
    }
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), default_port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "hsl-conf-{label}-{}-{nanos}.conf",
            std::process::id()
        ))
    }

    #[test]
    fn config_path_resolution_unix_and_windows() {
        assert_eq!(
            unix_config_path(Some(OsStr::new("/tmp/xdg")), Some(OsStr::new("/home/u"))),
            Some(PathBuf::from("/tmp/xdg").join("hsl").join("server.conf"))
        );
        assert_eq!(
            unix_config_path(Some(OsStr::new("")), Some(OsStr::new("/home/u"))),
            Some(
                PathBuf::from("/home/u")
                    .join(".config")
                    .join("hsl")
                    .join("server.conf")
            )
        );
        assert_eq!(
            unix_config_path(None, Some(OsStr::new("/home/u"))),
            Some(
                PathBuf::from("/home/u")
                    .join(".config")
                    .join("hsl")
                    .join("server.conf")
            )
        );
        assert_eq!(unix_config_path(None, None), None);

        assert_eq!(
            windows_config_path(Some(OsStr::new("C:\\Users\\u\\AppData\\Local"))),
            Some(
                PathBuf::from("C:\\Users\\u\\AppData\\Local")
                    .join("hsl")
                    .join("server.conf")
            )
        );
        assert_eq!(windows_config_path(Some(OsStr::new(""))), None);
        assert_eq!(windows_config_path(None), None);
    }

    #[test]
    fn parse_handles_comments_whitespace_and_crlf() {
        let raw =
            "\r\n  # leading comment\r\n\tlisten =  100.64.0.10:49222  \r\n# trailing\r\n  \r\n";
        let cfg = parse_server_config(raw).expect("valid config");
        assert_eq!(cfg.listen, Some("100.64.0.10:49222".parse().unwrap()));

        let v6 = "listen=[fd7a::1]:49222\n";
        let cfg6 = parse_server_config(v6).expect("valid ipv6 config");
        assert_eq!(cfg6.listen, Some("[fd7a::1]:49222".parse().unwrap()));

        let empty = "# only comments\n\n   \r\n";
        assert_eq!(
            parse_server_config(empty).expect("empty ok"),
            ServerConfig::default()
        );
    }

    #[test]
    fn parse_rejects_malformed_unknown_duplicate_bom_and_invalid_addr() {
        let err = parse_server_config("\nnot-a-pair\n").unwrap_err();
        assert!(err.contains("line 2"), "got: {err}");

        let err = parse_server_config("# ok\n\nfoo = bar\n").unwrap_err();
        assert!(
            err.contains("line 3") && err.contains("unknown"),
            "got: {err}"
        );

        let err = parse_server_config("listen = not-an-addr\n").unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("invalid listen address"),
            "got: {err}"
        );

        let err = parse_server_config("listen = 127.0.0.1:49222\nlisten = 127.0.0.1:49223\n")
            .unwrap_err();
        assert!(
            err.contains("line 2") && err.contains("duplicate"),
            "got: {err}"
        );

        let err = parse_server_config(" = 127.0.0.1:49222\n").unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("empty config key"),
            "got: {err}"
        );

        let err = parse_server_config("listen =   \n").unwrap_err();
        assert!(
            err.contains("line 1") && err.contains("empty value"),
            "got: {err}"
        );

        let err = parse_server_config("\u{feff}listen = 127.0.0.1:49222\n").unwrap_err();
        assert!(err.contains("line 1") && err.contains("BOM"), "got: {err}");
    }

    #[test]
    fn load_missing_file_returns_default_and_invalid_file_errors() {
        let missing = unique_temp_path("missing");
        let _ = fs::remove_file(&missing);
        assert_eq!(
            load_server_config(&missing).expect("missing file should be ignored"),
            ServerConfig::default()
        );

        let valid = unique_temp_path("valid");
        fs::write(&valid, "# server.conf\r\nlisten = 100.64.1.2:49222\r\n").unwrap();
        let cfg = load_server_config(&valid).expect("valid file should load");
        assert_eq!(cfg.listen, Some("100.64.1.2:49222".parse().unwrap()));
        let _ = fs::remove_file(&valid);

        let bad = unique_temp_path("bad");
        fs::write(&bad, "# comment\nlisten = 999.999.999.999:49222\n").unwrap();
        let err = load_server_config(&bad).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("line 2"), "got: {msg}");
        assert!(msg.contains("invalid listen address"), "got: {msg}");
        let _ = fs::remove_file(&bad);
    }

    #[test]
    fn resolve_listen_addr_enforces_four_tier_precedence() {
        let cli: SocketAddr = "192.168.1.5:50001".parse().unwrap();
        let conf: SocketAddr = "100.64.0.9:49222".parse().unwrap();
        let ssh = Some("100.64.0.1 55555 100.64.0.2 22");
        let ssh_expected: SocketAddr = "100.64.0.2:49222".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:49222".parse().unwrap();

        // 1. Explicit CLI --listen beats config, SSH_CONNECTION, and default.
        assert_eq!(
            resolve_listen_addr(Some(cli), Some(conf), true, 49222, ssh),
            cli
        );
        assert_eq!(
            resolve_listen_addr(Some(cli), Some(conf), false, 49222, ssh),
            cli
        );

        // 2. server.conf listen beats SSH_CONNECTION and default.
        assert_eq!(
            resolve_listen_addr(None, Some(conf), true, 49222, ssh),
            conf
        );
        assert_eq!(
            resolve_listen_addr(None, Some(conf), false, 49222, ssh),
            conf
        );

        // 3. SSH_CONNECTION applies ONLY for --bootstrap when CLI and config are unset.
        assert_eq!(
            resolve_listen_addr(None, None, true, 49222, ssh),
            ssh_expected
        );
        assert_eq!(resolve_listen_addr(None, None, false, 49222, ssh), loopback);

        // 4. Default falls back strictly to 127.0.0.1:<port> (never 0.0.0.0).
        assert_eq!(resolve_listen_addr(None, None, true, 49222, None), loopback);
        assert_eq!(
            resolve_listen_addr(None, None, false, 49222, None),
            loopback
        );
    }

    #[test]
    fn explicit_listen_skips_broken_server_conf_while_omitted_surfaces_error() {
        let bad = unique_temp_path("broken-override");
        fs::write(&bad, "unknown_key = garbage\n").unwrap();

        let cli: SocketAddr = "127.0.0.1:49223".parse().unwrap();
        // Explicit --listen must succeed without touching broken/unreadable server.conf.
        assert_eq!(
            load_and_resolve_listen_addr(Some(cli), Some(&bad), false, 49222, None)
                .expect("explicit --listen should bypass broken server.conf"),
            cli
        );
        assert_eq!(
            load_and_resolve_listen_addr(
                Some(cli),
                Some(&bad),
                true,
                49222,
                Some("100.64.0.1 55555 100.64.0.2 22")
            )
            .expect("explicit --listen should bypass broken server.conf in bootstrap mode"),
            cli
        );

        // Without --listen, broken server.conf must still fail clearly (never silently ignored).
        let err = load_and_resolve_listen_addr(None, Some(&bad), false, 49222, None).unwrap_err();
        assert!(
            err.to_string().contains("line 1") && err.to_string().contains("unknown config key"),
            "got: {err}"
        );

        let _ = fs::remove_file(&bad);
    }
}
