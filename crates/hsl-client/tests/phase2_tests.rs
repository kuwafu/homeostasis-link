use std::fs;
use std::io::Cursor;

use hsl_client::{
    BOOTSTRAP_READY_MAGIC, ClientError, EscapeFilter, EscapeOutcome, check_ssh_config_no_bom,
    parse_ssh_g_output, skip_noise_until_magic, version_mismatch_guidance,
};

#[test]
fn ssh_config_bom_detection_rejects_utf8_and_utf16_boms() {
    let dir = std::env::temp_dir().join(format!("hsl-bom-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let utf8_bom = dir.join("config_utf8_bom");
    fs::write(&utf8_bom, b"\xef\xbb\xbfHost dev\n").expect("write");
    assert!(matches!(
        check_ssh_config_no_bom(&utf8_bom),
        Err(ClientError::SshConfigBom(_))
    ));

    let utf16_le = dir.join("config_utf16le");
    fs::write(&utf16_le, b"\xff\xfeH\0o\0s\0t\0").expect("write");
    assert!(matches!(
        check_ssh_config_no_bom(&utf16_le),
        Err(ClientError::SshConfigBom(_))
    ));

    let utf16_be = dir.join("config_utf16be");
    fs::write(&utf16_be, b"\xfe\xff\0H\0o\0s\0t").expect("write");
    assert!(matches!(
        check_ssh_config_no_bom(&utf16_be),
        Err(ClientError::SshConfigBom(_))
    ));

    let clean = dir.join("config_clean");
    fs::write(&clean, b"Host fedora-dev\n  HostName 100.64.0.10\n").expect("write");
    assert!(check_ssh_config_no_bom(&clean).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ssh_g_parse_handles_non_utf8_fallback() {
    let mut raw = b"hostname 100.64.0.10\nuser admin\nport 2222\nidentityfile ".to_vec();
    raw.extend_from_slice(&[0xff, 0xfe, b'k', b'e', b'y', b'\n']);
    let resolved = parse_ssh_g_output(&raw);
    assert_eq!(resolved.hostname.as_deref(), Some("100.64.0.10"));
    assert_eq!(resolved.user.as_deref(), Some("admin"));
    assert_eq!(resolved.port, Some(2222));
    assert_eq!(resolved.identity_files.len(), 1);
}

#[test]
fn bootstrap_skips_bashrc_and_motd_noise_until_magic() {
    let noisy = format!(
        "Welcome to Fedora!\n.bashrc loaded\nrandom motd line\n{BOOTSTRAP_READY_MAGIC}\nOK 127.0.0.1:49222\n"
    );
    let mut reader = Cursor::new(noisy.into_bytes());
    skip_noise_until_magic(&mut reader, BOOTSTRAP_READY_MAGIC).expect("found magic");

    let mut missing = Cursor::new(b"motd only\nno ready line\n".to_vec());
    assert!(matches!(
        skip_noise_until_magic(&mut missing, BOOTSTRAP_READY_MAGIC),
        Err(ClientError::BootstrapMissingReady)
    ));

    let guidance = version_mismatch_guidance(0, 1);
    assert!(guidance.contains("restart") || guidance.contains("stop"));
}

#[test]
fn escape_fsm_defers_tilde_and_handles_split_chunks() {
    let mut fsm = EscapeFilter::new();

    // At line start, '~' MUST be held back (deferred, SSH-compatible).
    assert_eq!(fsm.feed(b"~"), EscapeOutcome::Forward(vec![]));
    assert!(fsm.is_tilde_pending());

    // Followed by '.' in the next chunk -> Disconnect.
    assert_eq!(
        fsm.feed(b"."),
        EscapeOutcome::Disconnect {
            forward_before_disconnect: vec![]
        }
    );

    // Mid-line '~' is sent immediately.
    assert_eq!(fsm.feed(b"abc~"), EscapeOutcome::Forward(b"abc~".to_vec()));
    assert!(!fsm.is_tilde_pending());

    // Enter -> '~' (pending) -> '~' sends single literal '~'.
    assert_eq!(fsm.feed(b"\r"), EscapeOutcome::Forward(b"\r".to_vec()));
    assert_eq!(fsm.feed(b"~"), EscapeOutcome::Forward(vec![]));
    assert_eq!(fsm.feed(b"~"), EscapeOutcome::Forward(b"~".to_vec()));

    // Enter -> '~' (pending) -> 'x' releases both '~' and 'x'.
    assert_eq!(fsm.feed(b"\n"), EscapeOutcome::Forward(b"\n".to_vec()));
    assert_eq!(fsm.feed(b"~"), EscapeOutcome::Forward(vec![]));
    assert_eq!(fsm.feed(b"x"), EscapeOutcome::Forward(b"~x".to_vec()));
}

#[test]
fn escape_fsm_suspends_during_bracketed_paste_across_chunks() {
    let mut fsm = EscapeFilter::new();

    // Split ESC[200~ across two chunks.
    assert_eq!(
        fsm.feed(b"\x1b[2"),
        EscapeOutcome::Forward(b"\x1b[2".to_vec())
    );
    assert_eq!(fsm.feed(b"00~"), EscapeOutcome::Forward(b"00~".to_vec()));
    assert!(fsm.in_bracketed_paste());

    // Inside paste, "\n~." MUST pass through literally without disconnecting.
    assert_eq!(fsm.feed(b"\n~."), EscapeOutcome::Forward(b"\n~.".to_vec()));

    // End paste ESC[201~ split across chunks.
    assert_eq!(
        fsm.feed(b"\x1b[20"),
        EscapeOutcome::Forward(b"\x1b[20".to_vec())
    );
    assert_eq!(fsm.feed(b"1~"), EscapeOutcome::Forward(b"1~".to_vec()));
    assert!(!fsm.in_bracketed_paste());

    // After paste ends, Enter -> '~.' works again.
    assert_eq!(fsm.feed(b"\r~"), EscapeOutcome::Forward(b"\r".to_vec()));
    assert_eq!(
        fsm.feed(b"."),
        EscapeOutcome::Disconnect {
            forward_before_disconnect: vec![]
        }
    );
}

#[test]
fn remote_os_parsing_and_bootstrap_commands() {
    use hsl_client::{RemoteOs, bootstrap_remote_command, looks_like_windows_cmd_not_found};

    assert_eq!("auto".parse::<RemoteOs>().unwrap(), RemoteOs::Auto);
    assert_eq!("unix".parse::<RemoteOs>().unwrap(), RemoteOs::Unix);
    assert_eq!("linux".parse::<RemoteOs>().unwrap(), RemoteOs::Unix);
    assert_eq!("windows".parse::<RemoteOs>().unwrap(), RemoteOs::Windows);
    assert_eq!("WIN".parse::<RemoteOs>().unwrap(), RemoteOs::Windows);
    assert!("solaris".parse::<RemoteOs>().is_err());

    assert_eq!(
        bootstrap_remote_command(RemoteOs::Auto),
        ["hsl-server", "--bootstrap"]
    );
    assert_eq!(
        bootstrap_remote_command(RemoteOs::Unix),
        ["hsl-server", "--bootstrap"]
    );
    assert_eq!(
        bootstrap_remote_command(RemoteOs::Windows),
        ["hsl-server.exe", "--bootstrap"]
    );

    // Windows cmd.exe / PowerShell errors trigger fallback.
    assert!(looks_like_windows_cmd_not_found(
        "'hsl-server' is not recognized as an internal or external command,\r\noperable program or batch file."
    ));
    assert!(looks_like_windows_cmd_not_found(
        "hsl-server : The term 'hsl-server' is not recognized as the name of a cmdlet, function, script file, or operable program."
    ));
    assert!(looks_like_windows_cmd_not_found("CommandNotFoundException"));
    assert!(looks_like_windows_cmd_not_found(
        "'hsl-server' は、内部コマンドまたは外部コマンド、操作可能なプログラムまたはバッチ ファイルとして認識されていません。"
    ));

    // Standard Unix errors must NOT trigger a redundant second SSH RTT.
    assert!(!looks_like_windows_cmd_not_found(
        "bash: line 1: hsl-server: command not found"
    ));
    assert!(!looks_like_windows_cmd_not_found(
        "zsh:1: command not found: hsl-server"
    ));
    assert!(!looks_like_windows_cmd_not_found("Permission denied"));
}
