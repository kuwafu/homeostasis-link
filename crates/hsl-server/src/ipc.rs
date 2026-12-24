use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use hsl_proto::SecretBytes;

use crate::error::ServerError;
use crate::session::SessionInfo;

/// Hard upper bound for local `daemon.sock` IPC messages (64 KiB).
const MAX_IPC_LEN: usize = 64 * 1024;

/// Magic line emitted once by `--bootstrap` on stdout after the daemon is ready.
pub const BOOTSTRAP_READY_MAGIC: &str = "HSL_READY_V1";

/// Request sent over `daemon.sock`.
#[derive(Debug)]
pub enum IpcRequest {
    Ping,
    IssueToken {
        session_id: Option<u64>,
        force: bool,
    },
    ListSessions,
    KillSession {
        session_id: u64,
    },
    Shutdown,
}

/// Response returned over `daemon.sock` (secrets use `SecretBytes`, redacted in `Debug`).
#[derive(Debug)]
pub enum IpcResponse {
    Pong {
        protocol_version: u16,
        addr: String,
        pin_hex: String,
    },
    TokenIssued {
        protocol_version: u16,
        addr: String,
        pin_hex: String,
        token: SecretBytes,
    },
    Sessions {
        protocol_version: u16,
        items: Vec<SessionInfo>,
    },
    Killed {
        found: bool,
    },
    ShuttingDown,
    Error {
        message: String,
    },
}

impl IpcRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Ping => buf.push(0x01),
            Self::IssueToken { session_id, force } => {
                buf.push(0x02);
                buf.push(u8::from(*force));
                match session_id {
                    Some(id) => {
                        buf.push(1);
                        buf.extend_from_slice(&id.to_be_bytes());
                    }
                    None => buf.push(0),
                }
            }
            Self::ListSessions => buf.push(0x03),
            Self::KillSession { session_id } => {
                buf.push(0x04);
                buf.extend_from_slice(&session_id.to_be_bytes());
            }
            Self::Shutdown => buf.push(0x05),
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ServerError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or(ServerError::Ipc("empty request"))?;
        match tag {
            0x01 if rest.is_empty() => Ok(Self::Ping),
            0x02 => {
                if rest.len() < 2 {
                    return Err(ServerError::Ipc("truncated IssueToken"));
                }
                let force = rest[0] != 0;
                let session_id = match rest[1] {
                    0 if rest.len() == 2 => None,
                    1 if rest.len() == 10 => {
                        let id = u64::from_be_bytes(rest[2..10].try_into().unwrap());
                        Some(id)
                    }
                    _ => return Err(ServerError::Ipc("invalid IssueToken payload")),
                };
                Ok(Self::IssueToken { session_id, force })
            }
            0x03 if rest.is_empty() => Ok(Self::ListSessions),
            0x04 if rest.len() == 8 => {
                let session_id = u64::from_be_bytes(rest.try_into().unwrap());
                Ok(Self::KillSession { session_id })
            }
            0x05 if rest.is_empty() => Ok(Self::Shutdown),
            _ => Err(ServerError::Ipc("unknown IPC request tag")),
        }
    }
}

impl IpcResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match self {
            Self::Pong {
                protocol_version,
                addr,
                pin_hex,
            } => {
                buf.push(0x81);
                buf.extend_from_slice(&protocol_version.to_be_bytes());
                put_str(&mut buf, addr);
                put_str(&mut buf, pin_hex);
            }
            Self::TokenIssued {
                protocol_version,
                addr,
                pin_hex,
                token,
            } => {
                buf.push(0x82);
                buf.extend_from_slice(&protocol_version.to_be_bytes());
                put_str(&mut buf, addr);
                put_str(&mut buf, pin_hex);
                let raw = token.expose();
                buf.extend_from_slice(&(raw.len() as u16).to_be_bytes());
                buf.extend_from_slice(raw);
            }
            Self::Sessions {
                protocol_version,
                items,
            } => {
                buf.push(0x83);
                buf.extend_from_slice(&protocol_version.to_be_bytes());
                buf.extend_from_slice(&(items.len() as u16).to_be_bytes());
                for item in items {
                    buf.extend_from_slice(&item.session_id.to_be_bytes());
                    buf.extend_from_slice(&item.created_at_secs.to_be_bytes());
                    buf.push(u8::from(item.attached));
                    buf.extend_from_slice(&item.key_generation.to_be_bytes());
                    buf.extend_from_slice(&item.conn_seq.to_be_bytes());
                }
            }
            Self::Killed { found } => {
                buf.push(0x84);
                buf.push(u8::from(*found));
            }
            Self::ShuttingDown => buf.push(0x85),
            Self::Error { message } => {
                buf.push(0xff);
                put_str(&mut buf, message);
            }
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ServerError> {
        let (&tag, mut rest) = bytes
            .split_first()
            .ok_or(ServerError::Ipc("empty response"))?;
        match tag {
            0x81 => {
                let protocol_version = take_u16(&mut rest)?;
                let addr = take_str(&mut rest)?;
                let pin_hex = take_str(&mut rest)?;
                Ok(Self::Pong {
                    protocol_version,
                    addr,
                    pin_hex,
                })
            }
            0x82 => {
                let protocol_version = take_u16(&mut rest)?;
                let addr = take_str(&mut rest)?;
                let pin_hex = take_str(&mut rest)?;
                let tlen = take_u16(&mut rest)? as usize;
                if rest.len() < tlen {
                    return Err(ServerError::Ipc("truncated token"));
                }
                let token = SecretBytes::from_slice(&rest[..tlen]);
                Ok(Self::TokenIssued {
                    protocol_version,
                    addr,
                    pin_hex,
                    token,
                })
            }
            0x83 => {
                let protocol_version = take_u16(&mut rest)?;
                let count = take_u16(&mut rest)? as usize;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let session_id = take_u64(&mut rest)?;
                    let created_at_secs = take_u64(&mut rest)?;
                    let attached = take_u8(&mut rest)? != 0;
                    let key_generation = take_u64(&mut rest)?;
                    let conn_seq = take_u64(&mut rest)?;
                    items.push(SessionInfo {
                        session_id,
                        created_at_secs,
                        attached,
                        key_generation,
                        conn_seq,
                    });
                }
                Ok(Self::Sessions {
                    protocol_version,
                    items,
                })
            }
            0x84 => Ok(Self::Killed {
                found: take_u8(&mut rest)? != 0,
            }),
            0x85 => Ok(Self::ShuttingDown),
            0xff => Ok(Self::Error {
                message: take_str(&mut rest)?,
            }),
            _ => Err(ServerError::Ipc("unknown IPC response tag")),
        }
    }
}

/// Bind `daemon.sock` with mode `0o600`.
pub fn bind_unix_socket(sock_path: &Path) -> Result<UnixListener, ServerError> {
    let listener = UnixListener::bind(sock_path)?;
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Send one IPC request to `daemon.sock` with bounded I/O timeouts and decode the response.
pub fn send_ipc_request(sock_path: &Path, req: &IpcRequest) -> Result<IpcResponse, ServerError> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(3)))?;
    write_ipc_msg(&mut stream, &req.encode())?;
    let payload = read_ipc_msg(&mut stream)?;
    IpcResponse::decode(&payload)
}

pub fn write_ipc_msg<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), ServerError> {
    if payload.len() > MAX_IPC_LEN {
        return Err(ServerError::Ipc("IPC message too large"));
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_ipc_msg<R: Read>(reader: &mut R) -> Result<Vec<u8>, ServerError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_IPC_LEN {
        return Err(ServerError::Ipc("IPC message exceeds limit"));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Format a `SocketAddr` for bootstrap response output.
pub fn format_listen_addr(addr: SocketAddr) -> String {
    addr.to_string()
}

fn put_str(buf: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    buf.extend_from_slice(&(b.len() as u16).to_be_bytes());
    buf.extend_from_slice(b);
}

fn take_u8(rest: &mut &[u8]) -> Result<u8, ServerError> {
    let (&b, next) = rest
        .split_first()
        .ok_or(ServerError::Ipc("unexpected EOF"))?;
    *rest = next;
    Ok(b)
}

fn take_u16(rest: &mut &[u8]) -> Result<u16, ServerError> {
    if rest.len() < 2 {
        return Err(ServerError::Ipc("unexpected EOF"));
    }
    let val = u16::from_be_bytes([rest[0], rest[1]]);
    *rest = &rest[2..];
    Ok(val)
}

fn take_u64(rest: &mut &[u8]) -> Result<u64, ServerError> {
    if rest.len() < 8 {
        return Err(ServerError::Ipc("unexpected EOF"));
    }
    let val = u64::from_be_bytes(rest[..8].try_into().unwrap());
    *rest = &rest[8..];
    Ok(val)
}

fn take_str(rest: &mut &[u8]) -> Result<String, ServerError> {
    let len = take_u16(rest)? as usize;
    if rest.len() < len {
        return Err(ServerError::Ipc("unexpected EOF in string"));
    }
    let s = std::str::from_utf8(&rest[..len])
        .map_err(|_| ServerError::Ipc("invalid UTF-8 string"))?
        .to_string();
    *rest = &rest[len..];
    Ok(s)
}
