use crate::disconnect::DisconnectReason;
use crate::error::ProtoError;
use crate::framing::MAX_FRAME_PAYLOAD_LEN;
use crate::secret::{PROOF_LEN, RECONNECT_KEY_LEN, SecretBytes, SecretKey32};

/// Maximum total **decoded** size for a single OSC 52 payload (8 MiB).
pub const MAX_OSC52_BYTES: u32 = 8 * 1024 * 1024;

/// Maximum wire Base64 byte length carried across Stream 2 chunks for an 8 MiB decoded payload.
pub const MAX_OSC52_WIRE_BYTES: u32 = MAX_OSC52_BYTES.div_ceil(3) * 4;

/// Maximum payload bytes carried in a single Stream 2 OSC 52 chunk (16 KiB).
pub const OSC52_CHUNK_MAX_BYTES: usize = 16 * 1024;

/// Catchup flag bit for `Stream1Message::PtyOutput`.
pub const FLAG_IS_CATCHUP: u8 = 0x01;

/// Reason an OSC 52 transfer on Stream 2 was aborted (never silently dropped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Osc52AbortReason {
    SizeLimitExceeded = 1,
    MissingTerminator = 2,
    Disconnected = 3,
}

impl Osc52AbortReason {
    pub fn from_u8(val: u8) -> Result<Self, ProtoError> {
        match val {
            1 => Ok(Self::SizeLimitExceeded),
            2 => Ok(Self::MissingTerminator),
            3 => Ok(Self::Disconnected),
            other => Err(ProtoError::UnknownOsc52AbortCode(other)),
        }
    }
}

/// High-priority ordered messages carried on Stream 1.
///
/// - PTY downlink byte position uses `seq` (immutable byte offset after OSC 52 extraction).
/// - Control frames use a separate monotonic `ctrl_seq` counter.
/// - Uplink key input uses `input_seq`, acknowledged via `last_applied_input_seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stream1Message {
    AuthToken {
        token: SecretBytes,
        force: bool,
    },
    AuthChallenge {
        nonce: [u8; 32],
        session_id: u64,
        key_generation: u64,
    },
    AuthReconnect {
        session_id: u64,
        key_generation: u64,
        conn_seq: u64,
        last_received_seq: u64,
        proof: [u8; PROOF_LEN],
    },
    AuthAccepted {
        session_id: u64,
        key_generation: u64,
        conn_seq: u64,
        expect_catchup: bool,
        reconnect_key: SecretKey32,
    },
    AuthRejected {
        reason: DisconnectReason,
    },
    Input {
        input_seq: u64,
        data: Vec<u8>,
    },
    InputAck {
        last_applied_input_seq: u64,
    },
    PtyOutput {
        seq: u64,
        is_catchup: bool,
        data: Vec<u8>,
    },
    OutputGap {
        ctrl_seq: u64,
        next_seq: u64,
        dropped_bytes: u64,
        is_catchup: bool,
    },
    CatchupEnd {
        ctrl_seq: u64,
        head_seq: u64,
    },
    Resize {
        ctrl_seq: u64,
        cols: u16,
        rows: u16,
    },
    KeepalivePing {
        ctrl_seq: u64,
    },
    KeepalivePong {
        ctrl_seq: u64,
    },
    KittyModePush {
        ctrl_seq: u64,
        active: bool,
    },
    Notice {
        ctrl_seq: u64,
        message: String,
    },
    SessionExited {
        ctrl_seq: u64,
        exit_code: i32,
    },
    Disconnect {
        ctrl_seq: u64,
        reason: DisconnectReason,
    },
}

impl Stream1Message {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut buf = Vec::new();
        match self {
            Self::AuthToken { token, force } => {
                buf.push(0x01);
                buf.push(u8::from(*force));
                put_bytes(&mut buf, token.expose())?;
            }
            Self::AuthChallenge {
                nonce,
                session_id,
                key_generation,
            } => {
                buf.push(0x02);
                buf.extend_from_slice(nonce);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&key_generation.to_be_bytes());
            }
            Self::AuthReconnect {
                session_id,
                key_generation,
                conn_seq,
                last_received_seq,
                proof,
            } => {
                buf.push(0x03);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&key_generation.to_be_bytes());
                buf.extend_from_slice(&conn_seq.to_be_bytes());
                buf.extend_from_slice(&last_received_seq.to_be_bytes());
                buf.extend_from_slice(proof);
            }
            Self::AuthAccepted {
                session_id,
                key_generation,
                conn_seq,
                expect_catchup,
                reconnect_key,
            } => {
                buf.push(0x04);
                buf.extend_from_slice(&session_id.to_be_bytes());
                buf.extend_from_slice(&key_generation.to_be_bytes());
                buf.extend_from_slice(&conn_seq.to_be_bytes());
                buf.push(u8::from(*expect_catchup));
                buf.extend_from_slice(reconnect_key.expose());
            }
            Self::AuthRejected { reason } => {
                buf.push(0x05);
                buf.extend_from_slice(&reason.code().to_be_bytes());
            }
            Self::Input { input_seq, data } => {
                buf.push(0x10);
                buf.extend_from_slice(&input_seq.to_be_bytes());
                put_bytes(&mut buf, data)?;
            }
            Self::InputAck {
                last_applied_input_seq,
            } => {
                buf.push(0x11);
                buf.extend_from_slice(&last_applied_input_seq.to_be_bytes());
            }
            Self::PtyOutput {
                seq,
                is_catchup,
                data,
            } => {
                buf.push(0x12);
                buf.extend_from_slice(&seq.to_be_bytes());
                buf.push(if *is_catchup { FLAG_IS_CATCHUP } else { 0 });
                put_bytes(&mut buf, data)?;
            }
            Self::OutputGap {
                ctrl_seq,
                next_seq,
                dropped_bytes,
                is_catchup,
            } => {
                buf.push(0x13);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.extend_from_slice(&next_seq.to_be_bytes());
                buf.extend_from_slice(&dropped_bytes.to_be_bytes());
                buf.push(if *is_catchup { FLAG_IS_CATCHUP } else { 0 });
            }
            Self::CatchupEnd { ctrl_seq, head_seq } => {
                buf.push(0x14);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.extend_from_slice(&head_seq.to_be_bytes());
            }
            Self::Resize {
                ctrl_seq,
                cols,
                rows,
            } => {
                buf.push(0x20);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.extend_from_slice(&cols.to_be_bytes());
                buf.extend_from_slice(&rows.to_be_bytes());
            }
            Self::KeepalivePing { ctrl_seq } => {
                buf.push(0x21);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
            }
            Self::KeepalivePong { ctrl_seq } => {
                buf.push(0x22);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
            }
            Self::KittyModePush { ctrl_seq, active } => {
                buf.push(0x23);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.push(u8::from(*active));
            }
            Self::Notice { ctrl_seq, message } => {
                buf.push(0x24);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                put_bytes(&mut buf, message.as_bytes())?;
            }
            Self::SessionExited {
                ctrl_seq,
                exit_code,
            } => {
                buf.push(0x30);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.extend_from_slice(&exit_code.to_be_bytes());
            }
            Self::Disconnect { ctrl_seq, reason } => {
                buf.push(0x31);
                buf.extend_from_slice(&ctrl_seq.to_be_bytes());
                buf.extend_from_slice(&reason.code().to_be_bytes());
            }
        }
        if buf.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: buf.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            0x01 => {
                let force = r.bool()?;
                let token = SecretBytes::new(r.bytes()?);
                Self::AuthToken { token, force }
            }
            0x02 => Self::AuthChallenge {
                nonce: r.fixed::<32>()?,
                session_id: r.u64()?,
                key_generation: r.u64()?,
            },
            0x03 => Self::AuthReconnect {
                session_id: r.u64()?,
                key_generation: r.u64()?,
                conn_seq: r.u64()?,
                last_received_seq: r.u64()?,
                proof: r.fixed::<PROOF_LEN>()?,
            },
            0x04 => Self::AuthAccepted {
                session_id: r.u64()?,
                key_generation: r.u64()?,
                conn_seq: r.u64()?,
                expect_catchup: r.bool()?,
                reconnect_key: SecretKey32::new(r.fixed::<RECONNECT_KEY_LEN>()?),
            },
            0x05 => Self::AuthRejected {
                reason: DisconnectReason::try_from_code(r.u16()?)?,
            },
            0x10 => Self::Input {
                input_seq: r.u64()?,
                data: r.bytes()?,
            },
            0x11 => Self::InputAck {
                last_applied_input_seq: r.u64()?,
            },
            0x12 => {
                let seq = r.u64()?;
                let flags = r.u8()?;
                let data = r.bytes()?;
                Self::PtyOutput {
                    seq,
                    is_catchup: (flags & FLAG_IS_CATCHUP) != 0,
                    data,
                }
            }
            0x13 => {
                let ctrl_seq = r.u64()?;
                let next_seq = r.u64()?;
                let dropped_bytes = r.u64()?;
                let flags = r.u8()?;
                Self::OutputGap {
                    ctrl_seq,
                    next_seq,
                    dropped_bytes,
                    is_catchup: (flags & FLAG_IS_CATCHUP) != 0,
                }
            }
            0x14 => Self::CatchupEnd {
                ctrl_seq: r.u64()?,
                head_seq: r.u64()?,
            },
            0x20 => Self::Resize {
                ctrl_seq: r.u64()?,
                cols: r.u16()?,
                rows: r.u16()?,
            },
            0x21 => Self::KeepalivePing { ctrl_seq: r.u64()? },
            0x22 => Self::KeepalivePong { ctrl_seq: r.u64()? },
            0x23 => Self::KittyModePush {
                ctrl_seq: r.u64()?,
                active: r.bool()?,
            },
            0x24 => {
                let ctrl_seq = r.u64()?;
                let raw = r.bytes()?;
                let message = String::from_utf8(raw).map_err(|_| ProtoError::InvalidUtf8)?;
                Self::Notice { ctrl_seq, message }
            }
            0x30 => Self::SessionExited {
                ctrl_seq: r.u64()?,
                exit_code: r.i32()?,
            },
            0x31 => Self::Disconnect {
                ctrl_seq: r.u64()?,
                reason: DisconnectReason::try_from_code(r.u16()?)?,
            },
            _ => {
                return Err(ProtoError::UnknownMessageTag {
                    stream: "stream1",
                    tag,
                });
            }
        };
        r.finish()?;
        Ok(msg)
    }
}

/// Low-priority unidirectional messages carried on Stream 2 (large OSC 52 lane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stream2Message {
    Osc52Chunk {
        transfer_id: u64,
        offset: u32,
        total_len: u32,
        data: Vec<u8>,
    },
    Osc52Abort {
        transfer_id: u64,
        reason: Osc52AbortReason,
    },
}

impl Stream2Message {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut buf = Vec::new();
        match self {
            Self::Osc52Chunk {
                transfer_id,
                offset,
                total_len,
                data,
            } => {
                validate_osc52_chunk(*offset, *total_len, data.len())?;
                buf.push(0x01);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.extend_from_slice(&offset.to_be_bytes());
                buf.extend_from_slice(&total_len.to_be_bytes());
                put_bytes(&mut buf, data)?;
            }
            Self::Osc52Abort {
                transfer_id,
                reason,
            } => {
                buf.push(0x02);
                buf.extend_from_slice(&transfer_id.to_be_bytes());
                buf.push(*reason as u8);
            }
        }
        Ok(buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(bytes);
        let tag = r.u8()?;
        let msg = match tag {
            0x01 => {
                let transfer_id = r.u64()?;
                let offset = r.u32()?;
                let total_len = r.u32()?;
                let data = r.bytes()?;
                validate_osc52_chunk(offset, total_len, data.len())?;
                Self::Osc52Chunk {
                    transfer_id,
                    offset,
                    total_len,
                    data,
                }
            }
            0x02 => Self::Osc52Abort {
                transfer_id: r.u64()?,
                reason: Osc52AbortReason::from_u8(r.u8()?)?,
            },
            _ => {
                return Err(ProtoError::UnknownMessageTag {
                    stream: "stream2",
                    tag,
                });
            }
        };
        r.finish()?;
        Ok(msg)
    }
}

fn validate_osc52_chunk(offset: u32, total_len: u32, chunk_len: usize) -> Result<(), ProtoError> {
    if total_len > MAX_OSC52_WIRE_BYTES {
        return Err(ProtoError::Osc52TooLarge {
            total_len,
            max: MAX_OSC52_WIRE_BYTES,
        });
    }
    if chunk_len > OSC52_CHUNK_MAX_BYTES {
        return Err(ProtoError::Osc52ChunkTooLarge {
            chunk_len,
            max: OSC52_CHUNK_MAX_BYTES,
        });
    }
    let end = u64::from(offset) + chunk_len as u64;
    if end > u64::from(total_len) {
        return Err(ProtoError::Osc52RangeInvalid {
            offset,
            end,
            total_len,
        });
    }
    Ok(())
}

fn put_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), ProtoError> {
    if data.len() > MAX_FRAME_PAYLOAD_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: data.len(),
            max: MAX_FRAME_PAYLOAD_LEN,
        });
    }
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or(ProtoError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(ProtoError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, ProtoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(ProtoError::InvalidBool(other)),
        }
    }

    fn u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_be_bytes(self.fixed::<2>()?))
    }

    fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_be_bytes(self.fixed::<4>()?))
    }

    fn i32(&mut self) -> Result<i32, ProtoError> {
        Ok(i32::from_be_bytes(self.fixed::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_be_bytes(self.fixed::<8>()?))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, ProtoError> {
        let len = self.u32()? as usize;
        if len > MAX_FRAME_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge {
                len,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        Ok(self.take(len)?.to_vec())
    }

    fn finish(&self) -> Result<(), ProtoError> {
        let rem = self.buf.len() - self.pos;
        if rem != 0 {
            return Err(ProtoError::TrailingBytes(rem));
        }
        Ok(())
    }
}
