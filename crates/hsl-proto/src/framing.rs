use std::io::{Read, Write};

use crate::error::ProtoError;

/// Header size: 4-byte big-endian payload length + 1-byte stream identifier.
pub const FRAME_HEADER_LEN: usize = 5;

/// Hard upper bound on frame payload size (128 KiB) to prevent OOM from bogus length prefixes.
pub const MAX_FRAME_PAYLOAD_LEN: usize = 128 * 1024;

/// Logical stream identifier inside the multiplexed transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamId {
    /// High-priority ordered stream: input, PTY output, resize, control, `SessionExited`.
    Primary = 1,
    /// Low-priority unidirectional stream: large OSC 52 transfers.
    Clipboard = 2,
}

impl StreamId {
    pub fn from_u8(val: u8) -> Result<Self, ProtoError> {
        match val {
            1 => Ok(Self::Primary),
            2 => Ok(Self::Clipboard),
            other => Err(ProtoError::UnknownStreamId(other)),
        }
    }
}

/// A single length-prefixed frame carrying a payload for a logical stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream: StreamId,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(stream: StreamId, payload: Vec<u8>) -> Result<Self, ProtoError> {
        if payload.len() > MAX_FRAME_PAYLOAD_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: payload.len(),
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        Ok(Self { stream, payload })
    }
}

/// Encode a stream ID and payload into a length-prefixed wire frame.
pub fn encode_frame(stream: StreamId, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_FRAME_PAYLOAD_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_PAYLOAD_LEN,
        });
    }
    let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.push(stream as u8);
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// Decode a single frame from the start of `src`, returning the frame and bytes consumed.
pub fn decode_frame_from_slice(src: &[u8]) -> Result<(Frame, usize), ProtoError> {
    if src.len() < FRAME_HEADER_LEN {
        return Err(ProtoError::IncompleteFrame {
            expected: FRAME_HEADER_LEN,
            actual: src.len(),
        });
    }
    let len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_PAYLOAD_LEN,
        });
    }
    let stream = StreamId::from_u8(src[4])?;
    let total = FRAME_HEADER_LEN + len;
    if src.len() < total {
        return Err(ProtoError::IncompleteFrame {
            expected: total,
            actual: src.len(),
        });
    }
    Ok((
        Frame {
            stream,
            payload: src[FRAME_HEADER_LEN..total].to_vec(),
        },
        total,
    ))
}

/// Write a length-prefixed frame to a synchronous writer.
pub fn write_frame<W: Write>(
    writer: &mut W,
    stream: StreamId,
    payload: &[u8],
) -> Result<(), ProtoError> {
    let encoded = encode_frame(stream, payload)?;
    writer.write_all(&encoded)?;
    Ok(())
}

/// Read a length-prefixed frame from a synchronous reader, validating length before allocating.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Frame, ProtoError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if len > MAX_FRAME_PAYLOAD_LEN {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME_PAYLOAD_LEN,
        });
    }
    let stream = StreamId::from_u8(header[4])?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Frame { stream, payload })
}
