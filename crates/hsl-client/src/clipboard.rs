use std::collections::HashMap;
use std::time::{Duration, Instant};

use hsl_proto::{
    MAX_OSC52_BYTES, MAX_OSC52_WIRE_BYTES, Osc52AbortReason, Stream2Message, decode_base64_strict,
    utf8_to_utf16_nul,
};

/// Maximum concurrent in-flight OSC 52 transfers tracked by the client.
pub const MAX_IN_FLIGHT_OSC52: usize = 2;

/// Expiration time for stalled/incomplete in-flight OSC 52 transfers.
pub const IN_FLIGHT_OSC52_TTL: Duration = Duration::from_secs(30);

/// Error produced when reassembling, decoding, or writing an OSC 52 clipboard transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardError {
    SizeLimitExceeded {
        total_len: u32,
        max: u32,
    },
    TooManyInFlight {
        max: usize,
    },
    Aborted {
        transfer_id: u64,
        reason: Osc52AbortReason,
    },
    InvalidBase64,
    InvalidUtf8,
    EmbeddedNul,
    DecodedTooLarge {
        len: usize,
        max: usize,
    },
    OutOfOrderChunk {
        expected: usize,
        got: u32,
    },
    PlatformWriteFailed(String),
}

impl std::fmt::Display for ClipboardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SizeLimitExceeded { total_len, max } => {
                write!(f, "OSC 52 payload {total_len} bytes exceeds limit {max}")
            }
            Self::TooManyInFlight { max } => {
                write!(
                    f,
                    "too many concurrent in-flight OSC 52 transfers (limit {max})"
                )
            }
            Self::Aborted {
                transfer_id,
                reason,
            } => {
                write!(f, "OSC 52 transfer {transfer_id} aborted: {reason:?}")
            }
            Self::InvalidBase64 => f.write_str("OSC 52 Base64 decoding failed"),
            Self::InvalidUtf8 => f.write_str("OSC 52 decoded payload is not valid UTF-8"),
            Self::EmbeddedNul => {
                f.write_str("OSC 52 payload contains embedded NUL; refusing silent truncation")
            }
            Self::DecodedTooLarge { len, max } => {
                write!(f, "OSC 52 decoded payload {len} bytes exceeds limit {max}")
            }
            Self::OutOfOrderChunk { expected, got } => {
                write!(
                    f,
                    "OSC 52 chunk out of order: expected {expected}, got {got}"
                )
            }
            Self::PlatformWriteFailed(msg) => write!(f, "clipboard write failed: {msg}"),
        }
    }
}

struct InFlight {
    total_len: u32,
    buf: Vec<u8>,
    last_activity: Instant,
}

/// Reassembles unidirectional Stream 2 `Osc52Chunk` messages and decodes strict RFC 4648 Base64.
///
/// Errors are always surfaced (never silently dropped) so callers emit a stderr warning.
pub struct Osc52Reassembler {
    in_flight: HashMap<u64, InFlight>,
    max_in_flight: usize,
    ttl: Duration,
}

impl Default for Osc52Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Osc52Reassembler {
    pub fn new() -> Self {
        Self::with_limits(MAX_IN_FLIGHT_OSC52, IN_FLIGHT_OSC52_TTL)
    }

    pub fn with_limits(max_in_flight: usize, ttl: Duration) -> Self {
        Self {
            in_flight: HashMap::new(),
            max_in_flight,
            ttl,
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Feed one Stream 2 message using the current monotonic clock.
    pub fn feed(&mut self, msg: Stream2Message) -> Result<Option<String>, ClipboardError> {
        self.feed_at(msg, Instant::now())
    }

    /// Feed one Stream 2 message with an explicit monotonic timestamp (for TTL tests).
    ///
    /// Returns `Ok(Some(text))` when a full OSC 52 payload is decoded cleanly to UTF-8 text.
    pub fn feed_at(
        &mut self,
        msg: Stream2Message,
        now: Instant,
    ) -> Result<Option<String>, ClipboardError> {
        self.prune_expired(now);
        match msg {
            Stream2Message::Osc52Abort {
                transfer_id,
                reason,
            } => {
                self.in_flight.remove(&transfer_id);
                Err(ClipboardError::Aborted {
                    transfer_id,
                    reason,
                })
            }
            Stream2Message::Osc52Chunk {
                transfer_id,
                offset,
                total_len,
                data,
            } => {
                if total_len > MAX_OSC52_WIRE_BYTES {
                    self.in_flight.remove(&transfer_id);
                    return Err(ClipboardError::SizeLimitExceeded {
                        total_len,
                        max: MAX_OSC52_WIRE_BYTES,
                    });
                }

                if !self.in_flight.contains_key(&transfer_id) {
                    if self.in_flight.len() >= self.max_in_flight {
                        return Err(ClipboardError::TooManyInFlight {
                            max: self.max_in_flight,
                        });
                    }
                    // Grow incrementally as chunks arrive; NEVER pre-allocate `total_len`.
                    self.in_flight.insert(
                        transfer_id,
                        InFlight {
                            total_len,
                            buf: Vec::with_capacity(data.len()),
                            last_activity: now,
                        },
                    );
                }

                let entry = self.in_flight.get_mut(&transfer_id).expect("entry exists");
                if entry.total_len != total_len || offset as usize != entry.buf.len() {
                    let expected = entry.buf.len();
                    self.in_flight.remove(&transfer_id);
                    return Err(ClipboardError::OutOfOrderChunk {
                        expected,
                        got: offset,
                    });
                }

                entry.last_activity = now;
                entry.buf.extend_from_slice(&data);
                if entry.buf.len() < entry.total_len as usize {
                    return Ok(None);
                }

                let finished = self.in_flight.remove(&transfer_id).expect("entry exists");
                let decoded = decode_base64_strict(&finished.buf)
                    .map_err(|_| ClipboardError::InvalidBase64)?;
                if decoded.len() > MAX_OSC52_BYTES as usize {
                    return Err(ClipboardError::DecodedTooLarge {
                        len: decoded.len(),
                        max: MAX_OSC52_BYTES as usize,
                    });
                }
                let text = String::from_utf8(decoded).map_err(|_| ClipboardError::InvalidUtf8)?;
                Ok(Some(text))
            }
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.in_flight
            .retain(|_, entry| now.saturating_duration_since(entry.last_activity) < ttl);
    }
}

/// Convert UTF-8 text into `CF_UNICODETEXT`-ready UTF-16LE + NUL code units.
pub fn text_to_cf_unicodetext(text: &str) -> Result<Vec<u16>, ClipboardError> {
    utf8_to_utf16_nul(text.as_bytes()).map_err(|err| match err {
        hsl_proto::ProtoError::EmbeddedNul => ClipboardError::EmbeddedNul,
        _ => ClipboardError::InvalidUtf8,
    })
}

/// Write UTF-8 text to the platform clipboard backend:
/// - Windows: direct Win32 `CF_UNICODETEXT` (`UTF-16LE` + NUL) via `OpenClipboard` retries.
/// - Unix: atomic standard OSC 52 passthrough sequence to stdout (no external `xclip`/`wl-copy`).
pub fn write_clipboard_text(text: &str) -> Result<(), ClipboardError> {
    crate::platform::write_clipboard_text(text)
}

/// Deliver a decoded Stream 2 clipboard payload via the active platform backend, sharing the
/// serialized `write_out` sink on Unix so OSC 52 never interleaves with Stream 1 output.
pub fn deliver_clipboard_output<FWrite>(
    text: &str,
    write_out: &mut FWrite,
) -> Result<(), ClipboardError>
where
    FWrite: FnMut(&[u8]) -> std::io::Result<()>,
{
    crate::platform::deliver_clipboard_output(text, write_out)
}
