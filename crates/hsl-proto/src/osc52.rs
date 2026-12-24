use std::time::{Duration, Instant};

use crate::message::MAX_OSC52_BYTES;

/// Maximum encoded Base64 length corresponding to [`MAX_OSC52_BYTES`] (8 MiB decoded).
pub const MAX_OSC52_BASE64_BYTES: usize = (MAX_OSC52_BYTES as usize).div_ceil(3) * 4;

/// Maximum selection header bytes allowed before the second `;` (e.g., `c`, `pc`, `0`).
const MAX_SELECTION_BYTES: usize = 32;

/// Default timeout for an unterminated OSC 52 / tmux DCS sequence before forced recovery.
pub const DEFAULT_OSC52_TIMEOUT: Duration = Duration::from_secs(5);

/// Events emitted by [`Osc52Demux`] alongside clean `passthrough` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Osc52Event {
    /// Complete OSC 52 Write Base64 payload extracted for unidirectional Stream 2 delivery.
    Write { payload: Vec<u8> },
    /// OSC 52 Write exceeded the 8 MiB decoded / Base64 hard limit (must abort and warn).
    WriteOverflow { max_bytes: usize },
    /// OSC 52 Read (`?`) query detected (raw or tmux-DCS-wrapped) and dropped immediately.
    ReadBlocked,
    /// Unterminated OSC 52 sequence discarded to force return to normal rendering.
    TruncatedWarning,
}

/// Output produced by feeding one chunk into [`Osc52Demux`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DemuxOutput {
    pub passthrough: Vec<u8>,
    pub events: Vec<Osc52Event>,
}

const RAW_OSC52_PREFIX: &[u8] = b"\x1b]52;";
const TMUX_DCS_PREFIX: &[u8] = b"\x1bPtmux;\x1b\x1b]52;";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    /// Accumulating prefix bytes matching either `RAW_OSC52_PREFIX` or `TMUX_DCS_PREFIX`.
    Prefix,
    /// Inside `52;<selection>;` waiting for the second `;`.
    Selection {
        in_tmux: bool,
    },
    /// Accumulating Base64 payload bytes of an OSC 52 sequence.
    Payload {
        in_tmux: bool,
    },
    /// Saw ESC inside raw payload (checking for `\` ST).
    PayloadEsc,
    /// Saw one ESC inside tmux payload (checking for doubled `\x1b\x1b`).
    TmuxPayloadEsc1,
    /// Saw `\x1b\x1b` inside tmux payload (checking for `\` inner ST).
    TmuxPayloadEsc2,
    /// Inner tmux OSC 52 already closed via BEL or inner ST; waiting for outer DCS ST (`\x1b\\`).
    TmuxWaitOuterEnd,
    TmuxWaitOuterEndEsc,
    /// Overflowed/invalid OSC 52: discard until terminator then return to Ground.
    Discard {
        in_tmux: bool,
    },
    DiscardEsc {
        in_tmux: bool,
    },
    DiscardTmuxEsc2,
}

/// Single-pass streaming OSC 52 demultiplexer supporting:
/// - Raw OSC 52 terminated by BEL (`\x07`) or ST (`\x1b\\`)
/// - `tmux` DCS passthrough (`\x1bPtmux;...`) with doubled `\x1b\x1b` unescaping
/// - Passthrough of all non-OSC-52 sequences (including non-OSC-52 DCS / Kitty graphics)
/// - Immediate blocking of OSC 52 Read (`?`) queries (raw and DCS-wrapped)
/// - Hard size cap + timeout forced recovery for unterminated sequences
pub struct Osc52Demux {
    state: State,
    raw_buf: Vec<u8>,
    payload: Vec<u8>,
    selection_len: usize,
    max_encoded_bytes: usize,
    seq_started_at: Option<Instant>,
    overflow_reported: bool,
}

impl Osc52Demux {
    pub fn new() -> Self {
        Self::with_max_encoded_bytes(MAX_OSC52_BASE64_BYTES)
    }

    pub fn with_max_encoded_bytes(max_encoded_bytes: usize) -> Self {
        Self {
            state: State::Ground,
            raw_buf: Vec::new(),
            payload: Vec::new(),
            selection_len: 0,
            max_encoded_bytes,
            seq_started_at: None,
            overflow_reported: false,
        }
    }

    pub fn in_sequence(&self) -> bool {
        self.state != State::Ground
    }

    /// Check whether an in-progress OSC 52 sequence exceeded `timeout` and force-recover.
    pub fn flush_if_timed_out(&mut self, now: Instant, timeout: Duration) -> Option<Osc52Event> {
        let started = self.seq_started_at?;
        if self.state == State::Ground || now.saturating_duration_since(started) < timeout {
            return None;
        }
        self.reset_to_ground();
        Some(Osc52Event::TruncatedWarning)
    }

    /// Process input bytes strictly sequentially.
    pub fn feed(&mut self, input: &[u8], now: Instant) -> DemuxOutput {
        let mut out = DemuxOutput::default();
        for &b in input {
            self.step(b, now, &mut out);
        }
        out
    }

    fn step(&mut self, b: u8, now: Instant, out: &mut DemuxOutput) {
        match self.state {
            State::Ground => {
                if b == 0x1b {
                    self.raw_buf.clear();
                    self.raw_buf.push(b);
                    self.state = State::Prefix;
                    self.seq_started_at = Some(now);
                } else {
                    out.passthrough.push(b);
                }
            }
            State::Prefix => {
                self.raw_buf.push(b);
                if self.raw_buf == RAW_OSC52_PREFIX {
                    self.selection_len = 0;
                    self.payload.clear();
                    self.overflow_reported = false;
                    self.state = State::Selection { in_tmux: false };
                } else if self.raw_buf == TMUX_DCS_PREFIX {
                    self.selection_len = 0;
                    self.payload.clear();
                    self.overflow_reported = false;
                    self.state = State::Selection { in_tmux: true };
                } else if RAW_OSC52_PREFIX.starts_with(&self.raw_buf)
                    || TMUX_DCS_PREFIX.starts_with(&self.raw_buf)
                {
                    // Still a valid prefix of either raw OSC 52 or tmux DCS OSC 52.
                } else {
                    // Not OSC 52 (e.g. non-OSC-52 DCS, CSI, plain OSC 0/2): flush raw bytes as-is.
                    let mut replay = std::mem::take(&mut self.raw_buf);
                    if b == 0x1b {
                        // Last byte starts a potential new escape sequence; emit everything before it.
                        replay.pop();
                        out.passthrough.extend_from_slice(&replay);
                        self.raw_buf.push(0x1b);
                        self.state = State::Prefix;
                        self.seq_started_at = Some(now);
                    } else {
                        out.passthrough.extend_from_slice(&replay);
                        self.reset_to_ground();
                    }
                }
            }
            State::Selection { in_tmux } => {
                self.raw_buf.push(b);
                if b == b';' {
                    self.state = State::Payload { in_tmux };
                } else if b == 0x07 {
                    // Malformed early BEL before payload separator: drop and warn.
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.reset_to_ground();
                } else if self.selection_len >= MAX_SELECTION_BYTES {
                    // Too long to be a real OSC 52 selection: pass through raw bytes safely.
                    out.passthrough.append(&mut self.raw_buf);
                    self.reset_to_ground();
                } else {
                    self.selection_len += 1;
                }
            }
            State::Payload { in_tmux: false } => {
                if b == 0x07 {
                    self.finish_payload(false, out);
                } else if b == 0x1b {
                    self.state = State::PayloadEsc;
                } else {
                    self.push_payload_byte(b, false, out);
                }
            }
            State::PayloadEsc => {
                if b == b'\\' {
                    self.finish_payload(false, out);
                } else {
                    // Unterminated sequence interrupted by unexpected ESC sequence.
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.reset_to_ground();
                    if b == 0x1b {
                        self.raw_buf.push(0x1b);
                        self.state = State::Prefix;
                        self.seq_started_at = Some(now);
                    } else {
                        out.passthrough.push(0x1b);
                        out.passthrough.push(b);
                    }
                }
            }
            State::Payload { in_tmux: true } => {
                if b == 0x07 {
                    self.finish_payload(true, out);
                } else if b == 0x1b {
                    self.state = State::TmuxPayloadEsc1;
                } else {
                    self.push_payload_byte(b, true, out);
                }
            }
            State::TmuxPayloadEsc1 => {
                if b == 0x1b {
                    // Doubled ESC inside tmux DCS: wait to see if next byte is `\` (inner ST).
                    self.state = State::TmuxPayloadEsc2;
                } else if b == b'\\' {
                    // Outer DCS terminated directly without inner ST.
                    self.finish_payload(false, out);
                } else {
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.reset_to_ground();
                }
            }
            State::TmuxPayloadEsc2 => {
                if b == b'\\' {
                    // Inner OSC 52 ST (\x1b\x1b\\) decoded; now consume outer DCS ST (\x1b\\).
                    self.finish_payload(true, out);
                } else {
                    self.push_payload_byte(0x1b, true, out);
                    if self.state == (State::Payload { in_tmux: true }) {
                        self.step(b, now, out);
                    }
                }
            }
            State::TmuxWaitOuterEnd => {
                if b == 0x1b {
                    self.state = State::TmuxWaitOuterEndEsc;
                }
            }
            State::TmuxWaitOuterEndEsc => {
                if b == b'\\' {
                    self.reset_to_ground();
                } else if b == 0x1b {
                    self.state = State::TmuxWaitOuterEndEsc;
                } else {
                    self.state = State::TmuxWaitOuterEnd;
                }
            }
            State::Discard { in_tmux } => {
                if b == 0x07 {
                    if in_tmux {
                        self.state = State::TmuxWaitOuterEnd;
                    } else {
                        self.reset_to_ground();
                    }
                } else if b == 0x1b {
                    self.state = State::DiscardEsc { in_tmux };
                }
            }
            State::DiscardEsc { in_tmux } => {
                if b == b'\\' {
                    self.reset_to_ground();
                } else if b == 0x1b && in_tmux {
                    self.state = State::DiscardTmuxEsc2;
                } else if b == 0x1b {
                    self.state = State::DiscardEsc { in_tmux };
                } else {
                    self.state = State::Discard { in_tmux };
                }
            }
            State::DiscardTmuxEsc2 => {
                if b == b'\\' {
                    self.state = State::TmuxWaitOuterEnd;
                } else if b == 0x1b {
                    self.state = State::DiscardTmuxEsc2;
                } else {
                    self.state = State::Discard { in_tmux: true };
                }
            }
        }
    }

    fn push_payload_byte(&mut self, b: u8, in_tmux: bool, out: &mut DemuxOutput) {
        if self.payload.len() >= self.max_encoded_bytes {
            if !self.overflow_reported {
                self.overflow_reported = true;
                self.payload.clear();
                out.events.push(Osc52Event::WriteOverflow {
                    max_bytes: self.max_encoded_bytes,
                });
            }
            self.state = State::Discard { in_tmux };
            return;
        }
        self.payload.push(b);
    }

    fn finish_payload(&mut self, wait_outer_dcs: bool, out: &mut DemuxOutput) {
        let payload = std::mem::take(&mut self.payload);
        self.raw_buf.clear();

        if payload == b"?" {
            out.events.push(Osc52Event::ReadBlocked);
        } else if !self.overflow_reported {
            out.events.push(Osc52Event::Write { payload });
        }

        if wait_outer_dcs {
            self.state = State::TmuxWaitOuterEnd;
        } else {
            self.reset_to_ground();
        }
    }

    fn reset_to_ground(&mut self) {
        self.state = State::Ground;
        self.raw_buf.clear();
        self.payload.clear();
        self.selection_len = 0;
        self.seq_started_at = None;
        self.overflow_reported = false;
    }
}

impl Default for Osc52Demux {
    fn default() -> Self {
        Self::new()
    }
}
