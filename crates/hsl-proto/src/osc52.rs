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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DcsKind {
    None,
    Tmux,
    /// GNU `screen` DCS passthrough (ST termination uses single-ST semantics).
    Screen,
}

struct PrefixSpec {
    bytes: &'static [u8],
    dcs: DcsKind,
}

const OSC52_PREFIXES: &[PrefixSpec] = &[
    PrefixSpec {
        bytes: b"\x1b]52;",
        dcs: DcsKind::None,
    },
    PrefixSpec {
        bytes: b"\x9d52;",
        dcs: DcsKind::None,
    },
    PrefixSpec {
        bytes: b"\x1bPtmux;\x1b\x1b]52;",
        dcs: DcsKind::Tmux,
    },
    PrefixSpec {
        bytes: b"\x90tmux;\x1b\x1b]52;",
        dcs: DcsKind::Tmux,
    },
    PrefixSpec {
        bytes: b"\x1bPtmux;\x9d52;",
        dcs: DcsKind::Tmux,
    },
    PrefixSpec {
        bytes: b"\x90tmux;\x9d52;",
        dcs: DcsKind::Tmux,
    },
    PrefixSpec {
        bytes: b"\x1bP\x1b]52;",
        dcs: DcsKind::Screen,
    },
    PrefixSpec {
        bytes: b"\x90\x1b]52;",
        dcs: DcsKind::Screen,
    },
    PrefixSpec {
        bytes: b"\x1bP\x9d52;",
        dcs: DcsKind::Screen,
    },
    PrefixSpec {
        bytes: b"\x90\x9d52;",
        dcs: DcsKind::Screen,
    },
];

fn is_seq_lead(b: u8) -> bool {
    matches!(b, 0x1b | 0x9d | 0x90)
}

fn utf8_cont_len(lead: u8) -> u8 {
    match lead {
        0xc2..=0xdf => 1,
        0xe0..=0xef => 2,
        0xf0..=0xf4 => 3,
        _ => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    /// Accumulating prefix bytes matching any entry in `OSC52_PREFIXES`.
    Prefix,
    /// Inside `52;<selection>;` waiting for the second `;`.
    Selection {
        dcs: DcsKind,
    },
    /// Accumulating Base64 payload bytes of an OSC 52 sequence.
    Payload {
        dcs: DcsKind,
    },
    /// Saw ESC inside raw or screen payload (checking for `\` ST).
    PayloadEsc {
        dcs: DcsKind,
    },
    /// Saw one ESC inside tmux payload (checking for doubled `\x1b\x1b`).
    TmuxPayloadEsc1,
    /// Saw `\x1b\x1b` inside tmux payload (checking for `\` inner ST).
    TmuxPayloadEsc2,
    /// Inner tmux/screen OSC 52 closed (or aborted); waiting for outer DCS ST (`\x1b\\` or `0x9C`).
    WaitOuterEnd,
    WaitOuterEndEsc,
    /// Overflowed/invalid OSC 52: discard until terminator then return to Ground.
    Discard {
        dcs: DcsKind,
    },
    DiscardEsc {
        dcs: DcsKind,
    },
    DiscardTmuxEsc2,
}

/// Single-pass streaming OSC 52 demultiplexer supporting:
/// - Raw OSC 52 (7-bit `\x1b]` and 8-bit C1 `0x9D`) terminated by BEL (`\x07`), ST (`\x1b\\`), or C1 ST (`0x9C`)
/// - `tmux` DCS passthrough (`\x1bPtmux;...` / `0x90tmux;...`) with doubled `\x1b\x1b` unescaping
/// - GNU `screen` DCS passthrough (`\x1bP\x1b]52;...` / `0x90...`)
/// - Passthrough of all non-OSC-52 sequences (including non-OSC-52 DCS / Kitty graphics)
/// - Immediate blocking of OSC 52 Read (`?`) queries (raw, C1, tmux, and screen DCS)
/// - Hard size cap + timeout forced recovery for unterminated sequences
pub struct Osc52Demux {
    state: State,
    raw_buf: Vec<u8>,
    payload: Vec<u8>,
    selection_len: usize,
    max_encoded_bytes: usize,
    seq_started_at: Option<Instant>,
    overflow_reported: bool,
    /// Remaining expected UTF-8 continuation bytes (`0x80..=0xBF`) so multi-byte text
    /// containing `0x90`/`0x9C`/`0x9D` (e.g. `ぐ`/`ぜ`/`そ`/`〜`) is never misread as C1.
    utf8_rem: u8,
    /// Set when a standalone `0xC2` lead byte is held for 1 byte to detect UTF-8-encoded C1
    /// (`0xC2 0x90` / `0xC2 0x9C` / `0xC2 0x9D`) without affecting `0xC2 0xA0..=0xBF` symbols.
    pending_c2: bool,
    /// Tracks whether the current prefix started from `0xC2 0x90` / `0xC2 0x9D` so non-OSC-52
    /// replay restores the exact original `0xC2` prefix byte.
    raw_c2_lead: bool,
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
            utf8_rem: 0,
            pending_c2: false,
            raw_c2_lead: false,
        }
    }

    pub fn in_sequence(&self) -> bool {
        self.state != State::Ground
    }

    /// Reset internal parser state to `Ground` (used on `OutputGap` recovery).
    pub fn reset(&mut self) {
        self.reset_to_ground();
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
            if self.pending_c2 {
                self.pending_c2 = false;
                self.utf8_rem = 0;
                if matches!(b, 0x90 | 0x9c | 0x9d) {
                    // Valid UTF-8-encoded C1 control (`0xC2 0x90/0x9C/0x9D`).
                    if self.state == State::Ground {
                        self.raw_c2_lead = true;
                    }
                    self.step(b, false, now, &mut out);
                    continue;
                }
                // Not C1 (e.g. `0xC2 0xA9` '©'): flush the held `0xC2` verbatim, then continue.
                self.step(0xc2, false, now, &mut out);
                let is_utf8_cont = (0x80..=0xbf).contains(&b);
                if !is_utf8_cont {
                    self.utf8_rem = utf8_cont_len(b);
                }
                self.step(b, is_utf8_cont, now, &mut out);
                continue;
            }
            if self.utf8_rem == 0 && b == 0xc2 {
                self.pending_c2 = true;
                self.utf8_rem = 1;
                continue;
            }
            let is_utf8_cont = self.consume_utf8_cont(b);
            self.step(b, is_utf8_cont, now, &mut out);
        }
        out
    }

    fn consume_utf8_cont(&mut self, b: u8) -> bool {
        if self.utf8_rem > 0 {
            if (0x80..=0xbf).contains(&b) {
                self.utf8_rem -= 1;
                return true;
            }
            // Interrupted/invalid UTF-8 sequence: clear counter and parse `b` normally.
            self.utf8_rem = 0;
        }
        self.utf8_rem = utf8_cont_len(b);
        false
    }

    fn step(&mut self, b: u8, is_utf8_cont: bool, now: Instant, out: &mut DemuxOutput) {
        match self.state {
            State::Ground => {
                if !is_utf8_cont && is_seq_lead(b) {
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
                if let Some(spec) = OSC52_PREFIXES.iter().find(|p| p.bytes == self.raw_buf) {
                    self.selection_len = 0;
                    self.payload.clear();
                    self.overflow_reported = false;
                    self.raw_c2_lead = false;
                    self.state = State::Selection { dcs: spec.dcs };
                } else if OSC52_PREFIXES
                    .iter()
                    .any(|p| p.bytes.starts_with(&self.raw_buf))
                {
                    // Still a valid prefix of one of the recognized OSC 52 / DCS forms.
                } else {
                    // Not OSC 52 (e.g. non-OSC-52 DCS, CSI, plain OSC 0/2): flush raw bytes as-is.
                    let mut replay = std::mem::take(&mut self.raw_buf);
                    let had_c2 = std::mem::take(&mut self.raw_c2_lead);
                    if !is_utf8_cont && is_seq_lead(b) {
                        // Last byte starts a potential new escape sequence; emit everything before it.
                        replay.pop();
                        if had_c2 {
                            out.passthrough.push(0xc2);
                        }
                        out.passthrough.extend_from_slice(&replay);
                        self.raw_buf.push(b);
                        self.state = State::Prefix;
                        self.seq_started_at = Some(now);
                    } else {
                        if had_c2 {
                            out.passthrough.push(0xc2);
                        }
                        out.passthrough.extend_from_slice(&replay);
                        self.reset_to_ground();
                    }
                }
            }
            State::Selection { dcs } => {
                self.raw_buf.push(b);
                if b == b';' {
                    self.state = State::Payload { dcs };
                } else if b == 0x07 {
                    // Malformed early BEL before payload separator: drop and warn.
                    out.events.push(Osc52Event::TruncatedWarning);
                    if dcs == DcsKind::None {
                        self.reset_to_ground();
                    } else {
                        self.payload.clear();
                        self.state = State::WaitOuterEnd;
                    }
                } else if !is_utf8_cont && b == 0x9c {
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
            State::Payload {
                dcs: dcs @ (DcsKind::None | DcsKind::Screen),
            } => {
                if b == 0x07 {
                    self.finish_payload(dcs == DcsKind::Screen, out);
                } else if !is_utf8_cont && b == 0x9c {
                    // C1 8-bit ST terminates the sequence immediately.
                    self.finish_payload(false, out);
                } else if b == 0x1b {
                    self.state = State::PayloadEsc { dcs };
                } else {
                    self.push_payload_byte(b, dcs, out);
                }
            }
            State::PayloadEsc { dcs } => {
                if b == b'\\' {
                    self.finish_payload(false, out);
                } else if dcs == DcsKind::Screen {
                    // Malformed ESC inside screen DCS: drop and swallow outer DCS terminator.
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.payload.clear();
                    self.state = State::WaitOuterEnd;
                } else {
                    // Unterminated sequence interrupted by unexpected ESC sequence.
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.reset_to_ground();
                    if !is_utf8_cont && is_seq_lead(b) {
                        self.raw_buf.push(b);
                        self.state = State::Prefix;
                        self.seq_started_at = Some(now);
                    } else {
                        out.passthrough.push(0x1b);
                        out.passthrough.push(b);
                    }
                }
            }
            State::Payload { dcs: DcsKind::Tmux } => {
                if b == 0x07 {
                    self.finish_payload(true, out);
                } else if !is_utf8_cont && b == 0x9c {
                    // C1 ST closes the outer tmux DCS directly.
                    self.finish_payload(false, out);
                } else if b == 0x1b {
                    self.state = State::TmuxPayloadEsc1;
                } else {
                    self.push_payload_byte(b, DcsKind::Tmux, out);
                }
            }
            State::TmuxPayloadEsc1 => {
                if b == 0x1b {
                    // Doubled ESC inside tmux DCS: wait to see if next byte is `\` (inner ST).
                    self.state = State::TmuxPayloadEsc2;
                } else if b == b'\\' || (!is_utf8_cont && b == 0x9c) {
                    // Outer DCS terminated directly without inner ST.
                    self.finish_payload(false, out);
                } else {
                    // Invalid single ESC inside tmux DCS: swallow until outer DCS ST (`\x1b\\` or `0x9C`)
                    // so the outer terminator never leaks into normal terminal rendering.
                    out.events.push(Osc52Event::TruncatedWarning);
                    self.payload.clear();
                    self.state = State::WaitOuterEnd;
                }
            }
            State::TmuxPayloadEsc2 => {
                if b == b'\\' {
                    // Inner OSC 52 ST (\x1b\x1b\\) decoded; now consume outer DCS ST (\x1b\\).
                    self.finish_payload(true, out);
                } else {
                    self.push_payload_byte(0x1b, DcsKind::Tmux, out);
                    if self.state == (State::Payload { dcs: DcsKind::Tmux }) {
                        self.step(b, is_utf8_cont, now, out);
                    }
                }
            }
            State::WaitOuterEnd => {
                if b == 0x1b {
                    self.state = State::WaitOuterEndEsc;
                } else if !is_utf8_cont && b == 0x9c {
                    self.reset_to_ground();
                }
            }
            State::WaitOuterEndEsc => {
                if b == b'\\' || (!is_utf8_cont && b == 0x9c) {
                    self.reset_to_ground();
                } else if b == 0x1b {
                    self.state = State::WaitOuterEndEsc;
                } else {
                    self.state = State::WaitOuterEnd;
                }
            }
            State::Discard { dcs } => {
                if b == 0x07 {
                    if dcs != DcsKind::None {
                        self.state = State::WaitOuterEnd;
                    } else {
                        self.reset_to_ground();
                    }
                } else if !is_utf8_cont && b == 0x9c {
                    self.reset_to_ground();
                } else if b == 0x1b {
                    self.state = State::DiscardEsc { dcs };
                }
            }
            State::DiscardEsc { dcs } => {
                if b == b'\\' || (!is_utf8_cont && b == 0x9c) {
                    self.reset_to_ground();
                } else if b == 0x1b && dcs == DcsKind::Tmux {
                    self.state = State::DiscardTmuxEsc2;
                } else if b == 0x1b {
                    self.state = State::DiscardEsc { dcs };
                } else {
                    self.state = State::Discard { dcs };
                }
            }
            State::DiscardTmuxEsc2 => {
                if b == b'\\' {
                    self.state = State::WaitOuterEnd;
                } else if !is_utf8_cont && b == 0x9c {
                    self.reset_to_ground();
                } else if b == 0x1b {
                    self.state = State::DiscardTmuxEsc2;
                } else {
                    self.state = State::Discard { dcs: DcsKind::Tmux };
                }
            }
        }
    }

    fn push_payload_byte(&mut self, b: u8, dcs: DcsKind, out: &mut DemuxOutput) {
        if self.payload.len() >= self.max_encoded_bytes {
            if !self.overflow_reported {
                self.overflow_reported = true;
                self.payload.clear();
                out.events.push(Osc52Event::WriteOverflow {
                    max_bytes: self.max_encoded_bytes,
                });
            }
            self.state = State::Discard { dcs };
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
            self.state = State::WaitOuterEnd;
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
        self.utf8_rem = 0;
        self.pending_c2 = false;
        self.raw_c2_lead = false;
    }
}

impl Default for Osc52Demux {
    fn default() -> Self {
        Self::new()
    }
}
