/// Strips terminal query sequences (`ESC[5n`, `ESC[6n`, `ESC[?6n`, `ESC[c`, `ESC[0c`, `ESC[>c`,
/// `ESC[14t`–`18t`, `ESC[?u`, `ESC[>0q`, `OSC 4;?`, `OSC 10;?`, `OSC 11;?`, `OSC 12;?`,
/// `DCS $ q ... ST`) **only** during the `IS_CATCHUP` .. `CatchupEnd` interval.
///
/// Outside catchup mode, every byte passes through untouched.
#[derive(Debug, Default)]
pub struct CatchupQueryFilter {
    active: bool,
    state: State,
    buf: Vec<u8>,
    /// Remaining expected UTF-8 continuation bytes so `0x9C` inside UTF-8 never acts as ST.
    utf8_rem: u8,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    Dcs,
    DcsEsc,
}

impl CatchupQueryFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Clear any in-flight partial sequence state (used on `OutputGap` recovery).
    pub fn reset(&mut self) {
        self.buf.clear();
        self.state = State::Ground;
        self.utf8_rem = 0;
    }

    /// Enter or exit the `IS_CATCHUP` window. Exiting flushes any incomplete held sequence.
    pub fn set_active(&mut self, active: bool) -> Vec<u8> {
        let mut flushed = Vec::new();
        if self.active && !active && !self.buf.is_empty() {
            flushed.append(&mut self.buf);
            self.state = State::Ground;
        }
        self.utf8_rem = 0;
        self.active = active;
        flushed
    }

    fn consume_utf8_cont(&mut self, b: u8) -> bool {
        if self.utf8_rem > 0 {
            if (0x80..=0xbf).contains(&b) {
                self.utf8_rem -= 1;
                return true;
            }
            self.utf8_rem = 0;
        }
        self.utf8_rem = match b {
            0xc2..=0xdf => 1,
            0xe0..=0xef => 2,
            0xf0..=0xf4 => 3,
            _ => 0,
        };
        false
    }

    /// Filter output bytes when `active == true`; pass through unchanged otherwise.
    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        if !self.active {
            return input.to_vec();
        }
        let mut out = Vec::with_capacity(input.len());

        for &b in input {
            let is_utf8_cont = self.consume_utf8_cont(b);
            match self.state {
                State::Ground => {
                    if b == 0x1b {
                        self.buf.push(b);
                        self.state = State::Esc;
                    } else {
                        out.push(b);
                    }
                }
                State::Esc => {
                    self.buf.push(b);
                    if b == b'[' {
                        self.state = State::Csi;
                    } else if b == b']' {
                        self.state = State::Osc;
                    } else if b == b'P' {
                        self.state = State::Dcs;
                    } else if b == 0x1b {
                        // Emit previous ESC and stay in Esc.
                        let prev = self.buf.remove(0);
                        out.push(prev);
                        self.state = State::Esc;
                    } else {
                        out.append(&mut self.buf);
                        self.state = State::Ground;
                    }
                }
                State::Csi => {
                    self.buf.push(b);
                    // Final byte of CSI sequence is in 0x40..=0x7E.
                    if (0x40..=0x7e).contains(&b) {
                        if !is_csi_query(&self.buf) {
                            out.append(&mut self.buf);
                        } else {
                            self.buf.clear();
                        }
                        self.state = State::Ground;
                    } else if self.buf.len() > 64 {
                        out.append(&mut self.buf);
                        self.state = State::Ground;
                    }
                }
                State::Osc => {
                    self.buf.push(b);
                    if b == 0x07 || (!is_utf8_cont && b == 0x9c) {
                        if !is_osc_color_query(&self.buf) {
                            out.append(&mut self.buf);
                        } else {
                            self.buf.clear();
                        }
                        self.state = State::Ground;
                    } else if b == 0x1b {
                        self.state = State::OscEsc;
                    } else if self.buf.len() > 128 {
                        out.append(&mut self.buf);
                        self.state = State::Ground;
                    }
                }
                State::OscEsc => {
                    self.buf.push(b);
                    if b == b'\\' {
                        if !is_osc_color_query(&self.buf) {
                            out.append(&mut self.buf);
                        } else {
                            self.buf.clear();
                        }
                        self.state = State::Ground;
                    } else if b == 0x1b {
                        self.state = State::OscEsc;
                    } else {
                        self.state = State::Osc;
                    }
                }
                State::Dcs => {
                    self.buf.push(b);
                    if !is_utf8_cont && b == 0x9c {
                        if !is_dcs_query(&self.buf) {
                            out.append(&mut self.buf);
                        } else {
                            self.buf.clear();
                        }
                        self.state = State::Ground;
                    } else if b == 0x1b {
                        self.state = State::DcsEsc;
                    } else if self.buf.len() > 256 {
                        out.append(&mut self.buf);
                        self.state = State::Ground;
                    }
                }
                State::DcsEsc => {
                    self.buf.push(b);
                    if b == b'\\' {
                        if !is_dcs_query(&self.buf) {
                            out.append(&mut self.buf);
                        } else {
                            self.buf.clear();
                        }
                        self.state = State::Ground;
                    } else if b == 0x1b {
                        self.state = State::DcsEsc;
                    } else {
                        self.state = State::Dcs;
                    }
                }
            }
        }
        out
    }
}

/// Strip dangerous raw C0 control bytes (`0x00..=0x06`, `0x10..=0x17`, `0x19..=0x1A`, `0x1C..=0x1F`)
/// and DEL (`0x7F`) while preserving all legitimate VT controls (`BEL`, `BS`, `HT`, `LF`, `VT`,
/// `FF`, `CR`, `SO`, `SI`, `CAN`, `ESC`) and all UTF-8 bytes (`0x80..=0xFF`).
pub fn sanitize_control_chars(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        let drop_byte = matches!(b, 0x00..=0x06 | 0x10..=0x17 | 0x19..=0x1a | 0x1c..=0x1f | 0x7f);
        if !drop_byte {
            out.push(b);
        }
    }
    out
}

fn is_csi_query(seq: &[u8]) -> bool {
    // Expect ESC [ <body> <final>
    if seq.len() < 3 || seq[0] != 0x1b || seq[1] != b'[' {
        return false;
    }
    let body = &seq[2..seq.len() - 1];
    let final_b = seq[seq.len() - 1];
    match final_b {
        // DSR status/cursor position query: ESC[5n, ESC[6n, ESC[?6n
        b'n' => body == b"5" || body == b"6" || body == b"?6",
        // DA device attributes query: ESC[c, ESC[0c, ESC[>c, ESC[>0c
        b'c' => body.is_empty() || body == b"0" || body == b">" || body == b">0",
        // xterm window/cell geometry query: ESC[14t..=ESC[18t
        b't' => matches!(body, b"14" | b"15" | b"16" | b"17" | b"18"),
        // Kitty keyboard protocol query: ESC[?u
        b'u' => body == b"?",
        // XTVERSION query: ESC[>q, ESC[>0q
        b'q' => body == b">" || body == b">0",
        _ => false,
    }
}

fn is_osc_color_query(seq: &[u8]) -> bool {
    // Expect ESC ] (4;[idx;]? | 10;? | 11;? | 12;?) (BEL|ST|0x9C)
    if seq.len() < 6 || seq[0] != 0x1b || seq[1] != b']' {
        return false;
    }
    let body_end = if seq.ends_with(b"\x07") || seq.ends_with(&[0x9c]) {
        seq.len() - 1
    } else if seq.ends_with(b"\x1b\\") {
        seq.len() - 2
    } else {
        return false;
    };
    let body = &seq[2..body_end];
    body == b"10;?"
        || body == b"11;?"
        || body == b"12;?"
        || body == b"4;?"
        || (body.starts_with(b"4;") && body.ends_with(b";?"))
}

fn is_dcs_query(seq: &[u8]) -> bool {
    // DECRQSS: ESC P $ q ... (ST | 0x9C)
    seq.starts_with(b"\x1bP$q") && (seq.ends_with(b"\x1b\\") || seq.ends_with(&[0x9c]))
}
