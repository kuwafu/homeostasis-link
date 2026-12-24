/// Strips terminal query sequences (`ESC[6n`, `ESC[?6n`, `ESC[c`, `ESC[0c`, `ESC[>c`,
/// `OSC 10;?`, `OSC 11;?`) **only** during the `IS_CATCHUP` .. `CatchupEnd` interval.
///
/// Outside catchup mode, every byte passes through untouched.
#[derive(Debug, Default)]
pub struct CatchupQueryFilter {
    active: bool,
    state: State,
    buf: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

impl CatchupQueryFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Enter or exit the `IS_CATCHUP` window. Exiting flushes any incomplete held sequence.
    pub fn set_active(&mut self, active: bool) -> Vec<u8> {
        let mut flushed = Vec::new();
        if self.active && !active && !self.buf.is_empty() {
            flushed.append(&mut self.buf);
            self.state = State::Ground;
        }
        self.active = active;
        flushed
    }

    /// Filter output bytes when `active == true`; pass through unchanged otherwise.
    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        if !self.active {
            return input.to_vec();
        }
        let mut out = Vec::with_capacity(input.len());

        for &b in input {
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
                    if b == 0x07 {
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
            }
        }
        out
    }
}

fn is_csi_query(seq: &[u8]) -> bool {
    // Expect ESC [ <body> <final>
    if seq.len() < 3 || seq[0] != 0x1b || seq[1] != b'[' {
        return false;
    }
    let body = &seq[2..seq.len() - 1];
    let final_b = seq[seq.len() - 1];
    match final_b {
        // DSR cursor position query: ESC[6n or ESC[?6n
        b'n' => body == b"6" || body == b"?6",
        // DA device attributes query: ESC[c, ESC[0c, ESC[>c, ESC[>0c
        b'c' => body.is_empty() || body == b"0" || body == b">" || body == b">0",
        _ => false,
    }
}

fn is_osc_color_query(seq: &[u8]) -> bool {
    // Expect ESC ] 10;? (BEL|ST) or ESC ] 11;? (BEL|ST)
    if seq.len() < 7 || seq[0] != 0x1b || seq[1] != b']' {
        return false;
    }
    let body_end = if seq.ends_with(b"\x07") {
        seq.len() - 1
    } else if seq.ends_with(b"\x1b\\") {
        seq.len() - 2
    } else {
        return false;
    };
    let body = &seq[2..body_end];
    body == b"10;?" || body == b"11;?"
}
