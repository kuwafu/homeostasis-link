/// Escape sequence outcome returned by [`EscapeFilter::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeOutcome {
    /// Forward `bytes` to the remote session.
    Forward(Vec<u8>),
    /// User entered `Enter -> ~.` outside bracketed paste; disconnect immediately.
    Disconnect { forward_before_disconnect: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineState {
    AtLineStart,
    Normal,
    PendingTilde,
}

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// Chunk-spanning input escape state machine implementing SSH-compatible deferred `Enter -> ~.`.
///
/// - `~` at line start is held back (never sent immediately).
/// - `~.` disconnects cleanly.
/// - `~~` sends a single literal `~`.
/// - `~<other>` sends `~` followed by `<other>`.
/// - While inside bracketed paste (`ESC[200~` .. `ESC[201~`), escape detection is suspended.
pub struct EscapeFilter {
    line_state: LineState,
    in_paste: bool,
    seq_tail: Vec<u8>,
}

impl EscapeFilter {
    pub fn new() -> Self {
        Self {
            line_state: LineState::AtLineStart,
            in_paste: false,
            seq_tail: Vec::new(),
        }
    }

    /// Returns `true` when a leading `~` is currently held back awaiting the next byte.
    pub fn is_tilde_pending(&self) -> bool {
        self.line_state == LineState::PendingTilde
    }

    /// Returns `true` while bracketed paste mode is active.
    pub fn in_bracketed_paste(&self) -> bool {
        self.in_paste
    }

    /// Process a chunk of raw input bytes across arbitrary chunk boundaries.
    pub fn feed(&mut self, input: &[u8]) -> EscapeOutcome {
        let mut out = Vec::with_capacity(input.len());

        for &b in input {
            // Track ESC[200~ / ESC[201~ across chunk boundaries.
            self.update_paste_state(b);

            if self.in_paste {
                // If a tilde was pending right before entering paste, release it cleanly.
                if self.line_state == LineState::PendingTilde {
                    out.push(b'~');
                    self.line_state = LineState::Normal;
                }
                out.push(b);
                continue;
            }

            match self.line_state {
                LineState::AtLineStart => {
                    if b == b'~' {
                        // Hold '~' until next byte arrives (SSH-compatible deferred tilde).
                        self.line_state = LineState::PendingTilde;
                    } else {
                        out.push(b);
                        self.line_state = if is_newline(b) {
                            LineState::AtLineStart
                        } else {
                            LineState::Normal
                        };
                    }
                }
                LineState::PendingTilde => match b {
                    b'.' => {
                        self.line_state = LineState::Normal;
                        return EscapeOutcome::Disconnect {
                            forward_before_disconnect: out,
                        };
                    }
                    b'~' => {
                        out.push(b'~');
                        self.line_state = LineState::Normal;
                    }
                    _ => {
                        out.push(b'~');
                        out.push(b);
                        self.line_state = if is_newline(b) {
                            LineState::AtLineStart
                        } else {
                            LineState::Normal
                        };
                    }
                },
                LineState::Normal => {
                    out.push(b);
                    if is_newline(b) {
                        self.line_state = LineState::AtLineStart;
                    }
                }
            }
        }

        EscapeOutcome::Forward(out)
    }

    fn update_paste_state(&mut self, b: u8) {
        self.seq_tail.push(b);
        if self.seq_tail.len() > PASTE_START.len() {
            let drain = self.seq_tail.len() - PASTE_START.len();
            self.seq_tail.drain(..drain);
        }
        if !self.in_paste && self.seq_tail.as_slice() == PASTE_START {
            self.in_paste = true;
            self.seq_tail.clear();
        } else if self.in_paste && self.seq_tail.as_slice() == PASTE_END {
            self.in_paste = false;
            self.seq_tail.clear();
            self.line_state = LineState::Normal;
        }
    }
}

impl Default for EscapeFilter {
    fn default() -> Self {
        Self::new()
    }
}

const fn is_newline(b: u8) -> bool {
    b == b'\r' || b == b'\n'
}
