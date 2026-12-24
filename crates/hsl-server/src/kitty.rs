/// Tracks whether the remote terminal application enabled the Kitty keyboard protocol
/// (`CSI > ... u` Push / `CSI < ... u` Pop) across arbitrary byte chunk boundaries.
#[derive(Debug, Default)]
pub struct KittyTracker {
    depth: u32,
    state: ScanState,
    params: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ScanState {
    #[default]
    Ground,
    Esc,
    CsiStart,
    CsiPush,
    CsiPop,
}

impl KittyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if Kitty keyboard protocol push is currently active.
    pub fn is_active(&self) -> bool {
        self.depth > 0
    }

    /// Feed PTY output bytes. Returns `Some(active)` whenever active state transitions
    /// between `false` and `true`.
    pub fn observe(&mut self, bytes: &[u8]) -> Option<bool> {
        let was_active = self.is_active();
        for &b in bytes {
            match self.state {
                ScanState::Ground => {
                    if b == 0x1b {
                        self.state = ScanState::Esc;
                    }
                }
                ScanState::Esc => {
                    if b == b'[' {
                        self.state = ScanState::CsiStart;
                        self.params.clear();
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::CsiStart => match b {
                    b'>' => self.state = ScanState::CsiPush,
                    b'<' => self.state = ScanState::CsiPop,
                    0x1b => self.state = ScanState::Esc,
                    _ => self.state = ScanState::Ground,
                },
                ScanState::CsiPush => {
                    if b == b'u' {
                        self.depth = self.depth.saturating_add(1);
                        self.state = ScanState::Ground;
                        self.params.clear();
                    } else if b.is_ascii_digit() || b == b';' {
                        if self.params.len() < 16 {
                            self.params.push(b);
                        }
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
                ScanState::CsiPop => {
                    if b == b'u' {
                        let count = parse_pop_count(&self.params);
                        self.depth = self.depth.saturating_sub(count);
                        self.state = ScanState::Ground;
                        self.params.clear();
                    } else if b.is_ascii_digit() {
                        if self.params.len() < 16 {
                            self.params.push(b);
                        }
                    } else if b == 0x1b {
                        self.state = ScanState::Esc;
                    } else {
                        self.state = ScanState::Ground;
                    }
                }
            }
        }
        let now_active = self.is_active();
        if now_active != was_active {
            Some(now_active)
        } else {
            None
        }
    }
}

fn parse_pop_count(params: &[u8]) -> u32 {
    if params.is_empty() {
        return 1;
    }
    std::str::from_utf8(params)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(1)
}
