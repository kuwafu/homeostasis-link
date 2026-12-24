use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime};

/// Keepalive interval immediately after traffic activity (2 s).
pub const KEEPALIVE_ACTIVE: Duration = Duration::from_secs(2);

/// Keepalive interval while the link is idle (10 s).
pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);

/// Dead-connection confirmation timeout (15 s).
///
/// Unsent input is retained during transient blips and dropped ONLY once dead is confirmed.
pub const DEAD_TIMEOUT: Duration = Duration::from_secs(15);

/// Threshold where wall-clock progression exceeding monotonic progression indicates wake from sleep.
pub const SLEEP_JUMP_THRESHOLD: Duration = Duration::from_secs(5);

/// Returns the adaptive keepalive interval based on how recently application traffic occurred.
pub fn adaptive_keepalive_interval(since_last_traffic: Duration) -> Duration {
    if since_last_traffic < Duration::from_secs(10) {
        KEEPALIVE_ACTIVE
    } else {
        KEEPALIVE_IDLE
    }
}

/// Exponential backoff helper for reconnect attempts (200 ms -> 2x -> cap 5 s).
#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base: Duration,
    max: Duration,
    attempt: u32,
}

impl ReconnectBackoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            attempt: 0,
        }
    }

    pub fn next_delay(&mut self) -> Duration {
        let factor = 1u32.checked_shl(self.attempt.min(16)).unwrap_or(u32::MAX);
        self.attempt = self.attempt.saturating_add(1);
        self.base.saturating_mul(factor).min(self.max)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new(Duration::from_millis(200), Duration::from_secs(5))
    }
}

/// Detects system suspend/resume by comparing monotonic (`Instant`) vs wall (`SystemTime`) elapsed time.
#[derive(Debug, Clone)]
pub struct SleepDetector {
    last_mono: Instant,
    last_wall: SystemTime,
    threshold: Duration,
}

impl SleepDetector {
    pub fn new(mono: Instant, wall: SystemTime, threshold: Duration) -> Self {
        Self {
            last_mono: mono,
            last_wall: wall,
            threshold,
        }
    }

    pub fn now() -> Self {
        Self::new(Instant::now(), SystemTime::now(), SLEEP_JUMP_THRESHOLD)
    }

    /// Update clocks and return `true` if wall clock jumped significantly ahead of monotonic time.
    pub fn check_wake(&mut self, mono: Instant, wall: SystemTime) -> bool {
        let mono_elapsed = mono.saturating_duration_since(self.last_mono);
        let wall_elapsed = wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        self.last_mono = mono;
        self.last_wall = wall;
        wall_elapsed > mono_elapsed.saturating_add(self.threshold)
    }
}

/// Stores unacknowledged input chunks with monotonic `input_seq`.
///
/// - During transient disconnects, buffered items remain intact for replay.
/// - Only when dead timeout (15 s) is confirmed does [`Self::confirm_dead`] discard them
///   and stop further input submission.
#[derive(Debug, Default)]
pub struct PendingInputBuffer {
    next_seq: u64,
    items: VecDeque<(u64, Vec<u8>)>,
    dead: bool,
}

impl PendingInputBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Queue input and assign the next monotonic `input_seq`. Returns `None` once dead.
    pub fn push(&mut self, data: Vec<u8>) -> Option<u64> {
        if self.dead || data.is_empty() {
            return None;
        }
        self.next_seq += 1;
        let seq = self.next_seq;
        self.items.push_back((seq, data));
        Some(seq)
    }

    /// Drop all entries acknowledged by `last_applied_input_seq` from the server.
    pub fn ack(&mut self, last_applied_input_seq: u64) {
        while let Some((seq, _)) = self.items.front() {
            if *seq <= last_applied_input_seq {
                self.items.pop_front();
            } else {
                break;
            }
        }
    }

    /// Snapshot unacknowledged input items for ordered replay on reconnect.
    pub fn unacked(&self) -> Vec<(u64, Vec<u8>)> {
        self.items.iter().cloned().collect()
    }

    /// Discard unsent/unacked input and halt input once Dead (15 s) is confirmed.
    pub fn confirm_dead(&mut self) {
        self.dead = true;
        self.items.clear();
    }

    /// Clear dead flag when a fresh session starts.
    pub fn reset_live(&mut self) {
        self.dead = false;
    }
}
