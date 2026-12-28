use std::time::{Duration, Instant};

/// Maximum coalescing window for continuous output (16 ms, ~60 Hz).
pub const BATCH_WINDOW: Duration = Duration::from_millis(16);

/// Force-flush threshold to bound latency and memory during output bursts.
pub const MAX_BATCH_BYTES: usize = 64 * 1024;

/// Return the length of the longest prefix of `bytes` that ends on a UTF-8 character boundary.
///
/// Incomplete trailing multi-byte sequences (1–3 bytes) are held back for the next write.
pub fn utf8_complete_prefix_len(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            // If error_len is Some(_), the sequence is definitively invalid (not just truncated):
            // pass it through immediately so invalid bytes never stall output.
            if err.error_len().is_some() {
                bytes.len()
            } else {
                valid_up_to
            }
        }
    }
}

/// Leading-edge output batcher with a 16 ms coalescing window and UTF-8 boundary flushing.
///
/// - The first chunk after an idle period flushes immediately (leading-edge low latency).
/// - Subsequent chunks arriving within [`BATCH_WINDOW`] are coalesced up to [`MAX_BATCH_BYTES`].
/// - Partial trailing UTF-8 sequences are retained until completed or [`Self::flush_all`].
pub struct OutputBatcher {
    buf: Vec<u8>,
    window: Duration,
    max_bytes: usize,
    last_flush: Option<Instant>,
}

impl OutputBatcher {
    pub fn new() -> Self {
        Self::with_params(BATCH_WINDOW, MAX_BATCH_BYTES)
    }

    pub fn with_params(window: Duration, max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            window,
            max_bytes,
            last_flush: None,
        }
    }

    /// Push incoming bytes and return an optional UTF-8-aligned slice to write immediately.
    pub fn push(&mut self, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        if data.is_empty() {
            return None;
        }
        self.buf.extend_from_slice(data);

        let leading_edge = match self.last_flush {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.window,
        };
        let over_cap = self.buf.len() >= self.max_bytes;

        if leading_edge || over_cap {
            self.drain_utf8_aligned(now)
        } else {
            None
        }
    }

    /// Flush buffered bytes if the batch window has elapsed since the last flush.
    pub fn flush_if_due(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            return None;
        }
        let due = match self.last_flush {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.window,
        };
        if due {
            self.drain_utf8_aligned(now)
        } else {
            None
        }
    }

    /// Flush all complete UTF-8 bytes immediately while retaining any incomplete trailing sequence.
    pub fn flush_utf8_now(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            return None;
        }
        self.drain_utf8_aligned(now)
    }

    /// Flush all remaining bytes unconditionally (used on shutdown/exit).
    pub fn flush_all(&mut self, now: Instant) -> Option<Vec<u8>> {
        if self.buf.is_empty() {
            return None;
        }
        self.last_flush = Some(now);
        Some(std::mem::take(&mut self.buf))
    }

    /// Remaining deadline until the next scheduled flush, if buffered data is waiting.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.buf.is_empty() {
            return None;
        }
        self.last_flush.map(|prev| prev + self.window)
    }

    /// Discard any partial trailing bytes and reset window timer (used on `OutputGap`).
    pub fn reset(&mut self) {
        self.buf.clear();
        self.last_flush = None;
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    fn drain_utf8_aligned(&mut self, now: Instant) -> Option<Vec<u8>> {
        let len = utf8_complete_prefix_len(&self.buf);
        if len == 0 {
            return None;
        }
        let out = self.buf.drain(..len).collect();
        self.last_flush = Some(now);
        Some(out)
    }
}

impl Default for OutputBatcher {
    fn default() -> Self {
        Self::new()
    }
}
