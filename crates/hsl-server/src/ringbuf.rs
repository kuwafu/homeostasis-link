/// Default ring buffer capacity per session (32 MiB).
pub const DEFAULT_RING_CAPACITY: usize = 32 * 1024 * 1024;

/// Recovery escape sequence emitted after a ring-buffer wraparound gap:
/// `CAN (\x18)` + `ST (\x1b\\)` + `SGR reset (\x1b[0m)`.
pub const GAP_RECOVERY_SEQ: &[u8] = b"\x18\x1b\\\x1b[0m";

/// Result of reading from [`OutputRingBuffer`] at a given cursor offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadChunk {
    /// No new bytes available at `cursor`.
    Empty,
    /// Contiguous bytes starting at `seq`.
    Data { seq: u64, data: Vec<u8> },
    /// Sender fell behind and bytes were overwritten.
    ///
    /// `next_seq` is aligned to a UTF-8 character boundary so downstream rendering resumes cleanly.
    Gap {
        next_seq: u64,
        dropped_bytes: u64,
        recovery_prefix: &'static [u8],
    },
}

/// Fixed-capacity byte ring buffer tracking absolute monotonic byte offsets.
///
/// Writers never block: when output wraps around, oldest bytes are overwritten and readers
/// detect the loss as [`ReadChunk::Gap`].
pub struct OutputRingBuffer {
    buf: Vec<u8>,
    capacity: usize,
    head: u64,
    write_pos: usize,
    filled: usize,
}

impl OutputRingBuffer {
    /// Create a ring buffer with the default 32 MiB capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_RING_CAPACITY)
    }

    /// Create a ring buffer with an explicit capacity (useful for unit tests).
    pub fn with_capacity(capacity: usize) -> Self {
        assert!(capacity > 0, "ring buffer capacity must be non-zero");
        Self {
            buf: vec![0u8; capacity],
            capacity,
            head: 0,
            write_pos: 0,
            filled: 0,
        }
    }

    /// Total capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current absolute byte offset (exclusive end of written data).
    pub fn head_seq(&self) -> u64 {
        self.head
    }

    /// Oldest absolute byte offset still retained in the buffer.
    pub fn oldest_seq(&self) -> u64 {
        self.head.saturating_sub(self.filled as u64)
    }

    /// Append bytes without blocking; if `data.len() >= capacity`, only the tail is retained.
    pub fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let len = data.len();
        self.head = self.head.saturating_add(len as u64);

        if len >= self.capacity {
            let tail = &data[len - self.capacity..];
            self.buf.copy_from_slice(tail);
            self.write_pos = 0;
            self.filled = self.capacity;
            return;
        }

        let first = (self.capacity - self.write_pos).min(len);
        self.buf[self.write_pos..self.write_pos + first].copy_from_slice(&data[..first]);
        let rem = len - first;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[first..]);
        }
        self.write_pos = (self.write_pos + len) % self.capacity;
        self.filled = (self.filled + len).min(self.capacity);
    }

    /// Read up to `max_len` bytes starting at `cursor`.
    ///
    /// If `cursor` has been overwritten, returns [`ReadChunk::Gap`] with `next_seq` advanced
    /// to the next UTF-8 leading byte boundary.
    pub fn read_from(&self, cursor: u64, max_len: usize) -> ReadChunk {
        let oldest = self.oldest_seq();
        if cursor < oldest {
            let aligned = self.align_utf8_forward(oldest);
            return ReadChunk::Gap {
                next_seq: aligned,
                dropped_bytes: aligned.saturating_sub(cursor),
                recovery_prefix: GAP_RECOVERY_SEQ,
            };
        }
        if cursor >= self.head || max_len == 0 {
            return ReadChunk::Empty;
        }

        let available = (self.head - cursor) as usize;
        let to_read = available.min(max_len);
        let start = self.offset_to_index(cursor);
        let mut out = Vec::with_capacity(to_read);
        let first = (self.capacity - start).min(to_read);
        out.extend_from_slice(&self.buf[start..start + first]);
        let rem = to_read - first;
        if rem > 0 {
            out.extend_from_slice(&self.buf[..rem]);
        }
        ReadChunk::Data {
            seq: cursor,
            data: out,
        }
    }

    fn offset_to_index(&self, seq: u64) -> usize {
        let dist_from_head = (self.head - seq) as usize;
        (self.write_pos + self.capacity - (dist_from_head % self.capacity)) % self.capacity
    }

    fn align_utf8_forward(&self, start_seq: u64) -> u64 {
        let mut seq = start_seq;
        // Skip up to 3 UTF-8 continuation bytes (0b10xx_xxxx).
        for _ in 0..3 {
            if seq >= self.head {
                break;
            }
            let b = self.buf[self.offset_to_index(seq)];
            if (b & 0b1100_0000) != 0b1000_0000 {
                break;
            }
            seq += 1;
        }
        seq
    }
}

impl Default for OutputRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}
