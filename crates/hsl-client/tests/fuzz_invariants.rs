use std::time::{Duration, Instant};

use hsl_client::{CatchupQueryFilter, EscapeFilter, EscapeOutcome, OutputBatcher};

/// Minimal deterministic xorshift64 PRNG (zero external crates).
struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

#[test]
fn fuzz_catchup_filter_invariants() {
    let mut rng = XorShift64::new(0xCA7C_40F0_1111_2222);

    // 2a. active == false: every byte passes through untouched.
    let mut inactive = CatchupQueryFilter::new();
    for _ in 0..300 {
        let len = rng.next_usize(256);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        assert_eq!(inactive.filter(&raw), raw);
    }

    // 2b. active == true: known queries completely stripped, legitimate UTF-8 / SGR / OSC 0,2 intact,
    //     and one-shot matches random chunk splitting.
    const QUERIES: &[&[u8]] = &[
        b"\x1b[5n",
        b"\x1b[6n",
        b"\x1b[?6n",
        b"\x1b[c",
        b"\x1b[0c",
        b"\x1b[>c",
        b"\x1b[>0c",
        b"\x1b[14t",
        b"\x1b[15t",
        b"\x1b[16t",
        b"\x1b[17t",
        b"\x1b[18t",
        b"\x1b[?u",
        b"\x1b[>q",
        b"\x1b[>0q",
        b"\x1b]4;?\x07",
        b"\x1b]4;12;?\x1b\\",
        b"\x1b]10;?\x07",
        b"\x1b]11;?\x1b\\",
        b"\x1b]12;?\x07",
        b"\x1bP$qm\x1b\\",
    ];
    let safe_tokens: &[&[u8]] = &[
        b"hello",
        "ぐぜそ〜".as_bytes(),
        "©°±".as_bytes(),
        "😀".as_bytes(),
        "𐀀".as_bytes(),
        b"\x1b[31;1m",
        b"\x1b[0m",
        "\x1b]0;ぐぜそ〜\x07".as_bytes(),
        b"\x1b]2;window title\x1b\\",
    ];

    for case_idx in 0..400u64 {
        let count = 1 + rng.next_usize(20);
        let mut input = Vec::new();
        let mut expected = Vec::new();
        for _ in 0..count {
            if rng.next_u64() & 1 == 0 {
                let q = QUERIES[rng.next_usize(QUERIES.len())];
                input.extend_from_slice(q);
            } else {
                let s = safe_tokens[rng.next_usize(safe_tokens.len())];
                input.extend_from_slice(s);
                expected.extend_from_slice(s);
            }
        }

        let mut f_one = CatchupQueryFilter::new();
        f_one.set_active(true);
        let out_one = f_one.filter(&input);
        let rem_one = f_one.set_active(false);
        assert!(rem_one.is_empty(), "case {case_idx}: unexpected remainder");
        assert_eq!(out_one, expected, "case {case_idx}: query/safe mismatch");

        let mut f_chunk = CatchupQueryFilter::new();
        f_chunk.set_active(true);
        let mut out_chunk = Vec::new();
        let mut pos = 0;
        while pos < input.len() {
            let step = (1 + rng.next_usize(13)).min(input.len() - pos);
            out_chunk.extend_from_slice(&f_chunk.filter(&input[pos..pos + step]));
            pos += step;
        }
        let rem_chunk = f_chunk.set_active(false);
        assert!(rem_chunk.is_empty(), "case {case_idx}: chunked remainder");
        assert_eq!(out_chunk, expected, "case {case_idx}: chunk mismatch");
    }

    // 2c. Random arbitrary bytes followed by set_active(false) leaves no stale buffered state.
    for _ in 0..200 {
        let len = rng.next_usize(256);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let mut f = CatchupQueryFilter::new();
        f.set_active(true);
        let _ = f.filter(&raw);
        let _ = f.set_active(false);
        assert_eq!(f.filter(b"OK"), b"OK");
    }
}

#[test]
fn fuzz_output_batcher_utf8_boundaries_and_lossless_concat() {
    let mut rng = XorShift64::new(0xBA7C_4E00_3333_4444);
    const CHARS: &[char] = &[
        'a', 'Z', '0', '\n', 'é', '©', 'ぐ', 'ぜ', 'そ', '〜', '😀', '𐀀',
    ];

    for case_idx in 0..400u64 {
        let char_count = rng.next_usize(150);
        let mut text = String::new();
        for _ in 0..char_count {
            text.push(CHARS[rng.next_usize(CHARS.len())]);
        }
        // Occasionally test > 64 KiB burst cap.
        if case_idx % 80 == 0 {
            text = "ぐぜそ〜😀".repeat(6000); // > 90 KiB
        }
        let bytes = text.as_bytes();

        let mut batcher = OutputBatcher::new();
        let mut now = Instant::now();
        let mut collected = Vec::new();
        let mut pos = 0;

        while pos < bytes.len() {
            let step = (1 + rng.next_usize(19)).min(bytes.len() - pos);
            now += Duration::from_millis(rng.next_usize(26) as u64);
            if let Some(chunk) = batcher.push(&bytes[pos..pos + step], now) {
                assert!(
                    std::str::from_utf8(&chunk).is_ok(),
                    "case {case_idx}: push emitted non-UTF-8 chunk: {chunk:?}"
                );
                collected.extend_from_slice(&chunk);
            }
            if rng.next_usize(4) == 0
                && let Some(chunk) = batcher.flush_if_due(now)
            {
                assert!(
                    std::str::from_utf8(&chunk).is_ok(),
                    "case {case_idx}: flush_if_due emitted non-UTF-8 chunk: {chunk:?}"
                );
                collected.extend_from_slice(&chunk);
            }
            pos += step;
        }
        if let Some(rest) = batcher.flush_all(now) {
            assert!(
                std::str::from_utf8(&rest).is_ok(),
                "case {case_idx}: flush_all emitted non-UTF-8 chunk: {rest:?}"
            );
            collected.extend_from_slice(&rest);
        }
        assert_eq!(
            collected, bytes,
            "case {case_idx}: concatenated output mismatch"
        );

        // Verify reset() clears any held partial UTF-8 bytes and deadline.
        if !text.is_empty() {
            let _ = batcher.push(&[0xe3, 0x81], now);
            batcher.reset();
            assert_eq!(batcher.buffered_len(), 0);
            assert!(batcher.next_deadline().is_none());
        }
    }
}

#[test]
fn fuzz_escape_filter_chunk_equivalence_paste_and_deferred_tilde() {
    let mut rng = XorShift64::new(0xE5CA_9E00_5555_6666);
    const TOKENS: &[&[u8]] = &[
        b"a",
        b"\r",
        b"\n",
        b"~",
        b".",
        b"~.",
        b"~~",
        b"\x1b[200~",
        b"\x1b[201~",
        b"\x1b[31m",
        "ぐ".as_bytes(),
    ];

    fn run_escape(input: &[u8], chunk_sizes: &[usize]) -> (Vec<u8>, Option<usize>) {
        let mut f = EscapeFilter::new();
        let mut out = Vec::new();
        let mut pos = 0;
        let mut idx = 0;
        while pos < input.len() {
            let step = chunk_sizes
                .get(idx)
                .copied()
                .unwrap_or(input.len())
                .min(input.len() - pos);
            idx += 1;
            match f.feed(&input[pos..pos + step]) {
                EscapeOutcome::Forward(bytes) => out.extend_from_slice(&bytes),
                EscapeOutcome::Disconnect {
                    forward_before_disconnect,
                } => {
                    out.extend_from_slice(&forward_before_disconnect);
                    let dc_at = out.len();
                    return (out, Some(dc_at));
                }
            }
            pos += step;
        }
        (out, None)
    }

    // 4a. One-shot vs random chunk split equivalence across 600 cases.
    for case_idx in 0..600u64 {
        let n = 1 + rng.next_usize(30);
        let mut input = Vec::new();
        for _ in 0..n {
            input.extend_from_slice(TOKENS[rng.next_usize(TOKENS.len())]);
        }
        let mut sizes = Vec::new();
        let mut total = 0;
        while total < input.len() {
            let s = 1 + rng.next_usize(11);
            sizes.push(s);
            total += s;
        }

        let one = run_escape(&input, &[input.len().max(1)]);
        let chunked = run_escape(&input, &sizes);
        assert_eq!(
            one, chunked,
            "case {case_idx}: escape chunk mismatch for input={input:?}, sizes={sizes:?}"
        );
    }

    // 4b. Inside bracketed paste, arbitrary `\r~.` / `\n~.` MUST never disconnect.
    for case_idx in 0..200u64 {
        let mut body = Vec::from(b"\x1b[200~");
        for _ in 0..(1 + rng.next_usize(20)) {
            let t = [b"\r~.".as_slice(), b"\n~.", b"~~", b"~", b"."][rng.next_usize(5)];
            body.extend_from_slice(t);
        }
        body.extend_from_slice(b"\x1b[201~ok");

        let mut f = EscapeFilter::new();
        let mut pos = 0;
        while pos < body.len() {
            let step = (1 + rng.next_usize(7)).min(body.len() - pos);
            match f.feed(&body[pos..pos + step]) {
                EscapeOutcome::Forward(_) => {}
                EscapeOutcome::Disconnect { .. } => {
                    panic!("case {case_idx}: MUST NOT disconnect inside bracketed paste: {body:?}");
                }
            }
            pos += step;
        }
    }

    // 4c. Standalone '~' at line start (initial, after '\r', after '\n') must be deferred.
    for prefix in [&b""[..], b"abc\r", b"abc\n"] {
        let mut f = EscapeFilter::new();
        if !prefix.is_empty() {
            assert!(matches!(f.feed(prefix), EscapeOutcome::Forward(_)));
        }
        assert_eq!(f.feed(b"~"), EscapeOutcome::Forward(Vec::new()));
        assert!(f.is_tilde_pending());
    }
}
