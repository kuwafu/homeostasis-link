use std::io::Cursor;
use std::time::{Duration, Instant};

use hsl_proto::{
    FRAME_HEADER_LEN, MAX_FRAME_PAYLOAD_LEN, Osc52Demux, Osc52Event, StreamId,
    decode_base64_strict, decode_frame_from_slice, encode_base64, encode_frame, read_frame,
};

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

fn feed_chunked(
    demux: &mut Osc52Demux,
    data: &[u8],
    rng: &mut XorShift64,
    now: Instant,
) -> (Vec<u8>, Vec<Osc52Event>) {
    let mut pt = Vec::new();
    let mut events = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let step = (1 + rng.next_usize(17)).min(data.len() - pos);
        let out = demux.feed(&data[pos..pos + step], now);
        pt.extend_from_slice(&out.passthrough);
        events.extend(out.events);
        pos += step;
    }
    (pt, events)
}

fn generate_osc52_corpus_stream(rng: &mut XorShift64, fragments: usize) -> Vec<u8> {
    const TOKENS: &[&[u8]] = &[
        b"hello",
        b"52;c;?",
        b"52;",
        b"\x07",
        b"\x1b",
        b"\x1b\\",
        b"\x1b\x1b\\",
        b"\x1b[31m",
        b"\x1b]0;title\x07",
        b"\x1b]52;c;aGVsbG8=\x07",
        b"\x1b]52;c;aGVsbG8=\x1b\\",
        b"\x1b]52;c;?\x07",
        b"\x1b]52;c;?\x1b\\",
        b"\x9d52;c;?\x9c",
        b"\xc2\x9d52;c;?\xc2\x9c",
        b"\x1bPtmux;\x1b\x1b]52;c;dG11eA==\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;dG11eA==\x1b\x1b\\\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\",
        b"\x1bP\x1b]52;c;c2Ny\x07\x1b\\",
        b"\x1bP\x1b]52;c;?\x07\x1b\\",
        b"\x1bP\x1b]52;c;?\x1b\\",
        b"\x90\x9d52;c;?\x9c",
        b"\xc2\x90\xc2\x9d52;c;?\xc2\x9c",
        b"\x90",
        b"\x9c",
        b"\x9d",
        b"\xc2",
        b"\xc2\xa9",
        b"\xe3\x81", // truncated UTF-8
        b"\xff\xfe", // invalid UTF-8
        b"\x80",
        "ぐ".as_bytes(),
        "ぜ".as_bytes(),
        "そ".as_bytes(),
        "〜".as_bytes(),
        "😀".as_bytes(),
        "𐀀".as_bytes(),
    ];
    let mut out = Vec::new();
    for _ in 0..fragments {
        let pick = rng.next_usize(TOKENS.len() + 2);
        if pick < TOKENS.len() {
            out.extend_from_slice(TOKENS[pick]);
        } else {
            // Random raw byte injection.
            out.push((rng.next_u64() & 0xff) as u8);
        }
    }
    out
}

#[test]
fn fuzz_osc52_chunk_invariance_read_blocking_and_ground_recovery() {
    let now = Instant::now();
    let mut rng = XorShift64::new(0x05C5_2F00_1234_5678);

    // 1a. One-shot vs random chunk split invariance across 500 cases.
    for case_idx in 0..500u64 {
        let frags = 1 + rng.next_usize(30);
        let input = generate_osc52_corpus_stream(&mut rng, frags);

        let mut d_oneshot = Osc52Demux::with_max_encoded_bytes(64);
        let o_oneshot = d_oneshot.feed(&input, now);

        let mut d_chunked = Osc52Demux::with_max_encoded_bytes(64);
        let (pt_chunked, ev_chunked) = feed_chunked(&mut d_chunked, &input, &mut rng, now);

        assert_eq!(
            o_oneshot.passthrough, pt_chunked,
            "seed case {case_idx}: passthrough mismatch for input={input:?}"
        );
        assert_eq!(
            o_oneshot.events, ev_chunked,
            "seed case {case_idx}: events mismatch for input={input:?}"
        );
        assert_eq!(
            d_oneshot.in_sequence(),
            d_chunked.in_sequence(),
            "seed case {case_idx}: in_sequence mismatch for input={input:?}"
        );

        // 1c. After reset (or timeout recovery), demux must return to Ground cleanly.
        d_chunked.reset();
        assert!(!d_chunked.in_sequence());
        let after = d_chunked.feed(b"GROUND_OK", now);
        assert_eq!(after.passthrough, b"GROUND_OK");
        assert!(after.events.is_empty());

        let mut d_timeout = Osc52Demux::with_max_encoded_bytes(64);
        let _ = d_timeout.feed(&input, now);
        let _ = d_timeout.flush_if_timed_out(now + Duration::from_secs(10), Duration::from_secs(5));
        assert!(!d_timeout.in_sequence());
    }

    // 1b. Read(?) queries wrapped with random safe text MUST never leak.
    const READ_VARIANTS: &[&[u8]] = &[
        b"\x1b]52;c;?\x07",
        b"\x1b]52;c;?\x1b\\",
        b"\x1b]52;;?\x07",
        b"\x1b]52;p;?\x07",
        b"\x1b]52;s0;?\x07",
        b"\x9d52;c;?\x07",
        b"\x9d52;c;?\x9c",
        b"\xc2\x9d52;c;?\xc2\x9c",
        b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;?\x1b\x1b\\\x1b\\",
        b"\x1bP\x1b]52;c;?\x07\x1b\\",
        b"\x1bP\x1b]52;c;?\x1b\\",
        b"\x90\x9d52;c;?\x9c",
        b"\xc2\x90\xc2\x9d52;c;?\xc2\x9c",
    ];
    let safe_words: &[&[u8]] = &[
        b"abc",
        "ぐぜそ〜".as_bytes(),
        "©°±".as_bytes(),
        "😀".as_bytes(),
    ];
    for case_idx in 0..300u64 {
        let prefix = safe_words[rng.next_usize(safe_words.len())];
        let query = READ_VARIANTS[rng.next_usize(READ_VARIANTS.len())];
        let suffix = safe_words[rng.next_usize(safe_words.len())];

        let mut stream = Vec::new();
        stream.extend_from_slice(prefix);
        stream.extend_from_slice(query);
        stream.extend_from_slice(suffix);

        let mut expected_pt = Vec::new();
        expected_pt.extend_from_slice(prefix);
        expected_pt.extend_from_slice(suffix);

        let mut demux = Osc52Demux::new();
        let (pt, events) = feed_chunked(&mut demux, &stream, &mut rng, now);
        assert_eq!(
            pt, expected_pt,
            "read leak case {case_idx}: query={query:?}, stream={stream:?}"
        );
        assert_eq!(events, vec![Osc52Event::ReadBlocked], "case {case_idx}");
        assert!(!demux.in_sequence(), "case {case_idx}");
    }
}

#[test]
fn fuzz_base64_canonicality_and_roundtrip_and_framing_bounds() {
    let mut rng = XorShift64::new(0xB45E_64F0_0777_9999);

    // 5a. Random arbitrary bytes (0..=4096): no panic, strict canonicality on Ok.
    for case_idx in 0..1000u64 {
        let len = rng.next_usize(4097);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        if let Ok(decoded) = decode_base64_strict(&raw) {
            assert_eq!(
                encode_base64(&decoded),
                raw,
                "base64 non-canonical acceptance at case {case_idx}: raw={raw:?}"
            );
        }
    }

    // 5b. Valid random payloads including 128 KiB+ boundary sizes roundtrip cleanly.
    for &len in &[
        0usize,
        1,
        2,
        3,
        4,
        15,
        16,
        17,
        1024,
        MAX_FRAME_PAYLOAD_LEN,
        MAX_FRAME_PAYLOAD_LEN + 17,
    ] {
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        let enc = encode_base64(&payload);
        let dec = decode_base64_strict(&enc).expect("encoded base64 must always decode");
        assert_eq!(dec, payload);
    }

    // Also fuzz valid random roundtrips up to 8 KiB.
    for _ in 0..300 {
        let len = rng.next_usize(8192);
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        let enc = encode_base64(&payload);
        assert_eq!(decode_base64_strict(&enc).unwrap(), payload);
    }

    // 5c. Random framing inputs (truncated, u32::MAX, oversized, unknown StreamId).
    for _ in 0..500 {
        let len = rng.next_usize(256);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let _ = decode_frame_from_slice(&raw);
        let _ = read_frame(&mut Cursor::new(&raw));
    }

    // All 256 possible StreamId byte values.
    for tag in 0u8..=255 {
        let buf = [0, 0, 0, 0, tag];
        let res = decode_frame_from_slice(&buf);
        if tag == StreamId::Primary as u8 || tag == StreamId::Clipboard as u8 {
            assert!(res.is_ok());
        } else {
            assert!(res.is_err());
        }
    }

    // Bogus huge length headers (u32::MAX, MAX_FRAME_PAYLOAD_LEN + 1, etc.).
    for bad_len in [
        MAX_FRAME_PAYLOAD_LEN as u32 + 1,
        0x7fff_ffff,
        0xffff_fffe,
        u32::MAX,
    ] {
        let mut hdr = Vec::with_capacity(FRAME_HEADER_LEN);
        hdr.extend_from_slice(&bad_len.to_be_bytes());
        hdr.push(StreamId::Primary as u8);
        assert!(decode_frame_from_slice(&hdr).is_err());
        assert!(read_frame(&mut Cursor::new(&hdr)).is_err());
    }

    // Valid frame roundtrip for random payloads up to MAX_FRAME_PAYLOAD_LEN + 32.
    for _ in 0..64 {
        let len = rng.next_usize(MAX_FRAME_PAYLOAD_LEN + 32);
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        let stream = if rng.next_u64() & 1 == 0 {
            StreamId::Primary
        } else {
            StreamId::Clipboard
        };
        let enc = encode_frame(stream, &payload);
        if len <= MAX_FRAME_PAYLOAD_LEN {
            let wire = enc.expect("valid frame must encode");
            let (dec, consumed) = decode_frame_from_slice(&wire).expect("decode slice");
            assert_eq!(consumed, wire.len());
            assert_eq!(dec.stream, stream);
            assert_eq!(dec.payload, payload);
        } else {
            assert!(enc.is_err(), "oversized frame must be rejected");
        }
    }
}
