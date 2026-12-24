use std::time::{Duration, Instant};

use hsl_proto::{
    MAX_OSC52_BASE64_BYTES, Osc52Demux, Osc52Event, decode_base64_strict, encode_base64,
    utf8_to_utf16_nul,
};

#[test]
fn osc52_demux_handles_bel_st_and_tmux_dcs_across_byte_chunks() {
    type DemuxCase<'a> = (&'a str, &'a [u8], &'a [u8], &'a [u8]);
    let cases: [DemuxCase<'_>; 4] = [
        (
            "raw BEL",
            b"AB\x1b]52;c;aGVsbG8=\x07CD",
            b"ABCD",
            b"aGVsbG8=",
        ),
        (
            "raw ST",
            b"AB\x1b]52;pc;d29ybGQ=\x1b\\CD",
            b"ABCD",
            b"d29ybGQ=",
        ),
        (
            "tmux DCS BEL",
            b"12\x1bPtmux;\x1b\x1b]52;c;dG11eA==\x07\x1b\\34",
            b"1234",
            b"dG11eA==",
        ),
        (
            "tmux DCS ST (doubled ESC)",
            b"12\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x1b\x1b\\\x1b\\34",
            b"1234",
            b"aGVsbG8=",
        ),
    ];

    let now = Instant::now();
    for (name, input, expected_pt, expected_payload) in cases {
        let mut demux = Osc52Demux::new();
        let mut pt = Vec::new();
        let mut events = Vec::new();
        // Feed 1 byte at a time to stress chunk boundaries.
        for b in input {
            let out = demux.feed(&[*b], now);
            pt.extend_from_slice(&out.passthrough);
            events.extend(out.events);
        }
        assert_eq!(pt, expected_pt, "{name}: passthrough mismatch");
        assert_eq!(
            events,
            vec![Osc52Event::Write {
                payload: expected_payload.to_vec()
            }],
            "{name}: event mismatch"
        );
        assert!(!demux.in_sequence(), "{name}: demux must return to Ground");
    }
}

#[test]
fn osc52_demux_passes_through_non_osc52_dcs_and_osc() {
    let now = Instant::now();
    let inputs: [&[u8]; 4] = [
        b"\x1bPq#0;2;0;0;0#0!10~\x1b\\",
        b"\x1bPtmux;\x1b\x1b[31mhi\x1b\\ok",
        b"\x1b]0;window title\x07rest",
        b"\x1b]10;?\x07rest",
    ];
    for raw in inputs {
        let mut demux = Osc52Demux::new();
        let mut pt = Vec::new();
        let mut events = Vec::new();
        for b in raw {
            let out = demux.feed(&[*b], now);
            pt.extend_from_slice(&out.passthrough);
            events.extend(out.events);
        }
        assert_eq!(pt, raw, "non-OSC-52 sequence must pass through untouched");
        assert!(events.is_empty(), "non-OSC-52 must emit no events");
    }
}

#[test]
fn osc52_demux_blocks_read_queries_raw_and_tmux() {
    let now = Instant::now();
    let reads: [&[u8]; 4] = [
        b"A\x1b]52;c;?\x07B",
        b"A\x1b]52;c;?\x1b\\B",
        b"A\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\B",
        b"A\x1bPtmux;\x1b\x1b]52;c;?\x1b\x1b\\\x1b\\B",
    ];
    for raw in reads {
        let mut demux = Osc52Demux::new();
        let out = demux.feed(raw, now);
        assert_eq!(out.passthrough, b"AB");
        assert_eq!(out.events, vec![Osc52Event::ReadBlocked]);
    }
}

#[test]
fn osc52_demux_recovers_from_missing_terminator_and_overflow() {
    let t0 = Instant::now();
    let mut demux = Osc52Demux::with_max_encoded_bytes(8);

    // Timeout recovery on unterminated sequence.
    let out1 = demux.feed(b"\x1b]52;c;abc", t0);
    assert!(out1.passthrough.is_empty());
    assert!(demux.in_sequence());
    assert_eq!(
        demux.flush_if_timed_out(t0 + Duration::from_secs(1), Duration::from_secs(5)),
        None
    );
    assert_eq!(
        demux.flush_if_timed_out(t0 + Duration::from_secs(6), Duration::from_secs(5)),
        Some(Osc52Event::TruncatedWarning)
    );
    assert!(!demux.in_sequence());
    assert_eq!(demux.feed(b"OK", t0).passthrough, b"OK");

    // Overflow recovery (raw + tmux DCS).
    let out2 = demux.feed(b"\x1b]52;c;0123456789ABCDEF\x07NEXT", t0);
    assert_eq!(out2.passthrough, b"NEXT");
    assert_eq!(
        out2.events,
        vec![Osc52Event::WriteOverflow { max_bytes: 8 }]
    );

    let out3 = demux.feed(
        b"\x1bPtmux;\x1b\x1b]52;c;0123456789ABCDEF\x1b\x1b\\\x1b\\AFTER",
        t0,
    );
    assert_eq!(out3.passthrough, b"AFTER");
    assert_eq!(
        out3.events,
        vec![Osc52Event::WriteOverflow { max_bytes: 8 }]
    );

    const { assert!(MAX_OSC52_BASE64_BYTES > 8 * 1024 * 1024) };
}

#[test]
fn base64_strict_roundtrip_and_rejections() {
    for data in [&b""[..], b"a", b"ab", b"abc", b"hello, world!"] {
        let enc = encode_base64(data);
        let dec = decode_base64_strict(&enc).expect("decode valid");
        assert_eq!(dec, data);
    }

    // Invalid length, whitespace, misplaced padding, non-zero unused bits.
    for bad in [
        &b"abc"[..],
        b"YW J",
        b"a=== ",
        b"====",
        b"AB==", // 'B' = 1 -> non-zero low 4 bits
        b"AAB=", // 'B' = 1 -> non-zero low 2 bits
        b"ab$=",
    ] {
        assert!(decode_base64_strict(bad).is_err(), "must reject {bad:?}");
    }

    // UTF-8 -> UTF-16LE + NUL (including Japanese + emoji surrogate pair).
    let units = utf8_to_utf16_nul("あ😀".as_bytes()).expect("utf16");
    assert_eq!(units.last().copied(), Some(0));
    assert_eq!(
        String::from_utf16(&units[..units.len() - 1]).expect("valid utf16"),
        "あ😀"
    );
    assert!(utf8_to_utf16_nul(&[0xff, 0xfe]).is_err());
}
