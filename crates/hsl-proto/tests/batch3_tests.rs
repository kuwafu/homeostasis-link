use std::time::Instant;

use hsl_proto::{Osc52Demux, Osc52Event, ProtoError, utf8_to_utf16_nul};

#[test]
fn osc52_demux_blocks_c1_and_gnu_screen_read_queries() {
    let now = Instant::now();
    let reads: [&[u8]; 9] = [
        // 8-bit C1 OSC/ST
        b"A\x9d52;c;?\x07B",
        b"A\x9d52;c;?\x9cB",
        b"A\x9d52;c;?\x1b\\B",
        // Alternate selection names
        b"A\x1b]52;;?\x07B",
        b"A\x1b]52;p;?\x07B",
        b"A\x1b]52;s0;?\x07B",
        // GNU screen DCS (7-bit and 8-bit C1)
        b"A\x1bP\x1b]52;c;?\x07\x1b\\B",
        b"A\x1bP\x1b]52;c;?\x1b\\B",
        b"A\x90\x9d52;c;?\x9cB",
    ];

    for raw in reads {
        let mut demux = Osc52Demux::new();
        let mut pt = Vec::new();
        let mut events = Vec::new();
        for &b in raw {
            let out = demux.feed(&[b], now);
            pt.extend_from_slice(&out.passthrough);
            events.extend(out.events);
        }
        assert_eq!(pt, b"AB", "query leaked bytes for {raw:?}");
        assert_eq!(
            events,
            vec![Osc52Event::ReadBlocked],
            "expected ReadBlocked for {raw:?}"
        );
        assert!(!demux.in_sequence());
    }
}

#[test]
fn osc52_demux_extracts_c1_and_screen_writes() {
    let now = Instant::now();
    let cases: [&[u8]; 3] = [
        b"1\x9d52;c;aGVsbG8=\x9c2",
        b"1\x1bP\x1b]52;c;aGVsbG8=\x07\x1b\\2",
        b"1\x90tmux;\x1b\x1b]52;c;aGVsbG8=\x1b\x1b\\\x9c2",
    ];
    for raw in cases {
        let mut demux = Osc52Demux::new();
        let out = demux.feed(raw, now);
        assert_eq!(out.passthrough, b"12", "for {raw:?}");
        assert_eq!(
            out.events,
            vec![Osc52Event::Write {
                payload: b"aGVsbG8=".to_vec()
            }],
            "for {raw:?}"
        );
        assert!(!demux.in_sequence());
    }
}

#[test]
fn tmux_payload_invalid_single_esc_swallows_outer_terminator() {
    let now = Instant::now();
    let mut demux = Osc52Demux::new();
    let raw = b"PRE\x1bPtmux;\x1b\x1b]52;c;abc\x1bXgarbage\x1b\\POST";
    let out = demux.feed(raw, now);
    assert_eq!(
        out.passthrough, b"PREPOST",
        "outer DCS terminator must NOT leak into normal output"
    );
    assert_eq!(out.events, vec![Osc52Event::TruncatedWarning]);
    assert!(!demux.in_sequence());
}

#[test]
fn utf8_to_utf16_nul_rejects_embedded_nul() {
    let res = utf8_to_utf16_nul(b"hello\0world");
    assert!(matches!(res, Err(ProtoError::EmbeddedNul)));
}
