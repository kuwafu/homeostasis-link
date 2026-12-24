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

#[test]
fn utf8_japanese_continuation_bytes_never_trigger_c1_in_ground_or_payload() {
    let now = Instant::now();
    // ぐ = E3 81 90, ぜ = E3 81 9C, そ = E3 81 9D, 〜 = E3 80 9C
    let sample = "ぐぜそ〜".repeat(250);
    let bytes = sample.as_bytes();
    assert!(bytes.contains(&0x90));
    assert!(bytes.contains(&0x9c));
    assert!(bytes.contains(&0x9d));

    // Ground state: stream 1 byte at a time AND verify zero buffering/delay and exact output.
    let mut demux = Osc52Demux::new();
    let mut out_bytes = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let out = demux.feed(&[b], now);
        assert!(
            !demux.in_sequence(),
            "UTF-8 byte {b:#04x} MUST NOT enter escape sequence state"
        );
        assert!(out.events.is_empty());
        assert_eq!(out.passthrough, vec![b]);
        out_bytes.extend_from_slice(&out.passthrough);
    }
    assert_eq!(out_bytes, bytes);

    // Tricky sequence: `そ` (E3 81 9D) immediately followed by `52;c;?\x07` must pass through intact.
    let mut demux2 = Osc52Demux::new();
    let tricky = "そ52;c;?\x07".as_bytes();
    let out_tricky = demux2.feed(tricky, now);
    assert_eq!(out_tricky.passthrough, tricky);
    assert!(out_tricky.events.is_empty());

    // Inside OSC 52 and tmux DCS payloads: Japanese containing 0x9C (`ぜ`, `〜`) must NOT trigger ST.
    let jp = "ぐぜそ〜".as_bytes();
    let mut raw_osc = Vec::from(b"\x1b]52;c;");
    raw_osc.extend_from_slice(jp);
    raw_osc.extend_from_slice(b"\x07AFTER");
    let out_osc = demux2.feed(&raw_osc, now);
    assert_eq!(out_osc.passthrough, b"AFTER");
    assert_eq!(
        out_osc.events,
        vec![Osc52Event::Write {
            payload: jp.to_vec()
        }]
    );

    let mut tmux_dcs = Vec::from(b"\x1bPtmux;\x1b\x1b]52;c;");
    tmux_dcs.extend_from_slice(jp);
    tmux_dcs.extend_from_slice(b"\x1b\x1b\\\x1b\\TAIL");
    let out_tmux = demux2.feed(&tmux_dcs, now);
    assert_eq!(out_tmux.passthrough, b"TAIL");
    assert_eq!(
        out_tmux.events,
        vec![Osc52Event::Write {
            payload: jp.to_vec()
        }]
    );
}

#[test]
fn osc52_demux_handles_utf8_c1_without_affecting_c2_symbols_or_japanese() {
    let now = Instant::now();

    // UTF-8-encoded C1 OSC 52 Read(?) must be blocked (even split byte-by-byte).
    for raw in [
        &b"A\xc2\x9d52;c;?\xc2\x9cB"[..],
        b"A\xc2\x90\xc2\x9d52;c;?\xc2\x9cB",
    ] {
        let mut demux = Osc52Demux::new();
        let mut pt = Vec::new();
        let mut events = Vec::new();
        for &b in raw {
            let out = demux.feed(&[b], now);
            pt.extend_from_slice(&out.passthrough);
            events.extend(out.events);
        }
        assert_eq!(pt, b"AB", "UTF-8 C1 read leaked for {raw:?}");
        assert_eq!(events, vec![Osc52Event::ReadBlocked], "for {raw:?}");
        assert!(!demux.in_sequence());
    }

    // Non-OSC-52 UTF-8 C1 sequence passes through verbatim with original 0xC2 prefix intact.
    let non_osc52 = b"\xc2\x9d0;title\x07";
    let mut demux = Osc52Demux::new();
    let out = demux.feed(non_osc52, now);
    assert_eq!(out.passthrough, non_osc52);
    assert!(out.events.is_empty());

    // 0xC2 symbols (©, °, ±) and Japanese (ぐぜそ〜) pass through completely intact.
    let text = "©°±ぐぜそ〜".as_bytes();
    let mut pt = Vec::new();
    for &b in text {
        let out = demux.feed(&[b], now);
        pt.extend_from_slice(&out.passthrough);
        assert!(out.events.is_empty());
    }
    assert_eq!(pt, text);
}
