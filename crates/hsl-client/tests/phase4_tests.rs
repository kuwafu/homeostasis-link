use hsl_client::{ClipboardError, Osc52Reassembler, text_to_cf_unicodetext};
use hsl_proto::{
    MAX_OSC52_BYTES, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, Stream2Message, decode_base64_strict,
    encode_base64,
};

#[test]
fn stream2_8mib_lossless_roundtrip_and_over_limit_abort() {
    // Exactly 8 MiB decoded payload encoded as Base64 and chunked into 16 KiB slices.
    let raw = vec![b'M'; MAX_OSC52_BYTES as usize];
    let b64 = encode_base64(&raw);
    let total_len = b64.len() as u32;

    let mut reassembler = Osc52Reassembler::new();
    let mut offset = 0usize;
    let mut result = None;
    while offset < b64.len() {
        let end = (offset + OSC52_CHUNK_MAX_BYTES).min(b64.len());
        let msg = Stream2Message::Osc52Chunk {
            transfer_id: 1,
            offset: offset as u32,
            total_len,
            data: b64[offset..end].to_vec(),
        };
        result = reassembler.feed(msg).expect("chunk must succeed");
        offset = end;
    }
    let decoded = result.expect("final chunk returns decoded text");
    assert_eq!(decoded.len(), MAX_OSC52_BYTES as usize);
    assert!(decoded.bytes().all(|b| b == b'M'));

    // Abort message surfaces explicitly (never silently dropped).
    let abort_err = reassembler
        .feed(Stream2Message::Osc52Abort {
            transfer_id: 2,
            reason: Osc52AbortReason::SizeLimitExceeded,
        })
        .expect_err("abort must return error");
    assert_eq!(
        abort_err,
        ClipboardError::Aborted {
            transfer_id: 2,
            reason: Osc52AbortReason::SizeLimitExceeded
        }
    );

    // Invalid Base64 surfaces explicit error.
    let bad_b64 = Stream2Message::Osc52Chunk {
        transfer_id: 3,
        offset: 0,
        total_len: 3,
        data: b"abc".to_vec(),
    };
    assert_eq!(
        reassembler.feed(bad_b64),
        Err(ClipboardError::InvalidBase64)
    );
    assert!(decode_base64_strict(b"abc").is_err());
}

#[test]
fn osc52_reassembler_limits_in_flight_and_prunes_ttl() {
    use std::time::{Duration, Instant};

    use hsl_client::clipboard::MAX_IN_FLIGHT_OSC52;
    use hsl_proto::MAX_OSC52_WIRE_BYTES;

    let mut reassembler =
        Osc52Reassembler::with_limits(MAX_IN_FLIGHT_OSC52, Duration::from_secs(5));
    let t0 = Instant::now();

    // Claim huge total_len on 1-byte chunks: must stay bounded by max_in_flight without OOM.
    for tid in 1..=2 {
        let msg = Stream2Message::Osc52Chunk {
            transfer_id: tid,
            offset: 0,
            total_len: MAX_OSC52_WIRE_BYTES,
            data: vec![b'A'],
        };
        assert_eq!(reassembler.feed_at(msg, t0), Ok(None));
    }
    assert_eq!(reassembler.in_flight_count(), MAX_IN_FLIGHT_OSC52);

    let overflow = Stream2Message::Osc52Chunk {
        transfer_id: 3,
        offset: 0,
        total_len: MAX_OSC52_WIRE_BYTES,
        data: vec![b'A'],
    };
    assert_eq!(
        reassembler.feed_at(overflow, t0),
        Err(ClipboardError::TooManyInFlight {
            max: MAX_IN_FLIGHT_OSC52
        })
    );

    // After TTL expires, stalled transfers are pruned and new transfers succeed.
    let later = t0 + Duration::from_secs(6);
    let fresh = Stream2Message::Osc52Chunk {
        transfer_id: 4,
        offset: 0,
        total_len: 4,
        data: encode_base64(b"ok!"),
    };
    assert_eq!(
        reassembler.feed_at(fresh, later),
        Ok(Some("ok!".to_string()))
    );
    assert_eq!(reassembler.in_flight_count(), 0);
}

#[test]
fn utf16_cf_unicodetext_conversion() {
    let units = text_to_cf_unicodetext("テスト\nOK").expect("utf16");
    assert_eq!(units.last().copied(), Some(0));
    assert_eq!(
        String::from_utf16(&units[..units.len() - 1]).expect("valid utf16"),
        "テスト\nOK"
    );
}
