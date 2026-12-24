use std::time::{Duration, Instant};

use hsl_client::{
    BATCH_WINDOW, MAX_BATCH_BYTES, OutputBatcher, parse_pin_hex, utf8_complete_prefix_len,
};

#[test]
fn parse_pin_hex_valid_and_invalid() {
    let lower = "ab".repeat(32);
    let upper = "AB".repeat(32);
    let pin_l = parse_pin_hex(&lower).expect("valid lowercase pin");
    let pin_u = parse_pin_hex(&format!("  {upper}\n")).expect("valid uppercase pin with ws");
    assert_eq!(pin_l, pin_u);
    assert_eq!(pin_l.as_bytes(), &[0xab; 32]);

    assert!(parse_pin_hex("abcd").is_err(), "too short");
    assert!(parse_pin_hex(&"ab".repeat(33)).is_err(), "too long");
    assert!(parse_pin_hex(&"zz".repeat(32)).is_err(), "non-hex");
}

#[test]
fn utf8_prefix_len_handles_split_and_invalid_bytes() {
    assert_eq!(utf8_complete_prefix_len(b""), 0);
    assert_eq!(utf8_complete_prefix_len(b"hello"), 5);

    // "あ" = [0xE3, 0x81, 0x82]
    assert_eq!(utf8_complete_prefix_len(&[b'x', 0xE3]), 1);
    assert_eq!(utf8_complete_prefix_len(&[b'x', 0xE3, 0x81]), 1);
    assert_eq!(utf8_complete_prefix_len(&[b'x', 0xE3, 0x81, 0x82]), 4);

    // Definitively invalid byte sequence passes through rather than stalling.
    assert_eq!(utf8_complete_prefix_len(&[0xFF, 0xFE]), 2);
}

#[test]
fn output_batcher_leading_edge_coalesce_and_utf8_boundary() {
    let t0 = Instant::now();
    let mut batcher = OutputBatcher::new();

    // First chunk after idle flushes immediately (leading-edge).
    assert_eq!(batcher.push(b"hi", t0), Some(b"hi".to_vec()));

    // Within 16 ms window, chunks coalesce and hold incomplete UTF-8.
    let t1 = t0 + Duration::from_millis(4);
    assert_eq!(batcher.push(&[b'A', 0xE3], t1), None);
    assert_eq!(batcher.buffered_len(), 2);

    let t2 = t0 + Duration::from_millis(8);
    assert_eq!(batcher.push(&[0x81], t2), None);
    assert!(batcher.flush_if_due(t2).is_none());

    // After 16 ms elapses, only the complete prefix "A" flushes; [0xE3, 0x81] stays buffered.
    let t3 = t0 + BATCH_WINDOW;
    assert_eq!(batcher.flush_if_due(t3), Some(b"A".to_vec()));
    assert_eq!(batcher.buffered_len(), 2);

    // Completing byte arrives after next window -> full "あ" flushes.
    let t4 = t3 + BATCH_WINDOW;
    assert_eq!(batcher.push(&[0x82], t4), Some("あ".as_bytes().to_vec()));
    assert_eq!(batcher.buffered_len(), 0);
}

#[test]
fn output_batcher_forces_flush_at_cap_and_flush_all() {
    let t0 = Instant::now();
    let mut batcher = OutputBatcher::new();
    assert_eq!(batcher.push(b"x", t0), Some(b"x".to_vec()));

    let burst = vec![b'B'; MAX_BATCH_BYTES];
    let t1 = t0 + Duration::from_millis(1);
    assert_eq!(batcher.push(&burst, t1), Some(burst));

    // Partial UTF-8 left at exit is flushed by flush_all.
    let t2 = t1 + Duration::from_millis(1);
    assert_eq!(batcher.push(&[0xE3], t2), None);
    assert_eq!(batcher.flush_all(t2), Some(vec![0xE3]));
}
