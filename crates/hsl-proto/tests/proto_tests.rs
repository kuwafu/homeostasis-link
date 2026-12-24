use std::io::Cursor;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use hsl_proto::{
    CertPin, DisconnectReason, FRAME_HEADER_LEN, HSL_ALPN, MAX_FRAME_PAYLOAD_LEN,
    MAX_OSC52_WIRE_BYTES, OSC52_CHUNK_MAX_BYTES, Osc52AbortReason, PROTOCOL_MAGIC,
    PROTOCOL_VERSION, PinnedServerCertVerifier, ProtoError, SecretBytes, SecretKey32,
    Stream1Message, Stream2Message, StreamId, VersionAck, VersionHello, build_pinned_client_config,
    configure_server_alpn, decode_frame_from_slice, encode_frame, negotiate_version, read_frame,
    sign_challenge, verify_challenge, write_frame,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConnection, ServerConfig, ServerConnection};
use subtle::ConstantTimeEq;

// --- Minimal DER helpers for generating a valid self-signed Ed25519 X.509 v3 cert in tests ---

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(item: Vec<u8>) -> Vec<u8> {
    der_tlv(0x31, &item)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // unused bits = 0
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    der_seq(&[vec![0x06, 0x03, 0x2b, 0x65, 0x70]])
}

fn generate_self_signed_ed25519_cert() -> (Vec<u8>, CertificateDer<'static>) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ed25519 keypair");
    let pkcs8_bytes = pkcs8.as_ref().to_vec();
    let key_pair = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes).expect("parse ed25519 pkcs8");

    let version_v3 = der_tlv(0xa0, &[0x02, 0x01, 0x02]);
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = ed25519_alg_id();

    // CN=hsl-test
    let cn_attr = der_seq(&[
        vec![0x06, 0x03, 0x55, 0x04, 0x03],
        der_tlv(0x0c, b"hsl-test"),
    ]);
    let name = der_seq(&[der_set(cn_attr)]);

    let validity = der_seq(&[
        der_tlv(0x17, b"260101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);

    let spki = der_seq(&[
        ed25519_alg_id(),
        der_bit_string(key_pair.public_key().as_ref()),
    ]);

    let tbs = der_seq(&[
        version_v3,
        serial,
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let sig = key_pair.sign(&tbs);
    let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(sig.as_ref())]);

    (pkcs8_bytes, CertificateDer::from(cert_der))
}

fn run_in_memory_handshake(
    client_cfg: Arc<rustls::ClientConfig>,
    server_cfg: Arc<ServerConfig>,
    server_name: ServerName<'static>,
) -> Result<(), rustls::Error> {
    let mut client = ClientConnection::new(client_cfg, server_name)?;
    let mut server = ServerConnection::new(server_cfg)?;
    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();

    for _ in 0..32 {
        c_to_s.clear();
        if client.wants_write() {
            let _ = client.write_tls(&mut c_to_s);
        }
        if !c_to_s.is_empty() {
            let _ = server.read_tls(&mut Cursor::new(&c_to_s));
            server.process_new_packets()?;
        }

        s_to_c.clear();
        if server.wants_write() {
            let _ = server.write_tls(&mut s_to_c);
        }
        if !s_to_c.is_empty() {
            let _ = client.read_tls(&mut Cursor::new(&s_to_c));
            client.process_new_packets()?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("in-memory TLS handshake did not converge");
}

// --- Framing tests ---

#[test]
fn framing_boundary_empty_and_max() {
    let empty = encode_frame(StreamId::Primary, &[]).expect("encode empty");
    assert_eq!(empty.len(), FRAME_HEADER_LEN);
    let (frame, consumed) = decode_frame_from_slice(&empty).expect("decode empty");
    assert_eq!(consumed, FRAME_HEADER_LEN);
    assert_eq!(frame.stream, StreamId::Primary);
    assert!(frame.payload.is_empty());

    let max_payload = vec![0xab; MAX_FRAME_PAYLOAD_LEN];
    let encoded = encode_frame(StreamId::Clipboard, &max_payload).expect("encode max");
    let (decoded, consumed) = decode_frame_from_slice(&encoded).expect("decode max");
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded.stream, StreamId::Clipboard);
    assert_eq!(decoded.payload, max_payload);

    // Concatenated frames decode sequentially.
    let mut combined = empty;
    combined.extend_from_slice(&encode_frame(StreamId::Clipboard, b"xyz").expect("encode"));
    let (f1, n1) = decode_frame_from_slice(&combined).expect("first frame");
    let (f2, n2) = decode_frame_from_slice(&combined[n1..]).expect("second frame");
    assert_eq!(f1.stream, StreamId::Primary);
    assert_eq!(f2.stream, StreamId::Clipboard);
    assert_eq!(f2.payload, b"xyz");
    assert_eq!(n1 + n2, combined.len());

    // Stream write/read roundtrip.
    let mut wire = Vec::new();
    write_frame(&mut wire, StreamId::Primary, b"hello").expect("write frame");
    let read = read_frame(&mut Cursor::new(wire)).expect("read frame");
    assert_eq!(read.stream, StreamId::Primary);
    assert_eq!(read.payload, b"hello");
}

#[test]
fn framing_rejects_oversized_and_incomplete_and_unknown_stream() {
    let too_big = vec![0u8; MAX_FRAME_PAYLOAD_LEN + 1];
    assert!(matches!(
        encode_frame(StreamId::Primary, &too_big),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // Bogus huge length prefix must be rejected before allocating.
    let mut bogus_header = Vec::new();
    bogus_header.extend_from_slice(&u32::MAX.to_be_bytes());
    bogus_header.push(StreamId::Primary as u8);
    assert!(matches!(
        decode_frame_from_slice(&bogus_header),
        Err(ProtoError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(&bogus_header)),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // MAX_FRAME_PAYLOAD_LEN + 1 header.
    let mut just_over = Vec::new();
    just_over.extend_from_slice(&((MAX_FRAME_PAYLOAD_LEN + 1) as u32).to_be_bytes());
    just_over.push(StreamId::Primary as u8);
    assert!(matches!(
        read_frame(&mut Cursor::new(&just_over)),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // Incomplete header and payload.
    assert!(matches!(
        decode_frame_from_slice(&[0, 0, 0]),
        Err(ProtoError::IncompleteFrame { .. })
    ));
    assert!(matches!(
        decode_frame_from_slice(&[0, 0, 0, 4, 1, 0xaa]),
        Err(ProtoError::IncompleteFrame { .. })
    ));

    // Unknown stream id.
    assert!(matches!(
        decode_frame_from_slice(&[0, 0, 0, 0, 99]),
        Err(ProtoError::UnknownStreamId(99))
    ));
}

// --- Version negotiation tests ---

#[test]
fn version_negotiation_accepts_current_and_rejects_old_or_bad_magic() {
    let hello = VersionHello::current();
    let encoded = hello.encode();
    let decoded = VersionHello::decode(&encoded).expect("decode hello");
    assert_eq!(decoded, hello);

    let ack = negotiate_version(decoded).expect("current version accepted");
    assert_eq!(
        ack,
        VersionAck {
            accepted: true,
            server_version: PROTOCOL_VERSION,
        }
    );
    assert_eq!(VersionAck::decode(&ack.encode()).expect("decode ack"), ack);

    let old = VersionHello {
        magic: PROTOCOL_MAGIC,
        version: 0,
    };
    assert!(matches!(
        negotiate_version(old),
        Err(ProtoError::UnsupportedVersion { peer: 0, .. })
    ));

    let future = VersionHello {
        magic: PROTOCOL_MAGIC,
        version: PROTOCOL_VERSION + 1,
    };
    assert!(matches!(
        negotiate_version(future),
        Err(ProtoError::UnsupportedVersion { .. })
    ));

    let mut bad_magic = encoded;
    bad_magic[0] = b'X';
    assert!(matches!(
        VersionHello::decode(&bad_magic),
        Err(ProtoError::InvalidMagic)
    ));
}

// --- Disconnect reason classification tests ---

#[test]
fn disconnect_reason_classification_and_codes() {
    assert!(DisconnectReason::NetworkTimeout.is_retryable());
    assert!(!DisconnectReason::NetworkTimeout.is_fatal());

    let fatal_reasons = [
        DisconnectReason::ReplacedByNewClient,
        DisconnectReason::TlsPinMismatch,
        DisconnectReason::AuthRejected,
        DisconnectReason::NotFound,
        DisconnectReason::ProtocolMismatch,
        DisconnectReason::SessionConflict,
        DisconnectReason::InvalidMessage,
        DisconnectReason::SessionEnded,
        DisconnectReason::ServerShutdown,
    ];
    for reason in fatal_reasons {
        assert!(!reason.is_retryable(), "{reason:?} must not be retryable");
        assert!(reason.is_fatal(), "{reason:?} must be fatal");
        assert_eq!(
            DisconnectReason::try_from_code(reason.code()).expect("roundtrip code"),
            reason
        );
    }

    assert!(matches!(
        DisconnectReason::try_from_code(9999),
        Err(ProtoError::UnknownDisconnectCode(9999))
    ));
}

// --- Stream 1 & Stream 2 message tests ---

#[test]
fn stream1_and_stream2_roundtrip_and_limits() {
    let s1_messages = vec![
        Stream1Message::AuthToken {
            token: SecretBytes::from_slice(b"one-time-token"),
            force: true,
        },
        Stream1Message::AuthChallenge {
            nonce: [7u8; 32],
            session_id: 42,
            key_generation: 3,
        },
        Stream1Message::AuthReconnect {
            session_id: 42,
            key_generation: 3,
            conn_seq: 9,
            last_received_seq: 1234,
            proof: [0x55u8; 32],
        },
        Stream1Message::AuthAccepted {
            session_id: 42,
            key_generation: 3,
            conn_seq: 9,
            expect_catchup: false,
            reconnect_key: SecretKey32::new([0x11u8; 32]),
        },
        Stream1Message::AuthRejected {
            reason: DisconnectReason::AuthRejected,
        },
        Stream1Message::Input {
            input_seq: 100,
            data: b"ls -la\n".to_vec(),
        },
        Stream1Message::InputAck {
            last_applied_input_seq: 100,
        },
        Stream1Message::PtyOutput {
            seq: 1024,
            is_catchup: true,
            data: b"hello".to_vec(),
        },
        Stream1Message::OutputGap {
            ctrl_seq: 1,
            next_seq: 2048,
            dropped_bytes: 512,
            is_catchup: true,
        },
        Stream1Message::CatchupEnd {
            ctrl_seq: 2,
            head_seq: 2048,
        },
        Stream1Message::Resize {
            ctrl_seq: 3,
            cols: 120,
            rows: 40,
        },
        Stream1Message::KeepalivePing { ctrl_seq: 4 },
        Stream1Message::KeepalivePong { ctrl_seq: 4 },
        Stream1Message::KittyModePush {
            ctrl_seq: 5,
            active: true,
        },
        Stream1Message::Notice {
            ctrl_seq: 6,
            message: "OSC 52 truncated".to_string(),
        },
        Stream1Message::SessionExited {
            ctrl_seq: 7,
            exit_code: -15,
        },
        Stream1Message::Disconnect {
            ctrl_seq: 8,
            reason: DisconnectReason::ReplacedByNewClient,
        },
    ];

    for msg in s1_messages {
        let enc = msg.encode().expect("encode stream1");
        let dec = Stream1Message::decode(&enc).expect("decode stream1");
        assert_eq!(dec, msg);
    }

    let chunk = Stream2Message::Osc52Chunk {
        transfer_id: 77,
        offset: 0,
        total_len: OSC52_CHUNK_MAX_BYTES as u32,
        data: vec![b'A'; OSC52_CHUNK_MAX_BYTES],
    };
    let enc = chunk.encode().expect("encode chunk");
    assert_eq!(Stream2Message::decode(&enc).expect("decode chunk"), chunk);

    let abort = Stream2Message::Osc52Abort {
        transfer_id: 77,
        reason: Osc52AbortReason::SizeLimitExceeded,
    };
    let enc_abort = abort.encode().expect("encode abort");
    assert_eq!(
        Stream2Message::decode(&enc_abort).expect("decode abort"),
        abort
    );

    // Total size over wire Base64 limit rejected.
    let over_total = Stream2Message::Osc52Chunk {
        transfer_id: 1,
        offset: 0,
        total_len: hsl_proto::MAX_OSC52_WIRE_BYTES + 1,
        data: vec![b'A'],
    };
    assert!(matches!(
        over_total.encode(),
        Err(ProtoError::Osc52TooLarge { .. })
    ));

    // Chunk size over limit rejected.
    let over_chunk = Stream2Message::Osc52Chunk {
        transfer_id: 1,
        offset: 0,
        total_len: MAX_OSC52_WIRE_BYTES,
        data: vec![b'A'; OSC52_CHUNK_MAX_BYTES + 1],
    };
    assert!(matches!(
        over_chunk.encode(),
        Err(ProtoError::Osc52ChunkTooLarge { .. })
    ));

    // Offset + len exceeding total_len rejected.
    let bad_range = Stream2Message::Osc52Chunk {
        transfer_id: 1,
        offset: 10,
        total_len: 12,
        data: vec![b'A'; 3],
    };
    assert!(matches!(
        bad_range.encode(),
        Err(ProtoError::Osc52RangeInvalid { .. })
    ));
}

// --- Secret wrapper, constant-time equality, Debug redaction, HMAC proof tests ---

#[test]
fn secret_constant_time_eq_and_debug_redaction() {
    let raw_token = b"super-secret-one-time-token-XYZ";
    let t1 = SecretBytes::from_slice(raw_token);
    let t2 = SecretBytes::from_slice(raw_token);
    let t3 = SecretBytes::from_slice(b"different-token-value");
    assert!(bool::from(t1.ct_eq(&t2)));
    assert!(!bool::from(t1.ct_eq(&t3)));
    assert_eq!(t1, t2);
    assert_ne!(t1, t3);

    let dbg_token = format!("{t1:?}");
    assert!(!dbg_token.contains("super-secret"));
    assert!(dbg_token.contains("REDACTED"));

    let raw_key = [0xa5u8; 32];
    let k1 = SecretKey32::new(raw_key);
    let k2 = SecretKey32::new(raw_key);
    let mut diff = raw_key;
    diff[31] ^= 0x01;
    let k3 = SecretKey32::new(diff);
    assert!(bool::from(k1.ct_eq(&k2)));
    assert!(!bool::from(k1.ct_eq(&k3)));

    let dbg_key = format!("{k1:?}");
    assert!(!dbg_key.contains("a5"));
    assert!(dbg_key.contains("REDACTED"));

    let msg_token = Stream1Message::AuthToken {
        token: t1,
        force: false,
    };
    assert!(!format!("{msg_token:?}").contains("super-secret"));

    let msg_accepted = Stream1Message::AuthAccepted {
        session_id: 1,
        key_generation: 2,
        conn_seq: 3,
        expect_catchup: true,
        reconnect_key: k1,
    };
    assert!(!format!("{msg_accepted:?}").contains("a5"));
}

#[test]
fn challenge_hmac_proof_verify_and_reject_tamper() {
    let key = SecretKey32::new([0x42u8; 32]);
    let other_key = SecretKey32::new([0x43u8; 32]);
    let nonce = [0x99u8; 32];

    let proof = sign_challenge(&key, &nonce, 10, 2, 5);
    assert!(verify_challenge(&key, &nonce, 10, 2, 5, &proof).is_ok());

    // Wrong key rejected.
    assert!(matches!(
        verify_challenge(&other_key, &nonce, 10, 2, 5, &proof),
        Err(ProtoError::InvalidProof)
    ));

    // Replayed / mismatched conn_seq rejected.
    assert!(matches!(
        verify_challenge(&key, &nonce, 10, 2, 6, &proof),
        Err(ProtoError::InvalidProof)
    ));

    // Tampered proof byte rejected.
    let mut bad_proof = proof;
    bad_proof[0] ^= 0x80;
    assert!(matches!(
        verify_challenge(&key, &nonce, 10, 2, 5, &bad_proof),
        Err(ProtoError::InvalidProof)
    ));
}

// --- TLS certificate pin & handshake signature verification tests ---

#[test]
fn tls_pin_mismatch_rejected_and_dummy_sni_allowed() {
    let (_kp1, cert1) = generate_self_signed_ed25519_cert();
    let (_kp2, cert2) = generate_self_signed_ed25519_cert();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pin1 = CertPin::from_der(cert1.as_ref());
    let verifier = PinnedServerCertVerifier::new(pin1, Arc::clone(&provider));
    let dummy_sni = ServerName::try_from("dummy.hsl.invalid").expect("valid dummy sni");

    // Matching pin succeeds even with dummy SNI.
    assert!(
        verifier
            .verify_server_cert(&cert1, &[], &dummy_sni, &[], UnixTime::now())
            .is_ok()
    );

    // Mismatched pin is rejected.
    assert!(
        verifier
            .verify_server_cert(&cert2, &[], &dummy_sni, &[], UnixTime::now())
            .is_err()
    );

    // ClientConfig enforces fixed ALPN and disables 0-RTT early data.
    let client_cfg =
        build_pinned_client_config(pin1, provider).expect("build pinned client config");
    assert_eq!(client_cfg.alpn_protocols, vec![HSL_ALPN.to_vec()]);
    assert!(!client_cfg.enable_early_data);
}

#[test]
fn tls_pin_match_with_invalid_signature_is_rejected() {
    let (pkcs8_1, cert1) = generate_self_signed_ed25519_cert();
    let (pkcs8_2, _cert2) = generate_self_signed_ed25519_cert();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pin1 = CertPin::from_der(cert1.as_ref());
    let dummy_sni = ServerName::try_from("dummy.hsl.invalid").expect("valid dummy sni");

    // Client trusts pin1 (TLS 1.3 only, ALPN fixed, 0-RTT disabled).
    let client_cfg = Arc::new(
        build_pinned_client_config(pin1, Arc::clone(&provider)).expect("build client config"),
    );

    // Valid server: cert1 paired with its matching private key pkcs8_1.
    let mut valid_server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert1.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_1)),
        )
        .expect("valid server cert");
    configure_server_alpn(&mut valid_server_cfg);
    assert!(
        run_in_memory_handshake(
            Arc::clone(&client_cfg),
            Arc::new(valid_server_cfg),
            dummy_sni.clone(),
        )
        .is_ok(),
        "matching pin + valid TLS 1.3 signature with dummy SNI must succeed"
    );

    // Forged server: cert1 (PIN MATCHES!) paired with a DIFFERENT private key pkcs8_2
    // via a custom ResolvesServerCert (bypassing with_single_cert's key-match sanity check).
    // If verify_tls13_signature were a passthrough, this handshake would wrongly succeed.
    #[derive(Debug)]
    struct FixedCertifiedKey(Arc<CertifiedKey>);
    impl ResolvesServerCert for FixedCertifiedKey {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let wrong_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_2)))
        .expect("load wrong signing key");
    let forged_ck = Arc::new(CertifiedKey::new(vec![cert1], wrong_key));
    let mut forged_server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCertifiedKey(forged_ck)));
    configure_server_alpn(&mut forged_server_cfg);
    let err = run_in_memory_handshake(client_cfg, Arc::new(forged_server_cfg), dummy_sni)
        .expect_err("matching pin with wrong-key signature MUST be rejected");
    assert!(
        matches!(err, rustls::Error::InvalidCertificate(_)),
        "expected InvalidCertificate, got {err:?}"
    );
}
