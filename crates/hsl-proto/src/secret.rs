use std::fmt;

use aws_lc_rs::hmac;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::ProtoError;

/// Length in bytes of a session reconnect key.
pub const RECONNECT_KEY_LEN: usize = 32;

/// Length in bytes of an HMAC-SHA256 challenge proof.
pub const PROOF_LEN: usize = 32;

/// Variable-length secret buffer erased on drop, compared in constant time, and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl ConstantTimeEq for SecretBytes {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; len={}])", self.0.len())
    }
}

/// Fixed 32-byte secret key erased on drop, compared in constant time, and redacted in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32([u8; RECONNECT_KEY_LEN]);

impl SecretKey32 {
    pub const fn new(bytes: [u8; RECONNECT_KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtoError> {
        let arr: [u8; RECONNECT_KEY_LEN] =
            bytes.try_into().map_err(|_| ProtoError::InvalidLength {
                expected: RECONNECT_KEY_LEN,
                actual: bytes.len(),
            })?;
        Ok(Self(arr))
    }

    pub fn expose(&self) -> &[u8; RECONNECT_KEY_LEN] {
        &self.0
    }
}

impl ConstantTimeEq for SecretKey32 {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SecretKey32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SecretKey32 {}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

const PROOF_DOMAIN_TAG: &[u8] = b"hsl-reconnect-proof-v1";

fn build_challenge_message(
    nonce: &[u8; 32],
    session_id: u64,
    key_generation: u64,
    conn_seq: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PROOF_DOMAIN_TAG.len() + 32 + 24);
    msg.extend_from_slice(PROOF_DOMAIN_TAG);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&session_id.to_be_bytes());
    msg.extend_from_slice(&key_generation.to_be_bytes());
    msg.extend_from_slice(&conn_seq.to_be_bytes());
    msg
}

/// Compute an HMAC-SHA256 reconnect proof bound to the server nonce, session, key generation, and `conn_seq`.
pub fn sign_challenge(
    key: &SecretKey32,
    nonce: &[u8; 32],
    session_id: u64,
    key_generation: u64,
    conn_seq: u64,
) -> [u8; PROOF_LEN] {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key.expose());
    let msg = build_challenge_message(nonce, session_id, key_generation, conn_seq);
    let tag = hmac::sign(&hmac_key, &msg);
    let mut out = [0u8; PROOF_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Verify an HMAC-SHA256 reconnect proof in constant time using `aws-lc-rs`.
pub fn verify_challenge(
    key: &SecretKey32,
    nonce: &[u8; 32],
    session_id: u64,
    key_generation: u64,
    conn_seq: u64,
    proof: &[u8; PROOF_LEN],
) -> Result<(), ProtoError> {
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, key.expose());
    let msg = build_challenge_message(nonce, session_id, key_generation, conn_seq);
    hmac::verify(&hmac_key, &msg, proof).map_err(|_| ProtoError::InvalidProof)
}
