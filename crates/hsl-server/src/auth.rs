use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use hsl_proto::{DisconnectReason, SecretBytes, SecretKey32};
use subtle::ConstantTimeEq;

/// Lifetime of a one-time SSH bootstrap token (monotonic 30 s).
pub const TOKEN_TTL: Duration = Duration::from_secs(30);

struct TokenEntry {
    token: SecretBytes,
    session_id: Option<u64>,
    force: bool,
    expires_at: Instant,
    used: bool,
}

/// In-memory one-time token store with monotonic 30 s expiry and constant-time comparison.
///
/// Tokens are consumed immediately upon first successful use and never persisted or logged.
pub struct AuthStore {
    rng: SystemRandom,
    tokens: Vec<TokenEntry>,
}

impl AuthStore {
    pub fn new() -> Self {
        Self {
            rng: SystemRandom::new(),
            tokens: Vec::new(),
        }
    }

    /// Generate a cryptographically random 32-byte key using `aws-lc-rs`.
    pub fn generate_reconnect_key(&self) -> SecretKey32 {
        let mut bytes = [0u8; 32];
        self.rng
            .fill(&mut bytes)
            .expect("aws-lc-rs SystemRandom failure");
        SecretKey32::new(bytes)
    }

    /// Generate a 32-byte challenge nonce using `aws-lc-rs`.
    pub fn generate_nonce(&self) -> [u8; 32] {
        let mut nonce = [0u8; 32];
        self.rng
            .fill(&mut nonce)
            .expect("aws-lc-rs SystemRandom failure");
        nonce
    }

    /// Issue a one-time bootstrap token valid for [`TOKEN_TTL`] from `now`.
    pub fn issue_token(
        &mut self,
        session_id: Option<u64>,
        force: bool,
        now: Instant,
    ) -> SecretBytes {
        self.prune_expired(now);
        let mut raw = [0u8; 32];
        self.rng
            .fill(&mut raw)
            .expect("aws-lc-rs SystemRandom failure");
        let token = SecretBytes::from_slice(&raw);
        self.tokens.push(TokenEntry {
            token: token.clone(),
            session_id,
            force,
            expires_at: now + TOKEN_TTL,
            used: false,
        });
        token
    }

    /// Validate and consume a presented one-time token in constant time.
    ///
    /// Returns `(target_session_id, force)` on success. Expired, reused, or unknown tokens
    /// all return [`DisconnectReason::AuthRejected`].
    pub fn consume_token(
        &mut self,
        presented: &SecretBytes,
        now: Instant,
    ) -> Result<(Option<u64>, bool), DisconnectReason> {
        let mut matched_idx: Option<usize> = None;
        for (idx, entry) in self.tokens.iter().enumerate() {
            let eq = bool::from(entry.token.ct_eq(presented));
            if eq && !entry.used && now < entry.expires_at {
                matched_idx = Some(idx);
            }
        }
        self.prune_expired(now);
        if let Some(target_idx) = matched_idx {
            // Find and mark/remove using constant-time match again because prune may shift indices.
            if let Some(pos) = self
                .tokens
                .iter()
                .position(|e| !e.used && bool::from(e.token.ct_eq(presented)))
            {
                let mut entry = self.tokens.remove(pos);
                entry.used = true;
                return Ok((entry.session_id, entry.force));
            }
            let _ = target_idx;
        }
        Err(DisconnectReason::AuthRejected)
    }

    fn prune_expired(&mut self, now: Instant) {
        self.tokens.retain(|e| !e.used && now < e.expires_at);
    }
}

impl Default for AuthStore {
    fn default() -> Self {
        Self::new()
    }
}
