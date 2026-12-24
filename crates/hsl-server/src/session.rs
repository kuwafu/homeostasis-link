use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use hsl_proto::{DisconnectReason, SecretKey32, verify_challenge};
use tokio::sync::oneshot;

use crate::error::ServerError;

/// Maximum concurrent sessions allowed per user daemon.
pub const MAX_SESSIONS: usize = 16;

/// Public session summary returned by `--list` (contains zero secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub session_id: u64,
    pub created_at_secs: u64,
    pub attached: bool,
    pub key_generation: u64,
    pub conn_seq: u64,
}

/// Credentials returned to a newly attached client.
pub struct AttachGrant {
    pub session_id: u64,
    pub key_generation: u64,
    pub conn_seq: u64,
    pub reconnect_key: SecretKey32,
    pub kick_rx: oneshot::Receiver<DisconnectReason>,
}

struct SessionRecord {
    session_id: u64,
    created_at_secs: u64,
    key_generation: u64,
    conn_seq: u64,
    reconnect_key: SecretKey32,
    kick_tx: Option<oneshot::Sender<DisconnectReason>>,
}

/// Manages up to [`MAX_SESSIONS`] sessions, generation-scoped `reconnect_key`s,
/// and the two strict conflict-resolution policies.
pub struct SessionManager {
    next_id: u64,
    sessions: HashMap<u64, SessionRecord>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            sessions: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Create a new session with generation 1 and a fresh `reconnect_key`.
    pub fn create_session(
        &mut self,
        reconnect_key: SecretKey32,
    ) -> Result<AttachGrant, ServerError> {
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ServerError::MaxSessionsReached(MAX_SESSIONS));
        }
        let session_id = self.next_id;
        self.next_id += 1;
        let (kick_tx, kick_rx) = oneshot::channel();
        let created_at_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        self.sessions.insert(
            session_id,
            SessionRecord {
                session_id,
                created_at_secs,
                key_generation: 1,
                conn_seq: 1,
                reconnect_key: reconnect_key.clone(),
                kick_tx: Some(kick_tx),
            },
        );

        Ok(AttachGrant {
            session_id,
            key_generation: 1,
            conn_seq: 1,
            reconnect_key,
            kick_rx,
        })
    }

    /// Attach using a separate SSH one-time token.
    ///
    /// Conflict policy:
    /// - If another client is currently attached and `force == false`, returns
    ///   [`DisconnectReason::SessionConflict`] (default deny).
    /// - If `force == true` (`--force` / `-d`), kicks the old client with
    ///   [`DisconnectReason::ReplacedByNewClient`], bumps `key_generation`, and rotates `reconnect_key`.
    pub fn attach_with_token(
        &mut self,
        session_id: u64,
        force: bool,
        new_reconnect_key: SecretKey32,
    ) -> Result<AttachGrant, DisconnectReason> {
        let rec = self
            .sessions
            .get_mut(&session_id)
            .ok_or(DisconnectReason::NotFound)?;

        if rec.kick_tx.is_some() && !force {
            return Err(DisconnectReason::SessionConflict);
        }

        if let Some(old_tx) = rec.kick_tx.take() {
            let _ = old_tx.send(DisconnectReason::ReplacedByNewClient);
        }

        rec.key_generation += 1;
        rec.conn_seq = 1;
        rec.reconnect_key = new_reconnect_key.clone();
        let (kick_tx, kick_rx) = oneshot::channel();
        rec.kick_tx = Some(kick_tx);

        Ok(AttachGrant {
            session_id,
            key_generation: rec.key_generation,
            conn_seq: rec.conn_seq,
            reconnect_key: new_reconnect_key,
            kick_rx,
        })
    }

    /// Reconnect using the same generation `reconnect_key` and HMAC challenge proof.
    ///
    /// Conflict policy: highest `conn_seq` automatically replaces the older connection.
    pub fn reconnect_with_proof(
        &mut self,
        session_id: u64,
        key_generation: u64,
        conn_seq: u64,
        nonce: &[u8; 32],
        proof: &[u8; 32],
    ) -> Result<oneshot::Receiver<DisconnectReason>, DisconnectReason> {
        let rec = self
            .sessions
            .get_mut(&session_id)
            .ok_or(DisconnectReason::NotFound)?;

        if key_generation != rec.key_generation {
            return Err(DisconnectReason::AuthRejected);
        }
        verify_challenge(
            &rec.reconnect_key,
            nonce,
            session_id,
            key_generation,
            conn_seq,
            proof,
        )
        .map_err(|_| DisconnectReason::AuthRejected)?;

        if conn_seq <= rec.conn_seq {
            return Err(DisconnectReason::AuthRejected);
        }

        if let Some(old_tx) = rec.kick_tx.take() {
            let _ = old_tx.send(DisconnectReason::ReplacedByNewClient);
        }
        rec.conn_seq = conn_seq;
        let (kick_tx, kick_rx) = oneshot::channel();
        rec.kick_tx = Some(kick_tx);
        Ok(kick_rx)
    }

    /// Mark the active connection detached without destroying the session.
    ///
    /// Requires both `key_generation` and `conn_seq` to match so a kicked older
    /// connection (e.g. gen=1, conn_seq=1) cannot clear a `--force` takeover
    /// (gen=2, conn_seq=1).
    pub fn mark_detached(&mut self, session_id: u64, key_generation: u64, conn_seq: u64) {
        if let Some(rec) = self.sessions.get_mut(&session_id)
            && rec.key_generation == key_generation
            && rec.conn_seq == conn_seq
        {
            rec.kick_tx = None;
        }
    }

    /// Remove a session only if both `key_generation` and `conn_seq` match the active connection.
    pub fn remove_if_current(
        &mut self,
        session_id: u64,
        key_generation: u64,
        conn_seq: u64,
    ) -> bool {
        if let Some(rec) = self.sessions.get(&session_id)
            && rec.key_generation == key_generation
            && rec.conn_seq == conn_seq
        {
            self.sessions.remove(&session_id);
            return true;
        }
        false
    }

    /// Returns `true` if `(key_generation, conn_seq)` is still the active owner of `session_id`.
    pub fn is_current(&self, session_id: u64, key_generation: u64, conn_seq: u64) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|rec| rec.key_generation == key_generation && rec.conn_seq == conn_seq)
    }

    /// Remove `session_id` only if it currently has no attached client (`kick_tx.is_none()`).
    pub fn remove_if_detached(&mut self, session_id: u64) -> bool {
        if self
            .sessions
            .get(&session_id)
            .is_some_and(|rec| rec.kick_tx.is_none())
        {
            self.sessions.remove(&session_id);
            return true;
        }
        false
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let mut items: Vec<SessionInfo> = self
            .sessions
            .values()
            .map(|r| SessionInfo {
                session_id: r.session_id,
                created_at_secs: r.created_at_secs,
                attached: r.kick_tx.is_some(),
                key_generation: r.key_generation,
                conn_seq: r.conn_seq,
            })
            .collect();
        items.sort_by_key(|i| i.session_id);
        items
    }

    /// Terminate and remove a session by ID, notifying any attached client.
    pub fn kill_session(&mut self, session_id: u64) -> bool {
        if let Some(mut rec) = self.sessions.remove(&session_id) {
            if let Some(tx) = rec.kick_tx.take() {
                let _ = tx.send(DisconnectReason::SessionEnded);
            }
            true
        } else {
            false
        }
    }

    /// Notify all attached clients with [`DisconnectReason::ServerShutdown`] and clear sessions.
    pub fn shutdown_all(&mut self) -> usize {
        let count = self.sessions.len();
        for (_id, mut rec) in self.sessions.drain() {
            if let Some(tx) = rec.kick_tx.take() {
                let _ = tx.send(DisconnectReason::ServerShutdown);
            }
        }
        count
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}
