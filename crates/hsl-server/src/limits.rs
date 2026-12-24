use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Default cap on concurrent unauthenticated TCP fallback connections.
pub const DEFAULT_MAX_UNAUTH_TCP: usize = 32;

/// Default sliding window for authentication failure rate limiting.
pub const DEFAULT_AUTH_WINDOW: Duration = Duration::from_secs(60);

/// Default maximum authentication failures allowed per IP within [`DEFAULT_AUTH_WINDOW`].
pub const DEFAULT_MAX_AUTH_FAILURES: usize = 5;

/// Tracks concurrent unauthenticated TCP connections with an RAII guard.
#[derive(Clone)]
pub struct UnauthConnLimiter {
    active: Arc<AtomicUsize>,
    max: usize,
}

impl UnauthConnLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Try to acquire one slot; returns `None` when at capacity.
    pub fn try_acquire(&self) -> Option<UnauthConnGuard> {
        let mut current = self.active.load(Ordering::SeqCst);
        loop {
            if current >= self.max {
                return None;
            }
            match self.active.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(UnauthConnGuard {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Default for UnauthConnLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_UNAUTH_TCP)
    }
}

/// Releases one slot from [`UnauthConnLimiter`] when dropped (after auth succeeds or connection ends).
pub struct UnauthConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for UnauthConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Per-IP sliding-window authentication failure rate limiter.
pub struct AuthRateLimiter {
    window: Duration,
    max_failures: usize,
    failures: HashMap<IpAddr, VecDeque<Instant>>,
}

impl AuthRateLimiter {
    pub fn new(window: Duration, max_failures: usize) -> Self {
        Self {
            window,
            max_failures,
            failures: HashMap::new(),
        }
    }

    /// Returns `true` if `ip` is currently allowed to attempt authentication.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.prune_ip(ip, now);
        self.failures
            .get(&ip)
            .map(|q| q.len() < self.max_failures)
            .unwrap_or(true)
    }

    /// Record a failed authentication attempt for `ip`.
    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        self.prune_ip(ip, now);
        self.failures.entry(ip).or_default().push_back(now);
    }

    /// Clear failure history on successful authentication.
    pub fn record_success(&mut self, ip: IpAddr) {
        self.failures.remove(&ip);
    }

    fn prune_ip(&mut self, ip: IpAddr, now: Instant) {
        if let Some(q) = self.failures.get_mut(&ip) {
            while let Some(&front) = q.front() {
                if now.saturating_duration_since(front) >= self.window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.is_empty() {
                self.failures.remove(&ip);
            }
        }
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_AUTH_WINDOW, DEFAULT_MAX_AUTH_FAILURES)
    }
}
