//! Token accounting for weighted dispatch.

use std::num::NonZeroU32;
use std::time::Duration;

use tokio::time::Instant;

// Track debt in packet-nanoseconds so partial replenishment survives polling.
const TOKEN_COST: u128 = 1_000_000_000;

pub(super) struct TokenBucket {
    rate: u128,
    used: u128,
    last_update: Instant,
}

impl TokenBucket {
    pub(super) fn new(rate: NonZeroU32, now: Instant) -> Self {
        Self {
            rate: u128::from(rate.get()),
            used: 0,
            last_update: now,
        }
    }

    pub(super) fn update(&mut self, rate: NonZeroU32, now: Instant) {
        self.drain(now);
        self.rate = u128::from(rate.get());
        self.used = self.used.min(self.max_used());
    }

    const fn max_used(&self) -> u128 {
        self.rate * TOKEN_COST
    }

    fn drain(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_update).as_nanos();
        self.used = self.used.saturating_sub(elapsed.saturating_mul(self.rate));
        self.last_update = now;
    }

    /// Commit a token only after a successful capacity grant.
    pub(super) fn charge(&mut self) {
        self.used += TOKEN_COST;
    }

    pub(super) fn token_wait(&mut self, now: Instant) -> Duration {
        self.drain(now);
        let needed = self.used + TOKEN_COST;
        if needed <= self.max_used() {
            return Duration::ZERO;
        }
        let excess = needed - self.max_used();
        let wait_nanos = u64::try_from(excess.div_ceil(self.rate)).unwrap_or(u64::MAX);
        Duration::from_nanos(wait_nanos)
    }
}
