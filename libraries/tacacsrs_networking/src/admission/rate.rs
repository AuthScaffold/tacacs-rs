//! Standalone FIFO limiter and the token accounting shared with weighted dispatch.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

use crate::RequestDeadline;
use super::AdmissionError;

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

    fn try_take(&mut self, now: Instant) -> Result<(), Duration> {
        let wait = self.token_wait(now);
        if wait.is_zero() {
            self.charge();
            Ok(())
        } else {
            Err(wait)
        }
    }

    /// Commit a token only after a successful capacity grant.
    pub(super) fn charge(&mut self) {
        self.used += TOKEN_COST;
    }

    pub(super) fn token_wait(&mut self, now: Instant) -> Duration {
        self.wait_behind(now, 0)
    }

    fn wait_behind(&mut self, now: Instant, waiters: usize) -> Duration {
        self.drain(now);
        let needed = self.used + TOKEN_COST * (waiters as u128 + 1);
        if needed <= self.max_used() {
            return Duration::ZERO;
        }
        let excess = needed - self.max_used();
        let wait_nanos = u64::try_from(excess.div_ceil(self.rate)).unwrap_or(u64::MAX);
        Duration::from_nanos(wait_nanos)
    }
}

struct LimiterState {
    bucket: TokenBucket,
    waiters: usize,
    closed: bool,
}

struct Limiter {
    queue: AsyncMutex<()>,
    state: Mutex<LimiterState>,
    changed: Notify,
}

struct LimiterWaiterGuard<'limiter>(Option<&'limiter Limiter>);

impl LimiterWaiterGuard<'_> {
    // Commit the token and remove its pending demand under the same lock.
    // Drop only owns the cancellation path after this point.
    fn charged(&mut self, state: &mut LimiterState) {
        state.waiters -= 1;
        self.0 = None;
    }
}

impl Drop for LimiterWaiterGuard<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        super::BEFORE_WAITER_DROP.with(|hook| {
            if let Some(check) = hook.take() {
                check();
            }
        });
        let Some(limiter) = self.0 else {
            return;
        };
        let mut state = limiter
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.waiters = state.waiters.saturating_sub(1);
    }
}

/// Shared FIFO token-bucket rate limiter with a one-second burst window.
///
/// Clones share token state and waiter order. Tasks that exceed the immediate
/// burst capacity wait in FIFO order until tokens drain or their
/// [`RequestDeadline`] expires. Dropping a waiting future releases its queue
/// position without consuming tokens.
#[derive(Clone)]
pub struct RateLimiter(Arc<Limiter>);

impl RateLimiter {
    /// Creates a rate limiter that permits `rate_per_second` operations per
    /// second with a one-second burst capacity.
    #[must_use]
    pub fn new(rate_per_second: NonZeroU32) -> Self {
        Self(Arc::new(Limiter {
            queue: AsyncMutex::new(()),
            state: Mutex::new(LimiterState {
                bucket: TokenBucket::new(rate_per_second, Instant::now()),
                waiters: 0,
                closed: false,
            }),
            changed: Notify::new(),
        }))
    }

    /// Permanently rejects new acquisitions and wakes pending waiters.
    pub fn close(&self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
        self.0.changed.notify_waiters();
    }

    /// Updates the steady rate and one-second burst ceiling in place.
    pub fn update(&self, rate_per_second: NonZeroU32) {
        {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.bucket.update(rate_per_second, Instant::now());
        }
        self.0.changed.notify_waiters();
    }

    /// Attempts to consume one burst token synchronously without awaiting.
    ///
    /// Returns `Ok(true)` if a token was consumed immediately (no waiters ahead
    /// and burst capacity available), `Ok(false)` if pacing wait is required
    /// and feasible within `deadline`, or an [`AdmissionError`] when closed or
    /// when existing backlog already exceeds `deadline`.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] when closed or [`AdmissionError::Expired`]
    /// when `deadline` has elapsed or cannot cover the current waiter backlog.
    pub fn try_acquire(&self, deadline: RequestDeadline) -> Result<bool, AdmissionError> {
        deadline.check().map_err(|_| AdmissionError::Expired)?;
        let now = Instant::now();
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        let waiters = state.waiters;
        let min_wait = if waiters == 0 {
            match state.bucket.try_take(now) {
                Ok(()) => return Ok(true),
                Err(wait) => wait,
            }
        } else {
            state.bucket.wait_behind(now, waiters)
        };
        let ready_at = now.checked_add(min_wait).ok_or(AdmissionError::Expired)?;
        if ready_at >= deadline.expires_at() {
            return Err(AdmissionError::Expired);
        }
        Ok(false)
    }

    /// Acquires one token, pacing in FIFO order when the burst window is full.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] when the limiter is closed or
    /// [`AdmissionError::Expired`] when the next token will not arrive before
    /// `deadline`.
    pub async fn acquire(&self, deadline: RequestDeadline) -> Result<(), AdmissionError> {
        if self.try_acquire(deadline)? {
            return Ok(());
        }
        {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return Err(AdmissionError::Closed);
            }
            state.waiters += 1;
        }
        let mut waiter = LimiterWaiterGuard(Some(&self.0));
        let _turn = deadline
            .run(self.0.queue.lock())
            .await
            .map_err(|_| AdmissionError::Expired)?;
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                deadline.check().map_err(|_| AdmissionError::Expired)?;
                match state.bucket.try_take(Instant::now()) {
                    Ok(()) => {
                        waiter.charged(&mut state);
                        return Ok(());
                    }
                    Err(wait) => wait,
                }
            };
            let ready_at = Instant::now()
                .checked_add(wait)
                .ok_or(AdmissionError::Expired)?;
            if ready_at >= deadline.expires_at() {
                return Err(AdmissionError::Expired);
            }
            tokio::select! {
                () = tokio::time::sleep_until(ready_at) => {}
                () = &mut changed => {}
            }
        }
    }
}
