//! Atomic operation and aggregate token admission.
//!
//! The same weighted selector used for pooled capacity divides aggregate tokens
//! among eligible operation heads. An operation waiting for its local bucket
//! cannot hold up another lane. Only successful admissions spend weight.

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

use crate::{RequestDeadline, SharedOperationWeights, SmoothWrr};
use crate::routed::OperationKind;

use super::{AdmissionError, BucketState, TOKEN_COST};

struct Rates {
    local: [BucketState; 3],
    aggregate: BucketState,
    selection: SmoothWrr,
    closed: bool,
}

impl Rates {
    fn charge(
        &mut self,
        operation: OperationKind,
        weights: &SharedOperationWeights,
        now: Instant,
    ) -> Option<Duration> {
        let index = operation.index();
        let waits = self.local.each_mut().map(|bucket| bucket.token_wait(now));
        let wait = waits[index].max(self.aggregate.token_wait(now));
        if !wait.is_zero() {
            return Some(wait);
        }
        let ready = std::array::from_fn(|i| {
            waits[i].is_zero() && (i == index || self.local[i].waiters != 0)
        });
        let mut next = self.selection;
        if next.select(ready, weights.load()) != Some(operation) {
            return Some(Duration::ZERO);
        }
        self.selection = next;
        self.local[index].used += TOKEN_COST;
        self.aggregate.used += TOKEN_COST;
        None
    }
}

/// Per-operation FIFO rate limits sharing one aggregate token bucket.
///
/// Admission consumes one operation token and one aggregate token together.
/// Cancellation or expiry while waiting consumes neither. Accepted admissions
/// are not refunded when later routing or transport work fails.
pub struct OperationRateLimiter {
    state: Mutex<Rates>,
    heads: [AsyncMutex<()>; 3],
    changed: Notify,
    weights: Arc<SharedOperationWeights>,
}

struct WaitingHead<'a> {
    limiter: &'a OperationRateLimiter,
    operation: OperationKind,
    pending: bool,
}

impl Drop for WaitingHead<'_> {
    fn drop(&mut self) {
        if self.pending {
            self.limiter
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .local[self.operation.index()]
            .waiters = 0;
        }
        self.limiter.changed.notify_waiters();
    }
}

impl OperationRateLimiter {
    /// Creates one-second burst buckets in [`OperationKind::ALL`] order.
    #[must_use]
    pub fn new(operations: [NonZeroU32; 3], aggregate: NonZeroU32) -> Self {
        let now = Instant::now();
        let bucket = |rate: NonZeroU32| BucketState {
            rate: u128::from(rate.get()),
            used: 0,
            last_update: now,
            waiters: 0,
            closed: false,
        };
        Self {
            state: Mutex::new(Rates {
                local: operations.map(bucket),
                aggregate: bucket(aggregate),
                selection: SmoothWrr::default(),
                closed: false,
            }),
            heads: std::array::from_fn(|_| AsyncMutex::new(())),
            changed: Notify::new(),
            weights: Arc::default(),
        }
    }

    /// Uses the same live weights as the endpoint schedulers.
    #[must_use]
    pub fn with_weights(mut self, weights: Arc<SharedOperationWeights>) -> Self {
        self.weights = weights;
        self
    }

    /// Updates rates in place without replacing pending FIFO queues.
    pub fn update(&self, operations: [NonZeroU32; 3], aggregate: NonZeroU32) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let update = |bucket: &mut BucketState, rate: NonZeroU32| {
            bucket.drain(now);
            bucket.rate = u128::from(rate.get());
            bucket.used = bucket.used.min(bucket.max_used());
        };
        for (bucket, rate) in state.local.iter_mut().zip(operations) {
            update(bucket, rate);
        }
        update(&mut state.aggregate, aggregate);
        drop(state);
        self.changed.notify_waiters();
    }

    /// Permanently closes every bucket and wakes pending admissions.
    pub fn close(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed = true;
        self.changed.notify_waiters();
    }

    /// Consumes both tokens if no queued caller precedes this request.
    ///
    /// Returns `false` when pacing is necessary and feasible within the deadline.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] after closure, [`AdmissionError::Expired`]
    /// at expiry, or [`AdmissionError::RateLimited`] for an infeasible backlog.
    pub fn try_acquire(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<bool, AdmissionError> {
        let head = self.heads[operation.index()].try_lock().ok();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        deadline.check().map_err(|_| AdmissionError::Expired)?;
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        let now = Instant::now();
        if head.is_some() && state.charge(operation, &self.weights, now).is_none() {
            let waiting = state.local.iter().any(|bucket| bucket.waiters > 0);
            drop(state);
            if waiting {
                self.changed.notify_waiters();
            }
            return Ok(true);
        }
        let wait = state.local[operation.index()]
            .estimated_wait_for_new_arrival(now)
            .max(state.aggregate.estimated_wait_for_new_arrival(now));
        if now
            .checked_add(wait)
            .is_none_or(|ready| ready >= deadline.expires_at())
        {
            return Err(AdmissionError::RateLimited);
        }
        Ok(false)
    }

    /// Waits for both limits, preserving FIFO order among eligible admissions.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] after closure, [`AdmissionError::Expired`]
    /// at expiry, or [`AdmissionError::RateLimited`] if tokens cannot arrive in time.
    pub async fn acquire(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<(), AdmissionError> {
        if self.try_acquire(operation, deadline)? {
            return Ok(());
        }
        let _head = deadline
            .run(self.heads[operation.index()].lock())
            .await
            .map_err(|_| AdmissionError::Expired)?;
        let mut head = WaitingHead {
            limiter: self,
            operation,
            pending: true,
        };
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (now, wait, joined) = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                deadline.check().map_err(|_| AdmissionError::Expired)?;
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                let now = Instant::now();
                let Some(wait) = state.charge(operation, &self.weights, now) else {
                    state.local[operation.index()].waiters = 0;
                    head.pending = false;
                    return Ok(());
                };
                let joined = state.local[operation.index()].waiters == 0;
                state.local[operation.index()].waiters = 1;
                (now, wait, joined)
            };
            if joined {
                self.changed.notify_waiters();
                continue;
            }
            if wait.is_zero() {
                deadline
                    .run(changed)
                    .await
                    .map_err(|_| AdmissionError::Expired)?;
                continue;
            }
            let ready_at = now.checked_add(wait).ok_or(AdmissionError::RateLimited)?;
            if ready_at >= deadline.expires_at() {
                return Err(AdmissionError::RateLimited);
            }
            tokio::select! {
                () = tokio::time::sleep_until(ready_at) => {}
                () = &mut changed => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn aggregate_capacity_follows_weights_even_when_low_weight_heads_poll_first() {
        let limiter = OperationRateLimiter::new(
            [NonZeroU32::new(100).unwrap(); 3],
            NonZeroU32::new(1).unwrap(),
        );
        let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        limiter
            .acquire(OperationKind::Accounting, deadline)
            .await
            .unwrap();
        let mut heads = OperationKind::ALL.map(|op| Box::pin(limiter.acquire(op, deadline)));
        let mut counts = [0; 3];
        for _ in 0..14 {
            for head in &mut heads {
                assert!(futures::poll!(head).is_pending());
            }
            tokio::time::advance(Duration::from_secs(1)).await;
            let mut dispatched = 0;
            for i in (0..3).rev() {
                if let std::task::Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                    result.unwrap();
                    counts[i] += 1;
                    dispatched += 1;
                    heads[i] = Box::pin(limiter.acquire(OperationKind::ALL[i], deadline));
                }
            }
            assert_eq!(dispatched, 1);
        }
        assert_eq!(counts, [8, 4, 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_and_cancelled_local_waits_preserve_aggregate_capacity() {
        for cancel in [false, true] {
            let four = NonZeroU32::new(4).unwrap();
            let limiter =
                OperationRateLimiter::new([NonZeroU32::new(1).unwrap(), four, four], four);
            let deadline = RequestDeadline::after(std::time::Duration::from_secs(10)).unwrap();
            assert!(limiter
                .try_acquire(OperationKind::Authentication, deadline)
                .unwrap());
            if cancel {
                let mut waiting =
                    Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
                assert!(futures::poll!(&mut waiting).is_pending());
                drop(waiting);
            } else {
                assert_eq!(
                    limiter
                        .acquire(
                            OperationKind::Authentication,
                            RequestDeadline::after(Duration::from_millis(100)).unwrap()
                        )
                        .await,
                    Err(AdmissionError::RateLimited)
                );
            }
            for _ in 0..3 {
                assert!(
                    limiter
                        .try_acquire(OperationKind::Accounting, deadline)
                        .unwrap(),
                    "a rejected local wait spent an aggregate token"
                );
            }
            assert!(!limiter
                .try_acquire(OperationKind::Authorization, deadline)
                .unwrap());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expiration_during_a_wait_spends_neither_replenished_bucket() {
        let four = NonZeroU32::new(4).unwrap();
        let limiter = OperationRateLimiter::new([NonZeroU32::new(1).unwrap(), four, four], four);
        let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap());
        let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut waiting).is_pending());
        for _ in 0..3 {
            assert!(limiter
                .try_acquire(OperationKind::Accounting, deadline)
                .unwrap());
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(waiting.await, Err(AdmissionError::Expired));
        let probe = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, probe)
            .unwrap());
        for _ in 0..3 {
            assert!(
                limiter
                    .try_acquire(OperationKind::Accounting, probe)
                    .unwrap(),
                "expiry charged the replenished aggregate bucket"
            );
        }
        assert!(!limiter
            .try_acquire(OperationKind::Authorization, probe)
            .unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_an_aggregate_wait_preserves_operation_capacity() {
        let four = NonZeroU32::new(4).unwrap();
        let rates = [NonZeroU32::new(1).unwrap(), four, four];
        let limiter = OperationRateLimiter::new(rates, four);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        for _ in 0..4 {
            assert!(limiter
                .try_acquire(OperationKind::Accounting, deadline)
                .unwrap());
        }
        let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(waiting);
        limiter.update(rates, NonZeroU32::new(8).unwrap());
        assert!(
            limiter
                .try_acquire(OperationKind::Authentication, deadline)
                .unwrap(),
            "the cancelled aggregate wait spent the operation token"
        );
        for _ in 0..3 {
            assert!(limiter
                .try_acquire(OperationKind::Authorization, deadline)
                .unwrap());
        }
        assert!(!limiter
            .try_acquire(OperationKind::Authorization, deadline)
            .unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn lowering_an_operation_rate_releases_its_aggregate_turn() {
        let four = NonZeroU32::new(4).unwrap();
        let limiter = OperationRateLimiter::new([four; 3], four);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        for operation in [
            OperationKind::Authentication,
            OperationKind::Authentication,
            OperationKind::Accounting,
            OperationKind::Accounting,
        ] {
            assert!(limiter.try_acquire(operation, deadline).unwrap());
        }
        let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        assert!(futures::poll!(&mut auth).is_pending());
        let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
        assert!(futures::poll!(&mut accounting).is_pending());
        limiter.update([NonZeroU32::new(1).unwrap(), four, four], four);
        assert!(futures::poll!(&mut auth).is_pending());
        assert!(futures::poll!(&mut accounting).is_pending());
        tokio::time::advance(Duration::from_millis(250)).await;
        assert!(matches!(futures::poll!(&mut accounting), std::task::Poll::Ready(Ok(()))));
        assert!(futures::poll!(&mut auth).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn close_wakes_operation_and_aggregate_waiters_without_spending_tokens() {
        let one = NonZeroU32::new(1).unwrap();
        let limiter = OperationRateLimiter::new([one; 3], one);
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap());
        let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
        let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
        assert!(futures::poll!(&mut auth).is_pending());
        assert!(futures::poll!(&mut accounting).is_pending());
        limiter.close();
        assert_eq!(auth.await, Err(AdmissionError::Closed));
        assert_eq!(accounting.await, Err(AdmissionError::Closed));
        let state = &limiter.state.lock().unwrap().local[OperationKind::Accounting.index()];
        assert_eq!(state.used, 0);
        assert_eq!(state.waiters, 0);
    }
}
