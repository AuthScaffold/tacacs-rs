//! Atomic operation and aggregate token admission.
//!
//! An operation waiter reaches its own FIFO head before joining the aggregate
//! FIFO. Both buckets are charged under the same critical section. A slow
//! operation therefore cannot reserve aggregate tokens while waiting for its
//! own rate allowance. A rate update that makes that operation ineligible
//! releases its aggregate turn before waiting again.

use std::num::NonZeroU32;
use std::sync::PoisonError;

use tokio::time::Instant;

use crate::RequestDeadline;
use crate::routed::OperationKind;

use super::{AdmissionError, LimiterWaiterGuard, RateLimiter, TOKEN_COST};

/// Per-operation FIFO rate limits sharing one aggregate token bucket.
///
/// Admission consumes one operation token and one aggregate token together.
/// Cancellation or expiry while waiting consumes neither. Accepted admissions
/// are not refunded when later routing or transport work fails.
pub struct OperationRateLimiter {
    operations: [RateLimiter; 3],
    aggregate: RateLimiter,
}

impl OperationRateLimiter {
    /// Creates one-second burst buckets in [`OperationKind::ALL`] order.
    #[must_use]
    pub fn new(operations: [NonZeroU32; 3], aggregate: NonZeroU32) -> Self {
        Self {
            operations: operations.map(RateLimiter::new),
            aggregate: RateLimiter::new(aggregate),
        }
    }

    /// Updates rates in place without replacing pending FIFO queues.
    pub fn update(&self, operations: [NonZeroU32; 3], aggregate: NonZeroU32) {
        for (limiter, rate) in self.operations.iter().zip(operations) {
            limiter.update(rate);
        }
        self.aggregate.update(aggregate);
    }

    /// Permanently closes every bucket and wakes pending admissions.
    pub fn close(&self) {
        for limiter in &self.operations {
            limiter.close();
        }
        self.aggregate.close();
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
        let mut local = self.operations[operation.index()]
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut aggregate = self
            .aggregate
            .0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        deadline.check().map_err(|_| AdmissionError::Expired)?;
        if local.closed || aggregate.closed {
            return Err(AdmissionError::Closed);
        }
        let now = Instant::now();
        if local.waiters == 0
            && aggregate.waiters == 0
            && local.token_wait(now).is_zero()
            && aggregate.token_wait(now).is_zero()
        {
            local.used += TOKEN_COST;
            aggregate.used += TOKEN_COST;
            return Ok(true);
        }
        let wait = local
            .estimated_wait_for_new_arrival(now)
            .max(aggregate.estimated_wait_for_new_arrival(now));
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
        let local = &self.operations[operation.index()].0;
        let mut local_waiter = Self::register_waiter(local)?;
        let _local_turn = deadline
            .run(local.queue.lock())
            .await
            .map_err(|_| AdmissionError::Expired)?;
        loop {
            self.wait_for_capacity(operation, deadline, None).await?;
            let mut aggregate_waiter = Self::register_waiter(&self.aggregate.0)?;
            let _aggregate_turn = deadline
                .run(self.aggregate.0.queue.lock())
                .await
                .map_err(|_| AdmissionError::Expired)?;
            if self
                .wait_for_capacity(
                    operation,
                    deadline,
                    Some((&mut local_waiter, &mut aggregate_waiter)),
                )
                .await?
            {
                return Ok(());
            }
        }
    }

    fn register_waiter(limiter: &super::Limiter) -> Result<LimiterWaiterGuard<'_>, AdmissionError> {
        let mut state = limiter.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        state.waiters += 1;
        Ok(LimiterWaiterGuard(Some(limiter)))
    }

    async fn wait_for_capacity(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
        mut turns: Option<(&mut LimiterWaiterGuard<'_>, &mut LimiterWaiterGuard<'_>)>,
    ) -> Result<bool, AdmissionError> {
        let local = &self.operations[operation.index()].0;
        loop {
            let local_changed = local.changed.notified();
            let aggregate_changed = self.aggregate.0.changed.notified();
            tokio::pin!(local_changed, aggregate_changed);
            local_changed.as_mut().enable();
            aggregate_changed.as_mut().enable();
            let (now, wait) = {
                let mut operation = local.state.lock().unwrap_or_else(PoisonError::into_inner);
                let mut aggregate = self
                    .aggregate
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                deadline.check().map_err(|_| AdmissionError::Expired)?;
                if operation.closed || aggregate.closed {
                    return Err(AdmissionError::Closed);
                }
                let now = Instant::now();
                let local_wait = operation.token_wait(now);
                let wait = if let Some((local_turn, aggregate_turn)) = turns.as_mut() {
                    if !local_wait.is_zero() {
                        return Ok(false);
                    }
                    let global_wait = aggregate.token_wait(now);
                    if global_wait.is_zero() {
                        operation.used += TOKEN_COST;
                        aggregate.used += TOKEN_COST;
                        local_turn.charged(&mut operation);
                        aggregate_turn.charged(&mut aggregate);
                        return Ok(true);
                    }
                    global_wait
                } else {
                    if local_wait.is_zero() {
                        return Ok(true);
                    }
                    local_wait
                };
                (now, wait)
            };
            let ready_at = now.checked_add(wait).ok_or(AdmissionError::RateLimited)?;
            if ready_at >= deadline.expires_at() {
                return Err(AdmissionError::RateLimited);
            }
            tokio::select! {
                () = tokio::time::sleep_until(ready_at) => {}
                () = &mut local_changed => {}
                () = &mut aggregate_changed => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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
        let state = limiter.operations[OperationKind::Accounting.index()]
            .0
            .state
            .lock()
            .unwrap();
        assert_eq!(state.used, 0);
        assert_eq!(state.waiters, 0);
    }
}
