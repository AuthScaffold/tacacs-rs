//! Bounded FIFO concurrency and token-bucket rate admission shared across routing generations.

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time::Instant;

use crate::RequestDeadline;

/// Read-only admission gauges and lifetime rejection counters for one shared pool.
///
/// Clones and limit updates retain the same totals. Taking a snapshot reads
/// current gauges without changing reservation or waiter state.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Reserved concurrency slots currently held.
    pub active: u64,
    /// Pending FIFO reservations waiting for an active slot.
    pub queued: u64,
    /// Reservations rejected because the pending queue reached its configured limit.
    pub queue_full_rejections: u64,
    /// Requests sent to an alternate for setup or dispatch because another pool was busy.
    pub capacity_spillovers: u64,
    /// Requests refused a wire wait, regardless of subsequent alternate selection.
    pub wire_wait_refusals: u64,
    /// Admission attempts and queued waits whose deadline expired before admission.
    pub wait_expiries: u64,
}

struct State {
    active_limit: usize,
    queued_limit: usize,
    closed: bool,
    active: usize,
    next_ticket: u64,
    pending: VecDeque<u64>,
    queue_full_rejections: u64,
}

struct Pool {
    state: Mutex<State>,
    changed: Notify,
    wait_expiries: AtomicU64,
}

impl Pool {
    fn record_expiry(&self) -> AdmissionError {
        self.wait_expiries.fetch_add(1, Ordering::Relaxed);
        AdmissionError::Expired
    }
}

/// Shared active capacity with a bounded FIFO pending queue.
///
/// Clones share capacity. Keep this pool across catalog replacements. Reducing
/// either limit retains existing active requests and waiters. New waiters are
/// rejected when the pending count reaches the queued limit. New admissions
/// wait until the active count is below the active limit.
#[derive(Clone)]
pub struct AdmissionPool(Arc<Pool>);

impl AdmissionPool {
    /// Creates a pool with independent active and queued limits.
    ///
    /// A zero queued limit permits only immediate admission. A zero active
    /// limit pauses admission; requests can still reserve available queue space.
    #[must_use]
    pub fn new(active_limit: usize, queued_limit: usize) -> Self {
        Self(Arc::new(Pool {
            state: Mutex::new(State {
                active_limit,
                queued_limit,
                active: 0,
                next_ticket: 0,
                pending: VecDeque::new(),
                closed: false,
                queue_full_rejections: 0,
            }),
            changed: Notify::new(),
            wait_expiries: AtomicU64::new(0),
        }))
    }

    /// Reads current gauges and lifetime rejection totals.
    #[must_use]
    pub fn snapshot(&self) -> AdmissionSnapshot {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AdmissionSnapshot {
            active: u64::try_from(state.active).unwrap_or(u64::MAX),
            queued: u64::try_from(state.pending.len()).unwrap_or(u64::MAX),
            capacity_spillovers: 0,
            wire_wait_refusals: 0,
            queue_full_rejections: state.queue_full_rejections,
            wait_expiries: self.0.wait_expiries.load(Ordering::Relaxed),
        }
    }

    /// Permanently rejects new reservations and wakes pending waiters.
    pub fn close(&self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
        self.0.changed.notify_waiters();
    }

    /// Updates both limits atomically without discarding active work or waiters.
    pub fn update(&self, active_limit: usize, queued_limit: usize) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_limit = active_limit;
        state.queued_limit = queued_limit;
        drop(state);
        self.0.changed.notify_waiters();
    }

    /// Admits a request or waits in the bounded queue until its deadline.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Full`] for overload or [`AdmissionError::Expired`]
    /// when the request budget is exhausted. Cancellation removes the waiter.
    pub async fn acquire(
        &self,
        deadline: RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.reserve(deadline)?.wait().await
    }

    /// Reserves active or pending capacity before creating a request task.
    ///
    /// # Errors
    /// Returns overload or expiry without allocating an unbounded waiter.
    pub fn reserve(
        &self,
        deadline: RequestDeadline,
    ) -> Result<AdmissionReservation, AdmissionError> {
        deadline.check().map_err(|_| self.0.record_expiry())?;
        let ticket = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.pending.is_empty() && state.active < state.active_limit {
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                state.active += 1;
                return Ok(AdmissionReservation {
                    deadline,
                    slot: ReservedSlot::Active(AdmissionPermit(Arc::clone(&self.0))),
                });
            }
            if state.closed {
                return Err(AdmissionError::Closed);
            }
            if state.pending.len() >= state.queued_limit {
                state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                return Err(AdmissionError::Full);
            }
            let ticket = state.next_ticket;
            state.next_ticket = state.next_ticket.wrapping_add(1);
            state.pending.push_back(ticket);
            ticket
        };
        Ok(AdmissionReservation {
            deadline,
            slot: ReservedSlot::Pending(PendingRequest {
                pool: Arc::clone(&self.0),
                ticket,
                deadline,
                queued: true,
                expired: false,
            }),
        })
    }
}

enum ReservedSlot {
    Active(AdmissionPermit),
    Pending(PendingRequest),
}

/// Owns bounded capacity even before its wait future is polled.
pub struct AdmissionReservation {
    deadline: RequestDeadline,
    slot: ReservedSlot,
}

impl AdmissionReservation {
    /// Waits for an active slot until the original reservation deadline.
    ///
    /// # Errors
    /// Returns expiry and releases the reservation when its budget is exhausted.
    pub async fn wait(self) -> Result<AdmissionPermit, AdmissionError> {
        let deadline = self.deadline;
        self.wait_until(deadline).await
    }

    /// Applies an earlier expiry without extending the reservation budget.
    ///
    /// # Errors
    /// Returns expiry if either deadline is exhausted before admission.
    pub async fn wait_until(
        self,
        deadline: RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        let deadline = RequestDeadline::at(deadline.expires_at().min(self.deadline.expires_at()));
        match self.slot {
            ReservedSlot::Active(permit) => {
                if deadline.check().is_err() {
                    return Err(permit.0.record_expiry());
                }
                if permit
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .closed
                {
                    return Err(AdmissionError::Closed);
                }
                Ok(permit)
            }
            ReservedSlot::Pending(mut waiting) => {
                waiting.deadline = deadline;
                if deadline.check().is_err() {
                    waiting.expired = true;
                    return Err(waiting.pool.record_expiry());
                }
                loop {
                    let changed = waiting.pool.changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    if deadline.check().is_err() {
                        waiting.expired = true;
                        return Err(waiting.pool.record_expiry());
                    }
                    {
                        let mut state = waiting
                            .pool
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if deadline.check().is_err() {
                            waiting.expired = true;
                            return Err(waiting.pool.record_expiry());
                        }
                        if state.pending.front() == Some(&waiting.ticket)
                            && state.active < state.active_limit
                        {
                            if state.closed {
                                return Err(AdmissionError::Closed);
                            }
                            state.pending.pop_front();
                            waiting.queued = false;
                            state.active += 1;
                            let wake_next =
                                !state.pending.is_empty() && state.active < state.active_limit;
                            drop(state);
                            if wake_next {
                                waiting.pool.changed.notify_waiters();
                            }
                            return Ok(AdmissionPermit(Arc::clone(&waiting.pool)));
                        }
                        if state.closed {
                            return Err(AdmissionError::Closed);
                        }
                    }
                    if deadline.run(changed).await.is_err() {
                        waiting.expired = true;
                        return Err(waiting.pool.record_expiry());
                    }
                }
            }
        }
    }
}

struct PendingRequest {
    pool: Arc<Pool>,
    ticket: u64,
    deadline: RequestDeadline,
    queued: bool,
    expired: bool,
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if !self.queued {
            return;
        }
        if !self.expired && self.deadline.check().is_err() {
            self.pool.wait_expiries.fetch_add(1, Ordering::Relaxed);
        }
        self.pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending
            .retain(|ticket| *ticket != self.ticket);
        self.pool.changed.notify_waiters();
    }
}

/// Owns one active slot and releases it synchronously on drop.
pub struct AdmissionPermit(Arc<Pool>);

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active -= 1;
        self.0.changed.notify_waiters();
    }
}

/// Admission failed before any request transmission.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AdmissionError {
    /// The pool permanently stopped accepting work.
    Closed,
    /// Immediate admission is unavailable and the pending queue is full.
    Full,
    /// The current rate backlog cannot clear before the still-live deadline.
    RateLimited,
    /// The request budget expired before admission.
    Expired,
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Closed => "The TACACS+ admission pool is closed",
            Self::Full => "The TACACS+ request admission queue is full",
            Self::RateLimited => "The packet rate limit prevents admission before the deadline",
            Self::Expired => "The TACACS+ request deadline expired before admission",
        })
    }
}

impl std::error::Error for AdmissionError {}

const TOKEN_COST: u128 = 1_000_000_000;

mod dispatch;
pub use dispatch::DispatchScheduler;

struct BucketState {
    rate: u128,
    used: u128,
    last_update: Instant,
    waiters: usize,
    closed: bool,
}

impl BucketState {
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
            self.used += TOKEN_COST;
            Ok(())
        } else {
            Err(wait)
        }
    }

    fn token_wait(&mut self, now: Instant) -> Duration {
        self.drain(now);
        let max_used = self.max_used();
        if self.used + TOKEN_COST <= max_used {
            return Duration::ZERO;
        }
        let excess = (self.used + TOKEN_COST) - max_used;
        let wait_nanos = u64::try_from(excess.div_ceil(self.rate)).unwrap_or(u64::MAX);
        Duration::from_nanos(wait_nanos)
    }

    fn estimated_wait_for_new_arrival(&mut self, now: Instant) -> Duration {
        self.drain(now);
        let max_used = self.max_used();
        let needed = self.used.saturating_add(
            TOKEN_COST.saturating_mul(
                u128::try_from(self.waiters)
                    .unwrap_or(u128::MAX)
                    .saturating_add(1),
            ),
        );
        if needed <= max_used {
            return Duration::ZERO;
        }
        let excess = needed - max_used;
        let wait_nanos = u64::try_from(excess.div_ceil(self.rate)).unwrap_or(u64::MAX);
        Duration::from_nanos(wait_nanos)
    }
}

struct Limiter {
    queue: AsyncMutex<()>,
    state: Mutex<BucketState>,
    changed: Notify,
}

struct LimiterWaiterGuard<'limiter>(Option<&'limiter Limiter>);

impl LimiterWaiterGuard<'_> {
    // Commit the token and remove its pending demand under the same lock.
    // Drop only owns the cancellation path after this point.
    fn charged(&mut self, state: &mut BucketState) {
        state.waiters -= 1;
        self.0 = None;
    }
}

#[cfg(test)]
std::thread_local! {
    static BEFORE_WAITER_DROP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    pub(crate) static BEFORE_ACTIVATION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

impl Drop for LimiterWaiterGuard<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        BEFORE_WAITER_DROP.with(|hook| {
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
            state: Mutex::new(BucketState {
                rate: u128::from(rate_per_second.get()),
                used: 0,
                last_update: Instant::now(),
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
            state.drain(Instant::now());
            state.rate = u128::from(rate_per_second.get());
            let max_used = state.max_used();
            state.used = state.used.min(max_used);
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
        if state.waiters == 0 && state.try_take(now).is_ok() {
            return Ok(true);
        }
        let min_wait = state.estimated_wait_for_new_arrival(now);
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
                match state.try_take(Instant::now()) {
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

struct QueueBudgetState {
    capacity_spillovers: u64,
    wire_wait_refusals: u64,
    queued_limit: usize,
    closed: bool,
    active: usize,
    queued: usize,
    lanes: dispatch::Lanes,
    queue_full_rejections: u64,
}

impl QueueBudgetState {
    fn remove(&mut self, slot: &RequestAdmissionSlot) -> Option<Arc<dispatch::Head>> {
        self.lanes.retire(slot.initial.as_ref()?)
    }
}

struct QueueBudgetInner {
    state: Mutex<QueueBudgetState>,
    wait_expiries: AtomicU64,
}

impl QueueBudgetInner {
    fn record_expiry(&self) -> AdmissionError {
        self.wait_expiries.fetch_add(1, Ordering::Relaxed);
        AdmissionError::Expired
    }
}

/// Work-conserving ingress queue bound and live active execution gauge for one operation.
///
/// Unlike [`AdmissionPool`], active upstream concurrency is governed by physical
/// server connection pools and wire windows rather than a static per-operation
/// active cap. [`OperationQueueBudget`] bounds pending wait-room occupancy
/// (`queued <= queued_limit`) before upstream dispatch while tracking physical
/// `active` executions and lifetime `queue_full_rejections` / `wait_expiries`.
#[derive(Clone)]
pub struct OperationQueueBudget(Arc<QueueBudgetInner>);

impl OperationQueueBudget {
    /// A queued head retains its place after a limit reduction. A retry that
    /// already dispatched can seek a new place under the current limit.
    pub fn allows_waiting(&self) -> bool {
        match with_slot(|slot| slot.phase.load(Ordering::Acquire)) {
            Ok(PHASE_QUEUED) => true,
            Ok(PHASE_WIRE_ACTIVE) | Err(()) => {
                self.0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .queued_limit
                    != 0
            }
            _ => false,
        }
    }

    /// Records a rejection or expiry before the capacity probe could run.
    pub fn record_dispatch_error(&self, error: AdmissionError) {
        match error {
            AdmissionError::Full if !wire_wait_refused() => {
                let mut state = self
                    .0
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // A saved upstream ERROR can still supersede a refused retry.
                let deferred = with_slot(|slot| {
                    if !Arc::ptr_eq(&slot.budget, &self.0) || !slot.charged.load(Ordering::Acquire)
                    {
                        return false;
                    }
                    match slot.phase.load(Ordering::Acquire) {
                        PHASE_WIRE_ACTIVE => {
                            state.wire_wait_refusals = state.wire_wait_refusals.wrapping_add(1);
                        }
                        PHASE_SELECTING_ALTERNATE => {}
                        _ => return false,
                    }
                    slot.phase.store(PHASE_SPILL, Ordering::Release);
                    true
                })
                .unwrap_or(false);
                if !deferred {
                    state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                }
            }
            AdmissionError::Expired => {
                let _ = with_slot(|slot| slot.record_expiry())
                    .unwrap_or_else(|_| self.0.record_expiry());
            }
            _ => {}
        }
    }

    /// Creates an ingress queue budget with maximum pending wait capacity `queued_limit`.
    #[must_use]
    pub fn new(queued_limit: usize) -> Self {
        Self(Arc::new(QueueBudgetInner {
            state: Mutex::new(QueueBudgetState {
                capacity_spillovers: 0,
                wire_wait_refusals: 0,
                queued_limit,
                closed: false,
                active: 0,
                queued: 0,
                lanes: dispatch::Lanes::default(),
                queue_full_rejections: 0,
            }),
            wait_expiries: AtomicU64::new(0),
        }))
    }

    /// Reads current `active` and `queued` gauges and lifetime rejection/expiry counters.
    #[must_use]
    pub fn snapshot(&self) -> AdmissionSnapshot {
        let state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        AdmissionSnapshot {
            active: u64::try_from(state.active).unwrap_or(u64::MAX),
            queued: u64::try_from(state.queued).unwrap_or(u64::MAX),
            capacity_spillovers: state.capacity_spillovers,
            wire_wait_refusals: state.wire_wait_refusals,
            queue_full_rejections: state.queue_full_rejections,
            wait_expiries: self.0.wait_expiries.load(Ordering::Relaxed),
        }
    }

    /// Updates `queued_limit` atomically without evicting existing waiters or active requests.
    pub fn update(&self, queued_limit: usize) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.queued_limit = queued_limit;
    }

    /// Permanently closes the budget to new work.
    pub fn close(&self) {
        let lanes = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed = true;
            std::mem::take(&mut state.lanes)
        };
        lanes.close();
    }

    /// Reserves an admission ticket before spawning or dispatching a new request.
    ///
    /// A positive queue limit reserves a FIFO place immediately. With a zero
    /// limit the caller may attempt dispatch but cannot wait for capacity.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`], [`AdmissionError::Full`], or [`AdmissionError::Expired`].
    pub fn reserve(&self, deadline: RequestDeadline) -> Result<QueueTicket, AdmissionError> {
        self.reserve_inner(deadline, false)
    }

    /// Reserves an explicitly queued admission ticket (`queued += 1`).
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`], [`AdmissionError::Full`], or [`AdmissionError::Expired`].
    pub fn reserve_queued(&self, deadline: RequestDeadline) -> Result<QueueTicket, AdmissionError> {
        self.reserve_inner(deadline, true)
    }

    fn reserve_inner(
        &self,
        deadline: RequestDeadline,
        force_queued: bool,
    ) -> Result<QueueTicket, AdmissionError> {
        deadline.check().map_err(|_| self.0.record_expiry())?;
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        state.expire_fronts(Instant::now());
        let phase = if !force_queued
            && state.queued_limit == 0
            && state.queued == 0
            && state.lanes.normal_len() == 0
        {
            PHASE_DISPATCHING
        } else {
            if state.queued >= state.queued_limit {
                state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                return Err(AdmissionError::Full);
            }
            state.queued += 1;
            PHASE_QUEUED
        };
        let slot = Arc::new_cyclic(|owner| RequestAdmissionSlot {
            budget: Arc::clone(&self.0),
            initial: (phase == PHASE_QUEUED)
                .then(|| dispatch::Head::new(deadline, false, owner.clone())),
            deadline,
            active_wait_deadline: Mutex::new((phase == PHASE_QUEUED).then_some(deadline)),
            phase: AtomicU8::new(phase),
            expired_recorded: std::sync::atomic::AtomicBool::new(false),
            spill_recorded: std::sync::atomic::AtomicBool::new(false),
            charged: false.into(),
        });
        if let Some(head) = &slot.initial {
            state.lanes.push(head);
        }
        Ok(QueueTicket {
            slot,
            consumed: false,
        })
    }
}

/// Error returned when a request encounters upstream contention and the operation's
/// `max-queued-requests` wait room is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFullError;

impl std::fmt::Display for QueueFullError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("The TACACS+ request admission queue is full")
    }
}

impl std::error::Error for QueueFullError {}

impl tacacsrs_logging::FaultClassified for QueueFullError {
    fn fault_code(&self) -> tacacsrs_logging::FaultCode {
        tacacsrs_logging::FaultCode::AdmissionQueueFull
    }
}

const PHASE_DISPATCHING: u8 = 0;
const PHASE_QUEUED: u8 = 1;
const PHASE_WIRE_ACTIVE: u8 = 2;
const PHASE_RELEASED: u8 = 3;
// An admitted request may still select another endpoint, but cannot join
// another wait queue after its first wire-capacity rejection.
const PHASE_SPILL: u8 = 5;
const PHASE_SELECTING_ALTERNATE: u8 = 6;

struct RequestAdmissionSlot {
    budget: Arc<QueueBudgetInner>,
    initial: Option<Arc<dispatch::Head>>,
    deadline: RequestDeadline,
    /// Stage-specific wait deadline (e.g. shorter per-server timeout) active only while `PHASE_QUEUED`,
    /// without shortening `self.deadline` across backup failover attempts.
    active_wait_deadline: Mutex<Option<RequestDeadline>>,
    /// Mutated exclusively while holding `budget.state` so `active` and `queued`
    /// counters remain in exact lockstep with slot phases at all times.
    phase: AtomicU8,
    expired_recorded: std::sync::atomic::AtomicBool,
    spill_recorded: std::sync::atomic::AtomicBool,
    charged: std::sync::atomic::AtomicBool,
}

impl RequestAdmissionSlot {
    fn record_expiry(&self) -> AdmissionError {
        if !self.expired_recorded.swap(true, Ordering::Relaxed) {
            self.budget.wait_expiries.fetch_add(1, Ordering::Relaxed);
        }
        AdmissionError::Expired
    }

    fn enter_wait(
        &self,
        stage_deadline: Option<RequestDeadline>,
        wire_barrier: bool,
    ) -> Result<(), AdmissionError> {
        let effective = stage_deadline.map_or(self.deadline, |stage| {
            RequestDeadline::at(stage.expires_at().min(self.deadline.expires_at()))
        });
        if effective.check().is_err() {
            if wire_barrier {
                return Err(self.leave_wait_on_stage_expiry());
            }
            let err = self.record_expiry();
            self.release();
            return Err(err);
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.phase.load(Ordering::Acquire) {
            PHASE_QUEUED => {
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                drop(state);
                *self
                    .active_wait_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(effective);
                Ok(())
            }
            PHASE_DISPATCHING | PHASE_WIRE_ACTIVE => {
                if state.closed {
                    drop(state);
                    self.release();
                    return Err(AdmissionError::Closed);
                }
                let dispatched = self.phase.load(Ordering::Relaxed) == PHASE_WIRE_ACTIVE;
                if state.queued >= state.queued_limit {
                    if wire_barrier {
                        if !dispatched {
                            state.active += 1;
                        }
                        state.wire_wait_refusals = state.wire_wait_refusals.wrapping_add(1);
                        self.phase.store(PHASE_SPILL, Ordering::Release);
                        return Err(AdmissionError::Full);
                    }
                    state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                    drop(state);
                    self.release();
                    return Err(AdmissionError::Full);
                }
                if dispatched {
                    state.active -= 1;
                }
                state.queued += 1;
                self.phase.store(PHASE_QUEUED, Ordering::Release);
                drop(state);
                *self
                    .active_wait_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(effective);
                Ok(())
            }
            PHASE_SELECTING_ALTERNATE => {
                self.phase.store(PHASE_SPILL, Ordering::Release);
                Err(AdmissionError::Full)
            }
            PHASE_SPILL => Err(AdmissionError::Full),
            _ => Err(AdmissionError::Closed),
        }
    }

    /// Handles expiry of a per-server wire wait: records `wait_expiries` once and exits
    /// `PHASE_QUEUED` back to `PHASE_WIRE_ACTIVE` while the caller's overall deadline still
    /// has budget, so subsequent backup failover attempts never see a prematurely released slot.
    fn leave_wait_on_stage_expiry(&self) -> AdmissionError {
        let err = self.record_expiry();
        *self
            .active_wait_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        if self.deadline.check().is_err() {
            self.release();
            return err;
        }
        self.end_wait().err().unwrap_or(err)
    }

    /// Unwinds a `PHASE_QUEUED` wait on timeout, error, or cancellation: records `wait_expiries`
    /// if the active wait deadline elapsed, and restores `PHASE_WIRE_ACTIVE` while caller budget remains.
    fn unwind_aborted_or_expired_wait(&self) {
        let wait_dl = self
            .active_wait_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if wait_dl.unwrap_or(self.deadline).check().is_err() {
            let _ = self.record_expiry();
        }
        if self.deadline.check().is_err() {
            self.release();
            return;
        }
        let _ = self.end_wait();
    }

    fn end_wait(&self) -> Result<(), AdmissionError> {
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            drop(state);
            self.release();
            return Err(AdmissionError::Closed);
        }
        if self.phase.load(Ordering::Acquire) == PHASE_QUEUED {
            state.queued -= 1;
            state.active += 1;
            self.phase.store(PHASE_WIRE_ACTIVE, Ordering::Release);
            let next = state.remove(self);
            drop(state);
            if let Some(next) = next {
                next.wake.notify_one();
            }
        }
        Ok(())
    }

    fn mark_wire_active(&self) {
        let cur = self.phase.load(Ordering::Acquire);
        if cur == PHASE_RELEASED
            || (cur == PHASE_WIRE_ACTIVE && self.initial.as_ref().is_none_or(|head| head.retired()))
        {
            return;
        }
        *self
            .active_wait_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.phase.load(Ordering::Acquire) {
            PHASE_SPILL | PHASE_SELECTING_ALTERNATE => {
                // Capacity acquisition and no-wait eligibility have different
                // lifetimes. An ordered retry still belongs to this request.
                if !self.spill_recorded.swap(true, Ordering::Relaxed) {
                    state.capacity_spillovers = state.capacity_spillovers.wrapping_add(1);
                }
                self.phase
                    .store(PHASE_SELECTING_ALTERNATE, Ordering::Release);
            }
            PHASE_QUEUED => {
                state.queued -= 1;
                state.active += 1;
                self.phase.store(PHASE_WIRE_ACTIVE, Ordering::Release);
            }
            PHASE_DISPATCHING => {
                state.active += 1;
                self.phase.store(PHASE_WIRE_ACTIVE, Ordering::Release);
            }
            _ => {}
        }
        let next = state.remove(self);
        drop(state);
        if let Some(next) = next {
            next.wake.notify_one();
        }
    }

    fn release(&self) {
        if self.phase.load(Ordering::Acquire) == PHASE_RELEASED {
            return;
        }
        let wait_deadline = self
            .active_wait_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let expired_now = wait_deadline.unwrap_or(self.deadline).check().is_err();
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.release_locked(&mut state, expired_now);
        let next = state.remove(self);
        drop(state);
        if let Some(next) = next {
            next.wake.notify_one();
        }
    }

    fn release_locked(&self, state: &mut QueueBudgetState, expired_now: bool) {
        match self.phase.load(Ordering::Acquire) {
            PHASE_SPILL => {
                state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                state.active -= 1;
                self.phase.store(PHASE_RELEASED, Ordering::Release);
            }
            PHASE_DISPATCHING => self.phase.store(PHASE_RELEASED, Ordering::Release),
            PHASE_WIRE_ACTIVE | PHASE_SELECTING_ALTERNATE => {
                state.active -= 1;
                self.phase.store(PHASE_RELEASED, Ordering::Release);
            }
            PHASE_QUEUED => {
                if expired_now && !self.expired_recorded.swap(true, Ordering::Relaxed) {
                    self.budget.wait_expiries.fetch_add(1, Ordering::Relaxed);
                }
                state.queued -= 1;
                self.phase.store(PHASE_RELEASED, Ordering::Release);
            }
            _ => {}
        }
    }
}

tokio::task_local! {
    static ADMISSION: Option<Arc<RequestAdmissionSlot>>;
    static DISPATCHING: ();
}

fn with_slot<T>(action: impl FnOnce(&Arc<RequestAdmissionSlot>) -> T) -> Result<T, ()> {
    ADMISSION
        .try_with(|slot| slot.as_ref().map(action))
        .ok()
        .flatten()
        .ok_or(())
}

pub(crate) fn dispatching() -> bool {
    DISPATCHING.try_with(|()| ()).is_ok()
}

pub(crate) fn pool_factory<F: Future>(future: F) -> impl Future<Output = F::Output> {
    ADMISSION.scope(None, future)
}

pub(crate) fn wire_wait_refused() -> bool {
    with_slot(|slot| slot.phase.load(Ordering::Acquire) == PHASE_SPILL).unwrap_or(false)
}

pub(crate) fn record_capacity_spill() {
    let _ = with_slot(|slot| {
        let mut state = slot
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !slot.spill_recorded.swap(true, Ordering::Relaxed) {
            state.capacity_spillovers = state.capacity_spillovers.wrapping_add(1);
        }
    });
}

/// A failed alternate can refuse a wait without rejecting the original
/// operation. Preserve the refusal metric but not a terminal rejection.
pub(crate) fn preserve_validated_reply() {
    let _ = with_slot(|slot| {
        let _state = slot
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.phase.load(Ordering::Acquire) == PHASE_SPILL {
            slot.phase.store(PHASE_WIRE_ACTIVE, Ordering::Release);
        }
    });
}

/// An actual alternate attempt supersedes the prior refusal. The request
/// still owns one active charge and may not wait again.
pub(crate) fn begin_alternate_selection() {
    let _ = with_slot(|slot| {
        if slot.phase.load(Ordering::Acquire) == PHASE_SPILL {
            let _state = slot
                .budget
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.phase.load(Ordering::Acquire) == PHASE_SPILL {
                slot.phase
                    .store(PHASE_SELECTING_ALTERNATE, Ordering::Release);
            }
        }
    });
}

/// Carries admission through a factory task owned and cancelled by its initiating caller.
pub(crate) fn with_setup_admission<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let owner = with_slot(Arc::clone).ok();
    async move {
        match owner {
            Some(owner) => ADMISSION.scope(Some(owner), future).await,
            None => future.await,
        }
    }
}

/// Enters the current task's operation wait queue before suspending on upstream contention.
///
/// # Errors
/// Returns [`PacketNotSent`](crate::PacketNotSent) wrapping [`QueueFullError`] or
/// [`DeadlineElapsed`](crate::DeadlineElapsed) when the queue is full, closed, or expired.
pub(crate) fn enter_wire_wait_queue(
    deadline: Option<crate::ExchangeDeadline>,
) -> anyhow::Result<()> {
    use tacacsrs_logging::{FaultClassified as _, FaultCode};
    if let Some(d) = deadline {
        if let Err(elapsed) = d.check() {
            let _ = with_slot(|slot| {
                let _ = slot.leave_wait_on_stage_expiry();
            });
            return Err(crate::PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
        }
    }
    let req_deadline = deadline.map(crate::ExchangeDeadline::deadline);
    let outcome = with_slot(|slot| slot.enter_wait(req_deadline, true));
    match outcome {
        Ok(Ok(())) | Err(_) => Ok(()),
        Ok(Err(AdmissionError::RateLimited)) => {
            unreachable!("wire admission does not pace packets")
        }
        Ok(Err(AdmissionError::Full)) => Err(crate::PacketNotSent::with_reason_and_source(
            FaultCode::AdmissionQueueFull,
            "The TACACS+ request admission queue is full",
            QueueFullError,
        )
        .into()),
        Ok(Err(AdmissionError::Closed)) => Err(crate::PacketNotSent::new(
            FaultCode::ServiceClosed,
            "The TACACS+ admission pool is closed",
        )
        .into()),
        Ok(Err(AdmissionError::Expired)) => {
            let elapsed = deadline
                .map_or_else(crate::DeadlineElapsed::caller, crate::ExchangeDeadline::elapsed);
            Err(crate::PacketNotSent::from_source(elapsed.fault_code(), elapsed).into())
        }
    }
}

/// RAII guard for a contended wire, negotiation, setup, or bind wait.
///
/// Unless disarmed via [`Self::finish_pre_session_wait`] or promoted by
/// [`notify_wire_slot_acquired`], dropping this guard records `wait_expiries` if the
/// stage/caller deadline elapsed and restores `PHASE_WIRE_ACTIVE` while caller budget
/// remains for backup failover.
pub(crate) struct WireWaitGuard {
    slot: Option<Arc<RequestAdmissionSlot>>,
    armed: bool,
}

impl WireWaitGuard {
    pub(crate) fn enter_or_resume(
        guard: &mut Option<Self>,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<()> {
        if guard.is_some() {
            enter_wire_wait_queue(deadline)
        } else {
            *guard = Some(enter_wire_wait_guard(deadline)?);
            Ok(())
        }
    }

    /// Transfers a queued reservation to the next pre-session stage without releasing it.
    pub(crate) fn finish_pre_session_wait(mut self) {
        self.armed = false;
        if let Some(ref slot) = self.slot {
            *slot
                .active_wait_deadline
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }
}

impl Drop for WireWaitGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(ref slot) = self.slot {
            if slot.phase.load(Ordering::Acquire) == PHASE_QUEUED {
                slot.unwind_aborted_or_expired_wait();
            }
        }
    }
}

/// Returns the current task's overall caller admission deadline, if scoped.
pub(crate) fn current_slot_deadline() -> Option<RequestDeadline> {
    with_slot(|slot| slot.deadline).ok()
}

/// Enters the current task's operation wait queue and returns an RAII [`WireWaitGuard`]
/// that unwinds `PHASE_QUEUED` and records stage-deadline expiries on any early exit.
pub(crate) fn enter_wire_wait_guard(
    deadline: Option<crate::ExchangeDeadline>,
) -> anyhow::Result<WireWaitGuard> {
    enter_wire_wait_queue(deadline)?;
    let slot = with_slot(Arc::clone).ok();
    Ok(WireWaitGuard { slot, armed: true })
}

/// Promotes any deferred [`ActivePermit`] in the current task to `WireActive`
/// once a physical wire or dedicated connection slot is acquired.
pub fn notify_wire_slot_acquired() {
    #[cfg(test)]
    BEFORE_ACTIVATION.with(|hook| {
        if let Some(check) = hook.take() {
            check();
        }
    });
    let _ = with_slot(|slot| slot.mark_wire_active());
}

/// Bounded pre-dispatch ticket that tracks whether a request is waiting (`queued`) or `active`.
pub struct QueueTicket {
    slot: Arc<RequestAdmissionSlot>,
    consumed: bool,
}

impl QueueTicket {
    /// Waits for preceding arrivals before competing for rate tokens.
    ///
    /// # Errors
    /// Returns an error if the budget closes or the deadline expires.
    pub async fn wait_for_front(&self, deadline: RequestDeadline) -> Result<(), AdmissionError> {
        let slot = &self.slot;
        let Some(head) = &slot.initial else {
            return Ok(());
        };
        loop {
            deadline.check().map_err(|_| slot.record_expiry())?;
            {
                let mut state = slot
                    .budget
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
                state.expire_fronts(Instant::now());
                if state.lanes.is_front(head) {
                    return Ok(());
                }
            }
            deadline
                .run(head.wake.notified())
                .await
                .map_err(|_| slot.record_expiry())?;
        }
    }

    /// Charges a waiting place before awaiting rate or wire capacity.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Full`] if waiting capacity is full or reserved by
    /// earlier tickets, [`AdmissionError::Closed`]
    /// if closed, or [`AdmissionError::Expired`] if `deadline` elapsed.
    pub fn enter_wait(&mut self, deadline: RequestDeadline) -> Result<(), AdmissionError> {
        self.slot.enter_wait(Some(deadline), false)
    }

    /// Records a wait expiry once on this ticket and returns [`AdmissionError::Expired`].
    pub fn record_expiry(&mut self) -> AdmissionError {
        self.slot.record_expiry()
    }

    /// Transfers the FIFO place to the dispatcher without releasing it.
    ///
    /// The returned [`ActivePermit`] retains its waiting place until setup
    /// or a session claims capacity.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] or [`AdmissionError::Expired`].
    pub fn into_dispatch_permit(
        mut self,
        stage_deadline: RequestDeadline,
    ) -> Result<ActivePermit, AdmissionError> {
        self.consumed = true;
        let slot = Arc::clone(&self.slot);
        let effective =
            RequestDeadline::at(stage_deadline.expires_at().min(slot.deadline.expires_at()));
        if effective.check().is_err() {
            let err = slot.record_expiry();
            slot.release();
            return Err(err);
        }
        let closed = {
            let state = slot
                .budget
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed
        };
        if closed {
            slot.release();
            return Err(AdmissionError::Closed);
        }
        *slot
            .active_wait_deadline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        Ok(ActivePermit { slot })
    }
}

impl Drop for QueueTicket {
    fn drop(&mut self) {
        if !self.consumed {
            self.slot.release();
        }
    }
}

/// RAII guard for one admitted request; enforces `queued <= max_queued_requests` across
/// upstream contention and releases synchronously on drop.
pub struct ActivePermit {
    slot: Arc<RequestAdmissionSlot>,
}

impl ActivePermit {
    /// Enters bounded wire waiting after rate admission.
    ///
    /// Call [`Self::mark_wire_active`] after acquiring capacity, or drop the permit
    /// to release its reservation.
    ///
    /// # Errors
    /// Initial requests return [`AdmissionError::Full`], [`AdmissionError::Closed`],
    /// or [`AdmissionError::Expired`]. A shorter stage expiry leaves a live caller's
    /// permit available for a backup attempt.
    pub fn enter_wire_wait(&self, stage_deadline: RequestDeadline) -> Result<(), AdmissionError> {
        self.slot.enter_wait(Some(stage_deadline), true)
    }

    /// Transitions the permit to `WireActive` once an upstream session or mock connection is bound.
    pub fn mark_wire_active(&self) {
        self.slot.mark_wire_active();
    }

    /// Scopes this permit's admission slot around `future` so upstream contention
    /// barriers and [`notify_wire_slot_acquired`] enforce exact queue bounds.
    pub async fn scope_wire_activation<F: Future>(&self, future: F) -> F::Output {
        ADMISSION.scope(Some(Arc::clone(&self.slot)), future).await
    }
}

impl Drop for ActivePermit {
    fn drop(&mut self) {
        self.slot.release();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn deadline() -> RequestDeadline {
        RequestDeadline::after(Duration::from_secs(10)).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn snapshots_preserve_live_gauges_and_lifetime_rejections() {
        let pool = AdmissionPool::new(2, 1);
        let clone = pool.clone();
        let first = pool.reserve(deadline()).unwrap();
        let second = pool.reserve(deadline()).unwrap();
        let queued = pool.reserve(deadline()).unwrap();
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
        let full = AdmissionSnapshot {
            wire_wait_refusals: 0,
            capacity_spillovers: 0,
            active: 2,
            queued: 1,
            queue_full_rejections: 1,
            wait_expiries: 0,
        };
        assert_eq!(clone.snapshot(), full);
        pool.update(1, 0);
        assert_eq!(pool.snapshot(), full);
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
        pool.update(0, 0);
        drop((queued, first, second));
        let cleaned = AdmissionSnapshot {
            wire_wait_refusals: 0,
            capacity_spillovers: 0,
            active: 0,
            queued: 0,
            queue_full_rejections: 2,
            wait_expiries: 0,
        };
        assert_eq!(pool.snapshot(), cleaned);
        clone.update(3, 2);
        assert_eq!(pool.snapshot(), cleaned);
        assert!(pool.reserve(deadline()).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_counts_attempts_and_queued_waits_without_snapshot_side_effects() {
        let pool = AdmissionPool::new(1, 2);
        let expired = RequestDeadline::after(Duration::ZERO).unwrap();
        assert!(matches!(pool.reserve(expired), Err(AdmissionError::Expired)));

        let short = RequestDeadline::after(Duration::from_millis(1)).unwrap();
        let active = pool.reserve(short).unwrap();
        let unpolled = pool.reserve(short).unwrap();
        let before = pool.snapshot();
        tokio::time::advance(Duration::from_millis(2)).await;
        assert_eq!(pool.snapshot(), before, "snapshots must not expire reservations");
        assert!(matches!(unpolled.wait().await, Err(AdmissionError::Expired)));
        assert!(matches!(active.wait().await, Err(AdmissionError::Expired)));
        assert_eq!(pool.snapshot().wait_expiries, 3);

        let active = pool.acquire(deadline()).await.unwrap();
        let queued = pool.reserve(deadline()).unwrap();
        let earlier = RequestDeadline::after(Duration::from_millis(3)).unwrap();
        assert!(matches!(queued.wait_until(earlier).await, Err(AdmissionError::Expired)));

        // An outer deadline cancelling a queued waiter at expiry also counts once.
        let short = RequestDeadline::after(Duration::from_millis(2)).unwrap();
        let queued = pool.reserve(short).unwrap();
        let result = short
            .run(async move {
                let waiting = queued.wait();
                tokio::pin!(waiting);
                assert!(futures::poll!(&mut waiting).is_pending());
                std::future::pending::<()>().await;
            })
            .await;
        assert!(result.is_err());

        // Early cancellation before expiry does not count as an expiry.
        let cancelled = pool.reserve(deadline()).unwrap();
        drop((cancelled, active));
        assert_eq!(
            pool.snapshot(),
            AdmissionSnapshot {
                active: 0,
                wire_wait_refusals: 0,
                queued: 0,
                capacity_spillovers: 0,
                queue_full_rejections: 0,
                wait_expiries: 5,
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn independent_active_and_queued_limits_bound_reservations() {
        for (active_limit, queued_limit) in [(1, 3), (3, 1), (2, 0)] {
            let pool = AdmissionPool::new(active_limit, queued_limit);
            let mut active = Vec::new();
            for _ in 0..active_limit {
                active.push(pool.acquire(deadline()).await.unwrap());
            }
            let mut queued = VecDeque::new();
            for _ in 0..queued_limit {
                queued.push_back(pool.reserve(deadline()).unwrap());
            }
            assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
            drop(active.pop());
            while let Some(waiting) = queued.pop_front() {
                drop(waiting.wait().await.unwrap());
            }
            let replacement = pool.acquire(deadline()).await.unwrap();
            drop((active, replacement));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn queue_only_updates_preserve_fifo_and_zero_queue_drains_existing_waiters() {
        let pool = AdmissionPool::new(1, 1);
        let active = pool.acquire(deadline()).await.unwrap();
        let first = pool.reserve(deadline()).unwrap();
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));

        pool.update(1, 3);
        let cancelled = pool.reserve(deadline()).unwrap();
        let third = pool.reserve(deadline()).unwrap();
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
        pool.update(1, 0);
        drop(cancelled);
        drop(active);
        assert!(
            matches!(pool.reserve(deadline()), Err(AdmissionError::Full)),
            "a new caller cannot bypass retained FIFO waiters even with free active capacity"
        );
        let third = third.wait();
        tokio::pin!(third);
        assert!(futures::poll!(&mut third).is_pending());
        let first = first.wait().await.unwrap();
        assert!(futures::poll!(&mut third).is_pending());
        drop(first);
        drop(third.await.unwrap());
        pool.acquire(deadline()).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn close_releases_waiters_and_rejects_unpolled_reservations() {
        let pool = AdmissionPool::new(1, 1);
        let active = pool.reserve(deadline()).unwrap();
        let queued = pool.acquire(deadline());
        tokio::pin!(queued);
        assert!(futures::poll!(&mut queued).is_pending());
        pool.close();
        pool.update(100, 100);
        assert!(matches!(queued.await, Err(AdmissionError::Closed)));
        assert!(matches!(active.wait().await, Err(AdmissionError::Closed)));
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn reservations_bound_unpolled_tasks_and_release_on_drop() {
        let pool = AdmissionPool::new(1, 1);
        let active = pool.reserve(deadline()).unwrap();
        let waiting = pool.reserve(deadline()).unwrap();
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
        drop(waiting);
        let waiting = pool.reserve(deadline()).unwrap();
        drop(active);
        waiting.wait().await.unwrap();
        assert_eq!(pool.0.state.lock().unwrap().active, 0);
        assert!(pool.0.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn fifo_waiters_and_new_callers_share_one_pool() {
        let pool = AdmissionPool::new(1, 1);
        let clone = pool.clone();
        let active = pool.acquire(deadline()).await.unwrap();
        let first = clone.acquire(deadline());
        tokio::pin!(first);
        assert!(futures::poll!(&mut first).is_pending());
        assert!(matches!(pool.acquire(deadline()).await, Err(AdmissionError::Full)));
        pool.update(2, 2);
        let second = pool.acquire(deadline());
        tokio::pin!(second);
        assert!(
            futures::poll!(&mut second).is_pending(),
            "new arrivals cannot pass a queued request"
        );
        let first = first.await.unwrap();
        assert!(futures::poll!(&mut second).is_pending());
        drop(active);
        let second = second.await.unwrap();
        drop((first, second));
        assert_eq!(pool.0.state.lock().unwrap().active, 0);
        assert!(pool.0.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_and_expired_waiters_release_queue_capacity() {
        let pool = AdmissionPool::new(1, 2);
        let active = pool.acquire(deadline()).await.unwrap();
        {
            let cancelled = pool.acquire(deadline());
            tokio::pin!(cancelled);
            assert!(futures::poll!(&mut cancelled).is_pending());
        }
        let expires = RequestDeadline::after(Duration::from_secs(2)).unwrap();
        assert!(matches!(pool.acquire(expires).await, Err(AdmissionError::Expired)));
        assert!(pool.0.state.lock().unwrap().pending.is_empty());
        let waiting = pool.acquire(deadline());
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(active);
        waiting.await.unwrap();
        assert_eq!(pool.0.state.lock().unwrap().active, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reduced_limit_retains_waiters_without_admitting_excess_work() {
        let pool = AdmissionPool::new(2, 3);
        let first = pool.acquire(deadline()).await.unwrap();
        let second = pool.acquire(deadline()).await.unwrap();
        let waiting = pool.acquire(deadline());
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        let next_waiter = pool.acquire(deadline());
        tokio::pin!(next_waiter);
        assert!(futures::poll!(&mut next_waiter).is_pending());
        pool.update(1, 1);
        drop(first);
        assert!(futures::poll!(&mut waiting).is_pending());
        assert!(matches!(pool.acquire(deadline()).await, Err(AdmissionError::Full)));
        pool.update(0, 0);
        drop(second);
        assert!(futures::poll!(&mut waiting).is_pending());
        pool.update(1, 0);
        waiting.await.unwrap();
        next_waiter.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_request_cannot_take_free_capacity() {
        let pool = AdmissionPool::new(1, 0);
        let expires = RequestDeadline::after(Duration::ZERO).unwrap();
        assert!(matches!(pool.acquire(expires).await, Err(AdmissionError::Expired)));
        assert_eq!(pool.0.state.lock().unwrap().active, 0);
        assert!(pool.0.state.lock().unwrap().pending.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limiter_allows_burst_then_paces_in_fifo_order() {
        let limiter = RateLimiter::new(NonZeroU32::new(4).unwrap());
        let start = Instant::now();
        for _ in 0..4 {
            limiter.acquire(deadline()).await.unwrap();
        }
        assert_eq!(start.elapsed(), Duration::ZERO);

        let fifth = {
            let limiter = limiter.clone();
            tokio::spawn(async move {
                limiter.acquire(deadline()).await.unwrap();
                Instant::now()
            })
        };
        tokio::task::yield_now().await;
        let sixth = {
            let limiter = limiter.clone();
            tokio::spawn(async move {
                limiter.acquire(deadline()).await.unwrap();
                Instant::now()
            })
        };

        let fifth_at = fifth.await.unwrap();
        let sixth_at = sixth.await.unwrap();
        assert_eq!(fifth_at.duration_since(start), Duration::from_millis(250));
        assert_eq!(sixth_at.duration_since(start), Duration::from_millis(500));
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limiter_rejects_immediately_when_token_exceeds_deadline_and_cancels_cleanly() {
        let limiter = RateLimiter::new(NonZeroU32::new(2).unwrap());
        limiter.acquire(deadline()).await.unwrap();
        limiter.acquire(deadline()).await.unwrap();

        let start = Instant::now();
        let short = RequestDeadline::after(Duration::from_millis(200)).unwrap();
        assert_eq!(limiter.acquire(short).await, Err(AdmissionError::Expired));
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "requests whose deadline precedes the next token must fail without blocking the queue"
        );

        {
            let cancelled = limiter.acquire(deadline());
            tokio::pin!(cancelled);
            assert!(futures::poll!(&mut cancelled).is_pending());
            tokio::time::advance(Duration::from_millis(250)).await;
        }

        // The cancelled waiter must not consume the half-refilled token.
        let waited_start = Instant::now();
        limiter.acquire(deadline()).await.unwrap();
        assert_eq!(waited_start.elapsed(), Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limiter_live_update_and_close_wake_sleeping_waiters() {
        let limiter = RateLimiter::new(NonZeroU32::new(1).unwrap());
        limiter.acquire(deadline()).await.unwrap();

        let start = Instant::now();
        let waiter = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire(deadline()).await })
        };
        tokio::task::yield_now().await;

        // Raising the rate from 1/s to 10/s wakes the sleeper and grants an available burst slot.
        limiter.update(NonZeroU32::new(10).unwrap());
        waiter.await.unwrap().unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);

        // Exhaust the new 10-token window (2 already used above + 8 more), then lower to 2/s.
        for _ in 0..8 {
            limiter.acquire(deadline()).await.unwrap();
        }
        limiter.update(NonZeroU32::new(2).unwrap());
        let paced_start = Instant::now();
        limiter.acquire(deadline()).await.unwrap();
        assert_eq!(paced_start.elapsed(), Duration::from_millis(500));

        // Closing wakes a sleeping waiter immediately.
        let closed_waiter = {
            let limiter = limiter.clone();
            tokio::spawn(async move { limiter.acquire(deadline()).await })
        };
        tokio::task::yield_now().await;
        limiter.close();
        assert_eq!(closed_waiter.await.unwrap(), Err(AdmissionError::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn arrival_order_survives_pacing_until_dispatch_or_cancellation() {
        let dl = deadline();
        for cancel in [false, true] {
            let budget = OperationQueueBudget::new(2);
            let first = budget
                .reserve(dl)
                .unwrap()
                .into_dispatch_permit(dl)
                .unwrap();
            let second = budget.reserve(dl).unwrap();
            let mut waiting = std::pin::pin!(second.wait_for_front(dl));
            assert!(futures::poll!(&mut waiting).is_pending());
            if cancel {
                drop(first);
            } else {
                first.mark_wire_active();
                assert_eq!(budget.snapshot().active, 1);
                assert!(futures::poll!(&mut waiting).is_ready());
                continue;
            }
            waiting.await.unwrap();
        }
    }

    #[tokio::test]
    async fn no_wait_arrivals_only_count_active_after_dispatch() {
        let dl = deadline();
        let budget = OperationQueueBudget::new(0);
        let first = budget.reserve(dl).unwrap();
        assert_eq!(budget.snapshot().active, 0);
        let first = first.into_dispatch_permit(dl).unwrap();
        assert_eq!(budget.snapshot().active, 0);
        first.mark_wire_active();
        let _second = budget.reserve(dl).unwrap();
        assert_eq!(budget.snapshot().active, 1);
        assert_eq!(budget.snapshot().queued, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn unpolled_expired_head_releases_its_place_exactly_once() {
        let budget = OperationQueueBudget::new(1);
        let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let old = budget.reserve(short).unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        let next = budget.reserve(deadline()).unwrap();
        assert_eq!(old.wait_for_front(short).await, Err(AdmissionError::Expired));
        drop(old);
        next.wait_for_front(deadline()).await.unwrap();
        let snapshot = budget.snapshot();
        assert_eq!((snapshot.queued, snapshot.wait_expiries), (1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_in_a_full_fifo_frees_capacity_without_overtaking() {
        let budget = OperationQueueBudget::new(3);
        let dl = deadline();
        let first = budget.reserve(dl).unwrap();
        let cancelled = budget.reserve(dl).unwrap();
        let third = budget.reserve(dl).unwrap();
        drop(cancelled);
        let last = budget.reserve(dl).unwrap();
        drop(first);
        let mut waiting = std::pin::pin!(last.wait_for_front(dl));
        assert!(futures::poll!(&mut waiting).is_pending());
        third.wait_for_front(dl).await.unwrap();
        drop(third);
        waiting.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn fifo_places_are_bounded_before_tasks_start_and_cancellation_wakes_the_head() {
        let budget = OperationQueueBudget::new(2);
        let deadline = deadline();
        let first = budget.reserve(deadline).unwrap();
        let second = budget.reserve(deadline).unwrap();
        let mut waiting = std::pin::pin!(second.wait_for_front(deadline));
        assert!(futures::poll!(&mut waiting).is_pending());
        assert!(matches!(budget.reserve(deadline), Err(AdmissionError::Full)));
        assert!(matches!(budget.reserve_queued(deadline), Err(AdmissionError::Full)));
        drop(first);
        waiting.await.unwrap();
        assert_eq!(budget.snapshot().queued, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn review_round20_charged_waiter_is_not_counted_as_pending() {
        let one = NonZeroU32::new(1).unwrap();
        let three = NonZeroU32::new(3).unwrap();
        let limiter = RateLimiter::new(one);
        let dl = deadline();
        limiter.acquire(dl).await.unwrap();
        let mut waiting = Box::pin(limiter.acquire(dl));
        assert!(futures::poll!(&mut waiting).is_pending());
        limiter.update(three);
        let probe = limiter.clone();
        BEFORE_WAITER_DROP.with(|hook| {
            hook.replace(Some(Box::new(move || {
                assert_eq!(
                    probe.try_acquire(dl),
                    Ok(true),
                    "the charged waiter hid free burst capacity"
                );
            })))
        });
        waiting.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn joint_charge_removes_pending_demand() {
        use crate::routed::OperationKind;
        let one = NonZeroU32::new(1).unwrap();
        let limiter = Arc::new(DispatchScheduler::new([one; 3], one));
        let op = OperationKind::Accounting;
        let dl = deadline();
        limiter.acquire(op, dl).await.unwrap();
        let mut waiting = Box::pin(limiter.acquire(op, dl));
        assert!(futures::poll!(&mut waiting).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        waiting.await.unwrap();
        let next = RequestDeadline::after(Duration::from_millis(1500)).unwrap();
        assert_eq!(limiter.try_acquire(op, next), Ok(false));
    }

    #[tokio::test(start_paused = true)]
    async fn refused_retry_after_spill_counts_only_terminal_overload() {
        use crate::routed::OperationKind;

        for saved_reply in [true, false] {
            let rate = NonZeroU32::new(1).unwrap();
            let scheduler = DispatchScheduler::new([rate; 3], rate);
            let op = OperationKind::Accounting;
            let budget = scheduler.queue(op);
            budget.update(0);
            let dl = deadline();
            let permit = budget
                .reserve(dl)
                .unwrap()
                .into_dispatch_permit(dl)
                .unwrap();
            permit
                .scope_wire_activation(async {
                    scheduler.acquire(op, dl).await.unwrap();
                    notify_wire_slot_acquired();
                    assert!(enter_wire_wait_guard(Some(dl.into())).is_err());
                    begin_alternate_selection();
                    notify_wire_slot_acquired();
                    let refusal = scheduler
                        .dispatch(
                            op,
                            dl,
                            budget.allows_waiting(),
                            std::future::pending::<Result<(), ()>>(),
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(refusal, AdmissionError::Full);
                    budget.record_dispatch_error(refusal);
                    if saved_reply {
                        preserve_validated_reply();
                    }
                })
                .await;
            drop(permit);
            let counts = budget.snapshot();
            assert_eq!(counts.queue_full_rejections, u64::from(!saved_reply));
            assert_eq!(counts.wire_wait_refusals, 1);
            assert_eq!((counts.active, counts.queued), (0, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn review_round19_spill_is_sticky_across_alternate_activation_and_retry() {
        for new_limit in [0, 1] {
            let budget = OperationQueueBudget::new(0);
            let dl = deadline();
            let permit = budget
                .reserve(dl)
                .unwrap()
                .into_dispatch_permit(dl)
                .unwrap();
            permit
                .scope_wire_activation(async {
                    assert!(enter_wire_wait_guard(Some(dl.into())).is_err());
                    begin_alternate_selection();
                    notify_wire_slot_acquired();
                    budget.update(new_limit);
                    assert!(
                        enter_wire_wait_guard(Some(dl.into())).is_err(),
                        "retry joined a queue after spill"
                    );
                    begin_alternate_selection();
                    notify_wire_slot_acquired();
                })
                .await;
            drop(permit);
            let counts = budget.snapshot();
            assert_eq!((counts.wire_wait_refusals, counts.capacity_spillovers), (1, 1));
            assert_eq!((counts.active, counts.queued, counts.queue_full_rejections), (0, 0, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn review_round13_spill_keeps_one_active_charge_and_cannot_queue_again() {
        let budget = OperationQueueBudget::new(0);
        let deadline = deadline();
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                assert!(enter_wire_wait_guard(Some(deadline.into())).is_err());
                assert_eq!(budget.snapshot().active, 1);
                assert_eq!(budget.snapshot().queued, 0);
                assert_eq!(budget.snapshot().queue_full_rejections, 0);
                assert!(enter_wire_wait_guard(Some(deadline.into())).is_err());
                notify_wire_slot_acquired();
            })
            .await;
        drop(permit);
        assert_eq!(budget.snapshot().active, 0);
        assert_eq!(budget.snapshot().capacity_spillovers, 1);
        assert_eq!(budget.snapshot().queue_full_rejections, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn review_round4_rate_wait_cannot_overtake_an_older_wire_reservation() {
        let budget = OperationQueueBudget::new(1);
        let limiter = RateLimiter::new(NonZeroU32::new(1).unwrap());
        let deadline = deadline();
        let first = budget.reserve(deadline).unwrap();
        assert!(limiter.try_acquire(deadline).unwrap());
        let first = first.into_dispatch_permit(deadline).unwrap();
        assert!(!limiter.try_acquire(deadline).unwrap());
        assert!(
            matches!(budget.reserve(deadline), Err(AdmissionError::Full)),
            "a later rate waiter took the older request's wire waiting place"
        );
        first
            .scope_wire_activation(async {
                let _wire_wait = enter_wire_wait_guard(Some(deadline.into())).unwrap();
                assert_eq!(budget.snapshot().queued, 1);
            })
            .await;
    }

    #[tokio::test]
    async fn owned_setup_inherits_admission_without_resurrecting_a_cancelled_owner() {
        for cancelled in [false, true] {
            let budget = OperationQueueBudget::new(1);
            let deadline = deadline();
            let permit = budget
                .reserve_queued(deadline)
                .unwrap()
                .into_dispatch_permit(deadline)
                .unwrap();
            let (resume, resumed) = tokio::sync::oneshot::channel();
            let mut task = None;
            permit
                .scope_wire_activation(async {
                    task = Some(tokio::spawn(with_setup_admission(async move {
                        resumed.await.unwrap();
                        assert_eq!(
                            current_slot_deadline().unwrap().expires_at(),
                            deadline.expires_at()
                        );
                        notify_wire_slot_acquired();
                    })));
                })
                .await;
            let mut permit = Some(permit);
            if cancelled {
                drop(permit.take());
            }
            resume.send(()).unwrap();
            task.unwrap().await.unwrap();
            assert_eq!(budget.snapshot().queued, 0);
            assert_eq!(budget.snapshot().active, u64::from(!cancelled));
            drop(permit);
            assert_eq!(budget.snapshot().active, 0);
        }
    }

    #[tokio::test]
    async fn review_followup_pre_session_handoff_retains_queue_reservation() {
        let budget = OperationQueueBudget::new(1);
        let deadline = deadline();
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                enter_wire_wait_guard(Some(deadline.into()))
                    .unwrap()
                    .finish_pre_session_wait();
                assert_eq!(
                    budget.snapshot().queued,
                    1,
                    "finishing a pre-session wait must not release its queue reservation"
                );
                assert!(matches!(budget.reserve(deadline), Err(AdmissionError::Full)));
                let _next_stage = enter_wire_wait_guard(Some(deadline.into())).unwrap();
                notify_wire_slot_acquired();
                assert_eq!(budget.snapshot().queued, 0);
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn shorter_stage_wait_deadline_records_wait_expiry_without_shortening_caller_budget() {
        let budget = OperationQueueBudget::new(2);
        let caller_deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let short_server_deadline = crate::ExchangeDeadline::earliest(
            caller_deadline,
            RequestDeadline::after(Duration::from_secs(5)).unwrap(),
        );

        let ticket = budget.reserve(caller_deadline).unwrap();
        let permit = ticket.into_dispatch_permit(caller_deadline).unwrap();

        // Enter contended wire wait on primary server with a 5s per-server timeout via RAII
        // `WireWaitGuard`, let it expire and drop (exactly like negotiation/setup/turn timeouts),
        // and verify subsequent backup server contention in the SAME `scope_wire_activation`
        // still queues cleanly!
        permit
            .scope_wire_activation(async {
                {
                    let _wait_guard =
                        crate::admission::enter_wire_wait_guard(Some(short_server_deadline))
                            .unwrap();
                    assert_eq!(budget.snapshot().queued, 1);
                    tokio::time::advance(Duration::from_secs(6)).await;
                }

                assert_eq!(budget.snapshot().queued, 0);
                assert_eq!(budget.snapshot().active, 1);

                // Also test entering wire wait with an already-expired stage deadline before failover:
                let expired_stage = crate::ExchangeDeadline::earliest(
                    caller_deadline,
                    RequestDeadline::after(Duration::ZERO).unwrap(),
                );
                assert!(crate::admission::enter_wire_wait_guard(Some(expired_stage)).is_err());

                // Failover to contended backup server with 24s of caller budget remaining:
                let backup_deadline = crate::ExchangeDeadline::earliest(
                    caller_deadline,
                    RequestDeadline::after(Duration::from_secs(5)).unwrap(),
                );
                let _backup_guard = crate::admission::enter_wire_wait_guard(Some(backup_deadline))
                    .expect(
                    "backup wire wait after primary stage expiry must not fail as ServiceClosed",
                );
                assert_eq!(budget.snapshot().queued, 1);
                crate::admission::notify_wire_slot_acquired();
                assert_eq!(budget.snapshot().queued, 0);
                assert_eq!(budget.snapshot().active, 1);
            })
            .await;
        drop(permit);

        let snap = budget.snapshot();
        assert_eq!(snap.queued, 0);
        assert_eq!(snap.active, 0);
        assert_eq!(
            snap.wait_expiries, 1,
            "expiring at a shorter per-server wire wait must increment wait_expiries even when caller deadline remains unelapsed"
        );

        // Verify a non-expired stage wait does NOT permanently shorten the 30s caller deadline across failover.
        let caller2 = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let server1 = crate::ExchangeDeadline::earliest(
            caller2,
            RequestDeadline::after(Duration::from_secs(5)).unwrap(),
        );
        let permit2 = budget
            .reserve(caller2)
            .unwrap()
            .into_dispatch_permit(caller2)
            .unwrap();
        permit2
            .scope_wire_activation(async {
                crate::admission::enter_wire_wait_queue(Some(server1)).unwrap();
                tokio::time::advance(Duration::from_secs(2)).await;
                // Acquired wire on primary at t=2s, then failed over to backup at t=6s (past server1, within caller2):
                crate::admission::notify_wire_slot_acquired();
                tokio::time::advance(Duration::from_secs(4)).await;
                let server2 = crate::ExchangeDeadline::earliest(
                    caller2,
                    RequestDeadline::after(Duration::from_secs(5)).unwrap(),
                );
                crate::admission::enter_wire_wait_queue(Some(server2))
                    .expect("backup wire wait at t=6s must still have 24s of caller budget");
                crate::admission::notify_wire_slot_acquired();
            })
            .await;
        drop(permit2);
        assert_eq!(budget.snapshot().wait_expiries, 1);
    }
}
