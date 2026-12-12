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
    /// The request budget expired before admission.
    Expired,
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Closed => "The TACACS+ admission pool is closed",
            Self::Full => "The TACACS+ request admission queue is full",
            Self::Expired => "The TACACS+ request deadline expired before admission",
        })
    }
}

impl std::error::Error for AdmissionError {}

const TOKEN_COST: u128 = 1_000_000_000;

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
        self.drain(now);
        let max_used = self.max_used();
        if self.used + TOKEN_COST <= max_used {
            self.used += TOKEN_COST;
            return Ok(());
        }
        let excess = (self.used + TOKEN_COST) - max_used;
        let wait_nanos = u64::try_from(excess.div_ceil(self.rate)).unwrap_or(u64::MAX);
        Err(Duration::from_nanos(wait_nanos))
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

struct LimiterWaiterGuard<'limiter>(&'limiter Limiter);

impl Drop for LimiterWaiterGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .0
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
        let _waiter_guard = LimiterWaiterGuard(&self.0);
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
                    Ok(()) => return Ok(()),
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
    queued_limit: usize,
    closed: bool,
    active: usize,
    queued: usize,
    queue_full_rejections: u64,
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
    /// Creates an ingress queue budget with maximum pending wait capacity `queued_limit`.
    #[must_use]
    pub fn new(queued_limit: usize) -> Self {
        Self(Arc::new(QueueBudgetInner {
            state: Mutex::new(QueueBudgetState {
                queued_limit,
                closed: false,
                active: 0,
                queued: 0,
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
            queue_full_rejections: state.queue_full_rejections,
            wait_expiries: self.0.wait_expiries.load(Ordering::Relaxed),
        }
    }

    /// Updates `queued_limit` atomically without evicting existing waiters or active requests.
    pub fn update(&self, queued_limit: usize) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queued_limit = queued_limit;
    }

    /// Permanently closes the budget to new work.
    pub fn close(&self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed = true;
    }

    /// Reserves an admission ticket before spawning or dispatching a new request.
    ///
    /// When `immediate_available` is `true` and no requests are currently queued,
    /// the ticket starts optimistically in `active` state (permitting zero-queue
    /// configurations when upstream capacity is immediately free). If the caller
    /// subsequently encounters rate pacing or wire contention, [`QueueTicket::enter_wait`]
    /// transitions it into the bounded `queued` pool.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`], [`AdmissionError::Full`], or [`AdmissionError::Expired`].
    pub fn reserve(
        &self,
        deadline: RequestDeadline,
        immediate_available: bool,
    ) -> Result<QueueTicket, AdmissionError> {
        deadline.check().map_err(|_| self.0.record_expiry())?;
        let mode = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.closed {
                return Err(AdmissionError::Closed);
            }
            if immediate_available && state.queued == 0 {
                state.active += 1;
                TicketMode::Active
            } else {
                if state.queued >= state.queued_limit {
                    state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                    return Err(AdmissionError::Full);
                }
                state.queued += 1;
                TicketMode::Queued
            }
        };
        Ok(QueueTicket {
            budget: Arc::clone(&self.0),
            deadline,
            mode,
            expired_recorded: false,
        })
    }

    /// Claims an `active` execution gauge directly for a pinned continuation (`seq_no >= 3`)
    /// without entering or checking `queued_limit`.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] when closed or [`AdmissionError::Expired`] if `deadline` elapsed.
    pub fn acquire_continuation(
        &self,
        deadline: RequestDeadline,
    ) -> Result<ActivePermit, AdmissionError> {
        deadline.check().map_err(|_| self.0.record_expiry())?;
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        state.active += 1;
        Ok(ActivePermit {
            budget: Arc::clone(&self.0),
            deferred: None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TicketMode {
    Active,
    Queued,
    Consumed,
}

struct DeferredQueueSlot {
    budget: Arc<QueueBudgetInner>,
    deadline: RequestDeadline,
    // 0 = Queued, 1 = Active
    phase: AtomicU8,
}

impl DeferredQueueSlot {
    fn mark_active(&self) {
        if self
            .phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.queued = state.queued.saturating_sub(1);
            state.active += 1;
        }
    }
}

tokio::task_local! {
    static CURRENT_DEFERRED_SLOT: Arc<DeferredQueueSlot>;
}

/// Promotes any deferred [`ActivePermit`] in the current task from `queued` to `active`
/// once a physical wire or dedicated connection slot is acquired.
pub fn notify_wire_slot_acquired() {
    let _ = CURRENT_DEFERRED_SLOT.try_with(|slot| slot.mark_active());
}

/// Bounded pre-dispatch ticket that tracks whether a request is waiting (`queued`) or `active`.
pub struct QueueTicket {
    budget: Arc<QueueBudgetInner>,
    deadline: RequestDeadline,
    mode: TicketMode,
    expired_recorded: bool,
}

impl QueueTicket {
    /// Transitions an optimistic ticket into `queued` state before awaiting rate or wire capacity.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Full`] if `queued >= queued_limit`, [`AdmissionError::Closed`]
    /// if closed, or [`AdmissionError::Expired`] if `deadline` elapsed.
    pub fn enter_wait(&mut self, deadline: RequestDeadline) -> Result<(), AdmissionError> {
        self.deadline = RequestDeadline::at(self.deadline.expires_at().min(deadline.expires_at()));
        if self.deadline.check().is_err() {
            return Err(self.record_expiry());
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        if self.mode == TicketMode::Active {
            if state.queued >= state.queued_limit {
                state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                return Err(AdmissionError::Full);
            }
            state.active -= 1;
            state.queued += 1;
            self.mode = TicketMode::Queued;
        }
        Ok(())
    }

    /// Records a wait expiry once on this ticket and returns [`AdmissionError::Expired`].
    pub fn record_expiry(&mut self) -> AdmissionError {
        if !self.expired_recorded {
            self.expired_recorded = true;
            self.budget.wait_expiries.fetch_add(1, Ordering::Relaxed);
        }
        AdmissionError::Expired
    }

    /// Promotes the ticket into an [`ActivePermit`] immediately once rate pacing finishes.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`] or [`AdmissionError::Expired`].
    pub fn activate(self, deadline: RequestDeadline) -> Result<ActivePermit, AdmissionError> {
        self.finish_admission(deadline, true)
    }

    /// Completes pre-dispatch admission.
    ///
    /// When `immediate_wire_available` is `true`, transitions `queued -> active`
    /// immediately with zero extra allocation. When `false`, retains `queued`
    /// occupancy until [`notify_wire_slot_acquired`] or [`ActivePermit::mark_wire_active`]
    /// fires when a physical wire slot is acquired.
    ///
    /// # Errors
    /// Returns [`AdmissionError::Closed`], [`AdmissionError::Full`], or [`AdmissionError::Expired`].
    pub fn finish_admission(
        mut self,
        deadline: RequestDeadline,
        immediate_wire_available: bool,
    ) -> Result<ActivePermit, AdmissionError> {
        self.deadline = RequestDeadline::at(self.deadline.expires_at().min(deadline.expires_at()));
        if self.deadline.check().is_err() {
            return Err(self.record_expiry());
        }
        if !immediate_wire_available {
            self.enter_wait(self.deadline)?;
            self.mode = TicketMode::Consumed;
            return Ok(ActivePermit {
                budget: Arc::clone(&self.budget),
                deferred: Some(Arc::new(DeferredQueueSlot {
                    budget: Arc::clone(&self.budget),
                    deadline: self.deadline,
                    phase: AtomicU8::new(0),
                })),
            });
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closed {
            return Err(AdmissionError::Closed);
        }
        match self.mode {
            TicketMode::Active => {}
            TicketMode::Queued => {
                state.queued -= 1;
                state.active += 1;
            }
            TicketMode::Consumed => unreachable!("finish_admission consumes self once"),
        }
        self.mode = TicketMode::Consumed;
        Ok(ActivePermit {
            budget: Arc::clone(&self.budget),
            deferred: None,
        })
    }
}

impl Drop for QueueTicket {
    fn drop(&mut self) {
        match self.mode {
            TicketMode::Consumed => {}
            TicketMode::Active => {
                self.budget
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active -= 1;
            }
            TicketMode::Queued => {
                if !self.expired_recorded && self.deadline.check().is_err() {
                    self.budget.wait_expiries.fetch_add(1, Ordering::Relaxed);
                }
                self.budget
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .queued -= 1;
            }
        }
    }
}

/// RAII guard for one admitted request; tracks deferred `queued -> active` wire slot transition and releases synchronously on drop.
pub struct ActivePermit {
    budget: Arc<QueueBudgetInner>,
    deferred: Option<Arc<DeferredQueueSlot>>,
}

impl ActivePermit {
    /// Transitions a deferred permit from `queued` to `active` if not already active.
    pub fn mark_wire_active(&self) {
        if let Some(slot) = &self.deferred {
            slot.mark_active();
        }
    }

    /// Runs `future` so [`notify_wire_slot_acquired`] promotes any deferred `queued` slot
    /// the instant a physical upstream session is acquired.
    pub async fn scope_wire_activation<F: Future>(&self, future: F) -> F::Output {
        match &self.deferred {
            Some(slot) if slot.phase.load(Ordering::Relaxed) == 0 => {
                CURRENT_DEFERRED_SLOT.scope(Arc::clone(slot), future).await
            }
            _ => future.await,
        }
    }
}

impl Drop for ActivePermit {
    fn drop(&mut self) {
        match &self.deferred {
            Some(slot) if slot.phase.load(Ordering::Acquire) == 0 => {
                if slot.deadline.check().is_err() {
                    slot.budget.wait_expiries.fetch_add(1, Ordering::Relaxed);
                }
                slot.budget
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .queued -= 1;
            }
            _ => {
                self.budget
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .active -= 1;
            }
        }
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
                queued: 0,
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
}
