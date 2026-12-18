//! Bounded FIFO waiting and token-bucket rate admission shared across routing generations.

use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::time::Instant;

use crate::RequestDeadline;

/// Read-only admission gauges and lifetime rejection counters for one shared pool.
///
/// Clones and limit updates retain the same totals. Taking a snapshot reads
/// current gauges without changing reservation or waiter state.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Active requests that are not currently charged to the waiting queue.
    pub active: u64,
    /// Reservations waiting for a dispatch turn, rate allowance or upstream capacity.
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

mod dispatch;
mod rate;

pub use dispatch::DispatchScheduler;

#[cfg(test)]
tokio::task_local! {
    static BEFORE_ACTIVATION: std::cell::Cell<Option<Box<dyn FnOnce() + Send>>>;
}

#[cfg(test)]
pub(crate) async fn check_activation<F: Future>(
    check: impl FnOnce() + Send + 'static,
    future: F,
) -> F::Output {
    BEFORE_ACTIVATION
        .scope(std::cell::Cell::new(Some(Box::new(check))), async {
            let output = future.await;
            BEFORE_ACTIVATION
                .with(|hook| assert!(hook.take().is_none(), "activation was not observed"));
            output
        })
        .await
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
/// Physical server connection pools and wire windows govern active concurrency.
/// [`OperationQueueBudget`] bounds pending wait-room occupancy
/// (`queued <= queued_limit`) before upstream dispatch while tracking physical
/// `active` executions and lifetime `queue_full_rejections` / `wait_expiries`.
#[derive(Clone)]
pub struct OperationQueueBudget(Arc<QueueBudgetInner>);

impl OperationQueueBudget {
    /// A queued head retains its place after a limit reduction. A retry that
    /// already dispatched can seek a new place under the current limit.
    pub fn allows_waiting(&self) -> bool {
        match with_slot(|slot| slot.phase()) {
            Ok(Phase::Queued) => true,
            Ok(Phase::WireActive) | Err(()) => {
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
                    match slot.phase() {
                        Phase::WireActive => {
                            state.wire_wait_refusals = state.wire_wait_refusals.wrapping_add(1);
                        }
                        Phase::SelectingAlternate => {}
                        _ => return false,
                    }
                    slot.transition_locked(&mut state, Phase::Spill);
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
            Phase::Dispatching
        } else {
            if state.queued >= state.queued_limit {
                state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                return Err(AdmissionError::Full);
            }
            Phase::Queued
        };
        let slot = Arc::new_cyclic(|owner| RequestAdmissionSlot {
            budget: Arc::clone(&self.0),
            initial: (phase == Phase::Queued)
                .then(|| dispatch::Head::new(deadline, false, owner.clone())),
            deadline,
            active_wait_deadline: Mutex::new((phase == Phase::Queued).then_some(deadline)),
            phase: AtomicU8::new(Phase::Dispatching as u8),
            expired_recorded: std::sync::atomic::AtomicBool::new(false),
            spill_recorded: std::sync::atomic::AtomicBool::new(false),
            charged: false.into(),
        });
        if let Some(head) = &slot.initial {
            slot.transition_locked(&mut state, Phase::Queued);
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
enum Phase {
    Dispatching,
    Queued,
    WireActive,
    // Both spill phases retain the active charge and prohibit another wait.
    // Only an unresolved refusal counts as a rejection on release.
    Spill,
    SelectingAlternate,
    Released,
}

struct RequestAdmissionSlot {
    budget: Arc<QueueBudgetInner>,
    initial: Option<Arc<dispatch::Head>>,
    deadline: RequestDeadline,
    /// Stage-specific wait deadline (e.g. shorter per-server timeout) active only while `Phase::Queued`,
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
    fn phase(&self) -> Phase {
        use Phase::*;
        match self.phase.load(Ordering::Acquire) {
            n if n == Dispatching as u8 => Dispatching,
            n if n == Queued as u8 => Queued,
            n if n == WireActive as u8 => WireActive,
            n if n == Spill as u8 => Spill,
            n if n == SelectingAlternate as u8 => SelectingAlternate,
            n if n == Released as u8 => Released,
            _ => unreachable!("only admission phases are stored"),
        }
    }

    fn transition_locked(&self, state: &mut QueueBudgetState, next: Phase) {
        use Phase::*;
        let current = self.phase();
        match (current, next) {
            (Dispatching, Queued) => state.queued += 1,
            (Dispatching, WireActive | Spill) => state.active += 1,
            (WireActive, Queued) => {
                state.active -= 1;
                state.queued += 1;
            }
            (Queued, WireActive) => {
                state.queued -= 1;
                state.active += 1;
            }
            (Queued, Released) => state.queued -= 1,
            (WireActive | SelectingAlternate | Spill, Released) => {
                state.active -= 1;
                if current == Spill {
                    state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                }
            }
            (WireActive | SelectingAlternate, Spill)
            | (Spill, SelectingAlternate | WireActive)
            | (Dispatching, Released) => {}
            _ if current == next => return,
            _ => unreachable!("invalid admission transition from {current:?} to {next:?}"),
        }
        self.phase.store(next as u8, Ordering::Release);
    }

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
        match self.phase() {
            Phase::Queued => {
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
            Phase::Dispatching | Phase::WireActive => {
                if state.closed {
                    drop(state);
                    self.release();
                    return Err(AdmissionError::Closed);
                }
                if state.queued >= state.queued_limit {
                    if wire_barrier {
                        state.wire_wait_refusals = state.wire_wait_refusals.wrapping_add(1);
                        self.transition_locked(&mut state, Phase::Spill);
                        return Err(AdmissionError::Full);
                    }
                    state.queue_full_rejections = state.queue_full_rejections.wrapping_add(1);
                    drop(state);
                    self.release();
                    return Err(AdmissionError::Full);
                }
                self.transition_locked(&mut state, Phase::Queued);
                drop(state);
                *self
                    .active_wait_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(effective);
                Ok(())
            }
            Phase::SelectingAlternate => {
                self.transition_locked(&mut state, Phase::Spill);
                Err(AdmissionError::Full)
            }
            Phase::Spill => Err(AdmissionError::Full),
            Phase::Released => Err(AdmissionError::Closed),
        }
    }

    /// Handles expiry of a per-server wire wait: records `wait_expiries` once and exits
    /// `Phase::Queued` back to `Phase::WireActive` while the caller's overall deadline still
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

    /// Unwinds a `Phase::Queued` wait on timeout, error, or cancellation: records `wait_expiries`
    /// if the active wait deadline elapsed, and restores `Phase::WireActive` while caller budget remains.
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
        if self.phase() == Phase::Queued {
            self.transition_locked(&mut state, Phase::WireActive);
            let next = state.remove(self);
            drop(state);
            if let Some(next) = next {
                next.wake.notify_one();
            }
        }
        Ok(())
    }

    fn mark_wire_active(&self) {
        let cur = self.phase();
        if cur == Phase::Released
            || (cur == Phase::WireActive && self.initial.as_ref().is_none_or(|head| head.retired()))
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
        match self.phase() {
            Phase::Spill | Phase::SelectingAlternate => {
                // Capacity acquisition and no-wait eligibility have different
                // lifetimes. An ordered retry still belongs to this request.
                if !self.spill_recorded.swap(true, Ordering::Relaxed) {
                    state.capacity_spillovers = state.capacity_spillovers.wrapping_add(1);
                }
                self.transition_locked(&mut state, Phase::SelectingAlternate);
            }
            Phase::Queued | Phase::Dispatching => {
                self.transition_locked(&mut state, Phase::WireActive);
            }
            Phase::WireActive | Phase::Released => {}
        }
        let next = state.remove(self);
        drop(state);
        if let Some(next) = next {
            next.wake.notify_one();
        }
    }

    fn release(&self) {
        if self.phase() == Phase::Released {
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
        if expired_now && self.phase() == Phase::Queued {
            self.record_expiry();
        }
        self.transition_locked(state, Phase::Released);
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquisitionMode {
    Probe,
    Wait,
}

/// A dispatcher can probe without a caller permit. A permit can also
/// bound a direct wait outside the dispatcher.
pub(crate) struct AdmissionContext {
    pub(crate) mode: AcquisitionMode,
    slot: Option<Arc<RequestAdmissionSlot>>,
}

impl AdmissionContext {
    pub(crate) fn current() -> Self {
        Self {
            mode: DISPATCHING
                .try_with(|()| AcquisitionMode::Probe)
                .unwrap_or(AcquisitionMode::Wait),
            slot: with_slot(Arc::clone).ok(),
        }
    }

    pub(crate) fn caller(&self) -> Option<RequestDeadline> {
        self.slot.as_ref().map(|slot| slot.deadline)
    }

    pub(crate) fn setup_deadline(
        &self,
        server: Option<RequestDeadline>,
    ) -> Option<crate::ExchangeDeadline> {
        match (self.caller(), server) {
            (Some(caller), Some(server)) => Some(crate::ExchangeDeadline::earliest(caller, server)),
            (Some(caller), None) => Some(caller.into()),
            (None, Some(server)) => Some(crate::ExchangeDeadline::for_server(server)),
            (None, None) => None,
        }
    }

    pub(crate) fn defer_recovery(&self) -> bool {
        self.mode == AcquisitionMode::Probe || self.slot.is_some()
    }

    pub(crate) fn wire_wait_refused(&self) -> bool {
        self.slot
            .as_ref()
            .is_some_and(|slot| slot.phase() == Phase::Spill)
    }

    pub(crate) fn wait(
        &self,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<WireWaitGuard> {
        enter_wait(self.slot.as_deref(), deadline)?;
        Ok(WireWaitGuard {
            slot: self.slot.clone(),
            armed: true,
        })
    }

    pub(crate) fn enter_or_resume(
        &self,
        guard: &mut Option<WireWaitGuard>,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<()> {
        if let Some(existing) = guard {
            enter_wait(existing.slot.as_deref(), deadline)
        } else {
            *guard = Some(self.wait(deadline)?);
            Ok(())
        }
    }

    pub(crate) fn record_capacity_spill(&self) {
        let Some(slot) = &self.slot else {
            return;
        };
        let mut state = slot
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !slot.spill_recorded.swap(true, Ordering::Relaxed) {
            state.capacity_spillovers = state.capacity_spillovers.wrapping_add(1);
        }
    }

    /// An alternate attempt supersedes the refusal but cannot queue again.
    pub(crate) fn begin_alternate_selection(&self) {
        let Some(slot) = &self.slot else {
            return;
        };
        if slot.phase() == Phase::Spill {
            let mut state = slot
                .budget
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if slot.phase() == Phase::Spill {
                slot.transition_locked(&mut state, Phase::SelectingAlternate);
            }
        }
    }

    /// Only setup cancelled with its caller inherits that caller's admission.
    pub(crate) fn caller_setup<F: Future>(
        &self,
        future: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        ADMISSION.scope(self.slot.clone(), future)
    }
}

pub(crate) fn pool_factory<F: Future>(future: F) -> impl Future<Output = F::Output> {
    ADMISSION.scope(None, future)
}

fn wire_wait_refused() -> bool {
    with_slot(|slot| slot.phase() == Phase::Spill).unwrap_or(false)
}

/// A failed alternate can refuse a wait without rejecting the original
/// operation. Preserve the refusal metric but not a terminal rejection.
pub(crate) fn preserve_validated_reply() {
    let _ = with_slot(|slot| {
        let mut state = slot
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.phase() == Phase::Spill {
            slot.transition_locked(&mut state, Phase::WireActive);
        }
    });
}

/// Charges the caller before suspending on upstream contention.
///
/// # Errors
/// Returns [`PacketNotSent`](crate::PacketNotSent) wrapping [`QueueFullError`] or
/// [`DeadlineElapsed`](crate::DeadlineElapsed) when the queue is full, closed, or expired.
fn enter_wait(
    slot: Option<&RequestAdmissionSlot>,
    deadline: Option<crate::ExchangeDeadline>,
) -> anyhow::Result<()> {
    use tacacsrs_logging::{FaultClassified as _, FaultCode};
    if let Some(d) = deadline {
        if let Err(elapsed) = d.check() {
            if let Some(slot) = slot {
                let _ = slot.leave_wait_on_stage_expiry();
            }
            return Err(crate::PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
        }
    }
    let req_deadline = deadline.map(crate::ExchangeDeadline::deadline);
    let Some(slot) = slot else {
        return Ok(());
    };
    match slot.enter_wait(req_deadline, true) {
        Ok(()) => Ok(()),
        Err(AdmissionError::RateLimited) => {
            unreachable!("wire admission does not pace packets")
        }
        Err(AdmissionError::Full) => Err(crate::PacketNotSent::with_reason_and_source(
            FaultCode::AdmissionQueueFull,
            "The TACACS+ request admission queue is full",
            QueueFullError,
        )
        .into()),
        Err(AdmissionError::Closed) => Err(crate::PacketNotSent::new(
            FaultCode::ServiceClosed,
            "The TACACS+ admission pool is closed",
        )
        .into()),
        Err(AdmissionError::Expired) => {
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
/// stage/caller deadline elapsed and restores `Phase::WireActive` while caller budget
/// remains for backup failover.
pub(crate) struct WireWaitGuard {
    slot: Option<Arc<RequestAdmissionSlot>>,
    armed: bool,
}

impl WireWaitGuard {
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
            if slot.phase() == Phase::Queued {
                slot.unwind_aborted_or_expired_wait();
            }
        }
    }
}

pub(crate) fn has_caller_slot() -> bool {
    with_slot(|_| ()).is_ok()
}

/// Enters the current task's operation wait queue and returns an RAII [`WireWaitGuard`]
/// that unwinds `Phase::Queued` and records stage-deadline expiries on any early exit.
#[cfg(test)]
pub(crate) fn enter_wire_wait_guard(
    deadline: Option<crate::ExchangeDeadline>,
) -> anyhow::Result<WireWaitGuard> {
    AdmissionContext::current().wait(deadline)
}

/// Promotes any deferred [`ActivePermit`] in the current task to `WireActive`
/// once a physical wire or dedicated connection slot is acquired.
pub fn notify_wire_slot_acquired() {
    #[cfg(test)]
    if let Ok(Some(check)) = BEFORE_ACTIVATION.try_with(std::cell::Cell::take) {
        check();
    }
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
mod tests;
