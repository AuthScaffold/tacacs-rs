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
    idle: Vec<Arc<RequestAdmissionSlot>>,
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
                    if !Arc::ptr_eq(slot.budget(), &self.0) || !slot.charged.load(Ordering::Acquire)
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
                idle: Vec::new(),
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
        state.idle.truncate(queued_limit);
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
            state.idle.clear();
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
        let slot = RequestAdmissionSlot::checkout(&self.0, &mut state, deadline, phase);
        if let Some(head) = &slot.initial {
            slot.transition_locked(&mut state, Phase::Queued);
            state.lanes.push(head, Arc::downgrade(&slot));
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

#[derive(Default)]
struct WaitState {
    epoch: u64,
    guards: usize,
    // Only ticket and permit APIs without an RAII guard store a deadline here.
    unguarded_deadline: Option<RequestDeadline>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Ticket,
    Permit,
    Guard,
}

struct RequestAdmissionSlot {
    // Idle slots must not keep their own budget alive.
    budget: Option<Arc<QueueBudgetInner>>,
    initial: Option<Arc<dispatch::Head>>,
    deadline: RequestDeadline,
    /// When nested, acquire the budget before this lock.
    waits: Mutex<WaitState>,
    /// Mutated exclusively while holding `budget.state` so `active` and `queued`
    /// counters remain in exact lockstep with slot phases at all times.
    phase: AtomicU8,
    expired_recorded: std::sync::atomic::AtomicBool,
    spill_recorded: std::sync::atomic::AtomicBool,
    charged: std::sync::atomic::AtomicBool,
}

impl RequestAdmissionSlot {
    fn budget(&self) -> &Arc<QueueBudgetInner> {
        self.budget.as_ref().expect("only idle slots lack a budget")
    }

    fn checkout(
        budget: &Arc<QueueBudgetInner>,
        state: &mut QueueBudgetState,
        deadline: RequestDeadline,
        phase: Phase,
    ) -> Arc<Self> {
        let fresh = |initial| Self {
            budget: Some(Arc::clone(budget)),
            initial,
            deadline,
            waits: Mutex::default(),
            phase: AtomicU8::new(Phase::Dispatching as u8),
            expired_recorded: false.into(),
            spill_recorded: false.into(),
            charged: false.into(),
        };
        if phase != Phase::Queued {
            return Arc::new(fresh(None));
        }
        let head = dispatch::Head::new(deadline, false);
        if let Some(mut cached) = state.idle.pop() {
            // A concurrent drop can still hold its final reference. Never
            // reset a slot or a probe waker that another task can observe.
            if let Some(slot) = Arc::get_mut(&mut cached) {
                if let Some(storage) = slot.initial.as_mut().and_then(Arc::get_mut) {
                    *storage = head;
                    *slot = fresh(slot.initial.take());
                    return cached;
                }
            }
        }
        Arc::new(fresh(Some(Arc::new(head))))
    }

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
        if current == Queued {
            let mut waits = self
                .waits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            waits.epoch = waits.epoch.wrapping_add(1);
            waits.guards = 0;
            waits.unguarded_deadline = None;
        }
        self.phase.store(next as u8, Ordering::Release);
    }

    fn record_expiry(&self) -> AdmissionError {
        if !self.expired_recorded.swap(true, Ordering::Relaxed) {
            self.budget().wait_expiries.fetch_add(1, Ordering::Relaxed);
        }
        AdmissionError::Expired
    }

    fn begin_wait(
        &self,
        stage_deadline: Option<RequestDeadline>,
        kind: WaitKind,
    ) -> Result<u64, AdmissionError> {
        let effective = stage_deadline.map_or(self.deadline, |stage| {
            RequestDeadline::at(stage.expires_at().min(self.deadline.expires_at()))
        });
        if effective.check().is_err() {
            if kind != WaitKind::Ticket {
                return Err(self.leave_wait_on_stage_expiry());
            }
            let err = self.record_expiry();
            self.release();
            return Err(err);
        }
        let mut state = self
            .budget()
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.phase() {
            Phase::Queued => {
                if state.closed {
                    return Err(AdmissionError::Closed);
                }
            }
            Phase::Dispatching | Phase::WireActive => {
                if state.closed {
                    drop(state);
                    self.release();
                    return Err(AdmissionError::Closed);
                }
                if state.queued >= state.queued_limit {
                    if kind != WaitKind::Ticket {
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
            }
            Phase::SelectingAlternate => {
                self.transition_locked(&mut state, Phase::Spill);
                return Err(AdmissionError::Full);
            }
            Phase::Spill => return Err(AdmissionError::Full),
            Phase::Released => return Err(AdmissionError::Closed),
        }
        let mut waits = self
            .waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kind == WaitKind::Guard {
            waits.guards += 1;
        } else {
            waits.unguarded_deadline = Some(effective);
        }
        Ok(waits.epoch)
    }

    /// An expired stage cannot end another live wait. Caller expiry and
    /// queue closure still terminate the whole request, even in no-wait mode.
    fn leave_wait_on_stage_expiry(&self) -> AdmissionError {
        let err = self.record_expiry();
        if self.deadline.check().is_err() {
            self.release();
            return err;
        }
        if self
            .budget()
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
        {
            self.release();
            return AdmissionError::Closed;
        }
        self.finish_wait(None, false);
        err
    }

    fn finish_wait(&self, guard: Option<(u64, RequestDeadline)>, handoff: bool) {
        let mut state = self
            .budget()
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.phase() != Phase::Queued {
            return;
        }
        let mut waits = self
            .waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((epoch, deadline)) = guard {
            if waits.epoch != epoch {
                return;
            }
            waits.guards -= 1;
            if !handoff && deadline.check().is_err() {
                self.record_expiry();
            }
        }
        let expired = self.deadline.check().is_err();
        if !expired && !state.closed && (handoff || waits.guards != 0) {
            return;
        }
        drop(waits);
        if expired || state.closed {
            self.release_locked(&mut state, expired);
        } else {
            self.transition_locked(&mut state, Phase::WireActive);
        }
        let next = state.remove(self);
        drop(state);
        if let Some(next) = next {
            next.wake.notify_one();
        }
    }

    fn mark_wire_active(&self) {
        let cur = self.phase();
        if cur == Phase::Released
            || (cur == Phase::WireActive && self.initial.as_ref().is_none_or(|head| head.retired()))
        {
            return;
        }
        let mut state = self
            .budget()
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
        let mut state = self
            .budget()
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = self.release_from(&mut state);
        drop(state);
        if let Some(next) = next {
            next.wake.notify_one();
        }
    }

    fn release_from(&self, state: &mut QueueBudgetState) -> Option<Arc<dispatch::Head>> {
        let wait_deadline = self
            .waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unguarded_deadline;
        self.release_locked(state, wait_deadline.unwrap_or(self.deadline).check().is_err());
        state.remove(self)
    }

    fn release_and_recycle(slot: &mut Arc<Self>) {
        if slot.phase() == Phase::Released {
            return;
        }
        let budget = Arc::clone(slot.budget());
        let mut state = budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = slot.release_from(&mut state);
        state.recycle(slot);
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

impl QueueBudgetState {
    fn recycle(&mut self, slot: &mut Arc<RequestAdmissionSlot>) {
        let limit = self
            .queued_limit
            .min(crate::indexed_fifo::MAX_IDLE_CAPACITY);
        if self.closed || self.idle.len() >= limit {
            return;
        }
        // A captured admission context, outstanding guard or retained probe
        // waker keeps its original state. Only cache an exclusive pair.
        let Some(unique) = Arc::get_mut(slot) else {
            return;
        };
        if unique.initial.as_mut().and_then(Arc::get_mut).is_some() {
            unique.budget = None;
            self.idle.push(Arc::clone(slot));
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquisitionMode {
    Probe,
    Wait,
}

/// A dispatcher can probe without a caller permit. A permit can also
/// bound a direct wait outside the dispatcher.
#[derive(Clone)]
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

    pub(crate) fn activate(&self) {
        #[cfg(test)]
        if let Ok(Some(check)) = BEFORE_ACTIVATION.try_with(std::cell::Cell::take) {
            check();
        }
        if let Some(slot) = &self.slot {
            slot.mark_wire_active();
        }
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
        enter_wait(self.slot.as_ref(), deadline)
    }

    pub(crate) fn enter_or_resume(
        &self,
        guard: &mut Option<WireWaitGuard>,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<()> {
        if let Some(previous) = guard.replace(self.wait(deadline)?) {
            previous.finish_pre_session_wait();
        }
        Ok(())
    }

    pub(crate) fn record_capacity_spill(&self) {
        let Some(slot) = &self.slot else {
            return;
        };
        let mut state = slot
            .budget()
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
                .budget()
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
impl AdmissionContext {
    pub(crate) fn preserve_validated_reply(&self) {
        let Some(slot) = &self.slot else {
            return;
        };
        let mut state = slot
            .budget()
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.phase() == Phase::Spill {
            slot.transition_locked(&mut state, Phase::WireActive);
        }
    }
}

/// Charges the caller before suspending on upstream contention.
///
/// # Errors
/// Returns [`PacketNotSent`](crate::PacketNotSent) wrapping [`QueueFullError`] or
/// [`DeadlineElapsed`](crate::DeadlineElapsed) when the queue is full, closed, or expired.
fn enter_wait(
    slot: Option<&Arc<RequestAdmissionSlot>>,
    deadline: Option<crate::ExchangeDeadline>,
) -> anyhow::Result<WireWaitGuard> {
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
    match WireWaitGuard::acquire(slot, req_deadline) {
        Ok(guard) => Ok(guard),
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
/// Each stage owns its deadline. Only the final guard of the current queue
/// epoch may unwind the charge. Activation invalidates every older guard.
pub(crate) struct WireWaitGuard {
    owner: Option<(Arc<RequestAdmissionSlot>, u64, RequestDeadline)>,
    handoff: bool,
}

impl WireWaitGuard {
    fn acquire(
        slot: Option<&Arc<RequestAdmissionSlot>>,
        deadline: Option<RequestDeadline>,
    ) -> Result<Self, AdmissionError> {
        let owner = if let Some(slot) = slot {
            let epoch = slot.begin_wait(deadline, WaitKind::Guard)?;
            Some((Arc::clone(slot), epoch, deadline.unwrap_or(slot.deadline)))
        } else {
            None
        };
        Ok(Self {
            owner,
            handoff: false,
        })
    }

    /// Transfers a queued reservation to the next pre-session stage without releasing it.
    pub(crate) fn finish_pre_session_wait(mut self) {
        self.handoff = true;
    }
}

impl Drop for WireWaitGuard {
    fn drop(&mut self) {
        if let Some((slot, epoch, deadline)) = &self.owner {
            slot.finish_wait(Some((*epoch, *deadline)), self.handoff);
        }
    }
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
    AdmissionContext::current().activate();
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
        let deadline = RequestDeadline::at(deadline.expires_at().min(slot.deadline.expires_at()));
        let Some(head) = &slot.initial else {
            deadline.check().map_err(|_| slot.record_expiry())?;
            return Ok(());
        };
        loop {
            deadline.check().map_err(|_| slot.record_expiry())?;
            {
                let mut state = slot
                    .budget()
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
        self.slot
            .begin_wait(Some(deadline), WaitKind::Ticket)
            .map(|_| ())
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
                .budget()
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.closed
        };
        if closed {
            slot.release();
            return Err(AdmissionError::Closed);
        }
        slot.waits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unguarded_deadline = None;
        Ok(ActivePermit { slot })
    }
}

impl Drop for QueueTicket {
    fn drop(&mut self) {
        if !self.consumed {
            RequestAdmissionSlot::release_and_recycle(&mut self.slot);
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
        self.slot
            .begin_wait(Some(stage_deadline), WaitKind::Permit)
            .map(|_| ())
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
        RequestAdmissionSlot::release_and_recycle(&mut self.slot);
    }
}

#[cfg(test)]
mod tests;
