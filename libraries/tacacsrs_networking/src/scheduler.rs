//! Work-conserving Smooth Weighted Round-Robin (SWRR) scheduling across TACACS+ operations.
//!
//! [`SmoothWrr`] implements Nginx-style smooth weighted round-robin selection
//! across the three [`OperationKind`] lanes (`Authentication`, `Authorization`,
//! `Accounting`). Idle queues reset their running weight to zero so an idle
//! operation never accumulates burst debt, while active operations share
//! dispatch opportunities in exact proportion to their configured weights
//! (`4 : 2 : 1` by default) with maximal interleaving smoothness.
//!
//! [`TurnScheduler`] pairs per-operation FIFO waiter queues with [`SmoothWrr`]
//! so each upstream server's [`TacacsClient`](crate::TacacsClient) grants the
//! next highest-priority live request a turn only when a physical connection slot or
//! wire window credit is ready. Waiters cancelled or expired before acquiring a
//! slot never touch the wire and report [`PacketNotSent`].
//!
//! # Synchronization and cancellation
//!
//! These are nesting constraints, not a sequence of locks taken on every request:
//!
//! - The global dispatcher takes its state lock before inspecting operation queues.
//!   It releases both before polling a transport. A pending poll spends no tokens.
//! - Pool selection holds the slots read guard and, for least-outstanding, the
//!   rotation guard. A reservation checks the turn before entering session state.
//!   The turn and cursor advance only when the reservation succeeds.
//!   When the selected direct ticket leaves, choose its successor under the
//!   turn lock. After unlocking, wake that ticket or the routed probes.
//! - Direct setup takes the turn lock before the destination budget. A permit
//!   remains charged until the transport drops it, even after an eviction.
//!   Collect wake targets under the budget lock and notify them after releasing it.
//! - Handoff takes its own lock before inspecting the budget. It releases the
//!   budget lock before asking a connection to yield or retire. Cancelling one
//!   global waiter cannot release another waiter's demand. The binding owns
//!   demand across rescans; replacing a notification must not restart a drain.
//! - Session state protects the routes, queues and their derived counts together.
//!   When nested, session state precedes connection state, then publication.
//!   Release session state before waking turn waiters.
//!
//! Routing publication and transport-origin fences have separate constraints;
//! see the outcome and single-connect cache modules.

use std::sync::{Arc, Mutex, PoisonError};

use tacacsrs_logging::FaultCode;
use tokio::sync::{Notify, futures::OwnedNotified};
#[cfg(test)]
use tokio::time::Instant;

use crate::connection::MultiplexedConnection;
use crate::exchange_error::PacketNotSent;
use crate::indexed_fifo::{IndexedFifo, Ticket};
use crate::routed::OperationKind;

mod socket_budget;
mod weighted_round_robin;
mod weights;
pub use socket_budget::PhysicalSocketBudget;
pub(crate) use socket_budget::{ConnectionSlotPermit, DispatchDemands, ScaleOutCapacity, SocketDemand};
pub use weighted_round_robin::SmoothWrr;
pub use weights::{DEFAULT_OPERATION_WEIGHTS, OperationWeights, SharedOperationWeights};

/// The queue owns ordering. Selection is provisional until capacity is
/// reserved: cancellation and unsuccessful probes spend no dispatch weight.
#[derive(Debug)]
struct DispatchQueue<T> {
    next_ticket: u64,
    wrr: SmoothWrr,
    lanes: [IndexedFifo<T>; 3],
    selected: Option<(OperationKind, Ticket)>,
    after_dispatch: SmoothWrr,
}

impl<T> DispatchQueue<T> {
    fn new() -> Self {
        Self {
            next_ticket: 1,
            wrr: SmoothWrr::default(),
            lanes: Default::default(),
            selected: None,
            after_dispatch: SmoothWrr::default(),
        }
    }

    fn push(&mut self, op: OperationKind, item: T) -> Ticket {
        let id = self.next_ticket;
        self.next_ticket = id.wrapping_add(1);
        self.lanes[op.index()].push(id, item)
    }

    fn select(&mut self, weights: OperationWeights) -> Option<(OperationKind, Ticket)> {
        if self.selected.is_none() {
            self.after_dispatch = self.wrr;
            let ready = self.lanes.each_ref().map(|lane| !lane.is_empty());
            let op = self.after_dispatch.select(ready, weights)?;
            self.selected = Some((op, self.lanes[op.index()].front()?.0));
        }
        self.selected
    }

    fn dispatch(&mut self, op: OperationKind, id: Ticket) -> Option<T> {
        if self.selected != Some((op, id)) {
            return None;
        }
        self.wrr = self.after_dispatch;
        self.selected = None;
        self.lanes[op.index()].pop_front().map(|(_, item)| item)
    }

    fn cancel(&mut self, op: OperationKind, id: Ticket) -> bool {
        if self.lanes[op.index()].remove(id).is_some() && self.selected == Some((op, id)) {
            self.selected = None;
            return true;
        }
        false
    }
}

#[derive(Debug)]
struct TurnState {
    closed: bool,
    bounded_drain: bool,
    weights: Arc<SharedOperationWeights>,
    queue: DispatchQueue<Arc<Notify>>,
    available_notifiers: Vec<Arc<Notify>>,
}

impl TurnState {
    fn select(&mut self) -> Option<(OperationKind, Ticket)> {
        self.queue.select(self.weights.load())
    }

    fn next_wakeup(&mut self) -> Option<Arc<Notify>> {
        let (op, _) = self.select()?;
        self.queue.lanes[op.index()]
            .front()
            .map(|(_, notify)| Arc::clone(notify))
    }

    fn handoff(&mut self) -> TurnWake {
        self.next_wakeup()
            .map_or(TurnWake::Routed, TurnWake::Direct)
    }
}

enum TurnWake {
    Direct(Arc<Notify>),
    Routed,
}

impl TurnWake {
    fn send(self, scheduler: &TurnScheduler) {
        match self {
            Self::Direct(waiter) => waiter.notify_one(),
            Self::Routed => scheduler.capacity.notify_waiters(),
        }
    }
}

/// A subscription lasts one scan. The binding retains any destination demand separately.
pub(crate) struct CapacityWait {
    changed: OwnedNotified,
    alternate: AlternateWake,
    pub(crate) budget: Option<Arc<PhysicalSocketBudget>>,
}

enum AlternateWake {
    None,
    Retry(tokio::time::Instant),
    Handoff(OwnedNotified),
    Setup(Arc<crate::transport_observation::SetupProgress>),
}

impl CapacityWait {
    pub(crate) fn new(changed: OwnedNotified) -> Self {
        Self {
            changed,
            alternate: AlternateWake::None,
            budget: None,
        }
    }

    pub(crate) fn with_retry(mut self, retry: Option<tokio::time::Instant>) -> Self {
        if let Some(at) = retry {
            self.alternate = AlternateWake::Retry(at);
        }
        self
    }

    pub(crate) fn with_handoff(mut self, handoff: OwnedNotified) -> Self {
        self.alternate = AlternateWake::Handoff(handoff);
        self
    }

    pub(crate) fn with_setup(
        mut self,
        setup: Arc<crate::transport_observation::SetupProgress>,
    ) -> Self {
        self.alternate = AlternateWake::Setup(setup);
        self
    }

    pub(crate) async fn wait(self) {
        match self.alternate {
            AlternateWake::None => self.changed.await,
            AlternateWake::Retry(at) => {
                let _ = tokio::time::timeout_at(at, self.changed).await;
            }
            AlternateWake::Handoff(handoff) => tokio::select! {
                () = self.changed => {},
                () = handoff => {},
            },
            AlternateWake::Setup(previous) => tokio::select! {
                () = self.changed => {},
                () = previous.wait_released() => {},
            },
        }
    }
}

/// Per-[`crate::TacacsClient`] Smooth WRR turn coordinator backed by a shared [`PhysicalSocketBudget`].
#[derive(Debug)]
pub(crate) struct TurnScheduler {
    budget: Arc<PhysicalSocketBudget>,
    state: Mutex<TurnState>,
    capacity: Arc<Notify>,
    #[cfg(test)]
    broadcasts: std::sync::atomic::AtomicUsize,
}

/// Checks turn eligibility in the same critical section as the session reservation.
pub(crate) struct PoolClaim<'a> {
    scheduler: &'a TurnScheduler,
    turn: Option<&'a TurnTicket<'a>>,
}

impl PoolClaim<'_> {
    pub(crate) fn reserve_session(
        &self,
        connection: &Arc<MultiplexedConnection>,
    ) -> anyhow::Result<Option<crate::session::SharedSession>> {
        self.reserve(|| connection.try_create_session_within_window())
    }

    #[cfg(test)]
    pub(crate) fn reserve_for_test<T>(
        &self,
        reserve: impl FnOnce() -> anyhow::Result<Option<T>>,
    ) -> anyhow::Result<Option<T>> {
        self.reserve(reserve)
    }

    fn reserve<T>(
        &self,
        reserve: impl FnOnce() -> anyhow::Result<Option<T>>,
    ) -> anyhow::Result<Option<T>> {
        let mut state = self
            .scheduler
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PacketNotSent::new(
                FaultCode::ServiceClosed,
                "The TACACS+ client is closed",
            )
            .into());
        }
        if state.select() != self.turn.map(|turn| (turn.operation, turn.ticket)) {
            return Ok(None);
        }
        let reserved = reserve()?;
        let next = if let (Some(_), Some(turn)) = (&reserved, self.turn) {
            state.queue.dispatch(turn.operation, turn.ticket);
            turn.active
                .store(false, std::sync::atomic::Ordering::Release);
            Some((state.handoff(), &turn.admission))
        } else {
            None
        };
        drop(state);
        if let Some((wake, admission)) = next {
            wake.send(self.scheduler);
            admission.activate();
        }
        Ok(reserved)
    }
}

/// RAII registration for one queued caller awaiting a connection or wire window slot.
pub(crate) struct TurnTicket<'sched> {
    scheduler: &'sched TurnScheduler,
    admission: crate::admission::AdmissionContext,
    operation: OperationKind,
    ticket: Ticket,
    notify: Arc<Notify>,
    active: std::sync::atomic::AtomicBool,
}

impl TurnScheduler {
    #[cfg(test)]
    pub(crate) fn turn_lock_available(&self) -> bool {
        self.state.try_lock().is_ok()
    }

    pub(crate) fn pool_claim<'a>(&'a self, turn: Option<&'a TurnTicket<'a>>) -> PoolClaim<'a> {
        PoolClaim {
            scheduler: self,
            turn,
        }
    }

    pub(crate) fn with_budget(
        budget: Arc<PhysicalSocketBudget>,
        weights: Arc<SharedOperationWeights>,
    ) -> Arc<Self> {
        let sched = Arc::new(Self {
            budget: Arc::clone(&budget),
            capacity: Arc::default(),
            #[cfg(test)]
            broadcasts: std::sync::atomic::AtomicUsize::new(0),
            state: Mutex::new(TurnState {
                closed: false,
                bounded_drain: false,
                weights,
                queue: DispatchQueue::new(),
                available_notifiers: vec![Arc::new(Notify::new())],
            }),
        });
        budget.register_scheduler(&sched);
        sched
    }

    #[cfg(test)]
    pub(crate) fn new(max_connections: usize, weights: Arc<SharedOperationWeights>) -> Arc<Self> {
        Self::with_budget(PhysicalSocketBudget::new(max_connections), weights)
    }

    /// Updates the Smooth WRR weight source in place while preserving all live connection permits and waiters.
    pub(crate) fn set_weights(&self, weights: Arc<SharedOperationWeights>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .weights = weights;
    }

    /// Clamps dynamic connection capacity on the shared endpoint budget with a 30s cooldown.
    #[cfg(test)]
    pub(crate) fn clamp_dynamic_max(&self, max_connections: usize) -> usize {
        self.budget
            .clamp_dynamic_max(max_connections, Instant::now())
    }

    pub(crate) fn clamp_after_capacity_failure(&self) -> usize {
        self.budget.clamp_to_current_usage()
    }

    #[cfg(test)]
    pub(crate) fn connections_in_use(&self) -> usize {
        self.budget.connections_in_use()
    }

    #[cfg(test)]
    pub(crate) fn has_waiters(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.queue.lanes.iter().any(|q| !q.is_empty())
    }

    pub(crate) fn capacity_changed(&self) -> OwnedNotified {
        Arc::clone(&self.capacity).notified_owned()
    }

    pub(crate) fn try_dispatch_socket(&self) -> Result<ConnectionSlotPermit, OwnedNotified> {
        // A direct owner on another scheduler can cancel immediately after
        // the FIFO check and wake only the budget's routed subscribers.
        let handoff = self.budget.dispatch_changed();
        self.budget.try_dispatch().ok_or(handoff)
    }

    pub(crate) fn socket_wait(
        &self,
        changed: OwnedNotified,
        handoff: OwnedNotified,
    ) -> CapacityWait {
        CapacityWait {
            budget: Some(Arc::clone(&self.budget)),
            changed,
            alternate: AlternateWake::Handoff(handoff),
        }
    }

    /// Wake the global dispatcher and the selected direct-client waiter.
    pub(crate) fn wake_selected_waiter(&self) {
        self.capacity.notify_waiters();
        let notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.next_wakeup()
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    /// Wakes every queued waiter on broad state transitions (mode switch, pool empty, or close).
    pub(crate) fn wake_all_waiters(&self) {
        #[cfg(test)]
        self.broadcasts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.capacity.notify_waiters();
        let all: Vec<Arc<Notify>> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .queue
                .lanes
                .iter()
                .flat_map(|q| q.iter().map(|(_, n)| Arc::clone(n)))
                .collect()
        };
        for notify in all {
            notify.notify_one();
        }
    }

    /// Permanently closes this client's turn queue and wakes any waiters on this client.
    pub(crate) fn close(&self) {
        #[cfg(test)]
        self.broadcasts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let lanes = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.queue.selected = None;
            std::mem::take(&mut state.queue.lanes)
        };
        self.capacity.notify_waiters();
        for queue in lanes {
            for (_, notify) in queue.iter() {
                notify.notify_one();
            }
        }
    }

    pub(crate) fn register_member(&self, connection: &Arc<MultiplexedConnection>) {
        self.budget.register_member(connection);
    }

    pub(crate) fn mark_bounded_drain(&self) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bounded_drain = true;
    }

    pub(crate) fn bounded_drain(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bounded_drain
    }

    #[cfg(test)]
    pub(crate) fn broadcasts(&self) -> usize {
        self.broadcasts.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn notify_socket_idle(&self) {
        self.budget.notify_idle();
    }

    pub(crate) fn notify_prompt_pinned(&self) {
        self.budget.notify_prompt_pinned();
    }

    #[cfg(test)]
    pub(crate) fn claim_test_permit(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        let turn = self.enqueue(OperationKind::Authentication).ok()?;
        self.try_claim_connection_for_turn(turn.operation(), turn.id())
            .ok()?
    }

    /// Acquires a secondary scale-out physical connection slot if `connections_in_use < dynamic_max`.
    pub(crate) fn try_acquire_scale_out_slot(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        if self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .closed
        {
            return None;
        }
        self.budget.try_expand()
    }

    /// Reserves a socket for the selected turn without completing that turn.
    ///
    /// Setup keeps its place until it creates a session or is cancelled, including
    /// when another connection restores the pool before the dial starts.
    pub(crate) fn try_claim_connection_for_turn(
        self: &Arc<Self>,
        operation: OperationKind,
        ticket: Ticket,
    ) -> anyhow::Result<Option<ConnectionSlotPermit>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PacketNotSent::new(
                FaultCode::ServiceClosed,
                "The TACACS+ client is closed",
            )
            .into());
        }
        if state.select() != Some((operation, ticket)) {
            return Ok(None);
        }
        let notify = state.queue.lanes[operation.index()]
            .front()
            .map(|(_, notify)| notify);
        Ok(self.budget.try_claim_turn(notify))
    }

    #[cfg(test)]
    pub(crate) fn enqueue(&self, operation: OperationKind) -> anyhow::Result<TurnTicket<'_>> {
        self.enqueue_admitted(operation, crate::admission::AdmissionContext::current())
    }

    pub(crate) fn enqueue_admitted(
        &self,
        operation: OperationKind,
        admission: crate::admission::AdmissionContext,
    ) -> anyhow::Result<TurnTicket<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PacketNotSent::new(
                FaultCode::ServiceClosed,
                "The TACACS+ client is closed",
            )
            .into());
        }
        // Reuse storage only after the previous ticket and all outstanding
        // wakeups have released it. Registration and ordering are identical.
        let notify = state
            .available_notifiers
            .pop()
            .unwrap_or_else(|| Arc::new(Notify::new()));
        let ticket = state.queue.push(operation, Arc::clone(&notify));
        if state.select() == Some((operation, ticket)) {
            notify.notify_one();
        }
        Ok(TurnTicket {
            scheduler: self,
            admission,
            operation,
            ticket,
            notify,
            active: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Checks whether `(operation, ticket)` holds the next Smooth WRR turn.
    pub(crate) fn is_turn(&self, operation: OperationKind, ticket: Ticket) -> anyhow::Result<bool> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PacketNotSent::new(
                FaultCode::ServiceClosed,
                "The TACACS+ client is closed",
            )
            .into());
        }
        Ok(state.select() == Some((operation, ticket)))
    }

    /// Hands off to the next direct turn or reopens the pool to routed probes.
    pub(crate) fn finish_turn(&self, ticket: &TurnTicket<'_>) {
        if !ticket
            .active
            .swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let next_notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state
                .queue
                .dispatch(ticket.operation, ticket.ticket)
                .is_none()
            {
                state.queue.cancel(ticket.operation, ticket.ticket);
            }
            state.handoff()
        };
        next_notify.send(self);
    }
}

impl TurnTicket<'_> {
    pub(crate) fn request_socket(&self) -> SocketDemand {
        self.scheduler.budget.request_socket(&self.notify)
    }

    pub(crate) const fn id(&self) -> Ticket {
        self.ticket
    }

    pub(crate) const fn operation(&self) -> OperationKind {
        self.operation
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

impl Drop for TurnTicket<'_> {
    fn drop(&mut self) {
        // Retain a warm burst's worth of notifiers, not the largest backlog ever seen.
        const MAX_CACHED_NOTIFIERS: usize = 256;
        let mut state = self
            .scheduler
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let handoff = self.active.load(std::sync::atomic::Ordering::Acquire)
            && state.queue.cancel(self.operation, self.ticket);
        if !state.closed && state.available_notifiers.len() < MAX_CACHED_NOTIFIERS {
            if let Some(unused) = Arc::get_mut(&mut self.notify) {
                *unused = Notify::new();
                state.available_notifiers.push(Arc::clone(&self.notify));
            }
        }
        if handoff {
            let wake = state.handoff();
            drop(state);
            wake.send(self.scheduler);
        }
    }
}

#[cfg(test)]
mod tests;
