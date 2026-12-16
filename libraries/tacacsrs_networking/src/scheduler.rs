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

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tacacsrs_logging::FaultCode;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::congestion::{OperationWeights, SharedOperationWeights};
use crate::connection::MultiplexedConnection;
use crate::exchange_error::PacketNotSent;
use crate::routed::OperationKind;

/// Cooldown duration during which dynamic scale-out remains clamped after a peer cap rejection or LRU eviction.
const DYNAMIC_CLAMP_COOLDOWN: Duration = Duration::from_secs(30);

/// Deterministic Nginx-style Smooth Weighted Round-Robin selector over 3 lanes.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmoothWrr {
    current: [i32; 3],
}

impl SmoothWrr {
    /// Selects the next lane index (`0..3`) among lanes where `non_empty[i]` is `true`.
    ///
    /// Empty lanes have their running weight reset to `0` so idle operations
    /// cannot hoard credits. Returns `None` when all three lanes are empty.
    pub fn select(
        &mut self,
        non_empty: [bool; 3],
        weights: OperationWeights,
    ) -> Option<OperationKind> {
        self.select_ready(non_empty, non_empty, weights)
    }

    /// Temporarily blocked lanes neither earn nor lose credit. Only an empty
    /// lane relinquishes its history when another operation runs.
    pub(crate) fn select_ready(
        &mut self,
        non_empty: [bool; 3],
        ready: [bool; 3],
        weights: OperationWeights,
    ) -> Option<OperationKind> {
        let mut total: i32 = 0;
        let mut best_index: Option<usize> = None;
        let mut best_weight = i32::MIN;

        for (index, &pending) in non_empty.iter().enumerate() {
            if !pending {
                self.current[index] = 0;
                continue;
            }
            if !ready[index] {
                continue;
            }
            let weight = i32::from(weights.get(OperationKind::ALL[index]).get());
            self.current[index] = self.current[index].saturating_add(weight);
            total = total.saturating_add(weight);
            if self.current[index] > best_weight {
                best_weight = self.current[index];
                best_index = Some(index);
            }
        }

        let chosen = best_index?;
        self.current[chosen] = self.current[chosen].saturating_sub(total);
        Some(OperationKind::ALL[chosen])
    }
}

#[derive(Debug)]
struct SocketBudgetState {
    connections_in_use: usize,
    evicted_in_use: usize,
    configured_max: usize,
    dynamic_max: usize,
    clamp_until: Option<Instant>,
    schedulers: Vec<Weak<TurnScheduler>>,
    demand: VecDeque<Arc<Notify>>,
    dispatch_waiters: usize,
    members: Vec<Weak<MultiplexedConnection>>,
}

impl SocketBudgetState {
    fn clamp(&mut self, max_connections: usize, now: Instant) -> usize {
        self.refresh_clamp(now);
        self.dynamic_max = self
            .dynamic_max
            .min(max_connections.clamp(1, self.configured_max));
        self.clamp_until = Some(now + DYNAMIC_CLAMP_COOLDOWN);
        self.dynamic_max
    }

    fn refresh_clamp(&mut self, now: Instant) {
        if self.clamp_until.is_some_and(|until| now >= until) {
            self.clamp_until = None;
            self.dynamic_max = self.configured_max;
        }
    }

    fn live_schedulers(&mut self) -> Vec<Arc<TurnScheduler>> {
        let mut active = Vec::with_capacity(self.schedulers.len());
        self.schedulers.retain(|weak| {
            if let Some(sched) = weak.upgrade() {
                active.push(sched);
                true
            } else {
                false
            }
        });
        active
    }
}

/// Pooled socket budget shared across client owners and draining generations.
///
/// The host associates a budget with a configured destination. Request windows
/// and latency measurements remain independent on each connection.
#[derive(Debug)]
pub struct PhysicalSocketBudget {
    state: Mutex<SocketBudgetState>,
    dispatch_demand: Arc<Notify>,
    handoff: Mutex<SocketHandoff>,
}

pub(crate) struct SocketBudgetSnapshot {
    pub(crate) shared_max: usize,
    pub(crate) scale_out_max: usize,
    pub(crate) in_use: usize,
}

impl PhysicalSocketBudget {
    /// Creates a pooled socket budget, clamping the limit to the supported `1..=256` range.
    #[must_use]
    pub fn new(max_connections: usize) -> Arc<Self> {
        let cap = max_connections.clamp(1, usize::from(crate::MAX_CONNECTIONS_PER_SERVER_LIMIT));
        Arc::new(Self {
            dispatch_demand: Arc::default(),
            handoff: Mutex::default(),
            state: Mutex::new(SocketBudgetState {
                connections_in_use: 0,
                evicted_in_use: 0,
                configured_max: cap,
                dynamic_max: cap,
                clamp_until: None,
                schedulers: Vec::new(),
                demand: VecDeque::new(),
                dispatch_waiters: 0,
                members: Vec::new(),
            }),
        })
    }

    /// Updates `configured_max` on commit without losing `connections_in_use` from draining
    /// sockets, waking waiting schedulers if capacity increased.
    /// Values outside the supported `1..=256` range are clamped.
    pub fn set_configured_max(&self, max_connections: usize) {
        let cap = max_connections.clamp(1, usize::from(crate::MAX_CONNECTIONS_PER_SERVER_LIMIT));
        let to_wake = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let prev = state.configured_max;
            state.configured_max = cap;
            if state.clamp_until.is_none() || state.dynamic_max > cap {
                state.dynamic_max = cap;
            }
            if cap > prev && state.connections_in_use < cap {
                state.live_schedulers()
            } else {
                Vec::new()
            }
        };
        for sched in to_wake {
            sched.wake_selected_waiter();
        }
    }

    pub(crate) fn register_scheduler(&self, scheduler: &Arc<TurnScheduler>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.schedulers.retain(|w| w.strong_count() > 0);
        state.schedulers.push(Arc::downgrade(scheduler));
    }

    pub(crate) fn snapshot(&self) -> SocketBudgetSnapshot {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let scale_out_max = if state
            .clamp_until
            .is_some_and(|until| Instant::now() < until)
        {
            state.dynamic_max
        } else {
            state.configured_max
        };
        SocketBudgetSnapshot {
            shared_max: state.configured_max,
            scale_out_max,
            in_use: state.connections_in_use,
        }
    }

    pub(crate) fn allows_scale_out_publication(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.refresh_clamp(Instant::now());
        state.connections_in_use <= state.configured_max
            && state.connections_in_use - state.evicted_in_use <= state.dynamic_max
    }

    #[cfg(test)]
    pub(crate) fn clamp_dynamic_max(&self, max_connections: usize, now: Instant) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.clamp(max_connections, now)
    }

    fn clamp_to_current_usage(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let in_use = state.connections_in_use - state.evicted_in_use;
        state.clamp(in_use, Instant::now())
    }

    pub(crate) fn has_scale_out_headroom(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.refresh_clamp(Instant::now());
        state.demand.is_empty() && state.connections_in_use < state.dynamic_max
    }

    #[cfg(test)]
    pub(crate) fn connections_in_use(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections_in_use
    }

    pub(crate) fn register_member(&self, connection: &Arc<MultiplexedConnection>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.members.retain(|member| member.strong_count() != 0);
        state.members.push(Arc::downgrade(connection));
        let front = state.demand.front().cloned();
        drop(state);
        if let Some(waiter) = front {
            self.wake_demand(&waiter);
        }
    }

    fn wake_demand(&self, waiter: &Arc<Notify>) {
        if Arc::ptr_eq(waiter, &self.dispatch_demand) {
            // The first head to wake may be cancelled or use another server.
            waiter.notify_waiters();
        } else {
            waiter.notify_one();
        }
    }

    fn try_claim_permit(
        self: &Arc<Self>,
        use_dynamic_cap: bool,
        requester: Option<&Arc<Notify>>,
    ) -> Option<ConnectionSlotPermit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(head) = state.demand.front() {
            if !requester.is_some_and(|request| Arc::ptr_eq(head, request)) {
                return None;
            }
        }
        state.refresh_clamp(Instant::now());
        let limit = if use_dynamic_cap {
            state.dynamic_max
        } else {
            state.configured_max
        };
        if state.connections_in_use >= limit {
            return None;
        }
        state.connections_in_use += 1;
        Some(ConnectionSlotPermit {
            budget: Arc::clone(self),
            evicted: false,
        })
    }
}

/// Direct setup owners have individual entries. The global dispatcher shares
/// one entry across all of its waiting operation heads at this destination.
pub(crate) struct SocketDemand<'a> {
    budget: &'a PhysicalSocketBudget,
    notify: &'a Arc<Notify>,
}

/// Only the front entry can drain a member. Serialize its callbacks separately
/// from the budget lock, which the connection can reenter when releasing a permit.
#[derive(Debug, Default)]
struct SocketHandoff {
    paused: Weak<MultiplexedConnection>,
    retiring: Weak<MultiplexedConnection>,
}

impl SocketDemand<'_> {
    pub(crate) fn reclaim(&mut self) {
        let mut handoff = self
            .budget
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if handoff
            .retiring
            .upgrade()
            .is_some_and(|member| !member.driver_finished())
        {
            return;
        }
        let members = {
            let state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.connections_in_use < state.configured_max
                || !state
                    .demand
                    .front()
                    .is_some_and(|head| Arc::ptr_eq(head, self.notify))
            {
                return;
            }
            state
                .members
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        };
        handoff.reclaim(&members);
    }
}

impl SocketHandoff {
    fn reclaim(&mut self, members: &[Arc<MultiplexedConnection>]) {
        // Never call back into a pool under the destination lock. A socket
        // remains charged until its transport actually releases its permit.
        for member in members.iter().rev() {
            if member.can_create_sessions() && member.retire_for_scale_in() {
                self.retiring = Arc::downgrade(member);
                self.resume();
                return;
            }
        }
        // The pause belongs to this demand, not to the connection's lifecycle.
        // A different member can become idle first, including during a prompt.
        if self
            .paused
            .upgrade()
            .is_some_and(|member| member.can_create_sessions() && member.yielding_capacity())
        {
            return;
        }
        self.resume();
        if let Some(member) = members.iter().rev().find(|member| {
            member.can_create_sessions()
                && member.single_connection_state()
                    == crate::single_connect::SingleConnectionState::Supported
                && member.yield_capacity(true)
        }) {
            self.paused = Arc::downgrade(member);
        }
    }

    fn resume(&mut self) {
        if let Some(member) = std::mem::take(&mut self.paused).upgrade() {
            member.yield_capacity(false);
        }
    }
}

impl Drop for SocketDemand<'_> {
    fn drop(&mut self) {
        let mut handoff = self
            .budget
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(self.notify, &self.budget.dispatch_demand) {
            state.dispatch_waiters -= 1;
            if state.dispatch_waiters != 0 {
                return;
            }
        }
        let Some(index) = state
            .demand
            .iter()
            .position(|entry| Arc::ptr_eq(entry, self.notify))
        else {
            return;
        };
        state.demand.remove(index);
        if index != 0 {
            return;
        }
        let next = state.demand.front().cloned();
        drop(state);
        handoff.resume();
        handoff.retiring = Weak::new();
        drop(handoff);
        if let Some(next) = next {
            self.budget.wake_demand(&next);
        }
    }
}

/// The queue owns ordering. Selection is provisional until capacity is
/// reserved: cancellation and unsuccessful probes spend no dispatch weight.
#[derive(Debug)]
struct DispatchQueue<T> {
    next_ticket: u64,
    wrr: SmoothWrr,
    lanes: [VecDeque<(u64, T)>; 3],
    selected: Option<(OperationKind, u64)>,
    after_dispatch: SmoothWrr,
}

impl<T> DispatchQueue<T> {
    fn new() -> Self {
        Self {
            next_ticket: 1,
            wrr: SmoothWrr::default(),
            lanes: std::array::from_fn(|_| VecDeque::with_capacity(1)),
            selected: None,
            after_dispatch: SmoothWrr::default(),
        }
    }

    fn push(&mut self, op: OperationKind, item: T) -> u64 {
        let id = self.next_ticket;
        self.next_ticket = id.wrapping_add(1);
        self.lanes[op.index()].push_back((id, item));
        id
    }

    fn select(&mut self, weights: OperationWeights) -> Option<(OperationKind, u64)> {
        if self.selected.is_none() {
            self.after_dispatch = self.wrr;
            let ready = self.lanes.each_ref().map(|lane| !lane.is_empty());
            let op = self.after_dispatch.select(ready, weights)?;
            self.selected = Some((op, self.lanes[op.index()].front()?.0));
        }
        self.selected
    }

    fn dispatch(&mut self, op: OperationKind, id: u64) -> Option<T> {
        if self.selected != Some((op, id)) {
            return None;
        }
        self.wrr = self.after_dispatch;
        self.selected = None;
        self.lanes[op.index()].pop_front().map(|(_, item)| item)
    }

    fn cancel(&mut self, op: OperationKind, id: u64) -> bool {
        let lane = &mut self.lanes[op.index()];
        if self.selected == Some((op, id)) {
            self.selected = None;
            lane.pop_front();
            return true;
        }
        if let Some(index) = lane.iter().position(|(ticket, _)| *ticket == id) {
            lane.remove(index);
        }
        false
    }
}

#[derive(Debug)]
struct TurnState {
    closed: bool,
    weights: Arc<SharedOperationWeights>,
    queue: DispatchQueue<Arc<Notify>>,
    available_notifiers: Vec<Arc<Notify>>,
}

impl TurnState {
    fn select(&mut self) -> Option<(OperationKind, u64)> {
        self.queue.select(self.weights.load())
    }

    fn next_wakeup(&mut self) -> Option<Arc<Notify>> {
        let (op, _) = self.select()?;
        self.queue.lanes[op.index()]
            .front()
            .map(|(_, notify)| Arc::clone(notify))
    }
}

/// Per-[`crate::TacacsClient`] Smooth WRR turn coordinator backed by a shared [`PhysicalSocketBudget`].
#[derive(Debug)]
pub(crate) struct TurnScheduler {
    budget: Arc<PhysicalSocketBudget>,
    state: Mutex<TurnState>,
    capacity: Arc<Notify>,
}

/// Checks turn eligibility in the same critical section as the session reservation.
pub(crate) struct PoolClaim<'a> {
    scheduler: &'a TurnScheduler,
    turn: Option<&'a TurnTicket<'a>>,
}

impl PoolClaim<'_> {
    pub(crate) fn reserve<T>(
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
            state.next_wakeup()
        } else {
            None
        };
        drop(state);
        if let Some(notify) = next {
            notify.notify_one();
        }
        if reserved.is_some() && self.turn.is_some() {
            crate::admission::notify_wire_slot_acquired();
        }
        Ok(reserved)
    }
}

/// RAII registration for one queued caller awaiting a connection or wire window slot.
pub(crate) struct TurnTicket<'sched> {
    scheduler: &'sched TurnScheduler,
    operation: OperationKind,
    ticket: u64,
    notify: Arc<Notify>,
    active: std::sync::atomic::AtomicBool,
}

/// RAII lease on one physical upstream connection within `max_connections`.
pub(crate) struct ConnectionSlotPermit {
    budget: Arc<PhysicalSocketBudget>,
    evicted: bool,
}

impl Drop for ConnectionSlotPermit {
    fn drop(&mut self) {
        let to_wake = {
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.connections_in_use = state.connections_in_use.saturating_sub(1);
            if self.evicted {
                state.evicted_in_use -= 1;
            }
            state.live_schedulers()
        };
        for sched in to_wake {
            sched.wake_selected_waiter();
        }
    }
}

impl ConnectionSlotPermit {
    /// Failed transports retain their physical charge until close. They do
    /// not count as surviving capacity when estimating a peer's socket limit.
    pub(crate) fn record_eviction(&mut self) {
        if self.evicted {
            return;
        }
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.evicted = true;
        state.evicted_in_use += 1;
        let surviving = state.connections_in_use - state.evicted_in_use;
        state.clamp(surviving, Instant::now());
    }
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
            state: Mutex::new(TurnState {
                closed: false,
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

    pub(crate) fn capacity_changed(&self) -> tokio::sync::futures::OwnedNotified {
        Arc::clone(&self.capacity).notified_owned()
    }

    pub(crate) fn try_dispatch_socket(&self) -> Option<ConnectionSlotPermit> {
        // The global scheduler chooses the operation. All its heads represent
        // the same destination demand, even when one wakes before its peers.
        self.budget
            .try_claim_permit(false, Some(&self.budget.dispatch_demand))
    }

    /// Only request a handoff if the route scan found no other ready pool.
    pub(crate) async fn wait_for_socket(&self, changed: tokio::sync::futures::OwnedNotified) {
        let notify = &self.budget.dispatch_demand;
        let handoff = notify.notified();
        let mut demand = self.request_socket(notify);
        demand.reclaim();
        tokio::select! {
            () = changed => {}
            () = handoff => {}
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
        let all: Vec<Arc<Notify>> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.queue.selected = None;
            let mut notifications = Vec::new();
            for queue in &mut state.queue.lanes {
                for (_, notify) in queue.drain(..) {
                    notifications.push(notify);
                }
            }
            notifications
        };
        self.capacity.notify_waiters();
        for notify in all {
            notify.notify_one();
        }
    }

    pub(crate) fn register_member(&self, connection: &Arc<MultiplexedConnection>) {
        self.budget.register_member(connection);
    }

    pub(crate) fn notify_socket_idle(&self) {
        let front = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .demand
            .front()
            .cloned();
        if let Some(waiter) = front {
            self.budget.wake_demand(&waiter);
        }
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
        self.budget.try_claim_permit(true, None)
    }

    /// Reserves a socket for the selected turn without completing that turn.
    ///
    /// Setup keeps its place until it creates a session or is cancelled, including
    /// when another connection restores the pool before the dial starts.
    pub(crate) fn try_claim_connection_for_turn(
        self: &Arc<Self>,
        operation: OperationKind,
        ticket: u64,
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
        Ok(self.budget.try_claim_permit(false, notify))
    }

    pub(crate) fn enqueue(&self, operation: OperationKind) -> anyhow::Result<TurnTicket<'_>> {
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
            operation,
            ticket,
            notify,
            active: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Checks whether `(operation, ticket)` holds the next Smooth WRR turn.
    pub(crate) fn is_turn(&self, operation: OperationKind, ticket: u64) -> anyhow::Result<bool> {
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

    /// Marks the active SWRR turn complete and wakes only the next selected waiter (`O(1)`).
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
            state.next_wakeup()
        };
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
    }

    fn cancel_ticket(&self, operation: OperationKind, ticket: u64) {
        let next_notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.queue.cancel(operation, ticket) {
                state.next_wakeup()
            } else {
                None
            }
        };
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
    }
}

impl TurnScheduler {
    fn request_socket<'a>(&'a self, notify: &'a Arc<Notify>) -> SocketDemand<'a> {
        let budget = &self.budget;
        let mut state = budget.state.lock().unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(notify, &budget.dispatch_demand) {
            state.dispatch_waiters += 1;
            if state.dispatch_waiters > 1 {
                return SocketDemand { budget, notify };
            }
        }
        state.demand.push_back(Arc::clone(notify));
        SocketDemand { budget, notify }
    }
}

impl TurnTicket<'_> {
    pub(crate) fn request_socket(&self) -> SocketDemand<'_> {
        self.scheduler.request_socket(&self.notify)
    }

    pub(crate) const fn id(&self) -> u64 {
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
        if self.active.load(std::sync::atomic::Ordering::Acquire) {
            self.scheduler.cancel_ticket(self.operation, self.ticket);
        }
        if let Some(unused) = Arc::get_mut(&mut self.notify) {
            *unused = Notify::new();
            self.scheduler
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .available_notifiers
                .push(Arc::clone(&self.notify));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_one_global_waiter_preserves_the_other_socket_handoff() {
        let budget = PhysicalSocketBudget::new(1);
        let incumbent = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let waiting = TurnScheduler::with_budget(budget, Arc::default());
        let _permit = incumbent.try_dispatch_socket().unwrap();
        let member = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let _live = member.create_session().unwrap();
        incumbent.register_member(&member);
        let original_window = member.pool_selection_metrics().window;
        assert!(original_window > 0);

        let wait_for_grant = || async {
            loop {
                let changed = waiting.capacity_changed();
                if let Some(permit) = waiting.try_dispatch_socket() {
                    return permit;
                }
                waiting.wait_for_socket(changed).await;
            }
        };
        let mut authentication = Box::pin(wait_for_grant());
        let mut accounting = Box::pin(wait_for_grant());
        assert!(futures::poll!(&mut authentication).is_pending());
        assert_eq!(member.pool_selection_metrics().window, 0);
        assert!(futures::poll!(&mut accounting).is_pending());

        drop(accounting);
        assert!(futures::poll!(&mut authentication).is_pending());
        assert_eq!(
            member.pool_selection_metrics().window,
            0,
            "the incumbent must keep draining while authentication still needs the socket"
        );
        drop(authentication);
        assert_eq!(member.pool_selection_metrics().window, original_window);
    }

    #[tokio::test]
    async fn idle_socket_wakes_surviving_heads_if_the_first_head_uses_another_route() {
        let budget = PhysicalSocketBudget::new(1);
        let incumbent = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let waiting = TurnScheduler::with_budget(budget, Arc::default());
        let _permit = incumbent.try_dispatch_socket().unwrap();
        let mut first = Box::pin(waiting.wait_for_socket(waiting.capacity_changed()));
        let mut second = Box::pin(waiting.wait_for_socket(waiting.capacity_changed()));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());

        incumbent.notify_socket_idle();
        assert!(futures::poll!(&mut first).is_ready());
        assert!(futures::poll!(&mut second).is_ready());
    }

    #[tokio::test]
    async fn a_returned_socket_is_claimable_before_other_global_waiters_repoll() {
        let budget = PhysicalSocketBudget::new(1);
        let a = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let b = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let held = a.try_dispatch_socket().unwrap();
        let mut first = Box::pin(a.wait_for_socket(a.capacity_changed()));
        let mut second = Box::pin(b.wait_for_socket(b.capacity_changed()));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        drop(held);
        first.await;
        let granted = a
            .try_dispatch_socket()
            .expect("the other head cannot block the winner");
        assert!(b.try_dispatch_socket().is_none());
        second.await;
        drop(granted);
        assert!(b.try_dispatch_socket().is_some());
    }

    #[test]
    fn cancellations_and_failed_probes_do_not_spend_dispatch_weight() {
        let scheduler = TurnScheduler::new(1, Arc::default());
        let mut lanes = OperationKind::ALL.map(|op| {
            (0..32)
                .map(|_| scheduler.enqueue(op).unwrap())
                .collect::<VecDeque<_>>()
        });
        let mut counts = [0; 3];
        // The first ticket was selected before the other lanes arrived.
        drop(lanes[0].pop_front());
        for _ in 0..14 {
            let selected = lanes
                .iter()
                .position(|lane| {
                    let head = lane.front().unwrap();
                    scheduler.is_turn(head.operation(), head.id()).unwrap()
                })
                .unwrap();
            let cancelled = lanes[selected].pop_front().unwrap();
            let claim = scheduler.pool_claim(Some(&cancelled));
            assert!(claim.reserve::<()>(|| Ok(None)).unwrap().is_none());
            drop(cancelled);
            let next = lanes[selected].pop_front().unwrap();
            let claim = scheduler.pool_claim(Some(&next));
            assert_eq!(claim.reserve(|| Ok(Some(1))).unwrap(), Some(1));
            assert!(!scheduler.is_turn(next.operation(), next.id()).unwrap());
            assert_eq!(claim.reserve(|| Ok(Some(2))).unwrap(), None);
            counts[selected] += 1;
        }
        assert_eq!(counts, [8, 4, 2]);
    }

    proptest::proptest! {
        #[test]
        fn production_setup_turns_and_shared_permits_follow_fifo(
            actions in proptest::collection::vec((0_u8..7, 0_usize..64), 1..128)
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
            runtime.block_on(async {
                tokio::time::pause();
                let budget = PhysicalSocketBudget::new(4);
                let schedulers = [
                    TurnScheduler::with_budget(budget.clone(), Arc::default()),
                    TurnScheduler::with_budget(budget.clone(), Arc::default()),
                ];
                let mut tickets = Vec::new();
                let mut permits = Vec::new();
                let mut cap = 4;
                for (action, value) in actions {
                    let domain = value % 2;
                    let index = value % tickets.len().max(1);
                    let first = tickets.iter().position(|(owner, ticket): &(usize, Option<TurnTicket<'_>>)| {
                        *owner == domain && ticket.is_some()
                    });
                    match action {
                        0 if tickets.len() < 32 => {
                            tickets.push((domain, Some(schedulers[domain].enqueue(OperationKind::Authentication).unwrap())));
                            permits.push(None);
                        }
                        1 if first.is_some() => {
                            let index = first.unwrap();
                            if permits[index].is_none() {
                                let ticket = tickets[index].1.as_ref().unwrap();
                                let available = permits.iter().flatten().count() < cap;
                                let permit = schedulers[domain].try_claim_connection_for_turn(
                                    ticket.operation(), ticket.id(),
                                ).unwrap();
                                assert_eq!(permit.is_some(), available);
                                permits[index] = permit;
                            }
                        }
                        2 | 3 if !tickets.is_empty() => {
                            if let Some(ticket) = tickets[index].1.take() {
                                if action == 2 {
                                    let scheduler = &schedulers[tickets[index].0];
                                    let selected = scheduler.is_turn(ticket.operation(), ticket.id()).unwrap();
                                    let claimed = scheduler.pool_claim(Some(&ticket))
                                        .reserve(|| Ok(Some(()))).unwrap().is_some();
                                    assert_eq!(claimed, selected);
                                    scheduler.finish_turn(&ticket);
                                }
                            }
                            drop(permits[index].take());
                        }
                        4 if !permits.is_empty() => {
                            // A restored pool can make the setup socket unnecessary.
                            drop(permits[index].take());
                        }
                        5 => {
                            cap = value % 4 + 1;
                            budget.set_configured_max(cap);
                        }
                        6 => {
                            let expected = budget.snapshot().scale_out_max
                                .min(permits.iter().flatten().count().max(1));
                            assert_eq!(schedulers[domain].clamp_after_capacity_failure(), expected);
                        }
                        _ => {}
                    }
                    assert_eq!(budget.connections_in_use(), permits.iter().flatten().count());
                    for (domain, scheduler) in schedulers.iter().enumerate() {
                        let first = tickets.iter().position(|(owner, ticket)| *owner == domain && ticket.is_some());
                        for (index, (owner, ticket)) in tickets.iter().enumerate() {
                            if *owner == domain {
                                if let Some(ticket) = ticket {
                                    assert_eq!(scheduler.is_turn(ticket.operation(), ticket.id()).unwrap(), first == Some(index));
                                }
                            }
                        }
                        assert_eq!(scheduler.pool_claim(None).reserve(|| Ok(Some(()))).unwrap().is_some(), first.is_none());
                    }
                }
            });
        }
    }

    #[test]
    fn independent_clients_share_capacity_but_not_turn_order() {
        let budget = PhysicalSocketBudget::new(1);
        let first = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let second = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let held = first.claim_test_permit().unwrap();
        let waiting = first.enqueue(OperationKind::Authentication).unwrap();
        assert!(first
            .try_claim_connection_for_turn(waiting.operation(), waiting.id())
            .unwrap()
            .is_none());
        drop(held);
        let other_client = second.claim_test_permit().unwrap();
        assert_eq!(budget.connections_in_use(), 1);
        assert!(first.is_turn(waiting.operation(), waiting.id()).unwrap());
        assert!(first
            .try_claim_connection_for_turn(waiting.operation(), waiting.id())
            .unwrap()
            .is_none());
        drop(other_client);
        let _resumed = first
            .try_claim_connection_for_turn(waiting.operation(), waiting.id())
            .unwrap()
            .unwrap();
        assert_eq!(budget.connections_in_use(), 1);
    }

    #[test]
    fn smooth_wrr_interleaves_4_2_1_and_resets_idle_lanes() {
        let mut wrr = SmoothWrr::default();
        let weights = OperationWeights::default();
        let mut seq = Vec::new();
        for _ in 0..7 {
            seq.push(wrr.select([true, true, true], weights).unwrap());
        }
        assert_eq!(
            seq,
            vec![
                OperationKind::Authentication,
                OperationKind::Authorization,
                OperationKind::Authentication,
                OperationKind::Accounting,
                OperationKind::Authentication,
                OperationKind::Authorization,
                OperationKind::Authentication,
            ]
        );

        // Work-conserving: when only Accounting is active, it receives 100% of slots
        // without Authentication accumulating burst debt while idle.
        for _ in 0..20 {
            assert_eq!(wrr.select([false, false, true], weights), Some(OperationKind::Accounting));
        }
        // When Authentication and Authorization arrive again, they resume cleanly without
        // starving Accounting for 20 turns.
        let mut resumed = Vec::new();
        for _ in 0..7 {
            resumed.push(wrr.select([true, true, true], weights).unwrap());
        }
        assert_eq!(
            resumed
                .iter()
                .filter(|&&k| k == OperationKind::Authentication)
                .count(),
            4
        );
        assert_eq!(
            resumed
                .iter()
                .filter(|&&k| k == OperationKind::Authorization)
                .count(),
            2
        );
        assert_eq!(
            resumed
                .iter()
                .filter(|&&k| k == OperationKind::Accounting)
                .count(),
            1
        );
    }

    #[test]
    fn turn_scheduler_cancels_dropped_waiters_and_preserves_permits_on_weight_swap() {
        let sched = TurnScheduler::new(1, Arc::new(SharedOperationWeights::default()));

        let permit1 = sched.claim_test_permit().unwrap();
        assert!(sched.claim_test_permit().is_none());

        // Swapping weights in place must preserve `connections_in_use == 1`!
        let custom_weights =
            Arc::new(SharedOperationWeights::new(OperationWeights::new(8, 2, 1).unwrap()));
        sched.set_weights(custom_weights);
        assert_eq!(sched.connections_in_use(), 1);
        assert!(sched.claim_test_permit().is_none());

        let first = sched.enqueue(OperationKind::Authentication).unwrap();
        assert!(sched.is_turn(first.operation(), first.id()).unwrap());

        let dropped = sched.enqueue(OperationKind::Authorization).unwrap();
        let live = sched.enqueue(OperationKind::Accounting).unwrap();
        drop(dropped);
        drop(first);

        assert!(sched.is_turn(live.operation(), live.id()).unwrap());
        assert!(sched
            .try_claim_connection_for_turn(live.operation(), live.id())
            .unwrap()
            .is_none());
        drop(permit1);
        let _permit2 = sched
            .try_claim_connection_for_turn(live.operation(), live.id())
            .unwrap()
            .unwrap();
        sched.finish_turn(&live);
    }
}
