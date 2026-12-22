//! Physical connection ownership across pools and routing generations.
//!
//! Direct setup registers one demand per turn. Globally scheduled heads share
//! a demand until the last waiter departs. A permit always lives with the socket.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::connection::MultiplexedConnection;

use super::TurnScheduler;

/// Cooldown duration during which dynamic scale-out remains clamped after a peer cap rejection or LRU eviction.
const DYNAMIC_CLAMP_COOLDOWN: Duration = Duration::from_secs(30);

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

pub(crate) enum ScaleOutCapacity {
    Available,
    Busy,
    Cooldown(Instant),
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

    pub(super) fn clamp_to_current_usage(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let in_use = state.connections_in_use - state.evicted_in_use;
        state.clamp(in_use, Instant::now())
    }

    pub(crate) fn scale_out_capacity(&self) -> ScaleOutCapacity {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.refresh_clamp(Instant::now());
        if !state.demand.is_empty() || state.connections_in_use >= state.configured_max {
            ScaleOutCapacity::Busy
        } else if state.connections_in_use >= state.dynamic_max {
            state
                .clamp_until
                .map_or(ScaleOutCapacity::Busy, ScaleOutCapacity::Cooldown)
        } else {
            ScaleOutCapacity::Available
        }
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

    pub(super) fn notify_idle(&self) {
        let front = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .demand
            .front()
            .cloned();
        if let Some(waiter) = front {
            self.wake_demand(&waiter);
        }
    }

    pub(crate) fn dispatch_changed(&self) -> tokio::sync::futures::OwnedNotified {
        self.dispatch_demand.clone().notified_owned()
    }

    pub(super) fn notify_prompt_pinned(&self) {
        self.dispatch_demand.notify_waiters();
    }

    pub(crate) fn pinned_by_prompts(&self) -> bool {
        let (limit, members) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.connections_in_use < state.configured_max {
                return false;
            }
            (state.configured_max, state.members.clone())
        };
        // Never take a session or permit lock under the budget lock.
        members
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|member| {
                !member.driver_finished()
                    && member.has_parked_prompt()
                    && member
                        .pooled_permit()
                        .and_then(Weak::upgrade)
                        .is_some_and(|p| p.held())
            })
            .nth(limit - 1)
            .is_some()
    }

    pub(super) fn request_socket(self: &Arc<Self>, notify: &Arc<Notify>) -> SocketDemand {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let global = Arc::ptr_eq(notify, &self.dispatch_demand);
        if global {
            state.dispatch_waiters += 1;
        }
        if !global || state.dispatch_waiters == 1 {
            state.demand.push_back(Arc::clone(notify));
        }
        SocketDemand {
            budget: Arc::clone(self),
            notify: Arc::clone(notify),
        }
    }

    pub(super) fn try_dispatch(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        self.try_claim_permit(false, Some(&self.dispatch_demand))
    }

    pub(super) fn try_expand(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        self.try_claim_permit(true, None)
    }

    pub(super) fn try_claim_turn(
        self: &Arc<Self>,
        notify: Option<&Arc<Notify>>,
    ) -> Option<ConnectionSlotPermit> {
        self.try_claim_permit(false, notify)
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
        // Overlapping routed heads share one entry. Once it wins a permit,
        // let already registered direct owners go before that entry wins again.
        let next = if state.demand.len() > 1
            && requester.is_some_and(|request| Arc::ptr_eq(request, &self.dispatch_demand))
        {
            state.demand.rotate_left(1);
            state.demand.front().cloned()
        } else {
            None
        };
        drop(state);
        if let Some(next) = next {
            self.wake_demand(&next);
        }
        Some(ConnectionSlotPermit {
            budget: Arc::clone(self),
            state: Mutex::new(SlotState::Held),
        })
    }
}

/// Direct setup owners have individual entries. The global dispatcher shares
/// one entry across all of its waiting operation heads at this destination.
pub(crate) struct SocketDemand {
    budget: Arc<PhysicalSocketBudget>,
    notify: Arc<Notify>,
}

/// One binding's continuous demand, independent of individual notification futures.
#[derive(Default)]
pub(crate) struct DispatchDemands(HashMap<usize, (SocketDemand, bool)>);

impl DispatchDemands {
    pub(crate) fn refresh<'a>(
        &mut self,
        budgets: impl Iterator<Item = &'a Arc<PhysicalSocketBudget>>,
    ) {
        for budget in budgets {
            // Aliases share an entry. Its demand holds the Arc, so the address
            // cannot be reused while the entry retains its FIFO position.
            let key = Arc::as_ptr(budget) as usize;
            let (_, seen) = self
                .0
                .entry(key)
                .or_insert_with(|| (budget.request_socket(&budget.dispatch_demand), false));
            *seen = true;
        }
        self.0.retain(|_, (demand, seen)| {
            if !std::mem::take(seen) {
                return false;
            }
            demand.reclaim();
            true
        });
    }
}

/// Only the front entry can drain a member. Serialize its callbacks separately
/// from the budget lock, which the connection can reenter when releasing a permit.
#[derive(Debug, Default)]
struct SocketHandoff {
    paused: Weak<MultiplexedConnection>,
    retiring: Weak<ConnectionSlotPermit>,
}

impl SocketDemand {
    pub(crate) fn reclaim(&mut self) {
        let mut handoff = self
            .budget
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Release wakes the front demand before the driver reports its exit.
        if handoff
            .retiring
            .upgrade()
            .is_some_and(|permit| permit.held())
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
                    .is_some_and(|head| Arc::ptr_eq(head, &self.notify))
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
                self.retiring = member.pooled_permit().cloned().unwrap_or_default();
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

impl Drop for SocketDemand {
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
        if Arc::ptr_eq(&self.notify, &self.budget.dispatch_demand) {
            state.dispatch_waiters -= 1;
            if state.dispatch_waiters != 0 {
                return;
            }
        }
        let Some(index) = state
            .demand
            .iter()
            .position(|entry| Arc::ptr_eq(entry, &self.notify))
        else {
            return;
        };
        state.demand.remove(index);
        if index != 0 {
            return;
        }
        let next = state.demand.front().cloned();
        // A waiter may have seen the permit return while this demand still
        // blocked expansion. It must now retry or arm its cooldown timer.
        let expansion = if next.is_none() && state.connections_in_use < state.configured_max {
            state.live_schedulers()
        } else {
            Vec::new()
        };
        drop(state);
        handoff.resume();
        handoff.retiring = Weak::new();
        drop(handoff);
        if let Some(next) = next {
            self.budget.wake_demand(&next);
        }
        for scheduler in expansion {
            scheduler.wake_selected_waiter();
        }
    }
}

/// RAII lease on one physical upstream connection within `max_connections`.
pub(crate) struct ConnectionSlotPermit {
    budget: Arc<PhysicalSocketBudget>,
    state: Mutex<SlotState>,
}

enum SlotState {
    Held,
    Evicted,
    // Managed I/O closes the socket before the driver can correlate the failure.
    Failed { surviving: usize },
    Released,
}

impl Drop for ConnectionSlotPermit {
    fn drop(&mut self) {
        self.release(false);
    }
}

impl ConnectionSlotPermit {
    fn held(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(PoisonError::into_inner),
            SlotState::Held | SlotState::Evicted
        )
    }

    pub(crate) fn release(&self, io_failure: bool) {
        let to_wake = {
            let mut slot = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let evicted = match *slot {
                SlotState::Held => false,
                SlotState::Evicted => true,
                SlotState::Failed { .. } | SlotState::Released => return,
            };
            let mut state = self
                .budget
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.connections_in_use -= 1;
            if evicted {
                state.evicted_in_use -= 1;
            }
            *slot = if io_failure && !evicted {
                SlotState::Failed {
                    surviving: state.connections_in_use - state.evicted_in_use,
                }
            } else {
                SlotState::Released
            };
            state.live_schedulers()
        };
        for sched in to_wake {
            sched.wake_selected_waiter();
        }
    }

    /// Exclude the failed socket once, whether the driver or managed I/O reports it first.
    pub(crate) fn record_eviction(&self) {
        let mut slot = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self
            .budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let surviving = match *slot {
            SlotState::Held => {
                *slot = SlotState::Evicted;
                state.evicted_in_use += 1;
                state.connections_in_use - state.evicted_in_use
            }
            SlotState::Failed { surviving } => {
                *slot = SlotState::Released;
                surviving
            }
            SlotState::Evicted | SlotState::Released => return,
        };
        state.clamp(surviving, Instant::now());
    }
}

#[cfg(test)]
mod permit_model;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_eviction_excludes_an_earlier_eviction_and_a_later_replacement() {
        let budget = PhysicalSocketBudget::new(4);
        let _healthy = budget.try_expand().unwrap();
        let draining = budget.try_expand().unwrap();
        let reset = budget.try_expand().unwrap();
        draining.record_eviction();
        reset.release(true);
        let _replacement = budget.try_dispatch().unwrap();
        reset.record_eviction();
        assert_eq!(budget.snapshot().scale_out_max, 1);
        assert_eq!(budget.connections_in_use(), 3);
        drop((draining, reset));
        assert_eq!(budget.connections_in_use(), 2);
    }
}
