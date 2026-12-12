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
use std::sync::{Arc, Mutex, PoisonError};

use tacacsrs_logging::FaultCode;
use tokio::sync::Notify;

use crate::congestion::{OperationWeights, SharedOperationWeights};
use crate::exchange_error::PacketNotSent;
use crate::routed::OperationKind;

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
        let mut total: i32 = 0;
        let mut best_index: Option<usize> = None;
        let mut best_weight = i32::MIN;

        for (index, &active) in non_empty.iter().enumerate() {
            if !active {
                self.current[index] = 0;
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
struct TurnState {
    closed: bool,
    next_ticket: u64,
    wrr: SmoothWrr,
    weights: Arc<SharedOperationWeights>,
    queues: [VecDeque<(u64, Arc<Notify>)>; 3],
    selected: Option<(OperationKind, u64)>,
    connections_in_use: usize,
    configured_max: usize,
    dynamic_max: usize,
}

/// Event-driven Smooth WRR turn coordinator and unified physical connection budget for [`crate::TacacsClient`].
#[derive(Debug)]
pub(crate) struct TurnScheduler {
    state: Mutex<TurnState>,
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
    scheduler: Arc<TurnScheduler>,
}

impl Drop for ConnectionSlotPermit {
    fn drop(&mut self) {
        let next_notify = {
            let mut state = self
                .scheduler
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.connections_in_use = state.connections_in_use.saturating_sub(1);
            Self::select_and_clone_notify_locked(&mut state)
        };
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
    }
}

impl ConnectionSlotPermit {
    fn select_and_clone_notify_locked(state: &mut TurnState) -> Option<Arc<Notify>> {
        TurnScheduler::ensure_selected_state_locked(state);
        let (op, ticket) = state.selected?;
        state.queues[op.index()]
            .iter()
            .find_map(|(t, n)| (*t == ticket).then(|| Arc::clone(n)))
    }
}

impl TurnScheduler {
    pub(crate) fn new(max_connections: usize, weights: Arc<SharedOperationWeights>) -> Arc<Self> {
        let cap = max_connections.max(1);
        Arc::new(Self {
            state: Mutex::new(TurnState {
                closed: false,
                next_ticket: 1,
                wrr: SmoothWrr::default(),
                weights,
                queues: std::array::from_fn(|_| VecDeque::new()),
                selected: None,
                connections_in_use: 0,
                configured_max: cap,
                dynamic_max: cap,
            }),
        })
    }

    /// Updates the Smooth WRR weight source in place while preserving all live connection permits and waiters.
    pub(crate) fn set_weights(&self, weights: Arc<SharedOperationWeights>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .weights = weights;
    }

    /// Clamps dynamic connection capacity after a peer connection-cap rejection.
    pub(crate) fn clamp_dynamic_max(&self, max_connections: usize) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let clamped = max_connections.clamp(1, state.configured_max);
        state.dynamic_max = state.dynamic_max.min(clamped);
        state.dynamic_max
    }

    /// Restores dynamic connection capacity to `configured_max` after scale-out cooldown expires.
    pub(crate) fn reset_dynamic_max(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.dynamic_max = state.configured_max;
        state.dynamic_max
    }

    #[cfg(test)]
    pub(crate) fn connections_in_use(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections_in_use
    }

    pub(crate) fn has_waiters(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.selected.is_some() || state.queues.iter().any(|q| !q.is_empty())
    }

    /// Wakes only the single currently selected Smooth WRR turn holder (`O(1)` wakeup).
    pub(crate) fn wake_selected_waiter(&self) {
        let notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            ConnectionSlotPermit::select_and_clone_notify_locked(&mut state)
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    /// Wakes every queued waiter on broad state transitions (mode switch, pool empty, or close).
    pub(crate) fn wake_all_waiters(&self) {
        let all: Vec<Arc<Notify>> = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .queues
                .iter()
                .flat_map(|q| q.iter().map(|(_, n)| Arc::clone(n)))
                .collect()
        };
        for notify in all {
            notify.notify_one();
        }
    }

    /// Fast-path physical connection slot claim when no waiters are queued and capacity is free.
    pub(crate) fn try_acquire_connection_fast(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed
            || state.selected.is_some()
            || state.queues.iter().any(|q| !q.is_empty())
            || state.connections_in_use >= state.configured_max
        {
            return None;
        }
        state.connections_in_use += 1;
        crate::admission::notify_wire_slot_acquired();
        Some(ConnectionSlotPermit {
            scheduler: Arc::clone(self),
        })
    }

    /// Acquires a secondary scale-out physical connection slot if `connections_in_use < dynamic_max`.
    pub(crate) fn try_acquire_scale_out_slot(self: &Arc<Self>) -> Option<ConnectionSlotPermit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed || state.connections_in_use >= state.dynamic_max {
            return None;
        }
        state.connections_in_use += 1;
        Some(ConnectionSlotPermit {
            scheduler: Arc::clone(self),
        })
    }

    /// Claims a physical connection slot for the currently selected SWRR turn holder, if capacity is free.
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
        Self::ensure_selected_state_locked(&mut state);
        if state.selected != Some((operation, ticket)) {
            return Ok(None);
        }
        if state.connections_in_use >= state.configured_max {
            return Ok(None);
        }
        state.connections_in_use += 1;
        crate::admission::notify_wire_slot_acquired();
        Self::consume_turn_locked(&mut state, operation, ticket);
        let next_notify = if state.connections_in_use < state.configured_max {
            ConnectionSlotPermit::select_and_clone_notify_locked(&mut state)
        } else {
            None
        };
        drop(state);
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
        Ok(Some(ConnectionSlotPermit {
            scheduler: Arc::clone(self),
        }))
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
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        let notify = Arc::new(Notify::new());
        state.queues[operation.index()].push_back((ticket, Arc::clone(&notify)));
        Self::ensure_selected_state_locked(&mut state);
        if state.selected == Some((operation, ticket)) {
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
        Self::ensure_selected_state_locked(&mut state);
        Ok(state.selected == Some((operation, ticket)))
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
            Self::consume_turn_locked(&mut state, ticket.operation, ticket.ticket);
            ConnectionSlotPermit::select_and_clone_notify_locked(&mut state)
        };
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
    }

    pub(crate) fn close(&self) {
        let all: Vec<Arc<Notify>> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.selected = None;
            let mut notifications = Vec::new();
            for queue in &mut state.queues {
                for (_, notify) in queue.drain(..) {
                    notifications.push(notify);
                }
            }
            notifications
        };
        for notify in all {
            notify.notify_one();
        }
    }

    fn ensure_selected_state_locked(state: &mut TurnState) {
        if let Some((op, ticket)) = state.selected {
            if state.queues[op.index()].front().map(|(t, _)| *t) == Some(ticket) {
                return;
            }
            state.selected = None;
        }
        let non_empty = [
            !state.queues[0].is_empty(),
            !state.queues[1].is_empty(),
            !state.queues[2].is_empty(),
        ];
        let weights = state.weights.load();
        if let Some(chosen) = state.wrr.select(non_empty, weights) {
            if let Some(&(front, _)) = state.queues[chosen.index()].front() {
                state.selected = Some((chosen, front));
            }
        }
    }

    fn consume_turn_locked(state: &mut TurnState, operation: OperationKind, ticket: u64) {
        if state.selected == Some((operation, ticket)) {
            state.selected = None;
        }
        let queue = &mut state.queues[operation.index()];
        if queue.front().map(|(t, _)| *t) == Some(ticket) {
            queue.pop_front();
        } else if let Some(pos) = queue.iter().position(|(t, _)| *t == ticket) {
            queue.remove(pos);
        }
    }

    fn cancel_ticket(&self, operation: OperationKind, ticket: u64) {
        let next_notify = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let was_selected = state.selected == Some((operation, ticket));
            if was_selected {
                state.selected = None;
            }
            let queue = &mut state.queues[operation.index()];
            if let Some(pos) = queue.iter().position(|(t, _)| *t == ticket) {
                queue.remove(pos);
            }
            if was_selected {
                ConnectionSlotPermit::select_and_clone_notify_locked(&mut state)
            } else {
                None
            }
        };
        if let Some(notify) = next_notify {
            notify.notify_one();
        }
    }
}

impl TurnTicket<'_> {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let permit1 = sched.try_acquire_connection_fast().unwrap();
        assert!(sched.try_acquire_connection_fast().is_none());

        // Swapping weights in place must preserve `connections_in_use == 1`!
        let custom_weights =
            Arc::new(SharedOperationWeights::new(OperationWeights::new(8, 2, 1).unwrap()));
        sched.set_weights(custom_weights);
        assert_eq!(sched.connections_in_use(), 1);
        assert!(sched.try_acquire_connection_fast().is_none());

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
