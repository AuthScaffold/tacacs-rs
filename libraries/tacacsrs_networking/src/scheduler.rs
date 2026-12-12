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
    queues: [VecDeque<u64>; 3],
    selected: Option<(OperationKind, u64)>,
    dedicated_in_use: usize,
    max_dedicated: usize,
}

/// Event-driven Smooth WRR turn coordinator and dedicated-connection semaphore for [`crate::TacacsClient`].
#[derive(Debug)]
pub(crate) struct TurnScheduler {
    state: Mutex<TurnState>,
    weights: Arc<SharedOperationWeights>,
    changed: Arc<Notify>,
}

/// RAII registration for one queued caller awaiting a connection or wire window slot.
pub(crate) struct TurnTicket<'sched> {
    scheduler: &'sched TurnScheduler,
    operation: OperationKind,
    ticket: u64,
    active: bool,
}

/// RAII lease on one dedicated connection slot within `max_connections`.
pub(crate) struct DedicatedSlotPermit {
    scheduler: Arc<TurnScheduler>,
}

impl Drop for DedicatedSlotPermit {
    fn drop(&mut self) {
        let mut state = self
            .scheduler
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.dedicated_in_use = state.dedicated_in_use.saturating_sub(1);
        drop(state);
        self.scheduler.changed.notify_waiters();
    }
}

impl TurnScheduler {
    pub(crate) fn new(
        max_dedicated: usize,
        weights: Arc<SharedOperationWeights>,
        changed: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(TurnState {
                closed: false,
                next_ticket: 1,
                wrr: SmoothWrr::default(),
                queues: std::array::from_fn(|_| VecDeque::new()),
                selected: None,
                dedicated_in_use: 0,
                max_dedicated: max_dedicated.max(1),
            }),
            weights,
            changed,
        })
    }

    pub(crate) fn notify_handle(&self) -> &Arc<Notify> {
        &self.changed
    }

    pub(crate) fn has_waiters(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.selected.is_some() || state.queues.iter().any(|q| !q.is_empty())
    }

    pub(crate) fn has_free_dedicated_slot(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        !state.closed
            && state.selected.is_none()
            && state.queues.iter().all(VecDeque::is_empty)
            && state.dedicated_in_use < state.max_dedicated
    }

    /// Fast-path dedicated slot claim when no waiters are queued and capacity is free.
    pub(crate) fn try_acquire_dedicated_fast(self: &Arc<Self>) -> Option<DedicatedSlotPermit> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed
            || state.selected.is_some()
            || state.queues.iter().any(|q| !q.is_empty())
            || state.dedicated_in_use >= state.max_dedicated
        {
            return None;
        }
        state.dedicated_in_use += 1;
        Some(DedicatedSlotPermit {
            scheduler: Arc::clone(self),
        })
    }

    /// Claims a dedicated slot for the currently selected SWRR turn holder, if capacity is free.
    pub(crate) fn try_claim_dedicated_for_turn(
        self: &Arc<Self>,
        operation: OperationKind,
        ticket: u64,
    ) -> anyhow::Result<Option<DedicatedSlotPermit>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(PacketNotSent::new(
                FaultCode::ServiceClosed,
                "The TACACS+ client is closed",
            )
            .into());
        }
        self.ensure_selected_locked(&mut state);
        if state.selected != Some((operation, ticket)) {
            return Ok(None);
        }
        if state.dedicated_in_use >= state.max_dedicated {
            return Ok(None);
        }
        state.dedicated_in_use += 1;
        Self::consume_turn_locked(&mut state, operation, ticket);
        let wake_more = state.dedicated_in_use < state.max_dedicated
            && state.queues.iter().any(|q| !q.is_empty());
        drop(state);
        if wake_more {
            self.changed.notify_waiters();
        }
        Ok(Some(DedicatedSlotPermit {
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
        state.queues[operation.index()].push_back(ticket);
        Ok(TurnTicket {
            scheduler: self,
            operation,
            ticket,
            active: true,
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
        self.ensure_selected_locked(&mut state);
        Ok(state.selected == Some((operation, ticket)))
    }

    /// Marks the active SWRR turn complete and wakes remaining waiters.
    pub(crate) fn finish_turn(&self, ticket: &mut TurnTicket<'_>) {
        if !ticket.active {
            return;
        }
        ticket.active = false;
        let has_more = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            Self::consume_turn_locked(&mut state, ticket.operation, ticket.ticket);
            state.queues.iter().any(|q| !q.is_empty())
        };
        if has_more {
            self.changed.notify_waiters();
        }
    }

    pub(crate) fn close(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.closed = true;
            state.selected = None;
            for queue in &mut state.queues {
                queue.clear();
            }
        }
        self.changed.notify_waiters();
    }

    fn ensure_selected_locked(&self, state: &mut TurnState) {
        if let Some((op, ticket)) = state.selected {
            if state.queues[op.index()].front() == Some(&ticket) {
                return;
            }
            state.selected = None;
        }
        let non_empty = [
            !state.queues[0].is_empty(),
            !state.queues[1].is_empty(),
            !state.queues[2].is_empty(),
        ];
        if let Some(chosen) = state.wrr.select(non_empty, self.weights.load()) {
            if let Some(&front) = state.queues[chosen.index()].front() {
                state.selected = Some((chosen, front));
            }
        }
    }

    fn consume_turn_locked(state: &mut TurnState, operation: OperationKind, ticket: u64) {
        if state.selected == Some((operation, ticket)) {
            state.selected = None;
        }
        let queue = &mut state.queues[operation.index()];
        if queue.front() == Some(&ticket) {
            queue.pop_front();
        } else if let Some(pos) = queue.iter().position(|&t| t == ticket) {
            queue.remove(pos);
        }
    }

    fn cancel_ticket(&self, operation: OperationKind, ticket: u64) {
        let mut wake = false;
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.selected == Some((operation, ticket)) {
                state.selected = None;
                wake = true;
            }
            let queue = &mut state.queues[operation.index()];
            if let Some(pos) = queue.iter().position(|&t| t == ticket) {
                queue.remove(pos);
            }
        }
        if wake {
            self.changed.notify_waiters();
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
}

impl Drop for TurnTicket<'_> {
    fn drop(&mut self) {
        if self.active {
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
    fn turn_scheduler_cancels_dropped_waiters_and_enforces_dedicated_slots() {
        let notify = Arc::new(Notify::new());
        let sched = TurnScheduler::new(1, Arc::new(SharedOperationWeights::default()), notify);

        let permit1 = sched.try_acquire_dedicated_fast().unwrap();
        assert!(sched.try_acquire_dedicated_fast().is_none());

        let first = sched.enqueue(OperationKind::Authentication).unwrap();
        assert!(sched.is_turn(first.operation(), first.id()).unwrap());

        let dropped = sched.enqueue(OperationKind::Authorization).unwrap();
        let mut live = sched.enqueue(OperationKind::Accounting).unwrap();
        drop(dropped);
        drop(first);

        assert!(sched.is_turn(live.operation(), live.id()).unwrap());
        assert!(sched
            .try_claim_dedicated_for_turn(live.operation(), live.id())
            .unwrap()
            .is_none());
        drop(permit1);
        let _permit2 = sched
            .try_claim_dedicated_for_turn(live.operation(), live.id())
            .unwrap()
            .unwrap();
        sched.finish_turn(&mut live);
    }
}
