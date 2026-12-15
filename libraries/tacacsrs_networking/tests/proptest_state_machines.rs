//! Stateful property-based tests (`proptest` + `proptest-state-machine`) driving the
//! production `tacacsrs-networking` concurrency state machines against pure reference models:
//!
//! 1. [`OperationQueueBudget`] + [`QueueTicket`] + [`ActivePermit`] (`admission`):
//!    Executes randomized sequences of optimistic reservations, explicit queue reservations,
//!    rate-wait barriers, wire-wait admission, task-local wire-slot
//!    promotions (`notify_wire_slot_acquired`), continuation bypasses, live `queued_limit`
//!    updates, out-of-order drops, expiry, and closure. Verifies exact gauge conservation
//!    (`active`, `queued`, `queue_full_rejections`, `wait_expiries`) and FIFO arrival-rank
//!    priority after every step, plus zero leaked gauges on teardown.
//! 2. [`SharedOperationWeights`] + [`SmoothWrr`] (`scheduler`):
//!    Executes dynamic weight updates across active/idle operation subsets, verifying
//!    proportional selection and zero idle-lane burst debt. Epoch fencing is covered
//!    separately by the explicit-state models.

use std::collections::BTreeSet;
use std::time::Duration;

use proptest::prelude::*;
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};
use tacacsrs_networking::admission::{
    ActivePermit, AdmissionError, AdmissionSnapshot, OperationQueueBudget, QueueTicket,
    notify_wire_slot_acquired,
};
use tacacsrs_networking::routed::OperationKind;
use tacacsrs_networking::{OperationWeights, RequestDeadline, SharedOperationWeights, SmoothWrr};

proptest! {
    #[test]
    fn completed_rate_stage_deadlines_do_not_leak_into_later_waits(
        rate_window_ms in 2_u64..1000,
        idle_ms in 0_u64..3000,
        wire_wait in any::<bool>(),
        wire_active in any::<bool>(),
        final_wait_ms in 0_u64..2000,
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            tokio::time::pause();
            let budget = OperationQueueBudget::new(1);
            let caller = RequestDeadline::after(Duration::from_secs(10)).unwrap();
            let stage = RequestDeadline::after(Duration::from_millis(rate_window_ms)).unwrap();
            let mut ticket = budget.reserve(caller).unwrap();
            ticket.enter_wait(stage).unwrap();
            tokio::time::advance(Duration::from_millis(rate_window_ms / 2)).await;
            let permit = ticket.finish_rate_admission(stage).unwrap();
            tokio::time::advance(Duration::from_millis(idle_ms)).await;
            if wire_wait {
                permit.enter_wire_wait(RequestDeadline::after(Duration::from_secs(1)).unwrap()).unwrap();
            }
            if wire_active {
                permit.mark_wire_active();
            }
            tokio::time::advance(Duration::from_millis(final_wait_ms)).await;
            drop(permit);
            assert_eq!(budget.snapshot().active, 0);
            assert_eq!(budget.snapshot().queued, 0);
            assert_eq!(
                budget.snapshot().wait_expiries,
                u64::from(wire_wait && !wire_active && final_wait_ms >= 1000)
            );
        });
    }
}

// ============================================================================
// Suite 1: OperationQueueBudget + QueueTicket + ActivePermit Reference Machine
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefSlotPhase {
    OptimisticTicket,
    QueuedTicket,
    OptimisticPermit,
    QueuedPermit,
    WireActivePermit,
    ContinuationPermit,
}

#[derive(Clone, Debug)]
struct RefSlot {
    seq: u64,
    phase: RefSlotPhase,
    expired: bool,
}

#[derive(Clone, Debug)]
struct RefBudgetState {
    queued_limit: usize,
    closed: bool,
    next_seq: u64,
    pending: BTreeSet<u64>,
    slots: Vec<RefSlot>,
    rejections: u64,
    wire_wait_refusals: u64,
    expiries: u64,
}

impl RefBudgetState {
    fn active_count(&self) -> u64 {
        u64::try_from(
            self.slots
                .iter()
                .filter(|s| {
                    matches!(
                        s.phase,
                        RefSlotPhase::OptimisticTicket
                            | RefSlotPhase::OptimisticPermit
                            | RefSlotPhase::WireActivePermit
                            | RefSlotPhase::ContinuationPermit
                    )
                })
                .count(),
        )
        .unwrap()
    }

    fn queued_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s.phase, RefSlotPhase::QueuedTicket | RefSlotPhase::QueuedPermit))
            .count()
    }
}

#[derive(Clone, Debug)]
enum BudgetTransition {
    Reserve { expired: bool },
    ReserveQueued { expired: bool },
    AcquireContinuation { expired: bool },
    TicketEnterRateWait { idx: usize, expired: bool },
    FinishRateAdmission { idx: usize, expired: bool },
    PermitMarkWireActive { idx: usize },
    PermitEnterWireWait { idx: usize, expired: bool },
    DropSlot { idx: usize },
    UpdateLimit { new_limit: usize },
    Close,
}

struct QueueBudgetMachine;

impl ReferenceStateMachine for QueueBudgetMachine {
    type State = RefBudgetState;
    type Transition = BudgetTransition;

    fn init_state() -> BoxedStrategy<Self::State> {
        (0_usize..=4)
            .prop_map(|queued_limit| RefBudgetState {
                queued_limit,
                closed: false,
                next_seq: 1,
                pending: BTreeSet::new(),
                slots: Vec::new(),
                rejections: 0,
                wire_wait_refusals: 0,
                expiries: 0,
            })
            .boxed()
    }

    fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
        let mut choices: Vec<BoxedStrategy<Self::Transition>> = vec![
            any::<bool>()
                .prop_map(|expired| BudgetTransition::Reserve { expired })
                .boxed(),
            any::<bool>()
                .prop_map(|expired| BudgetTransition::ReserveQueued { expired })
                .boxed(),
            any::<bool>()
                .prop_map(|expired| BudgetTransition::AcquireContinuation { expired })
                .boxed(),
            (0_usize..=4)
                .prop_map(|new_limit| BudgetTransition::UpdateLimit { new_limit })
                .boxed(),
        ];

        if !state.closed {
            choices.push(Just(BudgetTransition::Close).boxed());
        }

        let len = state.slots.len();
        if len > 0 {
            choices.push(
                (0..len)
                    .prop_map(|idx| BudgetTransition::DropSlot { idx })
                    .boxed(),
            );
            choices.push(
                (0..len, any::<bool>())
                    .prop_map(|(idx, expired)| BudgetTransition::TicketEnterRateWait {
                        idx,
                        expired,
                    })
                    .boxed(),
            );
            choices.push(
                (0..len, any::<bool>())
                    .prop_map(|(idx, expired)| BudgetTransition::FinishRateAdmission {
                        idx,
                        expired,
                    })
                    .boxed(),
            );
            choices.push(
                (0..len)
                    .prop_map(|idx| BudgetTransition::PermitMarkWireActive { idx })
                    .boxed(),
            );
            choices.push(
                (0..len, any::<bool>())
                    .prop_map(|(idx, expired)| BudgetTransition::PermitEnterWireWait {
                        idx,
                        expired,
                    })
                    .boxed(),
            );
        }

        proptest::strategy::Union::new(choices).boxed()
    }

    fn preconditions(state: &Self::State, transition: &Self::Transition) -> bool {
        match *transition {
            BudgetTransition::PermitEnterWireWait { idx, .. } => {
                state.slots.get(idx).is_some_and(|s| {
                    matches!(
                        s.phase,
                        RefSlotPhase::OptimisticPermit
                            | RefSlotPhase::QueuedPermit
                            | RefSlotPhase::WireActivePermit
                    )
                })
            }
            BudgetTransition::DropSlot { idx } => idx < state.slots.len(),
            BudgetTransition::TicketEnterRateWait { idx, .. }
            | BudgetTransition::FinishRateAdmission { idx, .. } => {
                state.slots.get(idx).is_some_and(|s| {
                    matches!(s.phase, RefSlotPhase::OptimisticTicket | RefSlotPhase::QueuedTicket)
                })
            }
            BudgetTransition::PermitMarkWireActive { idx } => {
                state.slots.get(idx).is_some_and(|s| {
                    matches!(
                        s.phase,
                        RefSlotPhase::OptimisticPermit
                            | RefSlotPhase::QueuedPermit
                            | RefSlotPhase::WireActivePermit
                            | RefSlotPhase::ContinuationPermit
                    )
                })
            }
            _ => true,
        }
    }

    fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
        match *transition {
            BudgetTransition::Reserve { expired } => {
                if expired {
                    state.expiries += 1;
                } else if !state.closed {
                    let seq = state.next_seq;
                    if state.queued_count() == 0 {
                        state.next_seq += 1;
                        state.pending.insert(seq);
                        state.slots.push(RefSlot {
                            seq,
                            phase: RefSlotPhase::OptimisticTicket,
                            expired: false,
                        });
                    } else if state.queued_count() >= state.queued_limit {
                        state.rejections += 1;
                    } else {
                        state.next_seq += 1;
                        state.pending.insert(seq);
                        state.slots.push(RefSlot {
                            seq,
                            phase: RefSlotPhase::QueuedTicket,
                            expired: false,
                        });
                    }
                }
            }
            BudgetTransition::ReserveQueued { expired } => {
                if expired {
                    state.expiries += 1;
                } else if !state.closed {
                    if state.queued_count() >= state.queued_limit {
                        state.rejections += 1;
                    } else {
                        let seq = state.next_seq;
                        state.next_seq += 1;
                        state.pending.insert(seq);
                        state.slots.push(RefSlot {
                            seq,
                            phase: RefSlotPhase::QueuedTicket,
                            expired: false,
                        });
                    }
                }
            }
            BudgetTransition::AcquireContinuation { expired } => {
                if expired {
                    state.expiries += 1;
                } else if !state.closed {
                    state.slots.push(RefSlot {
                        seq: 0,
                        phase: RefSlotPhase::ContinuationPermit,
                        expired: false,
                    });
                }
            }
            BudgetTransition::TicketEnterRateWait { idx, expired } => {
                let queued_now = state.queued_count();
                let seq = state.slots[idx].seq;
                if expired {
                    if !state.slots[idx].expired {
                        state.slots[idx].expired = true;
                        state.expiries += 1;
                    }
                    state.pending.remove(&seq);
                    state.slots.remove(idx);
                } else {
                    match state.slots[idx].phase {
                        RefSlotPhase::QueuedTicket => {
                            if state.closed {
                                state.pending.remove(&seq);
                                state.slots.remove(idx);
                            }
                        }
                        RefSlotPhase::OptimisticTicket => {
                            if state.closed {
                                state.pending.remove(&seq);
                                state.slots.remove(idx);
                            } else {
                                state.pending.insert(seq);
                                let rank = state.pending.range(..=seq).count();
                                if queued_now >= state.queued_limit || rank > state.queued_limit {
                                    state.pending.remove(&seq);
                                    state.rejections += 1;
                                    state.slots.remove(idx);
                                } else {
                                    state.slots[idx].phase = RefSlotPhase::QueuedTicket;
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
            BudgetTransition::FinishRateAdmission { idx, expired } => {
                let seq = state.slots[idx].seq;
                if expired {
                    if !state.slots[idx].expired {
                        state.slots[idx].expired = true;
                        state.expiries += 1;
                    }
                    state.pending.remove(&seq);
                    state.slots.remove(idx);
                } else if state.closed {
                    state.pending.remove(&seq);
                    state.slots.remove(idx);
                } else {
                    match state.slots[idx].phase {
                        RefSlotPhase::OptimisticTicket => {
                            state.slots[idx].phase = RefSlotPhase::OptimisticPermit;
                        }
                        RefSlotPhase::QueuedTicket => {
                            state.slots[idx].phase = RefSlotPhase::QueuedPermit;
                        }
                        _ => unreachable!(),
                    }
                }
            }
            BudgetTransition::PermitEnterWireWait { idx, expired } => {
                let seq = state.slots[idx].seq;
                if expired {
                    if !state.slots[idx].expired {
                        state.expiries += 1;
                        state.slots[idx].expired = true;
                    }
                    if state.closed {
                        state.pending.remove(&seq);
                        state.slots.remove(idx);
                    } else if state.slots[idx].phase == RefSlotPhase::QueuedPermit {
                        state.pending.remove(&seq);
                        state.slots[idx].phase = RefSlotPhase::WireActivePermit;
                    }
                } else if state.closed {
                    state.pending.remove(&seq);
                    state.slots.remove(idx);
                } else if state.slots[idx].phase != RefSlotPhase::QueuedPermit {
                    state.pending.insert(seq);
                    let rank = state.pending.range(..=seq).count();
                    if state.queued_count() >= state.queued_limit || rank > state.queued_limit {
                        state.pending.remove(&seq);
                        state.rejections += 1;
                        state.wire_wait_refusals += 1;
                        state.slots.remove(idx);
                    } else {
                        state.slots[idx].phase = RefSlotPhase::QueuedPermit;
                    }
                }
            }
            BudgetTransition::PermitMarkWireActive { idx } => {
                let seq = state.slots[idx].seq;
                match state.slots[idx].phase {
                    RefSlotPhase::OptimisticPermit | RefSlotPhase::QueuedPermit => {
                        state.pending.remove(&seq);
                        state.slots[idx].phase = RefSlotPhase::WireActivePermit;
                    }
                    RefSlotPhase::WireActivePermit | RefSlotPhase::ContinuationPermit => {}
                    _ => unreachable!(),
                }
            }
            BudgetTransition::DropSlot { idx } => {
                let removed = state.slots.remove(idx);
                state.pending.remove(&removed.seq);
            }
            BudgetTransition::UpdateLimit { new_limit } => {
                state.queued_limit = new_limit;
            }
            BudgetTransition::Close => {
                state.closed = true;
            }
        }
        state
    }
}

enum LiveHandle {
    Ticket(QueueTicket),
    Permit(ActivePermit),
}

struct LiveBudgetSut {
    budget: OperationQueueBudget,
    handles: Vec<LiveHandle>,
}

fn make_deadline(expired: bool) -> RequestDeadline {
    if expired {
        RequestDeadline::at(tokio::time::Instant::now() - Duration::from_millis(1))
    } else {
        RequestDeadline::after(Duration::from_secs(60)).unwrap()
    }
}

impl StateMachineTest for QueueBudgetMachine {
    type SystemUnderTest = LiveBudgetSut;
    type Reference = Self;

    fn init_test(
        ref_state: &<Self::Reference as ReferenceStateMachine>::State,
    ) -> Self::SystemUnderTest {
        LiveBudgetSut {
            budget: OperationQueueBudget::new(ref_state.queued_limit),
            handles: Vec::new(),
        }
    }

    fn apply(
        mut sut: Self::SystemUnderTest,
        _ref_state: &<Self::Reference as ReferenceStateMachine>::State,
        transition: <Self::Reference as ReferenceStateMachine>::Transition,
    ) -> Self::SystemUnderTest {
        match transition {
            BudgetTransition::Reserve { expired } => {
                if let Ok(ticket) = sut.budget.reserve(make_deadline(expired)) {
                    sut.handles.push(LiveHandle::Ticket(ticket));
                }
            }
            BudgetTransition::ReserveQueued { expired } => {
                if let Ok(ticket) = sut.budget.reserve_queued(make_deadline(expired)) {
                    sut.handles.push(LiveHandle::Ticket(ticket));
                }
            }
            BudgetTransition::AcquireContinuation { expired } => {
                if let Ok(permit) = sut.budget.acquire_continuation(make_deadline(expired)) {
                    sut.handles.push(LiveHandle::Permit(permit));
                }
            }
            BudgetTransition::TicketEnterRateWait { idx, expired } => {
                let remove = match &mut sut.handles[idx] {
                    LiveHandle::Ticket(ticket) => match ticket.enter_wait(make_deadline(expired)) {
                        Ok(()) => false,
                        Err(AdmissionError::Closed) => {
                            // Note: when already `QueuedTicket` and closed, `enter_wait` returns `Closed`
                            // without releasing until the caller drops the rejected `QueueTicket`.
                            true
                        }
                        Err(
                            AdmissionError::Full
                            | AdmissionError::Expired
                            | AdmissionError::RateLimited,
                        ) => true,
                    },
                    LiveHandle::Permit(_) => unreachable!(),
                };
                if remove {
                    sut.handles.remove(idx);
                }
            }
            BudgetTransition::FinishRateAdmission { idx, expired } => {
                let LiveHandle::Ticket(ticket) = sut.handles.remove(idx) else {
                    unreachable!();
                };
                if let Ok(permit) = ticket.finish_rate_admission(make_deadline(expired)) {
                    sut.handles.insert(idx, LiveHandle::Permit(permit));
                }
            }
            BudgetTransition::PermitEnterWireWait { idx, expired } => {
                let LiveHandle::Permit(ref permit) = sut.handles[idx] else {
                    unreachable!();
                };
                if matches!(
                    permit.enter_wire_wait(make_deadline(expired)),
                    Err(AdmissionError::Full | AdmissionError::Closed)
                ) {
                    sut.handles.remove(idx);
                }
            }
            BudgetTransition::PermitMarkWireActive { idx } => {
                let LiveHandle::Permit(ref permit) = sut.handles[idx] else {
                    unreachable!();
                };
                // Exercise the real task-local `scope_wire_activation` + `notify_wire_slot_acquired` path!
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                rt.block_on(permit.scope_wire_activation(async {
                    notify_wire_slot_acquired();
                }));
            }
            BudgetTransition::DropSlot { idx } => {
                sut.handles.remove(idx);
            }
            BudgetTransition::UpdateLimit { new_limit } => {
                sut.budget.update(new_limit);
            }
            BudgetTransition::Close => {
                sut.budget.close();
            }
        }
        sut
    }

    fn check_invariants(
        sut: &Self::SystemUnderTest,
        ref_state: &<Self::Reference as ReferenceStateMachine>::State,
    ) {
        let expected_queued = u64::try_from(ref_state.queued_count()).unwrap();
        let expected = AdmissionSnapshot {
            wire_wait_refusals: ref_state.wire_wait_refusals,
            capacity_spillovers: 0,
            active: ref_state.active_count(),
            queued: expected_queued,
            queue_full_rejections: ref_state.rejections,
            wait_expiries: ref_state.expiries,
        };
        assert_eq!(sut.budget.snapshot(), expected);
        assert_eq!(sut.handles.len(), ref_state.slots.len());
    }

    fn teardown(
        mut sut: Self::SystemUnderTest,
        ref_state: <Self::Reference as ReferenceStateMachine>::State,
    ) {
        sut.handles.clear();
        let after_drop = sut.budget.snapshot();
        assert_eq!(after_drop.active, 0, "active gauge leaked after dropping all handles");
        assert_eq!(after_drop.queued, 0, "queued gauge leaked after dropping all handles");
        assert_eq!(after_drop.queue_full_rejections, ref_state.rejections);
    }
}

// ============================================================================
// Suite 2: SharedOperationWeights + SmoothWrr Proportional & Zero-Debt Machine
// ============================================================================

#[derive(Clone, Debug)]
struct RefWrrState {
    weights: [u16; 3],
}

#[derive(Clone, Debug)]
enum WrrTransition {
    SetWeights([u16; 3]),
    RunContendedCycle([bool; 3]),
}

struct SmoothWrrMachine;

impl ReferenceStateMachine for SmoothWrrMachine {
    type State = RefWrrState;
    type Transition = WrrTransition;

    fn init_state() -> BoxedStrategy<Self::State> {
        Just(RefWrrState { weights: [4, 2, 1] }).boxed()
    }

    fn transitions(_state: &Self::State) -> BoxedStrategy<Self::Transition> {
        prop_oneof![
            (1_u16..=8, 1_u16..=8, 1_u16..=8)
                .prop_map(|(a, b, c)| WrrTransition::SetWeights([a, b, c])),
            any::<[bool; 3]>().prop_map(WrrTransition::RunContendedCycle),
        ]
        .boxed()
    }

    fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
        match *transition {
            WrrTransition::SetWeights(w) => {
                state.weights = w;
            }
            WrrTransition::RunContendedCycle(_) => {}
        }
        state
    }
}

struct LiveWrrSut {
    shared_weights: SharedOperationWeights,
    wrr: SmoothWrr,
}

impl StateMachineTest for SmoothWrrMachine {
    type SystemUnderTest = LiveWrrSut;
    type Reference = Self;

    fn init_test(
        ref_state: &<Self::Reference as ReferenceStateMachine>::State,
    ) -> Self::SystemUnderTest {
        let shared_weights = SharedOperationWeights::default();
        shared_weights.update(
            OperationWeights::new(ref_state.weights[0], ref_state.weights[1], ref_state.weights[2])
                .unwrap(),
        );
        LiveWrrSut {
            shared_weights,
            wrr: SmoothWrr::default(),
        }
    }

    fn apply(
        mut sut: Self::SystemUnderTest,
        ref_state: &<Self::Reference as ReferenceStateMachine>::State,
        transition: <Self::Reference as ReferenceStateMachine>::Transition,
    ) -> Self::SystemUnderTest {
        match transition {
            WrrTransition::SetWeights(w) => {
                sut.shared_weights
                    .update(OperationWeights::new(w[0], w[1], w[2]).unwrap());
            }
            WrrTransition::RunContendedCycle(mask) => {
                let weights = sut.shared_weights.load();
                if !mask.iter().any(|&b| b) {
                    assert_eq!(sut.wrr.select(mask, weights), None);
                } else {
                    let total_steps: usize = mask
                        .iter()
                        .enumerate()
                        .filter_map(|(i, &on)| on.then_some(usize::from(ref_state.weights[i])))
                        .sum();
                    // Settle one cycle across any dynamic weight/mask transition, then assert
                    // exact proportional fairness on the following cycle.
                    for _ in 0..total_steps {
                        let picked = sut
                            .wrr
                            .select(mask, weights)
                            .expect("non-empty mask must select an active lane");
                        assert!(mask[picked.index()], "selected inactive lane {picked:?}");
                    }
                    let mut cycle_counts = [0_usize; 3];
                    for _ in 0..total_steps {
                        let picked = sut.wrr.select(mask, weights).unwrap();
                        assert!(mask[picked.index()]);
                        cycle_counts[picked.index()] += 1;
                    }
                    for op in OperationKind::ALL {
                        let idx = op.index();
                        let expected = if mask[idx] {
                            usize::from(ref_state.weights[idx])
                        } else {
                            0
                        };
                        assert_eq!(cycle_counts[idx], expected);
                    }
                }
            }
        }
        sut
    }

    fn check_invariants(
        sut: &Self::SystemUnderTest,
        ref_state: &<Self::Reference as ReferenceStateMachine>::State,
    ) {
        let loaded = sut.shared_weights.load();
        for op in OperationKind::ALL {
            assert_eq!(loaded.get(op).get(), ref_state.weights[op.index()]);
        }
    }
}

prop_state_machine! {
    #![proptest_config(ProptestConfig {
        cases: 96,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn operation_queue_budget_matches_reference_state_machine(
        sequential 1..35 => QueueBudgetMachine
    );

    #[test]
    fn shared_weights_and_smooth_wrr_match_reference_state_machine(
        sequential 1..30 => SmoothWrrMachine
    );
}
