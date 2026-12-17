use proptest::prelude::*;
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

use super::*;

#[derive(Clone, Debug)]
struct RefMgrState {
    session_count: usize,
}

#[derive(Clone, Debug)]
enum MgrAction {
    CreateSession,
    EnqueueInitial(usize),
    EnqueueContinue(usize),
    EnqueueAbort(usize),
    CancelQueuedOrInFlight(usize),
    DropHandle(usize),
    PullOutbound,
    DeliverReply(usize),
    TryScaleIn,
}

struct SessionMgrMachine;

impl ReferenceStateMachine for SessionMgrMachine {
    type State = RefMgrState;
    type Transition = MgrAction;

    fn init_state() -> BoxedStrategy<Self::State> {
        Just(RefMgrState { session_count: 0 }).boxed()
    }

    fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
        let mut choices: Vec<BoxedStrategy<Self::Transition>> = vec![
            Just(MgrAction::CreateSession).boxed(),
            Just(MgrAction::PullOutbound).boxed(),
            Just(MgrAction::TryScaleIn).boxed(),
        ];
        let len = state.session_count;
        if len > 0 {
            choices.push((0..len).prop_map(MgrAction::EnqueueInitial).boxed());
            choices.push((0..len).prop_map(MgrAction::EnqueueContinue).boxed());
            choices.push((0..len).prop_map(MgrAction::EnqueueAbort).boxed());
            choices.push((0..len).prop_map(MgrAction::CancelQueuedOrInFlight).boxed());
            choices.push((0..len).prop_map(MgrAction::DropHandle).boxed());
            choices.push((0..len).prop_map(MgrAction::DeliverReply).boxed());
        }
        proptest::strategy::Union::new(choices).boxed()
    }

    fn preconditions(state: &Self::State, transition: &Self::Transition) -> bool {
        match *transition {
            MgrAction::EnqueueInitial(i)
            | MgrAction::EnqueueContinue(i)
            | MgrAction::EnqueueAbort(i)
            | MgrAction::CancelQueuedOrInFlight(i)
            | MgrAction::DropHandle(i)
            | MgrAction::DeliverReply(i) => i < state.session_count,
            _ => true,
        }
    }

    fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
        if matches!(*transition, MgrAction::CreateSession) {
            state.session_count += 1;
        }
        state
    }
}

struct LiveSlot {
    session_id: u32,
    handle: Option<SharedSession>,
    orphaned: bool,
    last_ticket: Option<u64>,
    rx: Option<ReplyReceiver>,
    abort_rx: Option<oneshot::Receiver<()>>,
}

struct LiveMgrSut {
    mgr: Arc<SessionManager>,
    slots: Vec<LiveSlot>,
}

impl StateMachineTest for SessionMgrMachine {
    type SystemUnderTest = LiveMgrSut;
    type Reference = Self;

    fn init_test(_: &<Self::Reference as ReferenceStateMachine>::State) -> Self::SystemUnderTest {
        let options = PoolOptions::new(1, 3, crate::CongestionControl::Fixed).unwrap();
        LiveMgrSut {
            mgr: Arc::new(SessionManager::new_pooled(
                SingleConnectionState::Supported,
                None,
                None,
                options,
                Duration::from_secs(10),
                None,
            )),
            slots: Vec::new(),
        }
    }

    fn apply(
        mut sut: Self::SystemUnderTest,
        _: &<Self::Reference as ReferenceStateMachine>::State,
        transition: <Self::Reference as ReferenceStateMachine>::Transition,
    ) -> Self::SystemUnderTest {
        match transition {
            MgrAction::CreateSession => {
                if let Ok(handle) = sut.mgr.create_session() {
                    let sid = handle.session_id();
                    sut.slots.push(LiveSlot {
                        session_id: sid,
                        handle: Some(handle),
                        orphaned: false,
                        last_ticket: None,
                        rx: None,
                        abort_rx: None,
                    });
                }
            }
            MgrAction::EnqueueInitial(i) => {
                if let Some(slot) = sut.slots.get_mut(i) {
                    if slot.handle.is_some() {
                        if let Ok((t, rx)) = sut.mgr.enqueue_round_trip(
                            slot.session_id,
                            accounting_packet(slot.session_id, 1),
                        ) {
                            slot.last_ticket = Some(t);
                            slot.rx = Some(rx);
                        }
                    }
                }
            }
            MgrAction::EnqueueContinue(i) => {
                if let Some(slot) = sut.slots.get_mut(i) {
                    if slot.handle.is_some() {
                        if let Ok((t, rx)) = sut.mgr.enqueue_round_trip(
                            slot.session_id,
                            accounting_packet(slot.session_id, 3),
                        ) {
                            slot.last_ticket = Some(t);
                            slot.rx = Some(rx);
                        }
                    }
                }
            }
            MgrAction::EnqueueAbort(i) => {
                if let Some(slot) = sut.slots.get_mut(i) {
                    if slot.handle.is_some() {
                        if let Ok(rx) = sut
                            .mgr
                            .enqueue_abort(slot.session_id, accounting_packet(slot.session_id, 3))
                        {
                            slot.abort_rx = Some(rx);
                        }
                    }
                }
            }
            MgrAction::CancelQueuedOrInFlight(i) => {
                if let Some(slot) = sut.slots.get_mut(i) {
                    if let Some(ticket) = slot.last_ticket.take() {
                        slot.rx = None;
                        let was_in_flight = {
                            let st = sut.mgr.lock_state();
                            matches!(
                                st.routes.get(&slot.session_id).map(|r| &r.phase),
                                Some(RoutePhase::InFlight { ticket: t, .. }) if *t == ticket
                            )
                        };
                        let _ = sut.mgr.cancel_or_orphan_round_trip(slot.session_id, ticket);
                        if was_in_flight {
                            slot.orphaned = true;
                        }
                    }
                }
            }
            MgrAction::DropHandle(i) => {
                if let Some(slot) = sut.slots.get_mut(i) {
                    slot.rx = None;
                    drop(slot.handle.take());
                }
            }
            MgrAction::PullOutbound => {
                if let OutboundPoll::Ready(mut pulled, guard) = sut.mgr.poll_next_outbound() {
                    if let Some(done) = pulled.abort_written.take() {
                        let _ = done.send(());
                    }
                    drop(guard);
                }
            }
            MgrAction::DeliverReply(i) => {
                if let Some(slot) = sut.slots.get(i) {
                    let expected_seq = {
                        let st = sut.mgr.lock_state();
                        match st.routes.get(&slot.session_id).map(|r| &r.phase) {
                            Some(RoutePhase::InFlight { expected, .. })
                            | Some(RoutePhase::Orphaned { expected, .. }) => Some(expected.seq_no),
                            _ => None,
                        }
                    };
                    if let Some(seq) = expected_seq {
                        let _ = sut
                            .mgr
                            .send_message_to_session(accounting_packet(slot.session_id, seq));
                    }
                }
            }
            MgrAction::TryScaleIn => {
                let any_live_handle = sut.slots.iter().any(|s| s.handle.is_some() && !s.orphaned);
                let any_orphan = sut.mgr.orphaned_in_flight() > 0;
                let retired = sut.mgr.retire_for_scale_in();
                if any_live_handle || any_orphan {
                    assert!(
                        !retired,
                        "retire_for_scale_in must NEVER close while a live session handle or orphan exists!"
                    );
                }
            }
        }
        sut
    }

    fn check_invariants(
        sut: &Self::SystemUnderTest,
        _: &<Self::Reference as ReferenceStateMachine>::State,
    ) {
        let st = sut.mgr.lock_state();
        let expected_orphans = st
            .routes
            .iter()
            .filter_map(|(&id, route)| match route.phase {
                RoutePhase::Orphaned { orphaned_at, .. } => Some((orphaned_at, id)),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(st.orphan_order, expected_orphans);
        assert_eq!(st.orphaned_in_flight, expected_orphans.len());
        let ground_truth_live = st.routes.values().filter(|r| r.is_live_session()).count();
        assert_eq!(
            st.live_sessions, ground_truth_live,
            "O(1) live_sessions counter drifted from ground-truth routes"
        );
        assert!(
            st.initial_queue.len() <= st.routes.len(),
            "initial_queue ({}) exceeded routes.len() ({}) — leaked cancelled entries!",
            st.initial_queue.len(),
            st.routes.len()
        );
        assert!(
            st.express_queue.len() + st.abort_queue.len() <= st.routes.len(),
            "express_queue ({}) exceeded routes.len() ({}) — leaked cancelled entries!",
            st.express_queue.len(),
            st.routes.len()
        );
    }
}

prop_state_machine! {
    #![proptest_config(ProptestConfig {
        cases: 96,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn session_manager_preserves_bounded_deques_live_counts_and_scale_in_safety(
        sequential 1..45 => SessionMgrMachine
    );
}
