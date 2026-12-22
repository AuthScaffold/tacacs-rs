use std::collections::VecDeque;

use super::*;

#[test]
fn blocked_rescan_visits_each_budget_once() {
    let mut within_budget = true;
    for count in [1, 3, 64, 129] {
        let budgets: Vec<_> = (0..count).map(|_| PhysicalSocketBudget::new(1)).collect();
        let mut demands = DispatchDemands::default();
        let visits = std::cell::Cell::new(0usize);
        let inputs = || budgets.iter().inspect(|_| visits.set(visits.get() + 1));
        demands.refresh(inputs());
        let initial = visits.replace(0);
        let allocations = allocation_counter::measure(|| demands.refresh(inputs()));
        eprintln!(
            "destinations={count} initial_budget_visits={initial} unchanged_budget_visits={} allocations={}",
            visits.get(), allocations.count_total
        );
        within_budget &= initial == count && visits.get() == count && allocations.count_total == 0;
    }
    assert!(within_budget);
}

#[test]
fn reordered_and_aliased_destinations_keep_only_continuous_fifo_positions() {
    let [a, b, c] = std::array::from_fn(|_| PhysicalSocketBudget::new(1));
    let mut demands = DispatchDemands::default();
    demands.refresh([&a, &b, &a, &c].into_iter());
    let direct = [&a, &b, &c].map(|budget| budget.request_socket(&Arc::default()));
    demands.refresh([&c, &a, &c].into_iter());
    demands.refresh([&b, &c, &a].into_iter());
    assert!(a.try_dispatch().is_some());
    assert!(b.try_dispatch().is_none());
    assert!(c.try_dispatch().is_some());
    drop(direct);
    assert!(b.try_dispatch().is_some());
}

#[test]
fn direct_turns_reuse_warmed_storage_and_bound_idle_retention() {
    for depth in crate::complexity::DEPTHS {
        let scheduler = TurnScheduler::new(1, Arc::default());
        let op = OperationKind::Accounting;
        let mut turns = Vec::with_capacity(depth);
        let fill = |turns: &mut Vec<_>| {
            for _ in 0..depth {
                turns.push(scheduler.enqueue(op).unwrap());
            }
        };
        fill(&mut turns);
        turns.clear();
        if depth <= 256 {
            let allocations = allocation_counter::measure(|| {
                fill(&mut turns);
                for turn in turns.drain(..) {
                    scheduler.finish_turn(&turn);
                }
                fill(&mut turns);
                while turns.pop().is_some() {}
            });
            assert_eq!(allocations.count_total, 0, "depth={depth}");
        }
        let state = scheduler.state.lock().unwrap();
        let queue = &state.queue.lanes[op.index()];
        assert!(queue.is_empty());
        assert!(queue.capacity() <= crate::indexed_fifo::MAX_IDLE_CAPACITY);
        assert!(state.available_notifiers.len() <= 256);
    }
}

#[test]
#[ignore = "manual scheduler complexity measurement"]
fn backlog_cost_direct_turns() {
    use crate::complexity::{DEPTHS, measure};

    for depth in DEPTHS {
        let scheduler = TurnScheduler::new(1, Arc::default());
        let mut turns = Vec::with_capacity(depth);
        measure("turn-register", depth, depth, || {
            for _ in 0..depth {
                turns.push(scheduler.enqueue(OperationKind::Accounting).unwrap());
            }
        });
        measure("turn-cancel", depth, depth, || {
            while let Some(turn) = turns.pop() {
                drop(turn);
            }
        });
        assert!(!scheduler.has_waiters());
        let first = scheduler.enqueue(OperationKind::Accounting).unwrap();
        let mut middle: Vec<_> = (0..depth)
            .map(|_| Some(scheduler.enqueue(OperationKind::Accounting).unwrap()))
            .collect();
        measure("turn-middle-cancel", depth, depth, || {
            for index in 0..depth {
                drop(middle[index * 4051 % depth].take());
            }
        });
        assert!(scheduler.is_turn(first.operation(), first.id()).unwrap());
        drop(first);
        let mut queue = scheduler.state.lock().unwrap();
        let op = OperationKind::Accounting;
        let ids: Vec<_> = (0..depth)
            .map(|_| queue.queue.push(op, Arc::default()))
            .collect();
        measure("turn-unlink-locked", depth, depth, || {
            for id in ids.iter().rev() {
                queue.queue.cancel(op, *id);
            }
        });
    }
}

impl TurnScheduler {
    fn blocked_socket(&self) -> CapacityWait {
        let changed = self.capacity_changed();
        let handoff = self
            .try_dispatch_socket()
            .err()
            .expect("socket must be busy");
        self.socket_wait(changed, handoff)
    }

    async fn wait_for_socket(&self) {
        let wait = self.blocked_socket();
        let mut demands = DispatchDemands::default();
        demands.refresh(wait.budget.iter());
        wait.wait().await;
    }
}

#[tokio::test]
async fn overlapping_routed_heads_cannot_take_two_grants_ahead_of_a_direct_owner() {
    for cap in [1, 2] {
        let budget = PhysicalSocketBudget::new(cap);
        let routed = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let direct = TurnScheduler::with_budget(budget.clone(), Arc::default());
        let mut held: Vec<_> = (0..cap)
            .map(|_| routed.try_dispatch_socket().unwrap())
            .collect();
        let mut first = DispatchDemands::default();
        let mut second = DispatchDemands::default();
        first.refresh(std::iter::once(&budget));
        let ticket = direct.enqueue(OperationKind::Accounting).unwrap();
        let demand = ticket.request_socket();
        second.refresh(std::iter::once(&budget));
        drop(held.pop());
        let _ = ticket.notified().await;
        let mut wake = std::pin::pin!(ticket.notified());
        assert!(futures::poll!(&mut wake).is_pending());
        assert!(direct
            .try_claim_connection_for_turn(ticket.operation(), ticket.id())
            .unwrap()
            .is_none());
        let winner = routed.try_dispatch_socket().unwrap();
        drop(first);
        if cap == 1 {
            drop(winner);
        } else {
            drop(held.pop());
        }
        assert!(
            routed.try_dispatch_socket().is_err(),
            "the other routed head bypassed the direct claimant"
        );
        assert!(futures::poll!(&mut wake).is_ready());
        let permit = direct
            .try_claim_connection_for_turn(ticket.operation(), ticket.id())
            .unwrap()
            .unwrap();
        drop(demand);
        drop(permit);
        assert!(routed.try_dispatch_socket().is_ok());
    }
}

#[tokio::test]
async fn non_selected_cancellation_is_bounded_and_does_not_wake_a_successor() {
    let scheduler = TurnScheduler::new(1, Arc::default());
    let op = OperationKind::Authorization;
    let first = scheduler.enqueue(op).unwrap();
    let mut turns: Vec<_> = (0..16_384)
        .map(|_| scheduler.enqueue(op).unwrap())
        .collect();
    let mut changed = Box::pin(scheduler.capacity_changed());
    let cancelled = turns.swap_remove(8192);
    let stale = cancelled.id();
    drop(cancelled);
    let fresh = scheduler.enqueue(op).unwrap();
    assert!(!scheduler.is_turn(op, stale).unwrap());
    assert!(scheduler.is_turn(op, first.id()).unwrap());
    assert!(scheduler.state.lock().unwrap().queue.lanes[op.index()].visits() <= 3);
    drop(turns);
    assert!(futures::poll!(&mut changed).is_pending());
    drop(first);
    assert!(scheduler.is_turn(op, fresh.id()).unwrap());
    drop(fresh);
    assert!(futures::poll!(&mut changed).is_ready());
}

#[tokio::test]
async fn feedback_handoff_direct_cancellation_after_routed_rescan() {
    let budget = PhysicalSocketBudget::new(1);
    let direct = TurnScheduler::with_budget(budget.clone(), Arc::default());
    let routed = TurnScheduler::with_budget(budget, Arc::default());
    let held = direct.try_dispatch_socket().unwrap();
    let ticket = direct.enqueue(OperationKind::Accounting).unwrap();
    let owner = ticket.request_socket();
    let mut demands = DispatchDemands::default();

    let first = routed.blocked_socket();
    demands.refresh(first.budget.iter());
    let mut first = Box::pin(first.wait());
    assert!(futures::poll!(&mut first).is_pending());
    drop(held);
    assert!(futures::poll!(&mut first).is_ready());
    drop(first);

    // The direct owner still leads the FIFO even though the socket is free.
    let changed = routed.capacity_changed();
    let handoff = routed
        .try_dispatch_socket()
        .err()
        .expect("direct owner has priority");
    drop(owner);
    drop(ticket);
    let retry = routed.socket_wait(changed, handoff);
    demands.refresh(retry.budget.iter());
    assert!(
        futures::poll!(Box::pin(retry.wait())).is_ready(),
        "the routed successor missed the direct owner's cancellation"
    );
    assert!(routed.try_dispatch_socket().is_ok());
}

#[tokio::test]
async fn unrelated_rescan_preserves_global_socket_priority() {
    let budget = PhysicalSocketBudget::new(1);
    let global = TurnScheduler::with_budget(budget.clone(), Arc::default());
    let direct = TurnScheduler::with_budget(budget, Arc::default());
    let held = direct.try_dispatch_socket().unwrap();
    let mut demands = DispatchDemands::default();
    let blocked = global.blocked_socket();
    demands.refresh(blocked.budget.iter());
    let mut wait = Box::pin(blocked.wait());
    assert!(futures::poll!(&mut wait).is_pending());
    let ticket = direct.enqueue(OperationKind::Accounting).unwrap();
    let _demand = ticket.request_socket();
    for _ in 0..8 {
        drop(wait);
        let blocked = global.blocked_socket();
        demands.refresh(blocked.budget.iter());
        wait = Box::pin(blocked.wait());
        assert!(futures::poll!(&mut wait).is_pending());
    }
    drop(held);
    assert!(futures::poll!(&mut wait).is_ready());
    let permit = global.try_dispatch_socket().unwrap();
    demands.refresh(std::iter::empty());
    drop(permit);
    assert!(direct
        .try_claim_connection_for_turn(ticket.operation(), ticket.id())
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn cancelling_last_direct_turn_wakes_routed_probe() {
    let scheduler = TurnScheduler::new(1, Arc::default());
    let ticket = scheduler.enqueue(OperationKind::Accounting).unwrap();
    let mut changed = Box::pin(scheduler.capacity_changed());
    assert!(scheduler
        .pool_claim(None)
        .reserve(|| Ok(Some(())))
        .unwrap()
        .is_none());
    assert!(futures::poll!(&mut changed).is_pending());
    drop(ticket);
    assert!(futures::poll!(&mut changed).is_ready());
}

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
            let handoff = match waiting.try_dispatch_socket() {
                Ok(permit) => return permit,
                Err(handoff) => handoff,
            };
            let wait = waiting.socket_wait(changed, handoff);
            let mut demands = DispatchDemands::default();
            demands.refresh(wait.budget.iter());
            wait.wait().await;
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
    let mut first = Box::pin(waiting.wait_for_socket());
    let mut second = Box::pin(waiting.wait_for_socket());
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
    let mut first = Box::pin(a.wait_for_socket());
    let mut second = Box::pin(b.wait_for_socket());
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    drop(held);
    first.await;
    let granted = a
        .try_dispatch_socket()
        .expect("the other head cannot block the winner");
    assert!(b.try_dispatch_socket().is_err());
    second.await;
    drop(granted);
    assert!(b.try_dispatch_socket().is_ok());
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
                            let owner = tickets[index].0;
                            let mut changed = Box::pin(schedulers[owner].capacity_changed());
                            let last = !tickets.iter().any(|(other, live)| *other == owner && live.is_some());
                            if action == 2 {
                                let scheduler = &schedulers[tickets[index].0];
                                let selected = scheduler.is_turn(ticket.operation(), ticket.id()).unwrap();
                                let claimed = scheduler.pool_claim(Some(&ticket))
                                    .reserve(|| Ok(Some(()))).unwrap().is_some();
                                assert_eq!(claimed, selected);
                                scheduler.finish_turn(&ticket);
                            }
                            drop(ticket);
                            assert_eq!(futures::poll!(&mut changed).is_ready(), last);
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
