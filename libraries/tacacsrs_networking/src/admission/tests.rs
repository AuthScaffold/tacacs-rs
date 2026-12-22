use std::num::NonZeroU32;
use std::time::Duration;

use super::*;

fn deadline() -> RequestDeadline {
    RequestDeadline::after(Duration::from_secs(10)).unwrap()
}

#[tokio::test(start_paused = true)]
async fn feedback_alloc_uncontended_admission_after_warmup() {
    use futures::FutureExt as _;

    let rate = NonZeroU32::new(100).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = crate::routed::OperationKind::Accounting;
    let queue = scheduler.queue(op);
    queue.update(256);
    let run = || {
        async {
            let dl = deadline();
            let ticket = queue.reserve(dl).unwrap();
            ticket.wait_for_front(dl).await.unwrap();
            let permit = ticket.into_dispatch_permit(dl).unwrap();
            permit
                .scope_wire_activation(async {
                    scheduler
                        .dispatch(op, dl, queue.allows_waiting(), async { Ok::<_, ()>(()) })
                        .await
                        .unwrap()
                        .unwrap();
                    notify_wire_slot_acquired();
                })
                .await;
            assert_eq!(queue.snapshot().active, 1);
            drop(permit);
        }
        .now_or_never()
        .expect("an uncontended request must complete immediately");
    };
    run();
    let allocations = allocation_counter::measure(|| {
        for _ in 0..32 {
            run();
        }
    });
    assert_eq!(queue.snapshot(), AdmissionSnapshot::default());
    assert_eq!(allocations.count_total, 0);
}

#[tokio::test(start_paused = true)]
async fn feedback_alloc_paid_retry_does_not_exempt_the_next_request() {
    let rate = NonZeroU32::MIN;
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = crate::routed::OperationKind::Accounting;
    let queue = scheduler.queue(op);
    queue.update(1);
    let dl = RequestDeadline::after(Duration::from_millis(100)).unwrap();
    let admit = || queue.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
    let first = admit();
    first
        .scope_wire_activation(async {
            scheduler.acquire(op, dl).await.unwrap();
            notify_wire_slot_acquired();
            scheduler.acquire(op, dl).await.unwrap();
        })
        .await;
    drop(first);
    let fresh = admit();
    assert_eq!(
        fresh.scope_wire_activation(scheduler.acquire(op, dl)).await,
        Err(AdmissionError::RateLimited)
    );
    drop(fresh);
    let weak = Arc::downgrade(&queue.0);
    drop(scheduler);
    assert!(weak.upgrade().is_none(), "idle tickets retained their budget");
}

#[tokio::test(start_paused = true)]
async fn feedback_alloc_retained_probe_waker_cannot_repoll_a_new_request() {
    use std::task::Poll;

    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = crate::routed::OperationKind::Accounting;
    let queue = scheduler.queue(op);
    queue.update(1);
    let dl = deadline();
    let admit = || queue.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
    let old = admit();
    let waker = old
        .scope_wire_activation(scheduler.dispatch(
            op,
            dl,
            true,
            std::future::poll_fn(|cx| Poll::Ready(Ok::<_, ()>(cx.waker().clone()))),
        ))
        .await
        .unwrap()
        .unwrap();
    drop(old);

    let fresh = admit();
    let polls = std::cell::Cell::new(0);
    let probe = std::future::poll_fn(|_| {
        polls.set(polls.get() + 1);
        Poll::Pending::<Result<(), ()>>
    });
    let mut dispatch =
        std::pin::pin!(fresh.scope_wire_activation(scheduler.dispatch(op, dl, true, probe)));
    assert!(futures::poll!(&mut dispatch).is_pending());
    waker.wake();
    assert!(futures::poll!(&mut dispatch).is_pending());
    assert_eq!(polls.get(), 1);
}

#[tokio::test(start_paused = true)]
async fn feedback_alloc_old_context_cannot_activate_a_new_ticket() {
    let queue = OperationQueueBudget::new(1);
    let dl = deadline();
    let old = queue.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
    let context = old
        .scope_wire_activation(async { AdmissionContext::current() })
        .await;
    drop(old);
    let _fresh = queue.reserve(dl).unwrap();
    context.activate();
    assert_eq!(queue.snapshot().queued, 1);
    assert_eq!(queue.snapshot().active, 0);
}

#[tokio::test(start_paused = true)]
#[ignore = "manual scheduler complexity measurement"]
async fn backlog_cost_expired_fronts() {
    use crate::complexity::{DEPTHS, measure};

    for depth in DEPTHS {
        let budget = OperationQueueBudget::new(depth);
        let dl = deadline();
        let tickets: Vec<_> = (0..depth).map(|_| budget.reserve(dl).unwrap()).collect();
        tokio::time::advance(Duration::from_secs(11)).await;
        measure("expire-fronts", depth, depth, || {
            let next = budget.reserve(deadline()).unwrap();
            drop(next);
        });
        drop(tickets);
        assert_eq!(budget.snapshot().wait_expiries, depth as u64);
    }
}

#[tokio::test]
async fn stale_wait_cannot_release_a_fresh_charge_after_activation() {
    let queue = OperationQueueBudget::new(1);
    let dl = deadline();
    let permit = queue.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
    permit
        .scope_wire_activation(async {
            let context = AdmissionContext::current();
            let old = context.wait(Some(dl.into())).unwrap();
            context
                .wait(Some(dl.into()))
                .unwrap()
                .finish_pre_session_wait();
            notify_wire_slot_acquired();
            let fresh = context.wait(Some(dl.into())).unwrap();
            drop(old);
            assert_eq!(queue.snapshot().queued, 1);
            drop(fresh);
            assert_eq!(queue.snapshot().active, 1);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn overlapping_waits_keep_independent_deadlines_in_either_drop_order() {
    for short_first in [true, false] {
        let queue = OperationQueueBudget::new(1);
        let dl = deadline();
        let permit = queue.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
        permit
            .scope_wire_activation(async {
                let context = AdmissionContext::current();
                let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
                let a = context.wait(Some(short.into())).unwrap();
                let b = context.wait(Some(dl.into())).unwrap();
                let (first, last) = if short_first {
                    (a, b)
                } else {
                    (b, a)
                };
                tokio::time::advance(Duration::from_secs(2)).await;
                drop(first);
                assert_eq!(queue.snapshot().queued, 1);
                assert_eq!(queue.snapshot().wait_expiries, u64::from(short_first));
                drop(last);
                assert_eq!(queue.snapshot().wait_expiries, 1);
                assert_eq!(queue.snapshot().active, 1);
            })
            .await;
    }
}

#[tokio::test]
async fn captured_wait_and_setup_keep_the_initiating_slot_across_nested_scopes() {
    let first = OperationQueueBudget::new(1);
    let second = OperationQueueBudget::new(1);
    let dl = deadline();
    let a = first.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
    let b = second
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    a.mark_wire_active();
    let captured = a
        .scope_wire_activation(async { AdmissionContext::current() })
        .await;
    b.scope_wire_activation(async {
        let _wait = captured.wait(Some(dl.into())).unwrap();
        assert_eq!(first.snapshot().queued, 1);
        captured
            .caller_setup(async { notify_wire_slot_acquired() })
            .await;
        assert_eq!(first.snapshot().active, 1);
        assert_eq!(second.snapshot().queued, 1);
        notify_wire_slot_acquired();
        assert_eq!(second.snapshot().active, 1);
    })
    .await;
}

#[tokio::test]
async fn dispatcher_mode_and_caller_ownership_are_independent() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = crate::routed::OperationKind::Accounting;
    let dl = deadline();
    for admitted in [false, true] {
        let exercise = async {
            let direct = AdmissionContext::current();
            assert_eq!(direct.mode, AcquisitionMode::Wait);
            assert_eq!(direct.defer_recovery(), admitted);
            scheduler
                .dispatch(op, dl, true, async {
                    let probe = AdmissionContext::current();
                    assert_eq!(probe.mode, AcquisitionMode::Probe);
                    assert_eq!(probe.caller().is_some(), admitted);
                    assert!(probe.defer_recovery());
                    pool_factory(async {
                        assert!(AdmissionContext::current().caller().is_none());
                    })
                    .await;
                    assert_eq!(AdmissionContext::current().caller().is_some(), admitted);
                    Ok::<_, ()>(())
                })
                .await
                .unwrap()
                .unwrap();
        };
        if admitted {
            let permit = scheduler
                .queue(op)
                .reserve(dl)
                .unwrap()
                .into_dispatch_permit(dl)
                .unwrap();
            permit.scope_wire_activation(exercise).await;
        } else {
            exercise.await;
        }
    }
}

proptest::proptest! {
    #[test]
    fn one_charge_survives_capacity_changes_and_alternate_selection(
        actions in proptest::collection::vec(0u8..6, 1..64)
    ) {
        let budget = OperationQueueBudget::new(1);
        let dl = deadline();
        let permit = budget.reserve(dl).unwrap().into_dispatch_permit(dl).unwrap();
        permit.mark_wire_active();
        let mut can_wait = true;
        let mut queued = false;
        let mut refused = false;
        let mut alternate = false;
        ADMISSION.sync_scope(Some(Arc::clone(&permit.slot)), || {
            for action in actions {
                match action {
                    0 => {
                        can_wait = !can_wait;
                        budget.update(usize::from(can_wait));
                    }
                    1 => {
                        queued = queued || (can_wait && !refused && !alternate);
                        refused = !queued;
                        assert_eq!(permit.enter_wire_wait(dl).is_ok(), queued);
                    }
                    2 => {
                        permit.mark_wire_active();
                        queued = false;
                        alternate |= refused;
                        refused = false;
                    }
                    3 if refused => {
                        AdmissionContext::current().begin_alternate_selection();
                        alternate = true;
                        refused = false;
                    }
                    4 if refused => {
                        AdmissionContext::current().preserve_validated_reply();
                        alternate = false;
                        refused = false;
                    }
                    5 if queued => {
                        permit.slot.finish_wait(None, false);
                        queued = false;
                    }
                    _ => {}
                }
                let snapshot = budget.snapshot();
                assert_eq!((snapshot.active, snapshot.queued), (u64::from(!queued), u64::from(queued)));
                assert_eq!(wire_wait_refused(), refused);
            }
        });
        drop(permit);
        let snapshot = budget.snapshot();
        assert_eq!((snapshot.active, snapshot.queued), (0, 0));
        assert_eq!(snapshot.queue_full_rejections, u64::from(refused));
    }
}

#[tokio::test(start_paused = true)]
async fn shrinking_the_queue_preserves_live_charges_and_lifetime_totals() {
    let budget = OperationQueueBudget::new(2);
    let observer = budget.clone();
    let dl = deadline();
    let permit = budget
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    permit.mark_wire_active();
    let first = budget.reserve(dl).unwrap();
    let second = budget.reserve(dl).unwrap();
    assert!(matches!(budget.reserve(dl), Err(AdmissionError::Full)));
    budget.update(0);
    assert_eq!(
        observer.snapshot(),
        AdmissionSnapshot {
            active: 1,
            queued: 2,
            queue_full_rejections: 1,
            ..Default::default()
        }
    );
    drop(first);
    assert!(matches!(budget.reserve(dl), Err(AdmissionError::Full)));
    second.wait_for_front(dl).await.unwrap();
    let second = second.into_dispatch_permit(dl).unwrap();
    second.mark_wire_active();
    second.mark_wire_active();
    assert_eq!(observer.snapshot().active, 2);
    drop((permit, second));
    budget.update(2);
    assert_eq!(
        observer.snapshot(),
        AdmissionSnapshot {
            queue_full_rejections: 2,
            ..Default::default()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn expiry_and_cancellation_release_each_queued_charge_once() {
    let budget = OperationQueueBudget::new(3);
    let expired = RequestDeadline::after(Duration::ZERO).unwrap();
    assert!(matches!(budget.reserve(expired), Err(AdmissionError::Expired)));
    let short = RequestDeadline::after(Duration::from_millis(1)).unwrap();
    let first = budget.reserve(short).unwrap();
    let second = budget.reserve(short).unwrap();
    let cancelled = budget.reserve(deadline()).unwrap();
    let before = budget.snapshot();
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(budget.snapshot(), before);
    assert!(matches!(first.into_dispatch_permit(deadline()), Err(AdmissionError::Expired)));
    drop((second, cancelled));
    assert_eq!(
        budget.snapshot(),
        AdmissionSnapshot {
            wait_expiries: 3,
            ..Default::default()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn arrival_order_survives_pacing_until_dispatch_or_cancellation() {
    let dl = deadline();
    for cancel in [false, true] {
        let budget = OperationQueueBudget::new(2);
        let first = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        let second = budget.reserve(dl).unwrap();
        let mut waiting = std::pin::pin!(second.wait_for_front(dl));
        assert!(futures::poll!(&mut waiting).is_pending());
        if cancel {
            drop(first);
        } else {
            first.mark_wire_active();
            assert_eq!(budget.snapshot().active, 1);
            assert!(futures::poll!(&mut waiting).is_ready());
            continue;
        }
        waiting.await.unwrap();
    }
}

#[tokio::test]
async fn closed_budget_terminates_expired_stage_even_without_a_queue() {
    for limit in [0, 1] {
        let dl = deadline();
        let budget = OperationQueueBudget::new(limit);
        let permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        budget.close();
        assert_eq!(
            permit.enter_wire_wait(RequestDeadline::at(Instant::now())),
            Err(AdmissionError::Closed)
        );
        assert_eq!(
            budget.snapshot(),
            AdmissionSnapshot {
                wait_expiries: 1,
                ..Default::default()
            }
        );
    }
}

#[tokio::test]
async fn no_wait_arrivals_only_count_active_after_dispatch() {
    let dl = deadline();
    let budget = OperationQueueBudget::new(0);
    let first = budget.reserve(dl).unwrap();
    assert_eq!(budget.snapshot().active, 0);
    let first = first.into_dispatch_permit(dl).unwrap();
    assert_eq!(budget.snapshot().active, 0);
    first.mark_wire_active();
    let _second = budget.reserve(dl).unwrap();
    assert_eq!(budget.snapshot().active, 1);
    assert_eq!(budget.snapshot().queued, 0);
}

#[tokio::test(start_paused = true)]
async fn feedback_ticket_wait_cannot_extend_the_reservation() {
    let queue = OperationQueueBudget::new(2);
    let _head = queue.reserve(deadline()).unwrap();
    let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let follower = queue.reserve(short).unwrap();
    let mut wait = Box::pin(follower.wait_for_front(deadline()));
    assert!(futures::poll!(&mut wait).is_pending());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(futures::poll!(&mut wait), std::task::Poll::Ready(Err(AdmissionError::Expired)));
}

#[tokio::test(start_paused = true)]
async fn sleeping_follower_reclaims_unpolled_reservations_without_new_arrivals() {
    for cancel_middle in [false, true] {
        let queue = OperationQueueBudget::new(3);
        let start = Instant::now();
        let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let first = queue.reserve(short).unwrap();
        let middle = cancel_middle.then(|| queue.reserve(deadline()).unwrap());
        let last = queue.reserve(deadline()).unwrap();
        let mut wait = Box::pin(last.wait_for_front(deadline()));
        assert!(futures::poll!(&mut wait).is_pending());
        drop(middle);
        wait.await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        drop(first);
        assert_eq!(queue.snapshot().wait_expiries, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn expired_middle_reservation_does_not_let_a_follower_pass_the_live_head() {
    let queue = OperationQueueBudget::new(3);
    let first = RequestDeadline::after(Duration::from_secs(3)).unwrap();
    let _head = queue.reserve(first).unwrap();
    let middle = queue
        .reserve(RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .unwrap();
    let last = queue.reserve(deadline()).unwrap();
    let mut wait = Box::pin(last.wait_for_front(deadline()));
    assert!(futures::poll!(&mut wait).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut wait).is_pending());
    assert_eq!(queue.snapshot().queued, 2);
    drop(middle);
    wait.await.unwrap();
    assert_eq!(Instant::now(), first.expires_at());
    assert_eq!(queue.snapshot().wait_expiries, 2);
}

#[tokio::test(start_paused = true)]
async fn dispatch_follower_reclaims_an_unpolled_head() {
    let rate = NonZeroU32::MIN;
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = crate::routed::OperationKind::Authentication;
    let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let _head = scheduler.queue(op).reserve(short).unwrap();
    scheduler.acquire(op, deadline()).await.unwrap();
    assert_eq!(Instant::now(), short.expires_at());
}

#[tokio::test(start_paused = true)]
async fn unpolled_expired_head_releases_its_place_exactly_once() {
    let budget = OperationQueueBudget::new(1);
    let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let old = budget.reserve(short).unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    let next = budget.reserve(deadline()).unwrap();
    assert_eq!(old.wait_for_front(short).await, Err(AdmissionError::Expired));
    drop(old);
    next.wait_for_front(deadline()).await.unwrap();
    let snapshot = budget.snapshot();
    assert_eq!((snapshot.queued, snapshot.wait_expiries), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn cancellation_in_a_full_fifo_frees_capacity_without_overtaking() {
    let budget = OperationQueueBudget::new(3);
    let dl = deadline();
    let first = budget.reserve(dl).unwrap();
    let cancelled = budget.reserve(dl).unwrap();
    let third = budget.reserve(dl).unwrap();
    drop(cancelled);
    let last = budget.reserve(dl).unwrap();
    drop(first);
    let mut waiting = std::pin::pin!(last.wait_for_front(dl));
    assert!(futures::poll!(&mut waiting).is_pending());
    third.wait_for_front(dl).await.unwrap();
    drop(third);
    waiting.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fifo_places_are_bounded_before_tasks_start_and_cancellation_wakes_the_head() {
    let budget = OperationQueueBudget::new(2);
    let deadline = deadline();
    let first = budget.reserve(deadline).unwrap();
    let second = budget.reserve(deadline).unwrap();
    let mut waiting = std::pin::pin!(second.wait_for_front(deadline));
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(matches!(budget.reserve(deadline), Err(AdmissionError::Full)));
    assert!(matches!(budget.reserve_queued(deadline), Err(AdmissionError::Full)));
    drop(first);
    waiting.await.unwrap();
    assert_eq!(budget.snapshot().queued, 1);
}

#[tokio::test(start_paused = true)]
async fn joint_charge_removes_pending_demand() {
    use crate::routed::OperationKind;
    let one = NonZeroU32::new(1).unwrap();
    let limiter = Arc::new(DispatchScheduler::new([one; 3], one));
    let op = OperationKind::Accounting;
    let dl = deadline();
    limiter.acquire(op, dl).await.unwrap();
    let mut waiting = Box::pin(limiter.acquire(op, dl));
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    waiting.await.unwrap();
    let next = RequestDeadline::after(Duration::from_millis(1500)).unwrap();
    assert_eq!(limiter.try_acquire(op, next), Ok(false));
}

#[tokio::test(start_paused = true)]
async fn refused_retry_after_spill_counts_only_terminal_overload() {
    use crate::routed::OperationKind;

    for saved_reply in [true, false] {
        let rate = NonZeroU32::new(1).unwrap();
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let budget = scheduler.queue(op);
        budget.update(0);
        let dl = deadline();
        let permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        permit
            .scope_wire_activation(async {
                scheduler.acquire(op, dl).await.unwrap();
                notify_wire_slot_acquired();
                assert!(enter_wire_wait_guard(Some(dl.into())).is_err());
                AdmissionContext::current().begin_alternate_selection();
                notify_wire_slot_acquired();
                let refusal = scheduler
                    .dispatch(
                        op,
                        dl,
                        budget.allows_waiting(),
                        std::future::pending::<Result<(), ()>>(),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(refusal, AdmissionError::Full);
                budget.record_dispatch_error(refusal);
                if saved_reply {
                    AdmissionContext::current().preserve_validated_reply();
                }
            })
            .await;
        drop(permit);
        let counts = budget.snapshot();
        assert_eq!(counts.queue_full_rejections, u64::from(!saved_reply));
        assert_eq!(counts.wire_wait_refusals, 1);
        assert_eq!((counts.active, counts.queued), (0, 0));
    }
}

#[tokio::test(start_paused = true)]
async fn spill_is_sticky_across_alternate_activation_and_retry() {
    for new_limit in [0, 1] {
        let budget = OperationQueueBudget::new(0);
        let dl = deadline();
        let permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        permit
            .scope_wire_activation(async {
                assert!(enter_wire_wait_guard(Some(dl.into())).is_err());
                AdmissionContext::current().begin_alternate_selection();
                notify_wire_slot_acquired();
                budget.update(new_limit);
                assert!(
                    enter_wire_wait_guard(Some(dl.into())).is_err(),
                    "retry joined a queue after spill"
                );
                AdmissionContext::current().begin_alternate_selection();
                notify_wire_slot_acquired();
            })
            .await;
        drop(permit);
        let counts = budget.snapshot();
        assert_eq!((counts.wire_wait_refusals, counts.capacity_spillovers), (1, 1));
        assert_eq!((counts.active, counts.queued, counts.queue_full_rejections), (0, 0, 0));
    }
}

#[tokio::test(start_paused = true)]
async fn spill_keeps_one_active_charge_and_cannot_queue_again() {
    let budget = OperationQueueBudget::new(0);
    let deadline = deadline();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            assert!(enter_wire_wait_guard(Some(deadline.into())).is_err());
            assert_eq!(budget.snapshot().active, 1);
            assert_eq!(budget.snapshot().queued, 0);
            assert_eq!(budget.snapshot().queue_full_rejections, 0);
            assert!(enter_wire_wait_guard(Some(deadline.into())).is_err());
            notify_wire_slot_acquired();
        })
        .await;
    drop(permit);
    assert_eq!(budget.snapshot().active, 0);
    assert_eq!(budget.snapshot().capacity_spillovers, 1);
    assert_eq!(budget.snapshot().queue_full_rejections, 0);
}

#[tokio::test(start_paused = true)]
async fn rate_wait_cannot_overtake_an_older_wire_reservation() {
    use crate::routed::OperationKind;

    let one = NonZeroU32::new(1).unwrap();
    let scheduler = DispatchScheduler::new([one; 3], one);
    let op = OperationKind::Accounting;
    let budget = scheduler.queue(op);
    budget.update(1);
    let deadline = deadline();
    let first = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    first
        .scope_wire_activation(async {
            scheduler.acquire(op, deadline).await.unwrap();
            assert!(
                matches!(budget.reserve(deadline), Err(AdmissionError::Full)),
                "a later rate waiter took the older request's wire waiting place"
            );
            let _wire_wait = enter_wire_wait_guard(Some(deadline.into())).unwrap();
            assert_eq!(budget.snapshot().queued, 1);
            notify_wire_slot_acquired();
        })
        .await;
    let second = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let mut paced = Box::pin(second.scope_wire_activation(scheduler.acquire(op, deadline)));
    assert!(futures::poll!(&mut paced).is_pending());
    assert_eq!(
        budget.snapshot(),
        AdmissionSnapshot {
            active: 1,
            queued: 1,
            queue_full_rejections: 1,
            ..Default::default()
        }
    );
    drop(first);
    let start = Instant::now();
    paced.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    second.mark_wire_active();
    drop(second);
    assert_eq!(
        budget.snapshot(),
        AdmissionSnapshot {
            queue_full_rejections: 1,
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn owned_setup_inherits_admission_without_resurrecting_a_cancelled_owner() {
    for cancelled in [false, true] {
        let budget = OperationQueueBudget::new(1);
        let deadline = deadline();
        let permit = budget
            .reserve_queued(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        let mut task = None;
        permit
            .scope_wire_activation(async {
                task = Some(tokio::spawn(AdmissionContext::current().caller_setup(async move {
                    resumed.await.unwrap();
                    assert_eq!(
                        AdmissionContext::current().caller().unwrap().expires_at(),
                        deadline.expires_at()
                    );
                    notify_wire_slot_acquired();
                })));
            })
            .await;
        let mut permit = Some(permit);
        if cancelled {
            drop(permit.take());
        }
        resume.send(()).unwrap();
        task.unwrap().await.unwrap();
        assert_eq!(budget.snapshot().queued, 0);
        assert_eq!(budget.snapshot().active, u64::from(!cancelled));
        drop(permit);
        assert_eq!(budget.snapshot().active, 0);
    }
}

#[tokio::test]
async fn pre_session_handoff_retains_queue_reservation() {
    let budget = OperationQueueBudget::new(1);
    let deadline = deadline();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            enter_wire_wait_guard(Some(deadline.into()))
                .unwrap()
                .finish_pre_session_wait();
            assert_eq!(
                budget.snapshot().queued,
                1,
                "finishing a pre-session wait must not release its queue reservation"
            );
            assert!(matches!(budget.reserve(deadline), Err(AdmissionError::Full)));
            let _next_stage = enter_wire_wait_guard(Some(deadline.into())).unwrap();
            notify_wire_slot_acquired();
            assert_eq!(budget.snapshot().queued, 0);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn shorter_stage_wait_deadline_records_wait_expiry_without_shortening_caller_budget() {
    let budget = OperationQueueBudget::new(2);
    let caller_deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let short_server_deadline = crate::ExchangeDeadline::earliest(
        caller_deadline,
        RequestDeadline::after(Duration::from_secs(5)).unwrap(),
    );

    let ticket = budget.reserve(caller_deadline).unwrap();
    let permit = ticket.into_dispatch_permit(caller_deadline).unwrap();

    // Enter contended wire wait on primary server with a 5s per-server timeout via RAII
    // `WireWaitGuard`, let it expire and drop (exactly like negotiation/setup/turn timeouts),
    // and verify subsequent backup server contention in the SAME `scope_wire_activation`
    // still queues cleanly!
    permit
        .scope_wire_activation(async {
            {
                let _wait_guard =
                    crate::admission::enter_wire_wait_guard(Some(short_server_deadline)).unwrap();
                assert_eq!(budget.snapshot().queued, 1);
                tokio::time::advance(Duration::from_secs(6)).await;
            }

            assert_eq!(budget.snapshot().queued, 0);
            assert_eq!(budget.snapshot().active, 1);

            // Also test entering wire wait with an already-expired stage deadline before failover:
            let expired_stage = crate::ExchangeDeadline::earliest(
                caller_deadline,
                RequestDeadline::after(Duration::ZERO).unwrap(),
            );
            assert!(crate::admission::enter_wire_wait_guard(Some(expired_stage)).is_err());

            // Failover to contended backup server with 24s of caller budget remaining:
            let backup_deadline = crate::ExchangeDeadline::earliest(
                caller_deadline,
                RequestDeadline::after(Duration::from_secs(5)).unwrap(),
            );
            let _backup_guard = crate::admission::enter_wire_wait_guard(Some(backup_deadline))
                .expect(
                    "backup wire wait after primary stage expiry must not fail as ServiceClosed",
                );
            assert_eq!(budget.snapshot().queued, 1);
            crate::admission::notify_wire_slot_acquired();
            assert_eq!(budget.snapshot().queued, 0);
            assert_eq!(budget.snapshot().active, 1);
        })
        .await;
    drop(permit);

    let snap = budget.snapshot();
    assert_eq!(snap.queued, 0);
    assert_eq!(snap.active, 0);
    assert_eq!(
        snap.wait_expiries, 1,
        "expiring at a shorter per-server wire wait must increment wait_expiries even when caller deadline remains unelapsed"
    );

    // Verify a non-expired stage wait does NOT permanently shorten the 30s caller deadline across failover.
    let caller2 = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let server1 = crate::ExchangeDeadline::earliest(
        caller2,
        RequestDeadline::after(Duration::from_secs(5)).unwrap(),
    );
    let permit2 = budget
        .reserve(caller2)
        .unwrap()
        .into_dispatch_permit(caller2)
        .unwrap();
    permit2
        .scope_wire_activation(async {
            let _wait = AdmissionContext::current().wait(Some(server1)).unwrap();
            tokio::time::advance(Duration::from_secs(2)).await;
            // Acquired wire on primary at t=2s, then failed over to backup at t=6s (past server1, within caller2):
            crate::admission::notify_wire_slot_acquired();
            tokio::time::advance(Duration::from_secs(4)).await;
            let server2 = crate::ExchangeDeadline::earliest(
                caller2,
                RequestDeadline::after(Duration::from_secs(5)).unwrap(),
            );
            let _wait = AdmissionContext::current()
                .wait(Some(server2))
                .expect("backup wire wait at t=6s must still have 24s of caller budget");
            crate::admission::notify_wire_slot_acquired();
        })
        .await;
    drop(permit2);
    assert_eq!(budget.snapshot().wait_expiries, 1);
}
