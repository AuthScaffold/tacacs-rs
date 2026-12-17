use std::num::NonZeroU32;
use std::time::Duration;

use super::*;

fn deadline() -> RequestDeadline {
    RequestDeadline::after(Duration::from_secs(10)).unwrap()
}

#[tokio::test(start_paused = true)]
async fn snapshots_preserve_live_gauges_and_lifetime_rejections() {
    let pool = AdmissionPool::new(2, 1);
    let clone = pool.clone();
    let first = pool.reserve(deadline()).unwrap();
    let second = pool.reserve(deadline()).unwrap();
    let queued = pool.reserve(deadline()).unwrap();
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
    let full = AdmissionSnapshot {
        wire_wait_refusals: 0,
        capacity_spillovers: 0,
        active: 2,
        queued: 1,
        queue_full_rejections: 1,
        wait_expiries: 0,
    };
    assert_eq!(clone.snapshot(), full);
    pool.update(1, 0);
    assert_eq!(pool.snapshot(), full);
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
    pool.update(0, 0);
    drop((queued, first, second));
    let cleaned = AdmissionSnapshot {
        wire_wait_refusals: 0,
        capacity_spillovers: 0,
        active: 0,
        queued: 0,
        queue_full_rejections: 2,
        wait_expiries: 0,
    };
    assert_eq!(pool.snapshot(), cleaned);
    clone.update(3, 2);
    assert_eq!(pool.snapshot(), cleaned);
    assert!(pool.reserve(deadline()).is_ok());
}

#[tokio::test(start_paused = true)]
async fn expiry_counts_attempts_and_queued_waits_without_snapshot_side_effects() {
    let pool = AdmissionPool::new(1, 2);
    let expired = RequestDeadline::after(Duration::ZERO).unwrap();
    assert!(matches!(pool.reserve(expired), Err(AdmissionError::Expired)));

    let short = RequestDeadline::after(Duration::from_millis(1)).unwrap();
    let active = pool.reserve(short).unwrap();
    let unpolled = pool.reserve(short).unwrap();
    let before = pool.snapshot();
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(pool.snapshot(), before, "snapshots must not expire reservations");
    assert!(matches!(unpolled.wait().await, Err(AdmissionError::Expired)));
    assert!(matches!(active.wait().await, Err(AdmissionError::Expired)));
    assert_eq!(pool.snapshot().wait_expiries, 3);

    let active = pool.acquire(deadline()).await.unwrap();
    let queued = pool.reserve(deadline()).unwrap();
    let earlier = RequestDeadline::after(Duration::from_millis(3)).unwrap();
    assert!(matches!(queued.wait_until(earlier).await, Err(AdmissionError::Expired)));

    // An outer deadline cancelling a queued waiter at expiry also counts once.
    let short = RequestDeadline::after(Duration::from_millis(2)).unwrap();
    let queued = pool.reserve(short).unwrap();
    let result = short
        .run(async move {
            let waiting = queued.wait();
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            std::future::pending::<()>().await;
        })
        .await;
    assert!(result.is_err());

    // Early cancellation before expiry does not count as an expiry.
    let cancelled = pool.reserve(deadline()).unwrap();
    drop((cancelled, active));
    assert_eq!(
        pool.snapshot(),
        AdmissionSnapshot {
            active: 0,
            wire_wait_refusals: 0,
            queued: 0,
            capacity_spillovers: 0,
            queue_full_rejections: 0,
            wait_expiries: 5,
        }
    );
}

#[tokio::test(start_paused = true)]
async fn independent_active_and_queued_limits_bound_reservations() {
    for (active_limit, queued_limit) in [(1, 3), (3, 1), (2, 0)] {
        let pool = AdmissionPool::new(active_limit, queued_limit);
        let mut active = Vec::new();
        for _ in 0..active_limit {
            active.push(pool.acquire(deadline()).await.unwrap());
        }
        let mut queued = VecDeque::new();
        for _ in 0..queued_limit {
            queued.push_back(pool.reserve(deadline()).unwrap());
        }
        assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
        drop(active.pop());
        while let Some(waiting) = queued.pop_front() {
            drop(waiting.wait().await.unwrap());
        }
        let replacement = pool.acquire(deadline()).await.unwrap();
        drop((active, replacement));
    }
}

#[tokio::test(start_paused = true)]
async fn queue_only_updates_preserve_fifo_and_zero_queue_drains_existing_waiters() {
    let pool = AdmissionPool::new(1, 1);
    let active = pool.acquire(deadline()).await.unwrap();
    let first = pool.reserve(deadline()).unwrap();
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));

    pool.update(1, 3);
    let cancelled = pool.reserve(deadline()).unwrap();
    let third = pool.reserve(deadline()).unwrap();
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
    pool.update(1, 0);
    drop(cancelled);
    drop(active);
    assert!(
        matches!(pool.reserve(deadline()), Err(AdmissionError::Full)),
        "a new caller cannot bypass retained FIFO waiters even with free active capacity"
    );
    let third = third.wait();
    tokio::pin!(third);
    assert!(futures::poll!(&mut third).is_pending());
    let first = first.wait().await.unwrap();
    assert!(futures::poll!(&mut third).is_pending());
    drop(first);
    drop(third.await.unwrap());
    pool.acquire(deadline()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn close_releases_waiters_and_rejects_unpolled_reservations() {
    let pool = AdmissionPool::new(1, 1);
    let active = pool.reserve(deadline()).unwrap();
    let queued = pool.acquire(deadline());
    tokio::pin!(queued);
    assert!(futures::poll!(&mut queued).is_pending());
    pool.close();
    pool.update(100, 100);
    assert!(matches!(queued.await, Err(AdmissionError::Closed)));
    assert!(matches!(active.wait().await, Err(AdmissionError::Closed)));
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Closed)));
}

#[tokio::test(start_paused = true)]
async fn reservations_bound_unpolled_tasks_and_release_on_drop() {
    let pool = AdmissionPool::new(1, 1);
    let active = pool.reserve(deadline()).unwrap();
    let waiting = pool.reserve(deadline()).unwrap();
    assert!(matches!(pool.reserve(deadline()), Err(AdmissionError::Full)));
    drop(waiting);
    let waiting = pool.reserve(deadline()).unwrap();
    drop(active);
    waiting.wait().await.unwrap();
    assert_eq!(pool.0.state.lock().unwrap().active, 0);
    assert!(pool.0.state.lock().unwrap().pending.is_empty());
}

#[tokio::test(start_paused = true)]
async fn fifo_waiters_and_new_callers_share_one_pool() {
    let pool = AdmissionPool::new(1, 1);
    let clone = pool.clone();
    let active = pool.acquire(deadline()).await.unwrap();
    let first = clone.acquire(deadline());
    tokio::pin!(first);
    assert!(futures::poll!(&mut first).is_pending());
    assert!(matches!(pool.acquire(deadline()).await, Err(AdmissionError::Full)));
    pool.update(2, 2);
    let second = pool.acquire(deadline());
    tokio::pin!(second);
    assert!(futures::poll!(&mut second).is_pending(), "new arrivals cannot pass a queued request");
    let first = first.await.unwrap();
    assert!(futures::poll!(&mut second).is_pending());
    drop(active);
    let second = second.await.unwrap();
    drop((first, second));
    assert_eq!(pool.0.state.lock().unwrap().active, 0);
    assert!(pool.0.state.lock().unwrap().pending.is_empty());
}

#[tokio::test(start_paused = true)]
async fn cancelled_and_expired_waiters_release_queue_capacity() {
    let pool = AdmissionPool::new(1, 2);
    let active = pool.acquire(deadline()).await.unwrap();
    {
        let cancelled = pool.acquire(deadline());
        tokio::pin!(cancelled);
        assert!(futures::poll!(&mut cancelled).is_pending());
    }
    let expires = RequestDeadline::after(Duration::from_secs(2)).unwrap();
    assert!(matches!(pool.acquire(expires).await, Err(AdmissionError::Expired)));
    assert!(pool.0.state.lock().unwrap().pending.is_empty());
    let waiting = pool.acquire(deadline());
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    drop(active);
    waiting.await.unwrap();
    assert_eq!(pool.0.state.lock().unwrap().active, 0);
}

#[tokio::test(start_paused = true)]
async fn reduced_limit_retains_waiters_without_admitting_excess_work() {
    let pool = AdmissionPool::new(2, 3);
    let first = pool.acquire(deadline()).await.unwrap();
    let second = pool.acquire(deadline()).await.unwrap();
    let waiting = pool.acquire(deadline());
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    let next_waiter = pool.acquire(deadline());
    tokio::pin!(next_waiter);
    assert!(futures::poll!(&mut next_waiter).is_pending());
    pool.update(1, 1);
    drop(first);
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(matches!(pool.acquire(deadline()).await, Err(AdmissionError::Full)));
    pool.update(0, 0);
    drop(second);
    assert!(futures::poll!(&mut waiting).is_pending());
    pool.update(1, 0);
    waiting.await.unwrap();
    next_waiter.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_expired_request_cannot_take_free_capacity() {
    let pool = AdmissionPool::new(1, 0);
    let expires = RequestDeadline::after(Duration::ZERO).unwrap();
    assert!(matches!(pool.acquire(expires).await, Err(AdmissionError::Expired)));
    assert_eq!(pool.0.state.lock().unwrap().active, 0);
    assert!(pool.0.state.lock().unwrap().pending.is_empty());
}

#[tokio::test(start_paused = true)]
async fn rate_limiter_allows_burst_then_paces_in_fifo_order() {
    let limiter = RateLimiter::new(NonZeroU32::new(4).unwrap());
    let start = Instant::now();
    for _ in 0..4 {
        limiter.acquire(deadline()).await.unwrap();
    }
    assert_eq!(start.elapsed(), Duration::ZERO);

    let fifth = {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            limiter.acquire(deadline()).await.unwrap();
            Instant::now()
        })
    };
    tokio::task::yield_now().await;
    let sixth = {
        let limiter = limiter.clone();
        tokio::spawn(async move {
            limiter.acquire(deadline()).await.unwrap();
            Instant::now()
        })
    };

    let fifth_at = fifth.await.unwrap();
    let sixth_at = sixth.await.unwrap();
    assert_eq!(fifth_at.duration_since(start), Duration::from_millis(250));
    assert_eq!(sixth_at.duration_since(start), Duration::from_millis(500));
}

#[tokio::test(start_paused = true)]
async fn rate_limiter_rejects_immediately_when_token_exceeds_deadline_and_cancels_cleanly() {
    let limiter = RateLimiter::new(NonZeroU32::new(2).unwrap());
    limiter.acquire(deadline()).await.unwrap();
    limiter.acquire(deadline()).await.unwrap();

    let start = Instant::now();
    let short = RequestDeadline::after(Duration::from_millis(200)).unwrap();
    assert_eq!(limiter.acquire(short).await, Err(AdmissionError::Expired));
    assert_eq!(
        start.elapsed(),
        Duration::ZERO,
        "requests whose deadline precedes the next token must fail without blocking the queue"
    );

    {
        let cancelled = limiter.acquire(deadline());
        tokio::pin!(cancelled);
        assert!(futures::poll!(&mut cancelled).is_pending());
        tokio::time::advance(Duration::from_millis(250)).await;
    }

    // The cancelled waiter must not consume the half-refilled token.
    let waited_start = Instant::now();
    limiter.acquire(deadline()).await.unwrap();
    assert_eq!(waited_start.elapsed(), Duration::from_millis(250));
}

#[tokio::test(start_paused = true)]
async fn rate_limiter_live_update_and_close_wake_sleeping_waiters() {
    let limiter = RateLimiter::new(NonZeroU32::new(1).unwrap());
    limiter.acquire(deadline()).await.unwrap();

    let start = Instant::now();
    let waiter = {
        let limiter = limiter.clone();
        tokio::spawn(async move { limiter.acquire(deadline()).await })
    };
    tokio::task::yield_now().await;

    // Raising the rate from 1/s to 10/s wakes the sleeper and grants an available burst slot.
    limiter.update(NonZeroU32::new(10).unwrap());
    waiter.await.unwrap().unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);

    // Exhaust the new 10-token window (2 already used above + 8 more), then lower to 2/s.
    for _ in 0..8 {
        limiter.acquire(deadline()).await.unwrap();
    }
    limiter.update(NonZeroU32::new(2).unwrap());
    let paced_start = Instant::now();
    limiter.acquire(deadline()).await.unwrap();
    assert_eq!(paced_start.elapsed(), Duration::from_millis(500));

    // Closing wakes a sleeping waiter immediately.
    let closed_waiter = {
        let limiter = limiter.clone();
        tokio::spawn(async move { limiter.acquire(deadline()).await })
    };
    tokio::task::yield_now().await;
    limiter.close();
    assert_eq!(closed_waiter.await.unwrap(), Err(AdmissionError::Closed));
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
async fn charged_waiter_is_not_counted_as_pending() {
    let one = NonZeroU32::new(1).unwrap();
    let three = NonZeroU32::new(3).unwrap();
    let limiter = RateLimiter::new(one);
    let dl = deadline();
    limiter.acquire(dl).await.unwrap();
    let mut waiting = Box::pin(limiter.acquire(dl));
    assert!(futures::poll!(&mut waiting).is_pending());
    limiter.update(three);
    let probe = limiter.clone();
    BEFORE_WAITER_DROP.with(|hook| {
        hook.replace(Some(Box::new(move || {
            assert_eq!(
                probe.try_acquire(dl),
                Ok(true),
                "the charged waiter hid free burst capacity"
            );
        })))
    });
    waiting.await.unwrap();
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
                begin_alternate_selection();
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
                    preserve_validated_reply();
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
                begin_alternate_selection();
                notify_wire_slot_acquired();
                budget.update(new_limit);
                assert!(
                    enter_wire_wait_guard(Some(dl.into())).is_err(),
                    "retry joined a queue after spill"
                );
                begin_alternate_selection();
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
    let budget = OperationQueueBudget::new(1);
    let limiter = RateLimiter::new(NonZeroU32::new(1).unwrap());
    let deadline = deadline();
    let first = budget.reserve(deadline).unwrap();
    assert!(limiter.try_acquire(deadline).unwrap());
    let first = first.into_dispatch_permit(deadline).unwrap();
    assert!(!limiter.try_acquire(deadline).unwrap());
    assert!(
        matches!(budget.reserve(deadline), Err(AdmissionError::Full)),
        "a later rate waiter took the older request's wire waiting place"
    );
    first
        .scope_wire_activation(async {
            let _wire_wait = enter_wire_wait_guard(Some(deadline.into())).unwrap();
            assert_eq!(budget.snapshot().queued, 1);
        })
        .await;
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
                task = Some(tokio::spawn(with_setup_admission(async move {
                    resumed.await.unwrap();
                    assert_eq!(
                        current_slot_deadline().unwrap().expires_at(),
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
            crate::admission::enter_wire_wait_queue(Some(server1)).unwrap();
            tokio::time::advance(Duration::from_secs(2)).await;
            // Acquired wire on primary at t=2s, then failed over to backup at t=6s (past server1, within caller2):
            crate::admission::notify_wire_slot_acquired();
            tokio::time::advance(Duration::from_secs(4)).await;
            let server2 = crate::ExchangeDeadline::earliest(
                caller2,
                RequestDeadline::after(Duration::from_secs(5)).unwrap(),
            );
            crate::admission::enter_wire_wait_queue(Some(server2))
                .expect("backup wire wait at t=6s must still have 24s of caller budget");
            crate::admission::notify_wire_slot_acquired();
        })
        .await;
    drop(permit2);
    assert_eq!(budget.snapshot().wait_expiries, 1);
}
