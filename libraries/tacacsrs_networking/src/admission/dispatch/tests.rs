use std::time::Duration;

use super::*;

mod pacing_model;

#[tokio::test(start_paused = true)]
#[ignore = "manual scheduler complexity measurement"]
async fn backlog_cost_middle_dispatch_cancellation() {
    check_middle_cancellation(true).await;
}

#[tokio::test(start_paused = true)]
async fn middle_cancellation_neither_locks_dispatch_nor_wakes_other_heads() {
    check_middle_cancellation(false).await;
}

async fn check_middle_cancellation(measured: bool) {
    for depth in crate::complexity::DEPTHS {
        let rate = NonZeroU32::MIN;
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let deadline = RequestDeadline::after(Duration::from_secs(60)).unwrap();
        let mut front = std::pin::pin!(scheduler.dispatch(
            op,
            deadline,
            true,
            std::future::pending::<Result<(), ()>>()
        ));
        assert!(futures::poll!(&mut front).is_pending());
        let mut followers = Vec::with_capacity(depth);
        for _ in 0..depth {
            let mut follower = Box::pin(scheduler.acquire(op, deadline));
            assert!(futures::poll!(&mut follower).is_pending());
            followers.push(follower);
        }
        let mut changed = std::pin::pin!(scheduler.changed.notified());
        assert!(futures::poll!(&mut changed).is_pending());
        let locks = scheduler.state_locks.load(Ordering::Relaxed);
        if measured {
            crate::complexity::measure("dispatch-cancel", depth, depth, || followers.clear());
        } else {
            followers.clear();
        }
        assert_eq!(scheduler.state_locks.load(Ordering::Relaxed), locks);
        assert!(futures::poll!(&mut changed).is_pending());
    }
}

#[tokio::test(start_paused = true)]
async fn prefix_expiry_notifies_each_expired_waiter_and_the_new_front_once() {
    for depth in crate::complexity::DEPTHS {
        for retry in [false, true] {
            let budget = OperationQueueBudget::new(depth + 2);
            let now = Instant::now();
            let heads: Vec<_> = (0..depth + 2)
                .map(|i| {
                    let at = if i < depth {
                        now
                    } else {
                        now + Duration::from_secs(1)
                    };
                    Arc::new(Head::new(RequestDeadline::at(at), retry))
                })
                .collect();
            let mut signals: Vec<_> = heads
                .iter()
                .map(|head| Box::pin(head.wake.notified()))
                .collect();
            for signal in &mut signals {
                assert!(futures::poll!(signal).is_pending());
            }
            {
                let mut state = budget.0.state.lock().unwrap();
                for head in &heads {
                    state.lanes.push(head, Weak::new());
                }
                state.expire_fronts(now);
            }
            for (index, signal) in signals.iter_mut().enumerate() {
                assert_eq!(futures::poll!(signal).is_ready(), index <= depth);
                // A second notify_one after the registered waiter was woken
                // would leave a stored permit for another wait.
                assert!(futures::poll!(Box::pin(heads[index].wake.notified())).is_pending());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn burst_refills_in_fifo_order_and_rate_updates_wake_the_head() {
    let four = NonZeroU32::new(4).unwrap();
    let scheduler = DispatchScheduler::new([four; 3], four);
    let op = OperationKind::Accounting;
    let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    let start = Instant::now();
    for _ in 0..4 {
        scheduler.acquire(op, deadline).await.unwrap();
    }
    assert_eq!(start.elapsed(), Duration::ZERO);
    let mut first = Box::pin(scheduler.acquire(op, deadline));
    let mut second = Box::pin(scheduler.acquire(op, deadline));
    assert!(futures::poll!(&mut first).is_pending());
    assert!(futures::poll!(&mut second).is_pending());
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(futures::poll!(&mut second).is_pending());
    first.await.unwrap();
    assert!(futures::poll!(&mut second).is_pending());
    let six = NonZeroU32::new(6).unwrap();
    scheduler.update([six; 3], six);
    second.await.unwrap();
    assert_eq!(scheduler.try_acquire(op, deadline), Ok(true));
    assert_eq!(start.elapsed(), Duration::from_millis(250));
    scheduler.update([four; 3], four);
    scheduler.acquire(op, deadline).await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_millis(500));
}

#[test]
fn expiring_a_prefix_keeps_the_live_head_and_releases_peak_storage_after_drain() {
    let budget = OperationQueueBudget::new(16_385);
    let now = Instant::now();
    let early = RequestDeadline::at(now + Duration::from_secs(10));
    let late = RequestDeadline::at(now + Duration::from_secs(30));
    let tickets: Vec<_> = (0..16_384)
        .map(|_| budget.reserve(early).unwrap())
        .collect();
    let survivor = budget.reserve(late).unwrap();
    {
        let mut state = budget.0.state.lock().unwrap();
        state.expire_fronts(early.expires_at());
        assert_eq!(state.queued, 1);
        assert!(state
            .lanes
            .is_front(survivor.slot.initial.as_ref().unwrap()));
    }
    drop(survivor);
    let fresh = budget.reserve(late).unwrap();
    drop(tickets);
    assert_eq!(budget.snapshot().queued, 1);
    let mut state = budget.0.state.lock().unwrap();
    assert!(state.lanes.normal.entries.capacity() <= crate::indexed_fifo::MAX_IDLE_CAPACITY);
    assert!(state.lanes.is_front(fresh.slot.initial.as_ref().unwrap()));
}

#[test]
fn deep_retry_backlog_cannot_nominate_a_younger_entry() {
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let mut lanes = Lanes::default();
    let normal = Arc::new(Head::new(deadline, false));
    normal.runnable.store(true, Ordering::Release);
    lanes.push(&normal, Weak::new());
    let blocked = Arc::new(Head::new(deadline, true));
    lanes.push(&blocked, Weak::new());
    for _ in 0..100_000 {
        let retry = Arc::new(Head::new(deadline, true));
        retry.runnable.store(true, Ordering::Release);
        lanes.push(&retry, Weak::new());
    }
    assert!(Arc::ptr_eq(&lanes.candidate(true).1.unwrap(), &normal));
    assert!(lanes.candidate(false).1.is_none());
    blocked.runnable.store(true, Ordering::Release);
    assert!(Arc::ptr_eq(&lanes.candidate(true).1.unwrap(), &blocked));
}

async fn dispatched(
    scheduler: &DispatchScheduler,
    op: OperationKind,
    deadline: RequestDeadline,
) -> super::super::ActivePermit {
    let permit = scheduler
        .queue(op)
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            scheduler
                .dispatch(op, deadline, true, async { Ok::<_, ()>(()) })
                .await
                .unwrap()
                .unwrap();
            super::super::notify_wire_slot_acquired();
        })
        .await;
    permit
}

#[tokio::test(start_paused = true)]
async fn a_self_waking_retry_yields_to_normal_work() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Accounting;
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let permit = dispatched(&scheduler, op, deadline).await;
    let mut polls = 0;
    let probe = std::future::poll_fn(|cx| {
        polls += 1;
        if polls == 1 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok::<_, ()>(()))
        }
    });
    let mut retry =
        Box::pin(permit.scope_wire_activation(scheduler.dispatch(op, deadline, true, probe)));
    assert!(futures::poll!(&mut retry).is_pending());
    assert_eq!(scheduler.try_acquire(op, deadline), Ok(true));
    retry.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancelling_retry_frees_capacity_while_the_original_permit_is_alive() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Accounting;
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let queue = scheduler.queue(op);
    queue.update(1);
    let permit = dispatched(&scheduler, op, deadline).await;
    let mut retry = Box::pin(permit.scope_wire_activation(scheduler.dispatch(
        op,
        deadline,
        true,
        std::future::pending::<Result<(), ()>>(),
    )));
    assert!(futures::poll!(&mut retry).is_pending());
    let waiting = queue.snapshot();
    assert_eq!((waiting.active, waiting.queued), (0, 1));
    drop(retry);
    let resumed = queue.snapshot();
    assert_eq!((resumed.active, resumed.queued), (1, 0));
    let next = queue.reserve(deadline).unwrap();
    drop(permit);
    let remaining = queue.snapshot();
    assert_eq!((remaining.active, remaining.queued), (0, 1));
    drop(next);
    assert_eq!(queue.snapshot(), Default::default());
}

#[tokio::test(start_paused = true)]
async fn only_the_retry_head_can_overtake_normal_work() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Authorization;
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let first = dispatched(&scheduler, op, deadline).await;
    let second = dispatched(&scheduler, op, deadline).await;
    let (release, capacity) = tokio::sync::oneshot::channel();
    let mut r1 =
        Box::pin(first.scope_wire_activation(scheduler.dispatch(op, deadline, true, capacity)));
    let mut r2 =
        Box::pin(second.scope_wire_activation(
            scheduler.dispatch(op, deadline, true, async { Ok::<_, ()>(2) }),
        ));
    assert!(futures::poll!(&mut r1).is_pending());
    assert!(futures::poll!(&mut r2).is_pending());
    assert_eq!(scheduler.try_acquire(op, deadline), Ok(true));
    assert!(futures::poll!(&mut r2).is_pending());
    release.send(1).unwrap();
    let mut normal = Box::pin(scheduler.acquire(op, deadline));
    assert!(futures::poll!(&mut normal).is_pending());
    assert_eq!(r1.await.unwrap().unwrap(), 1);
    assert!(futures::poll!(&mut normal).is_pending());
    assert_eq!(r2.await.unwrap().unwrap(), 2);
    normal.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancellation_and_expiry_do_not_rotate_or_poll_later_retries() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Authentication;
    let dl = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let first = dispatched(&scheduler, op, dl).await;
    let cancelled = dispatched(&scheduler, op, dl).await;
    let last = dispatched(&scheduler, op, dl).await;
    let short = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let mut front = Box::pin(first.scope_wire_activation(scheduler.dispatch(
        op,
        short,
        true,
        std::future::pending::<Result<(), ()>>(),
    )));
    let mut middle =
        Box::pin(
            cancelled
                .scope_wire_activation(scheduler.dispatch(op, dl, true, async { Ok::<_, ()>(()) })),
        );
    let mut tail = Box::pin(
        last.scope_wire_activation(scheduler.dispatch(op, dl, true, async { Ok::<_, ()>(()) })),
    );
    assert!(futures::poll!(&mut front).is_pending());
    assert!(futures::poll!(&mut middle).is_pending());
    assert!(futures::poll!(&mut tail).is_pending());
    let mut changed = std::pin::pin!(scheduler.changed.notified());
    assert!(futures::poll!(&mut changed).is_pending());
    drop(middle);
    drop(cancelled);
    assert!(
        futures::poll!(&mut changed).is_pending(),
        "a middle cancellation woke unrelated heads"
    );
    assert!(futures::poll!(&mut tail).is_pending());
    scheduler.acquire(op, dl).await.unwrap();
    let mut changed = std::pin::pin!(scheduler.changed.notified());
    assert!(futures::poll!(&mut changed).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(front.await, Err(AdmissionError::Expired));
    assert!(futures::poll!(&mut changed).is_ready());
    tail.await.unwrap().unwrap();
}

#[tokio::test]
async fn zero_queue_cannot_park_behind_an_active_poll_or_blocked_probe() {
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let op = OperationKind::Accounting;
    let granted = scheduler
        .dispatch(op, deadline, false, async {
            let mut concurrent =
                Box::pin(scheduler.dispatch(op, deadline, false, async { Ok::<_, ()>(()) }));
            assert_eq!(futures::poll!(&mut concurrent), Poll::Ready(Err(AdmissionError::Full)));
            Ok::<_, ()>(())
        })
        .await;
    assert_eq!(granted, Ok(Ok(())));
    let mut blocked =
        Box::pin(scheduler.dispatch(op, deadline, false, std::future::pending::<Result<(), ()>>()));
    assert_eq!(futures::poll!(&mut blocked), Poll::Ready(Err(AdmissionError::Full)));
}

#[tokio::test(start_paused = true)]
async fn a_single_returned_credit_goes_to_the_weighted_lane() {
    let rate = NonZeroU32::new(100).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let credit = AtomicBool::new(false);
    let changed = Notify::new();
    let submit = |op| {
        Box::pin(scheduler.dispatch(op, deadline, true, async {
            loop {
                let wake = changed.notified();
                if credit.swap(false, Ordering::AcqRel) {
                    return Ok::<_, ()>(());
                }
                wake.await;
            }
        }))
    };
    let mut heads = OperationKind::ALL.map(submit);
    let mut counts = [0; 3];
    for _ in 0..21 {
        for head in &mut heads {
            assert!(futures::poll!(head).is_pending());
        }
        credit.store(true, Ordering::Release);
        changed.notify_waiters();
        for i in (0..3).rev() {
            if let Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                result.unwrap().unwrap();
                counts[i] += 1;
                heads[i] = submit(OperationKind::ALL[i]);
            }
        }
        assert!(!credit.load(Ordering::Acquire));
    }
    assert_eq!(counts, [12, 6, 3]);
}

#[tokio::test(start_paused = true)]
async fn unrelated_work_cannot_reset_parked_lanes_between_replies() {
    let rate = NonZeroU32::new(100).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let credit = AtomicBool::new(false);
    let changed = Notify::new();
    let submit = |op| {
        Box::pin(scheduler.dispatch(op, deadline, true, async {
            while !credit.swap(false, Ordering::AcqRel) {
                changed.notified().await;
            }
            Ok::<_, ()>(())
        }))
    };
    let mut heads = [OperationKind::Authentication, OperationKind::Authorization].map(submit);
    let mut counts = [0; 2];
    for _ in 0..12 {
        for head in &mut heads {
            assert!(futures::poll!(head).is_pending());
        }
        scheduler
            .acquire(OperationKind::Accounting, deadline)
            .await
            .unwrap();
        credit.store(true, Ordering::Release);
        changed.notify_waiters();
        for i in 0..2 {
            if let Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                result.unwrap().unwrap();
                counts[i] += 1;
                heads[i] = submit(OperationKind::ALL[i]);
            }
        }
    }
    assert_eq!(counts, [8, 4]);
}

#[tokio::test(start_paused = true)]
async fn paid_retry_can_wait_for_a_busy_backup_when_the_queue_has_space() {
    use super::super::{OperationQueueBudget, enter_wire_wait_guard, notify_wire_slot_acquired};
    let rate = NonZeroU32::new(1).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Authentication;
    let dl = RequestDeadline::after(Duration::from_millis(100)).unwrap();
    let budget = OperationQueueBudget::new(1);
    let permit = budget
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    permit
        .scope_wire_activation(async {
            scheduler
                .dispatch(op, dl, budget.allows_waiting(), async { Ok::<_, ()>(()) })
                .await
                .unwrap()
                .unwrap();
            notify_wire_slot_acquired();
            let (release, ready) = tokio::sync::oneshot::channel();
            let mut retry = Box::pin(scheduler.dispatch(op, dl, budget.allows_waiting(), async {
                let wait = enter_wire_wait_guard(Some(dl.into()))?;
                ready.await?;
                wait.finish_pre_session_wait();
                Ok::<_, anyhow::Error>(())
            }));
            assert!(futures::poll!(&mut retry).is_pending());
            assert_eq!(budget.snapshot().queued, 1);
            release.send(()).unwrap();
            retry.await.unwrap().unwrap();
            notify_wire_slot_acquired();
            assert_eq!(budget.snapshot().queued, 0);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn retry_keeps_the_original_charge_but_a_new_request_needs_a_token() {
    let one = NonZeroU32::new(1).unwrap();
    let scheduler = DispatchScheduler::new([one; 3], one);
    let deadline = RequestDeadline::after(Duration::from_millis(100)).unwrap();
    let op = OperationKind::Accounting;
    let budget = super::super::OperationQueueBudget::new(1);
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            for _ in 0..2 {
                scheduler
                    .dispatch(op, deadline, true, async { Ok::<_, ()>(()) })
                    .await
                    .unwrap()
                    .unwrap();
            }
        })
        .await;
    assert_eq!(scheduler.acquire(op, deadline).await, Err(AdmissionError::RateLimited));
}

#[tokio::test(start_paused = true)]
async fn blocked_and_failed_probes_do_not_consume_the_shared_token() {
    let one = NonZeroU32::new(1).unwrap();
    let scheduler = DispatchScheduler::new([one; 3], one);
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let (release, capacity) = tokio::sync::oneshot::channel::<()>();
    let mut blocked =
        Box::pin(scheduler.dispatch(OperationKind::Authentication, deadline, true, capacity));
    assert!(futures::poll!(&mut blocked).is_pending());
    let failed = scheduler
        .dispatch(OperationKind::Authorization, deadline, true, async {
            Err::<(), _>("no eligible server")
        })
        .await
        .unwrap();
    assert_eq!(failed, Err("no eligible server"));
    assert!(scheduler
        .try_acquire(OperationKind::Accounting, deadline)
        .unwrap());
    release.send(()).unwrap();
    assert!(futures::poll!(&mut blocked).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    blocked.await.unwrap().unwrap();
    assert!(!scheduler
        .try_acquire(OperationKind::Accounting, deadline)
        .unwrap());
}

#[tokio::test(start_paused = true)]
async fn aggregate_capacity_follows_weights_even_when_low_weight_heads_poll_first() {
    let limiter =
        DispatchScheduler::new([NonZeroU32::new(100).unwrap(); 3], NonZeroU32::new(1).unwrap());
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    limiter
        .acquire(OperationKind::Accounting, deadline)
        .await
        .unwrap();
    let mut heads = OperationKind::ALL.map(|op| Box::pin(limiter.acquire(op, deadline)));
    let mut counts = [0; 3];
    for _ in 0..14 {
        for head in &mut heads {
            assert!(futures::poll!(head).is_pending());
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        let mut dispatched = 0;
        for i in (0..3).rev() {
            if let std::task::Poll::Ready(result) = futures::poll!(&mut heads[i]) {
                result.unwrap();
                counts[i] += 1;
                dispatched += 1;
                heads[i] = Box::pin(limiter.acquire(OperationKind::ALL[i], deadline));
            }
        }
        assert_eq!(dispatched, 1);
    }
    assert_eq!(counts, [8, 4, 2]);
}

#[tokio::test(start_paused = true)]
async fn rejected_and_cancelled_local_waits_preserve_aggregate_capacity() {
    for cancel in [false, true] {
        let four = NonZeroU32::new(4).unwrap();
        let limiter = DispatchScheduler::new([NonZeroU32::new(1).unwrap(), four, four], four);
        let deadline = RequestDeadline::after(std::time::Duration::from_secs(10)).unwrap();
        assert!(limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap());
        if cancel {
            let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
            assert!(futures::poll!(&mut waiting).is_pending());
            drop(waiting);
        } else {
            assert_eq!(
                limiter
                    .acquire(
                        OperationKind::Authentication,
                        RequestDeadline::after(Duration::from_millis(100)).unwrap()
                    )
                    .await,
                Err(AdmissionError::RateLimited)
            );
        }
        for _ in 0..3 {
            assert!(
                limiter
                    .try_acquire(OperationKind::Accounting, deadline)
                    .unwrap(),
                "a rejected local wait spent an aggregate token"
            );
        }
        assert!(!limiter
            .try_acquire(OperationKind::Authorization, deadline)
            .unwrap());
    }
}

#[tokio::test(start_paused = true)]
async fn expiration_during_a_wait_spends_neither_replenished_bucket() {
    let four = NonZeroU32::new(4).unwrap();
    let limiter = DispatchScheduler::new([NonZeroU32::new(1).unwrap(), four, four], four);
    let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
    assert!(limiter
        .try_acquire(OperationKind::Authentication, deadline)
        .unwrap());
    let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
    assert!(futures::poll!(&mut waiting).is_pending());
    for _ in 0..3 {
        assert!(limiter
            .try_acquire(OperationKind::Accounting, deadline)
            .unwrap());
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(waiting.await, Err(AdmissionError::Expired));
    let probe = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    assert!(limiter
        .try_acquire(OperationKind::Authentication, probe)
        .unwrap());
    for _ in 0..3 {
        assert!(
            limiter
                .try_acquire(OperationKind::Accounting, probe)
                .unwrap(),
            "expiry charged the replenished aggregate bucket"
        );
    }
    assert!(!limiter
        .try_acquire(OperationKind::Authorization, probe)
        .unwrap());
}

#[tokio::test(start_paused = true)]
async fn cancelling_an_aggregate_wait_preserves_operation_capacity() {
    let four = NonZeroU32::new(4).unwrap();
    let rates = [NonZeroU32::new(1).unwrap(), four, four];
    let limiter = DispatchScheduler::new(rates, four);
    let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    for _ in 0..4 {
        assert!(limiter
            .try_acquire(OperationKind::Accounting, deadline)
            .unwrap());
    }
    let mut waiting = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
    assert!(futures::poll!(&mut waiting).is_pending());
    drop(waiting);
    limiter.update(rates, NonZeroU32::new(8).unwrap());
    assert!(
        limiter
            .try_acquire(OperationKind::Authentication, deadline)
            .unwrap(),
        "the cancelled aggregate wait spent the operation token"
    );
    for _ in 0..3 {
        assert!(limiter
            .try_acquire(OperationKind::Authorization, deadline)
            .unwrap());
    }
    assert!(!limiter
        .try_acquire(OperationKind::Authorization, deadline)
        .unwrap());
}

#[tokio::test(start_paused = true)]
async fn lowering_an_operation_rate_releases_its_aggregate_turn() {
    let four = NonZeroU32::new(4).unwrap();
    let limiter = DispatchScheduler::new([four; 3], four);
    let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    for operation in [
        OperationKind::Authentication,
        OperationKind::Authentication,
        OperationKind::Accounting,
        OperationKind::Accounting,
    ] {
        assert!(limiter.try_acquire(operation, deadline).unwrap());
    }
    let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
    assert!(futures::poll!(&mut auth).is_pending());
    let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
    assert!(futures::poll!(&mut accounting).is_pending());
    limiter.update([NonZeroU32::new(1).unwrap(), four, four], four);
    assert!(futures::poll!(&mut auth).is_pending());
    assert!(futures::poll!(&mut accounting).is_pending());
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(matches!(futures::poll!(&mut accounting), std::task::Poll::Ready(Ok(()))));
    assert!(futures::poll!(&mut auth).is_pending());
}

#[tokio::test(start_paused = true)]
async fn close_wakes_operation_and_aggregate_waiters_without_spending_tokens() {
    let one = NonZeroU32::new(1).unwrap();
    let limiter = DispatchScheduler::new([one; 3], one);
    let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    assert!(limiter
        .try_acquire(OperationKind::Authentication, deadline)
        .unwrap());
    let mut auth = Box::pin(limiter.acquire(OperationKind::Authentication, deadline));
    let mut accounting = Box::pin(limiter.acquire(OperationKind::Accounting, deadline));
    assert!(futures::poll!(&mut auth).is_pending());
    assert!(futures::poll!(&mut accounting).is_pending());
    limiter.close();
    assert_eq!(auth.await, Err(AdmissionError::Closed));
    assert_eq!(accounting.await, Err(AdmissionError::Closed));
    let mut state = limiter.state.lock().unwrap();
    let now = Instant::now();
    assert_eq!(state.local[OperationKind::Accounting.index()].token_wait(now), Duration::ZERO);
    assert_eq!(state.aggregate.token_wait(now), Duration::from_secs(1));
}
