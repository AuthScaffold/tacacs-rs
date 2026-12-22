use std::time::Duration;

use crate::TransportEpoch;
use crate::transport_observation::SetupTimeout;

use super::*;

#[tokio::test(start_paused = true)]
async fn an_abandoned_poll_keeps_the_slot_until_it_finishes_or_drops() {
    for ready in [false, true] {
        let cache = Arc::new(SharedConnectionCache::default());
        let pending = Arc::<PendingConnect>::default();
        let setup = Arc::new(SetupProgress::shared(&cache, &pending, None));
        setup.start(cache.begin_transport()).unwrap();
        *pending.lock().unwrap() = Some(Arc::clone(&setup));
        let poll = setup.begin_poll(true).unwrap();
        let completed_at = Instant::now();
        tokio::time::advance(Duration::from_millis(1)).await;
        setup.release(true);
        assert!(pending.lock().unwrap().is_some());
        let mut released = Box::pin(setup.wait_released());
        assert!(futures::poll!(&mut released).is_pending());
        if ready {
            assert!(matches!(
                poll.finish(Poll::Ready(Ok(())), completed_at, true),
                Poll::Ready(Ok(()))
            ));
        } else {
            drop(poll);
        }
        assert!(futures::poll!(&mut released).is_ready());
        assert!(pending.lock().unwrap().is_none());
        assert_eq!(setup.origin().unwrap().connected_at(), ready.then_some(completed_at));
        assert!(cache.transport_failure_origin().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_one_of_two_equal_deadlines_keeps_the_other_registered() {
    let setup = SetupProgress::default();
    let now = Instant::now();
    let early = now + Duration::from_secs(1);
    let later = now + Duration::from_secs(2);
    let register = |at| {
        setup
            .observe_deadline(Some(ExchangeDeadline::for_server(RequestDeadline::at(at))), || true)
            .unwrap()
    };
    let late = register(later);
    let first = register(early);
    let second = register(early);
    drop(first);
    assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), Some(early));
    drop(second);
    assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), Some(later));
    drop(late);
    assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), later), None);
}

#[tokio::test(start_paused = true)]
async fn expired_follower_survives_removal_while_poll_settles() {
    for depth in crate::complexity::DEPTHS {
        let setup = SetupProgress::default();
        let now = Instant::now();
        let early = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(2);
        let poll = setup.hold_ready_poll();
        let mut followers: Vec<_> = (0..depth)
            .map(|index| {
                let at = if index == 0 {
                    early
                } else {
                    later
                };
                let deadline = ExchangeDeadline::for_server(RequestDeadline::at(at));
                setup.observe_deadline(Some(deadline), || true).unwrap()
            })
            .collect();
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(followers.swap_remove(0));
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(followers);
        let mut state = setup.state.lock().unwrap();
        assert_eq!(setup.due_expiry(&state, later), Some(early));
        state.abandoned_at = Some(now);
        assert_eq!(setup.due_expiry(&state, later), None);
        state.abandoned_at = Some(early);
        assert_eq!(setup.due_expiry(&state, later), Some(early));
        drop(state);
        drop(poll);
    }
}

#[test]
fn completed_setup_drops_followers_without_rechecking_client_lifecycle() {
    for depth in crate::complexity::DEPTHS {
        for outcome in [
            SetupCompletion::Connected(Instant::now()),
            SetupCompletion::Failed,
            SetupCompletion::Expired,
            SetupCompletion::Cancelled,
        ] {
            let setup = SetupProgress::default();
            setup.start(TransportEpoch::default().advance()).unwrap();
            let deadline = ExchangeDeadline::for_server(
                RequestDeadline::after(Duration::from_secs(30)).unwrap(),
            );
            let open = || panic!("a settled dial must not reacquire the client lifecycle lock");
            let followers: Vec<_> = (0..depth)
                .map(|_| setup.observe_deadline(Some(deadline), open).unwrap())
                .collect();
            setup.complete(outcome);
            drop(followers);
            setup.release(true);
            assert!(setup
                .state
                .lock()
                .unwrap()
                .server_deadlines
                .earliest
                .is_none());
        }
    }
}

#[test]
fn duplicate_deadlines_share_inline_storage_and_promote_as_a_group() {
    for depth in crate::complexity::DEPTHS {
        let mut deadlines = FollowerDeadlines::default();
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let allocations = allocation_counter::measure(|| {
            for _ in 0..depth {
                deadlines.insert(later);
            }
        });
        assert_eq!(allocations.count_total, 0);
        deadlines.insert(now);
        deadlines.remove(now);
        for count in (1..=depth).rev() {
            assert_eq!(deadlines.earliest, Some((later, count)));
            deadlines.remove(later);
        }
        assert_eq!(deadlines.earliest, None);
    }
}

#[tokio::test(start_paused = true)]
async fn withdrawing_the_minimum_promotes_deadlines_in_time_order() {
    for depth in crate::complexity::DEPTHS {
        let now = Instant::now();
        for descending in [false, true] {
            let setup = SetupProgress::default();
            let at = |i: usize| now + Duration::from_millis(i as u64 + 1);
            let mut followers: Vec<_> = (0..depth)
                .map(|i| {
                    let index = if descending {
                        depth - 1 - i
                    } else {
                        i
                    };
                    let dl = ExchangeDeadline::for_server(RequestDeadline::at(at(index)));
                    setup.observe_deadline(Some(dl), || true).unwrap()
                })
                .collect();
            if !descending {
                followers.reverse();
            }
            for i in 0..depth {
                assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), at(depth)), Some(at(i)));
                drop(followers.pop().unwrap());
            }
            assert_eq!(setup.due_expiry(&setup.state.lock().unwrap(), at(depth)), None);
        }
    }
}

#[test]
#[ignore = "manual scheduler complexity measurement"]
fn backlog_cost_setup_deadlines() {
    use crate::complexity::{DEPTHS, measure};

    for depth in DEPTHS {
        let setup = SetupProgress::default();
        let now = Instant::now();
        let open = || true;
        let mut followers = Vec::with_capacity(depth);
        measure("setup-register", depth, depth, || {
            for i in 0..depth {
                let at = now + Duration::from_secs(60) + Duration::from_nanos(i as u64);
                let deadline = ExchangeDeadline::for_server(RequestDeadline::at(at));
                followers.push(setup.observe_deadline(Some(deadline), open).unwrap());
            }
        });
        {
            let state = setup.state.lock().unwrap();
            measure("setup-check", depth, 1024, || {
                for _ in 0..1024 {
                    std::hint::black_box(setup.due_expiry(std::hint::black_box(&state), now));
                }
            });
        }
        measure("setup-cancel", depth, depth, || {
            while let Some(follower) = followers.pop() {
                drop(follower);
            }
        });
        setup.start(TransportEpoch::default().advance()).unwrap();
        let deadline =
            ExchangeDeadline::for_server(RequestDeadline::at(now + Duration::from_secs(60)));
        for _ in 0..depth {
            followers.push(setup.observe_deadline(Some(deadline), open).unwrap());
        }
        setup.complete(SetupCompletion::Connected(Instant::now()));
        measure("setup-terminal", depth, depth, || followers.clear());
    }
}

#[tokio::test(start_paused = true)]
async fn active_setup_expiry_uses_completion_time_not_publication_time() {
    for (shared, timely) in [(true, true), (true, false), (false, true), (false, false)] {
        let cache = Arc::new(SharedConnectionCache::default());
        let slot = Arc::<PendingConnect>::default();
        let server = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let budget = ExchangeDeadline::earliest(server, server);
        let setup = if shared {
            let setup = Arc::new(SetupProgress::shared(&cache, &slot, None));
            setup.start(cache.begin_transport()).unwrap();
            *slot.lock().unwrap() = Some(Arc::clone(&setup));
            setup
        } else {
            Arc::new(SetupProgress::dedicated(Some(budget), Some(&cache)))
        };
        let poll = setup.begin_poll(true).unwrap();
        let completed_at = if timely {
            Instant::now()
        } else {
            server.expires_at()
        };

        if shared {
            let mut waiting = Box::pin(setup.wait(|| true, Some(budget), || Ok(())));
            assert!(futures::poll!(&mut waiting).is_pending());
            tokio::time::advance(server.remaining()).await;
            assert!(waiting.await.unwrap_err().is::<DeadlineElapsed>());
            assert!(slot.lock().unwrap().is_some());
        } else {
            tokio::time::advance(server.remaining()).await;
            setup.cancel(true);
        }
        assert_eq!(setup.origin().unwrap().setup_timeout_at(server), Some(SetupTimeout::Pending));
        assert!(cache.transport_failure_origin().is_none());

        let result = poll.finish(Poll::Ready(Ok(())), completed_at, true);
        match result {
            Poll::Ready(Ok(())) if timely => {
                assert_eq!(setup.origin().unwrap().connected_at(), Some(completed_at));
            }
            Poll::Ready(Err(error)) if !timely => {
                assert!(error.is::<DeadlineElapsed>());
                assert!(setup.origin().unwrap().setup_expired());
            }
            _ => panic!("setup must classify expiry by its captured completion time"),
        }
        setup.release(true);
        assert!(slot.lock().unwrap().is_none());
        assert_eq!(cache.transport_failure_origin().is_some(), !timely);
    }
}
