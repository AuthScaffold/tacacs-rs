use super::SharedConnectionCache;

#[tokio::test]
async fn least_outstanding_rotates_ties_and_skips_occupied_and_retired_members() {
    use std::sync::Arc;

    use crate::connection::MultiplexedConnection;
    use crate::scheduler::TurnScheduler;

    use super::PooledAcquire;

    let cache = SharedConnectionCache::new(crate::pool::ConnectionSelection::LeastOutstanding);
    let scheduler = TurnScheduler::new(3, Arc::default());
    let claim = scheduler.pool_claim(None);
    let mut peers = Vec::new();
    let mut members = Vec::new();
    for _ in 0..3 {
        let conn = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let (stream, peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(stream);
        conn.run_with_halves(reader, writer);
        peers.push(peer);
        members.push(conn);
    }
    cache.slots.write().await.clone_from(&members);
    let acquire = || async {
        let PooledAcquire::Acquired {
            session,
            should_scale_out,
        } = cache.acquire_pooled_session(&claim, |_| {}).await
        else {
            panic!("expected capacity")
        };
        assert!(!should_scale_out);
        members
            .iter()
            .position(|c| Arc::ptr_eq(c, session.connection_owner.as_ref().unwrap()))
            .unwrap()
    };
    for i in [0, 1, 2, 0, 1, 2] {
        assert_eq!(acquire().await, i);
    }
    // Reuse all three warmed route tables. Count allocation events, not
    // just the bytes retained after releasing each session.
    let allocations = allocation_counter::measure(|| {
        use futures::FutureExt as _;
        for i in 0..96 {
            assert_eq!(acquire().now_or_never(), Some(i % 3));
        }
    });
    assert_eq!(allocations.count_total, 0);
    let held = members[0].create_session().unwrap();
    for i in [1, 2, 1, 2] {
        assert_eq!(acquire().await, i);
    }
    members[1].disable_new_sessions();
    assert_eq!(acquire().await, 2);
    drop(held);
    assert_eq!(acquire().await, 0);
}

fn live_member(
    cache: &std::sync::Arc<SharedConnectionCache>,
    origin: crate::TransportOrigin,
) -> (std::sync::Arc<crate::connection::MultiplexedConnection>, tokio::io::DuplexStream) {
    let connection = std::sync::Arc::new(crate::connection::MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        std::sync::Arc::downgrade(cache),
        std::sync::Weak::new(),
        origin,
        crate::PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (stream, peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(stream);
    connection.run_with_halves(reader, writer);
    (connection, peer)
}

#[tokio::test]
async fn peer_fin_and_io_failure_do_not_authorize_a_later_dial() {
    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let (primary, _peer) = live_member(&cache, origin.clone());
    let generation = cache.generation();
    assert!(
        cache
            .publish_if_current(generation, &primary, || Some(true))
            .await
    );
    let sibling = cache.begin_sibling_transport().unwrap();
    let mut dial = cache.begin_sibling_dial(&sibling);
    cache.note_peer_idle_eof(&primary);
    cache.record_connection_failure(&primary, &origin);
    cache.evict_if_same(&primary, || {}).await;
    let (replacement, _other) = live_member(&cache, sibling);
    let budget = crate::PhysicalSocketBudget::new(2);
    assert!(
        cache
            .publish_scale_out_if_current(
                generation,
                replacement.clone(),
                &budget,
                &mut dial,
                || {}
            )
            .await
    );
    drop(dial);
    let next = cache.begin_sibling_transport().unwrap();
    let mut later = cache.begin_sibling_dial(&next);
    cache.evict_if_same(&replacement, || {}).await;
    let (unrelated, _third) = live_member(&cache, next);
    assert!(
        !cache
            .publish_scale_out_if_current(generation, unrelated, &budget, &mut later, || {})
            .await,
        "an unrelated later dial spent old peer loss evidence"
    );
}

#[tokio::test]
async fn failed_setup_cannot_poison_a_restored_pool() {
    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let (primary, _peer) = live_member(&cache, origin);
    assert!(
        cache
            .publish_if_current(cache.generation(), &primary, || Some(true))
            .await
    );
    let redundant = cache.begin_sibling_transport().unwrap();
    cache.record_setup_failure(&redundant);
    assert!(
        cache.current_transport_failure_origin().is_none(),
        "a redundant setup failure poisoned a live sibling"
    );
    assert!(redundant.is_isolated_member_failure());
    cache.stop_accepting_new_sessions().await;
    let replacement = cache.begin_transport();
    cache.record_setup_failure(&replacement);
    cache.record_setup_failure(&redundant);
    assert!(
        cache
            .current_transport_failure_origin()
            .unwrap()
            .same_source(&replacement),
        "stale setup completion replaced the current failure"
    );
}

#[tokio::test]
async fn retiring_another_member_preserves_completed_driver_failure() {
    use tokio::io::AsyncWriteExt as _;

    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let (failed, mut peer) = live_member(&cache, cache.begin_transport());
    let _session = failed.create_session().unwrap();
    cache.lock_meta().retain_retiring(failed.clone());
    peer.write_all(&[0xff; 12]).await.unwrap();
    failed.wait_driver_exited().await;
    let other = std::sync::Arc::new(
        crate::connection::MultiplexedConnection::new_single_connect_confirmed(None, None),
    );
    cache.lock_meta().retain_retiring(other);
    let error = cache
        .retire_all_until(crate::RequestDeadline::after(std::time::Duration::from_secs(1)).unwrap())
        .await
        .expect_err("a completed but unjoined driver failure was pruned");
    assert!(crate::connection::failure::ConnectionFailure::is_delivered(&error));
}

#[tokio::test]
async fn pruning_cannot_resurrect_failed_member_evidence() {
    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let (primary, _peer) = live_member(&cache, origin.clone());
    assert!(
        cache
            .publish_if_current(cache.generation(), &primary, || Some(true))
            .await
    );
    let sibling_origin = cache.begin_sibling_transport().unwrap();
    let (sibling, _sibling_peer) = live_member(&cache, sibling_origin.clone());
    assert!(
        cache
            .publish_if_current(cache.generation(), &sibling, || Some(true))
            .await
    );
    cache.record_connection_failure(&primary, &origin);
    assert!(cache.current_transport_failure_origin().is_none());
    cache
        .prune_idle_non_best_connections(std::time::Duration::from_secs(15), |_| {})
        .await;
    cache.record_connection_failure(&sibling, &sibling_origin);
    assert!(
        cache.current_transport_failure_origin().is_some(),
        "maintenance resurrected the failed primary as a viable sibling"
    );
}

#[tokio::test]
async fn refused_publication_preserves_incumbent_failure() {
    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let (primary, _peer) = live_member(&cache, origin.clone());
    assert!(
        cache
            .publish_if_current(cache.generation(), &primary, || Some(true))
            .await
    );
    let sibling_origin = cache.begin_sibling_transport().unwrap();
    let (sibling, _sibling_peer) = live_member(&cache, sibling_origin);
    let mut dial = cache.begin_sibling_dial(&sibling.transport_origin());
    cache.record_connection_failure(&primary, &origin);
    cache.evict_if_same(&primary, || {}).await;
    let budget = crate::PhysicalSocketBudget::new(4);
    let scheduler =
        crate::scheduler::TurnScheduler::with_budget(budget.clone(), std::sync::Arc::default());
    let _held = scheduler.claim_test_permit().unwrap();
    let _candidate = scheduler.claim_test_permit().unwrap();
    budget.set_configured_max(1);
    assert!(
        !cache
            .publish_scale_out_if_current(cache.generation(), sibling, &budget, &mut dial, || {},)
            .await
    );
    drop(dial);
    assert!(
        cache.current_transport_failure_origin().is_some(),
        "a successful dial with refused publication discarded the incumbent failure"
    );
}

#[tokio::test]
async fn dial_completion_rechecks_members_that_failed_during_publication() {
    let cache = std::sync::Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let (primary, _peer) = live_member(&cache, origin.clone());
    assert!(
        cache
            .publish_if_current(cache.generation(), &primary, || Some(true))
            .await
    );
    let sibling_origin = cache.begin_sibling_transport().unwrap();
    let (sibling, _sibling_peer) = live_member(&cache, sibling_origin.clone());
    let mut dial = cache.begin_sibling_dial(&sibling_origin);
    assert!(
        cache
            .publish_scale_out_if_current(
                cache.generation(),
                sibling.clone(),
                &crate::PhysicalSocketBudget::new(4),
                &mut dial,
                || {},
            )
            .await
    );
    cache.record_connection_failure(&primary, &origin);
    cache.record_connection_failure(&sibling, &sibling_origin);
    assert!(cache.current_transport_failure_origin().is_none());
    drop(dial);
    assert!(
        cache.current_transport_failure_origin().is_some(),
        "published members failed before the dial guard released its suppression"
    );
}

#[tokio::test]
async fn publication_checks_live_members_before_capacity_and_repopulation() {
    use std::sync::{Arc, Weak};
    use std::time::Duration;
    use crate::connection::MultiplexedConnection;

    let mut outcomes = Vec::new();
    for surviving in [true, false] {
        let cache = Arc::new(SharedConnectionCache::default());
        let origin = cache.begin_transport();
        let mut peers = Vec::new();
        if surviving {
            let primary = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
            let (stream, peer) = tokio::io::duplex(64);
            let (reader, writer) = tokio::io::split(stream);
            primary.run_with_halves(reader, writer);
            cache.store_for_test(primary).await;
            peers.push(peer);
        }
        let dead = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let (stream, peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(stream);
        dead.run_with_halves(reader, writer);
        assert!(
            cache
                .publish_if_current(cache.generation(), &dead, || Some(true))
                .await
        );
        drop(peer);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !dead.driver_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let mut dial = cache.begin_sibling_dial(&origin);
        let candidate = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            Weak::new(),
            origin,
            crate::PoolOptions::default(),
            Duration::from_secs(5),
            None,
        ));
        let (stream, peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(stream);
        candidate.run_with_halves(reader, writer);
        peers.push(peer);
        outcomes.push(
            cache
                .publish_scale_out_if_current(
                    cache.generation(),
                    candidate,
                    &crate::PhysicalSocketBudget::new(2),
                    &mut dial,
                    || {},
                )
                .await,
        );
        cache.stop_accepting_new_sessions().await;
        cache
            .retire_all_until(crate::RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
    }
    assert_eq!(
        outcomes,
        [true, false],
        "dead entries must neither consume pool capacity nor bypass the empty-pool fence"
    );
}

#[tokio::test]
async fn rejected_sibling_is_retained_for_graceful_shutdown() {
    use std::sync::{Arc, Weak};
    use crate::connection::MultiplexedConnection;

    let cache = Arc::new(SharedConnectionCache::default());
    let origin = cache.begin_transport();
    let generation = cache.generation();
    let mut dial = cache.begin_sibling_dial(&origin);
    let candidate = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        Weak::new(),
        origin,
        crate::PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (client, mut peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(client);
    candidate.run_with_halves(reader, writer);
    cache.stop_accepting_new_sessions().await;
    assert!(
        !cache
            .publish_scale_out_if_current(
                generation,
                candidate.clone(),
                &crate::PhysicalSocketBudget::new(4),
                &mut dial,
                || panic!("obsolete candidate published"),
            )
            .await
    );
    candidate.retire_for_scale_in();
    assert!(!cache.retiring_is_empty_for_test(), "rejected sibling lost its teardown owner");
    drop(candidate);
    cache
        .retire_all_until(crate::RequestDeadline::after(std::time::Duration::from_secs(1)).unwrap())
        .await
        .unwrap();
    let mut byte = [0];
    assert_eq!(
        tokio::io::AsyncReadExt::read(&mut peer, &mut byte)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn rejected_negotiation_is_fenced_and_retained_until_its_session_drains() {
    use std::sync::Arc;
    use crate::connection::MultiplexedConnection;

    for invalidate_origin in [false, true] {
        let cache = Arc::new(SharedConnectionCache::default());
        let origin = cache.begin_transport();
        let generation = cache.generation();
        let candidate = Arc::new(MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(&cache),
            std::sync::Weak::new(),
            origin,
            crate::PoolOptions::default(),
            std::time::Duration::from_secs(5),
            None,
        ));
        let (client, _peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(client);
        candidate.run_with_halves(reader, writer);
        let session = candidate.create_session().unwrap();
        if invalidate_origin {
            let _ = cache.begin_transport();
        } else {
            cache.stop_accepting_new_sessions().await;
        }
        assert!(
            !cache
                .publish_if_current(generation, &candidate, || {
                    panic!("obsolete negotiation must not change capability, even for a denial")
                })
                .await
        );
        assert!(!cache.retiring_is_empty_for_test());
        let deadline = crate::RequestDeadline::after(std::time::Duration::from_secs(1)).unwrap();
        let mut retirement = Box::pin(cache.retire_all_until(deadline));
        assert!(futures::poll!(&mut retirement).is_pending());
        session.complete();
        retirement.await.unwrap();
        assert!(candidate.driver_finished());
    }
}

#[tokio::test]
async fn closed_cache_rejects_publication_without_invoking_upgrade() {
    let cache = SharedConnectionCache::default();
    let candidate = std::sync::Arc::new(crate::connection::MultiplexedConnection::new(None));
    cache.mark_closed();
    cache
        .publish_if_current(cache.generation(), &candidate, || {
            panic!("the upgrade closure must not run when the cache is closed")
        })
        .await;
    assert!(cache.current().await.is_none());
}

#[tokio::test]
async fn stale_generation_rejects_publication_without_invoking_upgrade() {
    let cache = SharedConnectionCache::default();
    let candidate = std::sync::Arc::new(crate::connection::MultiplexedConnection::new(None));
    let captured = cache.generation();
    cache.stop_accepting_new_sessions().await;
    assert_ne!(captured, cache.generation());
    cache
        .publish_if_current(captured, &candidate, || {
            panic!("the upgrade closure must not run for a stale generation")
        })
        .await;
    assert!(cache.current().await.is_none());
}

#[tokio::test]
async fn rejection_callback_runs_only_for_current_connection_under_cache_lock() {
    use std::sync::Arc;

    use crate::connection::MultiplexedConnection;

    let cache = SharedConnectionCache::default();
    let stale = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let current = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    cache.store_for_test(current.clone()).await;
    cache
        .clear_if_same(&stale, || panic!("stale rejection must not update capability"))
        .await;
    assert!(Arc::ptr_eq(&cache.current().await.unwrap(), &current));
    let mut called = false;
    cache
        .clear_if_same(&current, || {
            assert!(cache.slots.try_write().is_err());
            called = true;
        })
        .await;
    assert!(called);
    assert!(cache.current().await.is_none());
}

#[tokio::test]
async fn publish_scale_out_rejects_empty_pool_and_obsolete_origin() {
    use std::sync::Arc;

    use crate::PoolOptions;
    use crate::connection::MultiplexedConnection;

    let cache = Arc::new(SharedConnectionCache::default());
    let primary_origin = cache.join_or_begin_transport();
    let primary = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        primary_origin,
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let gen0 = cache.generation();
    cache
        .publish_if_current(gen0, &primary, || Some(true))
        .await;

    let sibling_origin = cache.begin_sibling_transport().unwrap();
    let sibling = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        sibling_origin,
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));

    let mut sib_guard = cache.begin_sibling_dial(&sibling.transport_origin());
    // 1. Empty pool rejects scale-out publication even when generation did not change!
    cache.evict_if_same(&primary, || {}).await;
    assert!(
        !cache
            .publish_scale_out_if_current(
                gen0,
                Arc::clone(&sibling),
                &crate::PhysicalSocketBudget::new(4),
                &mut sib_guard,
                || {}
            )
            .await,
        "scale-out must never repopulate an empty pool"
    );
    assert!(cache.current().await.is_none());

    // 2. Re-seed a newer epoch pool with same `gen0` and verify obsolete-epoch sibling is rejected!
    let newer_origin = cache.join_or_begin_transport();
    let newer_primary = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        newer_origin,
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (_peer_a, client_a) = tokio::io::duplex(64);
    let (ra, wa) = tokio::io::split(client_a);
    newer_primary.run_with_halves(ra, wa);
    cache
        .publish_if_current(gen0, &newer_primary, || Some(true))
        .await;

    let stale_sibling = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        sibling.transport_origin(),
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    assert!(
        !cache
            .publish_scale_out_if_current(
                gen0,
                stale_sibling,
                &crate::PhysicalSocketBudget::new(4),
                &mut sib_guard,
                || {}
            )
            .await,
        "scale-out with obsolete TransportEpoch must be rejected"
    );
    drop(sib_guard);
    assert_eq!(cache.live_pooled_count(), 1);
    let _ = newer_primary.retire_for_scale_in();
}

#[tokio::test]
async fn join_or_begin_transport_preserves_epoch_while_draining_session_lives() {
    use std::sync::Arc;

    use crate::PoolOptions;
    use crate::connection::MultiplexedConnection;

    let cache = Arc::new(SharedConnectionCache::default());
    let first_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    let first_conn = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        first_origin.clone(),
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (_peer_b, client_b) = tokio::io::duplex(64);
    let (rb, wb) = tokio::io::split(client_b);
    first_conn.run_with_halves(rb, wb);
    cache
        .publish_if_current(cache.generation(), &first_conn, || Some(true))
        .await;

    // Pin a live session on `first_conn`, then gracefully rotate `first_conn` to `retiring`.
    let draining_session = first_conn.create_session().unwrap();
    cache.clear_if_same(&first_conn, || {}).await;

    // Replacement socket joins the same epoch (so `first_origin.with_current` stays valid!),
    // while having a distinct per-socket `same_source` identity!
    let replacement_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    assert!(first_origin.with_current(|| ()).is_some());
    assert!(!replacement_origin.same_source(&first_origin));

    // Once the draining session finishes, a subsequent cold dial advances to a new epoch!
    draining_session.complete();
    let next_epoch_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    assert!(first_origin.with_current(|| ()).is_none());
    assert!(next_epoch_origin.with_current(|| ()).is_some());
}

#[tokio::test]
async fn draining_socket_failure_during_in_progress_replacement_dial_is_isolated() {
    use std::sync::Arc;

    use crate::PoolOptions;
    use crate::connection::MultiplexedConnection;

    let cache = Arc::new(SharedConnectionCache::default());
    let first_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    let first_conn = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        first_origin.clone(),
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (_peer, client_io) = tokio::io::duplex(64);
    let (r, w) = tokio::io::split(client_io);
    first_conn.run_with_halves(r, w);
    cache
        .publish_if_current(cache.generation(), &first_conn, || Some(true))
        .await;

    let _draining_getpass = first_conn.create_session().unwrap();
    cache.clear_if_same(&first_conn, || {}).await;

    // Replacement B begins dialing and joins epoch E while holding `ReplacementDialGuard`.
    let dial_guard = cache.begin_replacement_dial();
    let replacement_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    assert!(first_origin.with_current(|| ()).is_some());

    // Draining socket A wedges/resets BEFORE B finishes connecting and publishing!
    cache.record_connection_failure(&first_conn, &first_origin);
    assert!(
        first_origin.is_isolated_member_failure(),
        "dying draining socket must be isolated while replacement dial is in progress"
    );
    assert!(
        cache.current_transport_failure_origin().is_none(),
        "draining socket death must NOT poison active pool epoch against replacement B"
    );
    assert!(replacement_origin.with_current(|| ()).is_some());
    drop(dial_guard);
}

#[tokio::test]
async fn accept_new_evict_old_lru_peer_survives_onto_sibling() {
    use std::sync::Arc;

    use crate::PoolOptions;
    use crate::connection::MultiplexedConnection;

    let cache = Arc::new(SharedConnectionCache::default());
    let incumbent_origin = cache.join_or_begin_transport_unless_failed().unwrap();
    let incumbent = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        incumbent_origin.clone(),
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (_p1, c1) = tokio::io::duplex(64);
    let (r1, w1) = tokio::io::split(c1);
    incumbent.run_with_halves(r1, w1);
    let gen0 = cache.generation();
    cache
        .publish_if_current(gen0, &incumbent, || Some(true))
        .await;

    // Begin sibling scale-out B; peer accepts B and immediately LRU-evicts incumbent A before B publishes!
    let sibling_origin = cache.begin_sibling_transport().unwrap();
    let mut sibling_dial = cache.begin_sibling_dial(&sibling_origin);
    cache.record_connection_failure(&incumbent, &incumbent_origin);
    cache.evict_if_same(&incumbent, || {}).await;
    assert!(incumbent_origin.is_isolated_member_failure());
    assert!(cache.current_transport_failure_origin().is_none());

    let sibling = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(&cache),
        std::sync::Weak::new(),
        sibling_origin,
        PoolOptions::default(),
        std::time::Duration::from_secs(5),
        None,
    ));
    let (_p2, c2) = tokio::io::duplex(64);
    let (r2, w2) = tokio::io::split(c2);
    sibling.run_with_halves(r2, w2);

    let mut repopulated = false;
    assert!(
        cache
            .publish_scale_out_if_current(
                gen0,
                Arc::clone(&sibling),
                &crate::PhysicalSocketBudget::new(4),
                &mut sibling_dial,
                || {
                    repopulated = true;
                },
            )
            .await,
        "incoming sibling must survive and repopulate pool when sole incumbent was LRU-evicted mid-dial"
    );
    drop(sibling_dial);
    assert!(repopulated);
    assert_eq!(cache.live_pooled_count(), 1);
    // A replacement owner may have observed the empty pool before the sibling
    // published. Both direct and routed origin allocation must join that pool.
    let restored_origin = sibling.transport_origin();
    let direct = cache.join_or_begin_transport();
    let routed = cache.join_or_begin_transport_unless_failed().unwrap();
    assert_eq!(direct.raw_epoch(), restored_origin.raw_epoch());
    assert_eq!(routed.raw_epoch(), restored_origin.raw_epoch());
    assert!(restored_origin.with_current(|| ()).is_some());
    let _ = sibling.retire_for_scale_in();
}
