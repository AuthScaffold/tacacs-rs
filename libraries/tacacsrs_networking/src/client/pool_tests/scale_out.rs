use super::*;

#[tokio::test]
async fn stalled_sibling_negotiation_wakes_expansion_without_another_reply() {
    let options = crate::PoolOptions::new(3, 1, crate::CongestionControl::Fixed).unwrap();
    let (client, server) =
        warm_client_with_options(ConnectOptions::default().with_pool_options(options)).await;
    let primary = client.shared_connection.current().await.unwrap();
    let _busy = primary.create_session().unwrap();
    tokio::time::pause();
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;

    // Hold the sibling's first session before it can receive a negotiation reply.
    let _discovery = client.create_session().await.unwrap();
    let mut waiting = Box::pin(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    let mut routed = Box::pin(client.turn_scheduler.capacity_changed());
    tokio::time::advance(Duration::from_millis(1_999)).await;
    tokio::task::yield_now().await;
    assert!(futures::poll!(&mut routed).is_pending());
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);

    tokio::time::advance(Duration::from_millis(2)).await;
    tokio::task::yield_now().await;
    assert!(futures::poll!(&mut routed).is_ready(), "veto expiry did not signal capacity");
    assert!(futures::poll!(&mut waiting).is_pending());
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 3);
    tokio::time::resume();
    let _third = tokio::time::timeout(Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap();
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn scale_out_cooldown_expiry_retries_a_blocked_turn_without_another_reply() {
    let options = crate::PoolOptions::new(2, 1, crate::CongestionControl::Fixed).unwrap();
    let (client, server) =
        warm_client_with_options(ConnectOptions::default().with_pool_options(options)).await;
    let primary = client.shared_connection.current().await.unwrap();
    let _busy = primary.create_session().unwrap();
    client.turn_scheduler.clamp_after_capacity_failure();
    let crate::client::DispatchCapacity::Busy(routed) = client
        .try_dispatch_session(&crate::TransportObservation::default())
        .await
        .unwrap()
    else {
        panic!("the clamped pool must wait");
    };
    let mut routed = std::pin::pin!(routed.wait());
    assert!(futures::poll!(&mut routed).is_pending());
    let mut waiting = Box::pin(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(futures::poll!(&mut routed).is_pending());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(futures::poll!(&mut routed).is_ready());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
    tokio::time::resume();
    let _second = tokio::time::timeout(Duration::from_secs(3), waiting)
        .await
        .unwrap()
        .unwrap();
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn expired_clamp_is_not_resurrected_by_later_failure() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(1);
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
    assert_eq!(
        client.turn_scheduler.clamp_dynamic_max(3),
        3,
        "the new failure reused an expired lower clamp"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn orphan_exhausted_sibling_cannot_veto_scale_out() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(4, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = warm_client_with_options(options).await;
    let primary = client.shared_connection.current().await.unwrap();
    let sessions: Vec<_> = (0..48).map(|_| primary.create_session().unwrap()).collect();
    let (sibling, mut peer, _permit) = ready_sibling(&client);
    client
        .shared_connection
        .publish_if_current(client.shared_connection.generation(), &sibling, || Some(true))
        .await;
    let mut requests = JoinSet::new();
    for _ in 0..48 {
        let session = sibling.create_session().unwrap();
        requests.spawn(async move {
            session
                .round_trip(accounting_packet(session.session_id()))
                .await
        });
    }
    for _ in 0..48 {
        assert!(matches!(
            PacketReader::new(None).read_packet(&mut peer).await,
            PacketReadResult::Success(_)
        ));
    }
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    let metrics = sibling.pool_selection_metrics();
    assert!(metrics.orphan_saturated);
    assert_eq!(sibling.wire_in_flight(), 48);
    let claim = client.turn_scheduler.pool_claim(None);
    assert!(
        matches!(
            client
                .shared_connection
                .acquire_pooled_session(&claim, |_| {})
                .await,
            PooledAcquire::Busy {
                should_scale_out: true
            }
        ),
        "an unusable orphan-exhausted socket vetoed spare pooled capacity"
    );
    drop(sessions);
    server.abort();
}

#[tokio::test]
async fn full_pool_scale_out_checks_neither_allocate_nor_wake_waiters() {
    let (client, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let primary = client.shared_connection.current().await.unwrap();
    let _sessions: Vec<_> = (0..48).map(|_| primary.create_session().unwrap()).collect();
    let ticket = client
        .turn_scheduler
        .enqueue(OperationKind::Authentication)
        .unwrap();
    ticket.notified().await;
    let allocations = allocation_counter::measure(|| {
        for _ in 0..100 {
            client.maybe_spawn_scale_out();
        }
    });
    let mut notified = Box::pin(ticket.notified());
    let woke = futures::poll!(&mut notified).is_ready();
    assert_eq!(
        (allocations.count_total, woke),
        (0, false),
        "a full pool allocated origins or woke its own capacity waiter"
    );
    server.abort();
}

#[tokio::test]
async fn window_diagnostics_require_confirmed_single_connect() {
    for supported in [false, true] {
        let (client, server) = cold_client(ConnectOptions::default(), supported).await;
        let mut conversation = client.open_conversation().await.unwrap();
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            None,
            "an unnegotiated socket advertised a pooled window"
        );
        conversation
            .round_trip(accounting_packet(conversation.session_id().unwrap()))
            .await
            .unwrap();
        let expected = supported.then_some(48);
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            expected
        );
        conversation.complete().await;
        client
            .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            expected
        );
        server.abort();
    }
}

#[tokio::test]
async fn replacement_waits_for_the_existing_sibling_setup() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let (observed, reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client
        .pool_tasks
        .lock()
        .unwrap()
        .hooks
        .scale_out_result_pause = Some((observed, resumed));
    client.maybe_spawn_scale_out();
    reached.await.unwrap();
    client
        .shared_connection
        .record_connection_failure(&primary, &primary.transport_origin());
    client
        .shared_connection
        .evict_if_same(&primary, || {
            client.update_single_connection_state(
                crate::single_connect::SingleConnectionState::Initial,
            );
        })
        .await;
    let mut waiting = Box::pin(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(
        client.pending_connect.lock().unwrap().is_none(),
        "a redundant replacement owner started beside the existing sibling setup"
    );
    resume.send(()).unwrap();
    let _session = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .unwrap()
        .unwrap();
    assert!(client
        .shared_connection
        .current_transport_failure_origin()
        .is_none());
    server.abort();
}

#[tokio::test]
async fn scale_out_clamp_counts_other_destination_owners() {
    struct RejectDial;
    impl crate::ConnectionGuard for RejectDial {
        fn check_destination(&self, _: std::net::SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("injected cap refusal")
        }
        fn check_connected(
            &self,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }
    let (mut client, server) = warm_client().await;
    let other = TacacsClient::from_prepared(client.endpoint.clone());
    let _other_first = other.turn_scheduler.claim_test_permit().unwrap();
    let _other_second = other.turn_scheduler.claim_test_permit().unwrap();
    client.endpoint = client.endpoint.clone().with_connection_guard(RejectDial);
    client.maybe_spawn_scale_out();
    tokio::time::timeout(Duration::from_secs(1), async {
        while client.pool_tasks.lock().unwrap().dialling() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(3),
        "one client's local pool count became a destination-wide clamp"
    );
    server.abort();
}

#[tokio::test]
async fn scale_out_publication_uses_the_current_shared_cap() {
    let mut observed = Vec::new();
    for (original, updated) in [(1, 2), (4, 1)] {
        let options = ConnectOptions::default().with_pool_options(
            crate::PoolOptions::new(original, 56, crate::CongestionControl::ActiveProbing).unwrap(),
        );
        let (client, server) = warm_client_with_options(options).await;
        let lock = client.shared_connection.lock_for_test().await;
        if updated > original {
            client
                .endpoint
                .socket_budget()
                .set_configured_max(usize::from(updated));
        }
        client.maybe_spawn_scale_out();
        assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
        if updated < original {
            client
                .endpoint
                .socket_budget()
                .set_configured_max(usize::from(updated));
        }
        drop(lock);
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.pool_tasks.lock().unwrap().dialling() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        observed.push(client.shared_connection.live_pooled_count());
        server.abort();
    }
    assert_eq!(
        observed,
        [2, 1],
        "publication used obsolete PoolOptions instead of the shared budget"
    );
}

#[tokio::test]
async fn pooled_sockets_keep_independent_request_windows() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(2, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = warm_client_with_options(options).await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let sessions = tokio::time::timeout(Duration::from_secs(1), async {
        let mut sessions = Vec::new();
        for _ in 0..96 {
            sessions.push(client.create_session().await.unwrap());
        }
        sessions
    })
    .await
    .expect("two 48-credit sockets must admit 96 reservations");
    let mut extra = Box::pin(client.create_session());
    assert!(futures::poll!(&mut extra).is_pending(), "both individual windows are full");
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
    drop(extra);
    drop(sessions);
    server.abort();
}

#[tokio::test]
async fn diagnostics_distinguish_scale_out_clamp_from_replacement_capacity() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(1);
    let _first_replacement = client.turn_scheduler.claim_test_permit().unwrap();
    let _second_replacement = client.turn_scheduler.claim_test_permit().unwrap();
    assert!(client.turn_scheduler.try_acquire_scale_out_slot().is_none());
    let diagnostics = client.endpoint.counters().snapshot().diagnostics;
    assert_eq!(diagnostics.shared_max_connections, Some(4));
    assert_eq!(diagnostics.scale_out_max_connections, Some(1));
    assert_eq!(diagnostics.pooled_connections_in_use, Some(3));
    server.abort();
}

#[tokio::test]
async fn lazy_endpoint_reports_shared_cap_before_connecting() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let replacement = PreparedEndpoint::new(
        client.endpoint.address().clone(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    )
    .with_shared_socket_budget(client.endpoint.socket_budget());
    assert_eq!(
        replacement
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    server.abort();
}

#[tokio::test]
async fn pool_options_rebind_only_the_modified_endpoint() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let changed = client
        .endpoint
        .clone()
        .with_pool_options(crate::PoolOptions::default());
    let changed_client = TacacsClient::from_prepared(changed);
    assert_eq!(
        changed_client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn idle_probe_expiry_publishes_restored_window() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    tokio::time::advance(Duration::from_millis(251)).await;
    tokio::task::yield_now().await;
    assert_eq!(conn.pool_selection_metrics().window, 48);
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .connections[0]
            .effective_window,
        Some(48),
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn correlated_loss_does_not_count_the_evicted_permit() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let mut held = client.open_conversation().await.unwrap();
    let (observed, reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client
        .pool_tasks
        .lock()
        .unwrap()
        .hooks
        .scale_out_result_pause = Some((observed, resumed));
    client.maybe_spawn_scale_out();
    reached.await.unwrap();
    // Publish the loss while the driver still owns both halves, then allow
    // the sibling to finish publication before the old transport is dropped.
    client
        .shared_connection
        .record_connection_failure(&primary, &primary.transport_origin());
    resume.send(()).unwrap();
    while client.pool_tasks.lock().unwrap().dialling() {
        tokio::task::yield_now().await;
    }
    assert_eq!(client.shared_connection.live_pooled_count(), 1);
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
    held.complete().await;
    primary.wait_driver_exited().await;
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 1);
    client.maybe_spawn_scale_out();
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        1,
        "the evicted socket inflated the cooldown ceiling and caused another dial"
    );
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(1)
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn scale_out_can_refill_to_the_published_clamp() {
    let (client, server) = warm_client().await;
    let other = TacacsClient::from_prepared(client.endpoint.clone());
    let _held = other.turn_scheduler.claim_test_permit().unwrap();
    let relieved = other.turn_scheduler.claim_test_permit().unwrap();
    assert_eq!(client.turn_scheduler.clamp_after_capacity_failure(), 3);
    drop(relieved);
    let diagnostics = client.endpoint.counters().snapshot().diagnostics;
    assert_eq!(diagnostics.scale_out_max_connections, Some(3));
    assert_eq!(diagnostics.pooled_connections_in_use, Some(2));
    client.maybe_spawn_scale_out();
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        3,
        "the published spare slot was frozen until clamp expiry"
    );
    assert!(client.turn_scheduler.try_acquire_scale_out_slot().is_none());
    server.abort();
}

#[tokio::test]
async fn reprepared_cap_uses_shared_budget() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let replacement = TacacsClient::from_prepared(client.endpoint.clone());
    assert_eq!(
        replacement
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2),
        "new owner must report the retained dynamic cap"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn cap_refresh_survives_other_observer() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    let _permit = client.turn_scheduler.claim_test_permit().unwrap();
    client.maybe_spawn_scale_out();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4),
        "permit acquisition must not consume the diagnostics refresh"
    );
    server.abort();
}

#[tokio::test]
async fn scale_out_reports_negotiated_capability() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let snapshot = client.endpoint.counters().snapshot();
    assert_eq!(snapshot.diagnostics.connections.len(), 2);
    assert!(
        snapshot
            .diagnostics
            .connections
            .iter()
            .all(|conn| conn.single_connect == Some(true)),
        "scale-out socket omitted its negotiated capability"
    );
    server.abort();
}
