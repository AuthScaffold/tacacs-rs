use super::*;

#[tokio::test]
async fn lazy_factory_retains_priority_until_actual_transport_activation() {
    let endpoint = PreparedEndpoint::new(
        crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    );
    let counters = endpoint.counters();
    let sockets = endpoint.socket_budget();
    let client = RoutedClient::new(vec![Endpoint::new("lazy", endpoint, OperationKind::ALL)]);
    let budget = crate::admission::OperationQueueBudget::new(1);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let earlier = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let mut owner =
        Box::pin(earlier.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
    assert!(futures::poll!(&mut owner).is_pending());
    assert_eq!(sockets.connections_in_use(), 0);
    assert_eq!(counters.snapshot().connection_opens, 0);
    assert!(matches!(budget.reserve(deadline), Err(crate::admission::AdmissionError::Full)));
    drop(owner.await.unwrap());
    assert_eq!(sockets.connections_in_use(), 0);
    drop(earlier);
    assert_eq!(budget.snapshot().active, 0);
    client.close_and_join(deadline).await.unwrap();
}

#[tokio::test]
async fn preflight_owner_does_not_consume_followers_queue_rank() {
    use crate::admission::OperationQueueBudget;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_preflight(crate::ConnectPreflight::AccountingWatchdog),
    );
    let client = RoutedClient::new(vec![Endpoint::new("preflight", endpoint, OperationKind::ALL)]);
    let budget = OperationQueueBudget::new(1);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let owner = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let mut owner_bind =
        Box::pin(owner.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
    assert!(futures::poll!(&mut owner_bind).is_pending());
    let (mut peer, _) = listener.accept().await.unwrap();
    assert!(matches!(
        crate::PacketReader::new(None).read_packet(&mut peer).await,
        crate::PacketReadResult::Success(_)
    ));
    let follower = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    {
        let mut follower_bind =
            Box::pin(follower.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
        assert!(futures::poll!(&mut follower_bind).is_pending());
        assert_eq!(budget.snapshot().queued, 1);
        assert_eq!(budget.snapshot().active, 1);
        assert_eq!(budget.snapshot().queue_full_rejections, 0);
    }
    drop(owner_bind);
    drop((owner, follower));
    assert_eq!(budget.snapshot().queued, 0);
    assert_eq!(budget.snapshot().active, 0);
    client.close_and_join(deadline).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn setup_timeout_does_not_release_an_enclosing_capacity_wait() {
    let endpoint = PreparedEndpoint::new(
        crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        false,
        None,
        ConnectOptions::default().with_timeout(Duration::from_secs(1)),
    );
    let client = RoutedClient::with_connector(
        vec![Endpoint::new("primary", endpoint, OperationKind::ALL)],
        ControlledConnector {
            block_first: true,
            ..Default::default()
        },
    );
    let op = OperationKind::Accounting;
    let mut owner = Box::pin(client.bind(op, HOLD));
    assert!(futures::poll!(&mut owner).is_pending());
    let dl = crate::RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let budget = crate::admission::OperationQueueBudget::new(2);
    let permit = budget
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    let younger = budget.reserve(dl).unwrap();
    permit
        .scope_wire_activation(async {
            let admission = AdmissionContext::current();
            let mut outer = None;
            admission
                .enter_or_resume(&mut outer, Some(dl.into()))
                .unwrap();
            let error = client.bind(op, HOLD).await.err().unwrap();
            assert!(error
                .downcast_ref::<crate::DeadlineElapsed>()
                .unwrap()
                .is_server_authoritative());
            assert_eq!(budget.snapshot().wait_expiries, 1);
            assert_eq!(budget.snapshot().queued, 2);
            assert!(futures::poll!(Box::pin(younger.wait_for_front(dl))).is_pending());
            budget.update(1);
            admission
                .enter_or_resume(&mut outer, Some(dl.into()))
                .unwrap();
            assert_eq!(budget.snapshot().wire_wait_refusals, 0);
            drop(outer);
            assert!(futures::poll!(Box::pin(younger.wait_for_front(dl))).is_ready());
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn connect_lock_preserves_caller_deadline() {
    let client = controlled_client(ControlledConnector {
        block_first: true,
        ..Default::default()
    });
    let mut owner = Box::pin(client.bind(OperationKind::Accounting, HOLD));
    assert!(futures::poll!(&mut owner).is_pending());
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let budget = crate::admission::OperationQueueBudget::new(1);
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let mut follower =
        Box::pin(permit.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
    assert!(futures::poll!(&mut follower).is_pending());
    tokio::time::advance(Duration::from_secs(1)).await;
    let error = follower.await.err().unwrap();
    assert!(
        error.is::<crate::DeadlineElapsed>(),
        "caller expiry was incorrectly changed to upstream unavailability: {error:#}"
    );
    assert_eq!(budget.snapshot().wait_expiries, 1);
    drop(owner);
}

#[tokio::test(start_paused = true)]
async fn server_lock_expiry_remains_a_deadline_without_a_backup() {
    for scoped in [true, false] {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default().with_timeout(Duration::from_secs(1)),
        );
        let client = RoutedClient::with_connector(
            vec![Endpoint::new("primary", endpoint, OperationKind::ALL)],
            ControlledConnector {
                block_first: true,
                ..Default::default()
            },
        );
        let mut owner = std::pin::pin!(client.bind(OperationKind::Accounting, HOLD));
        assert!(futures::poll!(&mut owner).is_pending());
        let deadline = crate::RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let budget = crate::admission::OperationQueueBudget::new(1);
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let error = if scoped {
            permit
                .scope_wire_activation(client.bind(OperationKind::Accounting, HOLD))
                .await
                .err()
                .unwrap()
        } else {
            client
                .bind(OperationKind::Accounting, HOLD)
                .await
                .err()
                .unwrap()
        };
        assert!(
            error.is::<crate::DeadlineElapsed>(),
            "server-stage lock expiry became unavailability (scoped={scoped}): {error:#}"
        );
        assert!(error
            .downcast_ref::<crate::DeadlineElapsed>()
            .unwrap()
            .is_server_authoritative());
        assert!(deadline.check().is_ok());
    }
}

#[tokio::test]
async fn lazy_binding_preserves_an_existing_queue_reservation() {
    let endpoint = PreparedEndpoint::new(
        crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    );
    let counters = endpoint.counters();
    let client = RoutedClient::new(vec![Endpoint::new("lazy", endpoint, OperationKind::ALL)]);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let budget = crate::admission::OperationQueueBudget::new(1);
    let permit = budget
        .reserve_queued(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            let _binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
            assert_eq!(counters.snapshot().connection_opens, 0);
            assert_eq!(
                budget.snapshot().queued,
                1,
                "constructing a lazy client must not consume a wire reservation"
            );
            assert!(budget.reserve(deadline).is_err());
            crate::admission::notify_wire_slot_acquired();
            assert_eq!(budget.snapshot().queued, 0);
        })
        .await;
}

#[tokio::test]
async fn preflight_physical_wait_obeys_zero_queue_without_marking_upstream_failed() {
    let endpoint = PreparedEndpoint::new(
        crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_preflight(crate::ConnectPreflight::AccountingWatchdog)
            .with_pool_options(
                crate::PoolOptions::new(1, 56, crate::CongestionControl::ActiveProbing).unwrap(),
            ),
    );
    let counters = endpoint.counters();
    let draining =
        crate::scheduler::TurnScheduler::with_budget(endpoint.socket_budget(), Arc::default());
    let _occupied = draining.claim_test_permit().unwrap();
    let client = RoutedClient::new(vec![Endpoint::new("preflight", endpoint, OperationKind::ALL)]);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let budget = crate::admission::OperationQueueBudget::new(0);
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let error = deadline
        .run(permit.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)))
        .await
        .unwrap()
        .err()
        .unwrap();
    assert!(error
        .chain()
        .any(|cause| cause.is::<crate::admission::QueueFullError>()));
    drop(permit);
    assert_eq!(budget.snapshot().queue_full_rejections, 1);
    assert_eq!(counters.snapshot().connection_opens, 0);
    assert!(
        client
            .endpoint_diagnostics(HOLD)
            .next()
            .unwrap()
            .reconnect
            .allowed
    );
}

#[tokio::test]
async fn vanished_alternate_preserves_queue_refusal() {
    let client = distinct_pair();
    let request = client.request(OperationKind::Accounting);
    let budget = crate::admission::OperationQueueBudget::new(0);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            let primary = request.bind(HOLD).await.unwrap();
            assert!(crate::admission::enter_wire_wait_guard(Some(deadline.into())).is_err());
            drop(primary);
            assert!(request.has_untried());
            client.catalog.endpoints[1].lifecycle.close();
            let error = request
                .bind(HOLD)
                .await
                .err()
                .expect("the alternate closed");
            assert!(
                error
                    .chain()
                    .any(|e| e.is::<crate::admission::QueueFullError>()),
                "a vanished alternate replaced overload with {error:#}"
            );
        })
        .await;
    drop(permit);
    assert_eq!(budget.snapshot().queue_full_rejections, 1);
}

#[tokio::test]
async fn failed_alternate_binding_is_not_a_queue_rejection() {
    let client = distinct_pair();
    *client.connector.refused_host.lock().unwrap() = Some("127.0.0.2".into());
    let request = client.request(OperationKind::Accounting);
    let budget = crate::admission::OperationQueueBudget::new(0);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            let primary = request.bind(HOLD).await.unwrap();
            assert_eq!(primary.endpoint().name(), "primary");
            assert!(crate::admission::enter_wire_wait_guard(Some(deadline.into())).is_err());
            drop(primary);
            let error = request
                .bind(HOLD)
                .await
                .err()
                .expect("backup refused connection");
            assert!(error.to_string().contains("No TACACS+ server is available"));
        })
        .await;
    drop(permit);
    assert_eq!(budget.snapshot().active, 0);
    assert_eq!(
        budget.snapshot().queue_full_rejections,
        0,
        "a failed alternate binding was attributed to the primary queue"
    );
    assert_eq!(budget.snapshot().capacity_spillovers, 0);
}

#[tokio::test]
async fn max_queued_zero_rejects_followers_contending_on_connect_lock_and_recovery_trial() {
    use crate::admission::{OperationQueueBudget, QueueFullError};

    let budget = OperationQueueBudget::new(0);
    let dl = crate::RequestDeadline::after(Duration::from_secs(10)).unwrap();

    // 1. Contention on `EndpointSlot::connect_lock`:
    let client = controlled_client(ControlledConnector {
        block_first: true,
        ..Default::default()
    });
    let owner = {
        let client = client.clone();
        tokio::spawn(async move { client.bind(OperationKind::Accounting, HOLD).await })
    };
    tokio::time::timeout(Duration::from_secs(1), client.connector.entered.notified())
        .await
        .unwrap();

    let follower_permit = budget
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    let follower_err = follower_permit
        .scope_wire_activation(client.bind(OperationKind::Accounting, HOLD))
        .await
        .err()
        .expect("follower with max-queued-requests=0 must reject immediately on connect_lock contention");
    assert!(
        follower_err
            .chain()
            .any(|c| c.downcast_ref::<QueueFullError>().is_some()),
        "expected QueueFullError, got: {follower_err:#}"
    );
    drop(follower_permit);
    assert_eq!(budget.snapshot().queue_full_rejections, 1);
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    owner.abort();

    // 2. Contention on `RoutedRequest::bind` recovery trial:
    let trial_client = controlled_client(ControlledConnector::default());
    trial_client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    // Claim the sole LastResort recovery trial and hold it active.
    let held_trial = trial_client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap();
    let trial_follower_permit = budget
        .reserve(dl)
        .unwrap()
        .into_dispatch_permit(dl)
        .unwrap();
    let trial_err = trial_follower_permit
        .scope_wire_activation(trial_client.bind(OperationKind::Accounting, HOLD))
        .await
        .err()
        .expect("follower with max-queued-requests=0 must reject instead of parking behind recovery trial");
    assert!(trial_err
        .chain()
        .any(|c| c.downcast_ref::<QueueFullError>().is_some()));
    drop(trial_follower_permit);
    drop(held_trial);
    assert_eq!(budget.snapshot().queue_full_rejections, 2);
}
