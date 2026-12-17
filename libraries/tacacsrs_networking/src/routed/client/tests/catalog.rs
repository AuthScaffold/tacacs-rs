use super::*;

#[tokio::test]
async fn catalog_replacement_reuses_only_retained_endpoint_identities() {
    let client = controlled_client(ControlledConnector::default());
    let original = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let retained = client
        .with_endpoints(vec![original.endpoint().clone()])
        .await;
    client.retire_replaced(&retained).await;
    let reused = retained
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(original.cached_connection(), reused.cached_connection()));
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

    let replacement = client
        .with_endpoints(vec![Endpoint::new(
            original.endpoint().name(),
            original.endpoint().prepared().clone(),
            OperationKind::ALL,
        )])
        .await;
    let fresh = replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(original.cached_connection(), fresh.cached_connection()));
    client.retire_replaced(&replacement).await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
    let old_request = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    old_request.note_operation_failure().await;
    let current = replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(fresh.cached_connection(), current.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
}

#[tokio::test]
async fn catalog_retains_order_and_operation_eligibility() {
    let first = Endpoint::new(
        "accounting",
        PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        [OperationKind::Accounting],
    );
    let second = Endpoint::new(
        "all",
        PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.2:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let client = RoutedClient::new(vec![first, second]);
    assert_eq!(client.eligible_count(OperationKind::Accounting), 2);
    assert_eq!(client.eligible_count(OperationKind::Authentication), 1);
    assert_eq!(
        client
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap()
            .name(),
        "accounting"
    );
    assert_eq!(
        client
            .active_endpoint(OperationKind::Authentication)
            .await
            .unwrap()
            .name(),
        "all"
    );
}

#[tokio::test(start_paused = true)]
async fn bind_excluding_skips_excluded_endpoints_in_every_selection_pass() {
    let client = distinct_pair();
    let operation = OperationKind::Authentication;

    // A proven connection is still unusable after transport failure.
    let primary = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(primary.index(), 0);
    primary.note_success().await;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();
    assert!(client.catalog.endpoints[0]
        .operation(operation)
        .circuit
        .is_open());
    let reconnect = client.bind_excluding(operation, HOLD, &[0]).await.unwrap();
    assert_eq!(reconnect.endpoint().name(), "secondary");

    // Pass 1 (due recovery trial): once primary's circuit is open, excluding index 0
    // skips primary even after recovery_interval elapses, leaving its permit for the next request.
    reconnect.note_operation_failure().await;
    tokio::time::advance(HOLD).await;
    let retry_after_interval = client.bind_excluding(operation, HOLD, &[0]).await.unwrap();
    assert_eq!(retry_after_interval.endpoint().name(), "secondary");
    let later_request = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(later_request.endpoint().name(), "primary");
    later_request.note_operation_failure().await;

    // Pass 3 (last resort): when both circuits are open, unexcluded endpoints are preferred first.
    retry_after_interval.note_operation_failure().await;
    let last_resort = client.bind_excluding(operation, HOLD, &[1]).await.unwrap();
    assert_eq!(last_resort.endpoint().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn failed_recovery_trial_restarts_interval_after_concurrent_reconnect() {
    let client = distinct_pair();
    let auth = OperationKind::Authentication;
    let acct = OperationKind::Accounting;
    let deadline = || crate::RequestDeadline::after(Duration::from_secs(60)).unwrap();

    let initial = client.bind(auth, HOLD).await.unwrap();
    initial.note_operation_failure().await;
    tokio::time::advance(HOLD).await;

    // Authentication starts a recovery trial on primary while Accounting
    // experiences a transport failure and reconnects primary to a new generation.
    let trial = client.bind(auth, HOLD).await.unwrap();
    assert_eq!(trial.endpoint().name(), "primary");
    let acct_binding = client.bind(acct, HOLD).await.unwrap();
    acct_binding.note_success().await;
    client
        .bind(acct, HOLD)
        .await
        .unwrap()
        .observe_failure(deadline())
        .fail();
    let reconnected = client.bind(acct, HOLD).await.unwrap();
    assert!(!Arc::ptr_eq(reconnected.cached_connection(), trial.cached_connection()));

    // The recovery trial fails with a server ERROR on the older generation.
    // Drop must not leave opened_at expired for the next Authentication request.
    trial.note_operation_failure().await;
    drop(trial);

    let next = client.bind(auth, HOLD).await.unwrap();
    assert_eq!(next.endpoint().name(), "secondary");
}

#[tokio::test(start_paused = true)]
async fn unpublished_candidate_cannot_commit_provisional_rejections_or_evict_preferred_connection()
{
    let published = distinct_pair();
    published.set_idle_timeout(Duration::ZERO).unwrap();
    let operation = OperationKind::Authorization;

    let warm = published.bind(operation, HOLD).await.unwrap();
    assert_eq!(warm.endpoint().name(), "primary");
    warm.note_success().await;
    drop(warm);

    let primary = published.catalog.endpoints[0].endpoint.clone();
    let secondary = published.catalog.endpoints[1].endpoint.clone();

    // Staged candidate in the same order: provisional ERROR + fallback completion cannot open
    // the shared primary circuit or shift the published catalog's active route.
    let staged_same = published
        .with_endpoints(vec![primary.clone(), secondary.clone()])
        .await;
    let candidate_request = staged_same.request(operation);
    let candidate_primary = candidate_request.bind(HOLD).await.unwrap();
    assert_eq!(candidate_primary.endpoint().name(), "primary");
    candidate_primary.note_server_error().await;
    let candidate_fallback = candidate_request.bind(HOLD).await.unwrap();
    assert_eq!(candidate_fallback.endpoint().name(), "secondary");
    candidate_fallback.note_success().await;
    drop((candidate_primary, candidate_fallback));
    // Secondary is not preferred in `published`, so its temporary connection evicts on release,
    // while `primary` remains preferred and keeps its warm connection.
    wait_for_retired(&published, 1).await;

    assert_eq!(published.circuit_open("primary", operation), Some(false));
    assert_eq!(published.active_endpoint(operation).await.unwrap().name(), "primary");
    assert!(published.catalog.endpoints[0].state().connection.is_some());
    assert!(published.catalog.endpoints[1].state().connection.is_none());

    // Staged candidate in reversed order: releasing a binding to primary cannot idle-evict
    // primary while the published catalog still prefers primary.
    let staged_reversed = published
        .with_endpoints(vec![secondary.clone(), primary.clone()])
        .await;
    let reversed_primary = staged_reversed
        .bind_excluding(operation, HOLD, &[0])
        .await
        .unwrap();
    assert_eq!(reversed_primary.endpoint().name(), "primary");
    drop(reversed_primary);
    tokio::task::yield_now().await;

    assert!(published.catalog.endpoints[0].state().connection.is_some());
    assert_eq!(published.connector.retired.load(Ordering::Acquire), 1);
}

#[tokio::test(start_paused = true)]
async fn preference_inheritance_prefers_first_closed_circuit_and_falls_back_to_prior_when_all_open()
{
    let endpoint = |name: &str, port: u16| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let (a, b, c) = (endpoint("a", 49), endpoint("b", 50), endpoint("c", 51));
    let operation = OperationKind::Authorization;

    // Case 1: previous active endpoint ("a") has an open circuit while a later endpoint ("b") is closed.
    let previous_open_active =
        RoutedClient::with_connector(vec![a.clone(), b.clone()], ControlledConnector::default());
    previous_open_active.catalog.endpoints[0]
        .operation(operation)
        .circuit
        .open();
    assert_eq!(
        previous_open_active
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "a"
    );
    let staged_closed = previous_open_active
        .with_endpoints(vec![a.clone(), b.clone()])
        .await;
    assert_eq!(
        staged_closed
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "b"
    );
    previous_open_active.retire_replaced(&staged_closed).await;
    assert_eq!(
        staged_closed
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "b"
    );

    // Case 2: all eligible circuits are open; inherit the previous active endpoint's position ("b"),
    // or fall back to position 0 if the previous active endpoint is absent.
    let all_open = RoutedClient::with_connector(
        vec![a.clone(), b.clone(), c.clone()],
        ControlledConnector::default(),
    );
    all_open.catalog.endpoints[0]
        .operation(operation)
        .circuit
        .open();
    let _ = all_open.catalog.route(operation).advance_if_active(0);
    all_open.catalog.endpoints[1]
        .operation(operation)
        .circuit
        .open();
    all_open.catalog.endpoints[2]
        .operation(operation)
        .circuit
        .open();
    assert_eq!(all_open.active_endpoint(operation).await.unwrap().name(), "b");

    let retained_all_open = all_open
        .with_endpoints(vec![c.clone(), b.clone(), a.clone()])
        .await;
    assert_eq!(
        retained_all_open
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "b"
    );
    all_open.retire_replaced(&retained_all_open).await;
    assert_eq!(
        retained_all_open
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "b"
    );

    let removed_prior = retained_all_open
        .with_endpoints(vec![c.clone(), a.clone()])
        .await;
    assert_eq!(
        removed_prior
            .active_endpoint(operation)
            .await
            .unwrap()
            .name(),
        "c"
    );
}
