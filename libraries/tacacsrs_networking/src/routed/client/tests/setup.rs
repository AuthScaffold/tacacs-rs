use super::*;

fn preflight_endpoint() -> PreparedEndpoint {
    PreparedEndpoint::new(
        crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(1))
            .with_preflight(crate::ConnectPreflight::AccountingWatchdog)
            .with_pool_options(
                crate::PoolOptions::new(1, 56, crate::CongestionControl::ActiveProbing).unwrap(),
            ),
    )
}

#[tokio::test(start_paused = true)]
async fn foreground_preflight_capacity_timeout_allows_a_healthy_alternate() {
    let primary = preflight_endpoint();
    let draining =
        crate::scheduler::TurnScheduler::with_budget(primary.socket_budget(), Arc::default());
    let _occupied = draining.claim_test_permit().unwrap();
    let backup = PreparedEndpoint::new(
        crate::ServerAddress::new("127.0.0.2", 49).unwrap(),
        crate::PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    );
    let client = RoutedClient::new(vec![
        Endpoint::new("primary", primary, OperationKind::ALL),
        Endpoint::new("backup", backup, OperationKind::ALL),
    ]);
    let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert_eq!(bound.index(), 1);
    let pool = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(pool.operations.iter().all(|operation| !operation.on_hold));
    assert!(pool.reconnect.allowed);
}

#[tokio::test(start_paused = true)]
async fn background_preflight_socket_wait_timeout_does_not_penalize_the_pool() {
    let endpoint = preflight_endpoint();
    let counters = endpoint.counters();
    let draining =
        crate::scheduler::TurnScheduler::with_budget(endpoint.socket_budget(), Arc::default());
    let _occupied = draining.claim_test_permit().unwrap();
    let client = RoutedClient::new(vec![Endpoint::new("primary", endpoint, OperationKind::ALL)]);
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Accounting;
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let mut request = Box::pin(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)));
    assert!(futures::poll!(&mut request).is_pending());
    drop(request);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let snapshot = counters.snapshot();
    assert_eq!(snapshot.diagnostics.watchdog_failures, 1);
    assert_eq!(snapshot.connection_opens, 0);
    let pool = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(pool.operations.iter().all(|operation| !operation.on_hold));
    assert!(pool.reconnect.allowed);
}

#[tokio::test]
async fn retired_native_owner_does_not_abort_the_dispatch_scan() {
    let endpoints = ["127.0.0.1", "127.0.0.2"].map(|host| {
        Endpoint::new(
            host,
            PreparedEndpoint::new(
                crate::ServerAddress::new(host, 49).unwrap(),
                crate::PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    });
    let client = RoutedClient::new(endpoints.into());
    let op = OperationKind::Authorization;
    let primary = client.bind(op, HOLD).await.unwrap();
    primary.cached_connection().close();
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let permit = crate::admission::OperationQueueBudget::new(1)
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let backup = permit
        .scope_wire_activation(client.bind(op, HOLD))
        .await
        .unwrap();
    assert_eq!(backup.index(), 1);
    assert_eq!(client.circuit_open("127.0.0.1", op), Some(false));
}

#[tokio::test]
async fn busy_healthy_pool_prevents_early_last_resort_trial() {
    let client = blocked_factory_pair();
    let op = OperationKind::Accounting;
    let held = &client.catalog.endpoints[1].circuit(op);
    held.open();
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let mut request = Box::pin(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)));
    assert!(futures::poll!(&mut request).is_pending());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    client.connector.release.notify_one();
    let binding = request.await.unwrap().unwrap();
    assert_eq!(binding.index(), 0);
    assert!(held.is_open());
}

#[tokio::test]
async fn busy_factory_does_not_supersede_a_challenged_recovery_trial() {
    let client = blocked_factory_pair();
    let op = OperationKind::Authentication;
    let circuit = client.catalog.endpoints[0].circuit(op);
    circuit.open();
    let mut trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
    trial.release_admission();
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let backup = scheduler
        .dispatch(op, deadline, true, client.bind(op, Duration::ZERO))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(backup.index(), 1);
    client.connector.release.notify_one();
    assert!(trial.succeed().is_some());
}

#[tokio::test(start_paused = true)]
async fn busy_backup_does_not_mask_trial_success() {
    let client = blocked_factory_pair();
    let op = OperationKind::Accounting;
    let circuit = client.catalog.endpoints[0].circuit(op);
    circuit.open();
    let trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let mut request = Box::pin(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)));
    assert!(futures::poll!(&mut request).is_pending());
    client.connector.entered.notified().await;
    let now = tokio::time::Instant::now();
    assert!(trial.succeed().is_some());
    let binding = request.await.unwrap().unwrap();
    assert_eq!(binding.index(), 0);
    assert_eq!(tokio::time::Instant::now(), now);
    client.connector.release.notify_one();
}

#[tokio::test(start_paused = true)]
async fn busy_backup_does_not_mask_scheduled_recovery() {
    let client = blocked_factory_pair();
    let op = OperationKind::Accounting;
    let circuit = client.catalog.endpoints[0].circuit(op);
    circuit.open();
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let deadline = crate::RequestDeadline::after(HOLD * 2).unwrap();
    let mut request = Box::pin(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)));
    assert!(futures::poll!(&mut request).is_pending());
    client.connector.entered.notified().await;
    let now = tokio::time::Instant::now();
    let binding = request.await.unwrap().unwrap();
    assert_eq!(binding.index(), 0);
    assert_eq!(now.elapsed(), HOLD);
    assert!(circuit.trial_active());
    client.connector.release.notify_one();
}

#[tokio::test(start_paused = true)]
async fn unleased_background_backup_expires_after_idle_timeout() {
    let client = blocked_factory_pair();
    client.set_idle_timeout(Duration::from_secs(5)).unwrap();
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let op = OperationKind::Accounting;
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let mut request =
        Box::pin(scheduler.dispatch(op, deadline, true, client.bind_excluding(op, HOLD, &[0])));
    assert!(futures::poll!(&mut request).is_pending());
    drop(request);
    client.connector.release.notify_one();
    tokio::task::yield_now().await;
    let backup = &client.catalog.endpoints[1];
    assert!(backup.state().connection.is_some());
    assert!(backup.state().unused_since.is_some());
    tokio::time::advance(Duration::from_secs(4)).await;
    assert!(backup.state().connection.is_some());
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(backup.state().connection.is_none());
}

#[tokio::test]
async fn busy_factory_is_skipped_and_publishes_without_the_initiating_request() {
    background_factory(false).await;
}

#[tokio::test]
async fn failed_background_factory_advances_all_supported_routes() {
    background_factory(true).await;
}
