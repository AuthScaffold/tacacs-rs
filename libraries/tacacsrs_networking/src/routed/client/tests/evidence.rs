use super::*;

#[tokio::test(start_paused = true)]
async fn accounting_completion_and_unobserved_operations_prevent_refresh() {
    let client = controlled_client(ControlledConnector::default());
    for _ in 0..5 {
        for operation in [OperationKind::Authentication, OperationKind::Authorization] {
            client
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_success()
            .await;
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    assert!(client.catalog.endpoints[0].state().connection.is_some());
}

#[tokio::test]
async fn a_single_supported_operation_cannot_trigger_aggregate_refresh() {
    let all = controlled_client(ControlledConnector::default());
    let endpoint = Endpoint::new(
        "authorization-only",
        all.catalog.endpoints[0].endpoint.prepared().clone(),
        [OperationKind::Authorization],
    );
    let client = all.with_endpoints(vec![endpoint]).await;
    for _ in 0..10 {
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
}

#[tokio::test(start_paused = true)]
async fn aggregate_failures_retire_once_and_failed_reconnects_obey_shared_backoff() {
    let client = controlled_client(ControlledConnector::default());
    error_each_operation(&client).await;
    wait_for_retired(&client, 1).await;
    assert!(client.catalog.endpoints[0].state().connection.is_none());
    error_each_operation(&client).await;
    wait_for_retired(&client, 2).await;
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
    for operation in OperationKind::ALL {
        assert!(client.bind(operation, HOLD).await.is_err());
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    tokio::time::advance(HOLD).await;
    let (authn, authz, acct) = tokio::join!(
        client.bind(OperationKind::Authentication, HOLD),
        client.bind(OperationKind::Authorization, HOLD),
        client.bind(OperationKind::Accounting, HOLD),
    );
    assert!(authn.is_err() && authz.is_err() && acct.is_err());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
    for _ in 0..10 {
        assert!(client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .is_err());
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
    tokio::time::advance(HOLD).await;
    *client.connector.refused_host.lock().unwrap() = None;
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_success()
        .await;
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 4);
}

#[tokio::test(start_paused = true)]
async fn aggregate_evidence_expires_and_server_timeouts_count_without_replay() {
    let client = controlled_client(ControlledConnector::default());
    client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    tokio::time::advance(HOLD + Duration::from_secs(1)).await;
    client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    let timed = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    drop(timed.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
    wait_for_retired(&client, 1).await;
    assert!(client.catalog.endpoints[0].state().connection.is_none());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}

#[tokio::test(start_paused = true)]
async fn watchdog_completion_preserves_pending_aggregate_failures() {
    let client = controlled_client(ControlledConnector::default());
    for operation in [OperationKind::Authentication, OperationKind::Authorization] {
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
    }
    let watchdog = client.request(OperationKind::Accounting);
    watchdog.exclude_operation_health();
    watchdog.bind(HOLD).await.unwrap().note_success().await;
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    for operation in [OperationKind::Authentication, OperationKind::Authorization] {
        assert!(snapshot.operations[operation.index()]
            .recent_failure
            .is_some());
    }
    assert!(snapshot.last_completed_result.is_none());

    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    wait_for_retired(&client, 1).await;
}

#[tokio::test(start_paused = true)]
async fn probe_rejections_and_old_transport_epochs_do_not_complete_the_failure_set() {
    let client = controlled_client(ControlledConnector::default());
    client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    assert!(client.catalog.endpoints[0].state().connection.is_some());
    let probe = client.request(OperationKind::Accounting);
    probe.exclude_operation_health();
    probe.bind(HOLD).await.unwrap().note_server_error().await;
    assert!(client.catalog.endpoints[0].state().connection.is_some());
    client
        .connector
        .transport_epoch
        .fetch_add(1, Ordering::AcqRel);
    let _new_transport = client.connector.transport_source.advance();
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    assert!(client.catalog.endpoints[0].state().connection.is_some());
    client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    wait_for_retired(&client, 1).await;
}
