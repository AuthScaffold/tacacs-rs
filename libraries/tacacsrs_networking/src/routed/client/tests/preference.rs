use super::*;

#[tokio::test(start_paused = true)]
async fn all_error_requests_reuse_connections_without_moving_preferences() {
    let client = distinct_pair();
    for _ in 0..20 {
        let request = client.request(OperationKind::Authorization);
        for expected in ["primary", "secondary"] {
            let binding = request.bind(HOLD).await.unwrap();
            assert_eq!(binding.endpoint().name(), expected);
            binding.note_server_error().await;
        }
        assert!(request.bind(HOLD).await.is_err());
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "primary"
        );
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
}

#[tokio::test(start_paused = true)]
async fn completed_alternative_promotes_only_its_operation_and_recovers_primary() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let request = client.request(operation);
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let backup = request.bind(HOLD).await.unwrap();
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    backup.note_success().await;
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
    assert_eq!(
        client
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap()
            .name(),
        "primary"
    );
    tokio::time::advance(HOLD).await;
    let recovered = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(recovered.endpoint().name(), "primary");
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_success()
        .await;
    recovered.note_success().await;
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn a_rejected_old_transport_cannot_commit_a_later_fallback_preference() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let request = client.request(operation);
    let primary = request.bind(HOLD).await.unwrap();
    primary.note_server_error().await;
    client
        .connector
        .transport_epoch
        .fetch_add(1, Ordering::AcqRel);
    let _new_transport = client.connector.transport_source.advance();
    let backup = request.bind(HOLD).await.unwrap();
    backup.note_success().await;
    assert!(!client.circuit_open("primary", operation).unwrap());
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn idle_eviction_uses_last_release_and_live_policy_without_a_new_request() {
    let client = distinct_pair();
    let error_request = || client.request(OperationKind::Authorization);
    let request = error_request();
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let backup = request.bind(HOLD).await.unwrap();
    let original = Arc::clone(backup.cached_connection());
    backup.note_server_error().await;
    drop(backup);
    tokio::time::advance(Duration::from_secs(59)).await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    let request = error_request();
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let reused = request.bind(HOLD).await.unwrap();
    assert!(Arc::ptr_eq(&original, reused.cached_connection()));
    reused.note_server_error().await;
    drop(reused);
    tokio::time::advance(Duration::from_secs(20)).await;
    client.set_idle_timeout(Duration::from_secs(30)).unwrap();
    tokio::time::advance(Duration::from_secs(9)).await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_retired(&client, 1).await;
    assert!(client.catalog.endpoints[0].state().connection.is_some());
    assert!(client.catalog.endpoints[1].state().connection.is_none());
}

#[tokio::test(start_paused = true)]
async fn idle_eviction_protects_active_bindings_and_zero_evicts_on_release() {
    let client = distinct_pair();
    let request = client.request(OperationKind::Authorization);
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let backup = request.bind(HOLD).await.unwrap();
    client.set_idle_timeout(Duration::ZERO).unwrap();
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    drop(backup);
    wait_for_retired(&client, 1).await;
}

#[tokio::test(start_paused = true)]
async fn idle_eviction_survives_the_final_binding_of_a_replaced_catalog() {
    let original = distinct_pair();
    original.set_idle_timeout(Duration::from_secs(1)).unwrap();
    let held = original
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap();
    let primary = original.catalog.endpoints[0].endpoint.clone();
    let secondary = original.catalog.endpoints[1].endpoint.clone();
    let replacement = original.with_endpoints(vec![secondary, primary]).await;
    original.retire_replaced_until(
        &replacement,
        crate::RequestDeadline::after(Duration::from_secs(10)).unwrap(),
    );
    drop(original);
    drop(held);
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_retired(&replacement, 1).await;
    assert!(replacement.catalog.endpoints[1]
        .state()
        .connection
        .is_none());
}

#[tokio::test]
async fn stale_fallback_completion_does_not_override_a_newer_primary_result() {
    let client = distinct_pair();
    let request = client.request(OperationKind::Authorization);
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let backup = request.bind(HOLD).await.unwrap();
    let newer = client.request(OperationKind::Authorization);
    newer.bind(HOLD).await.unwrap().note_server_error().await;
    newer.bind(HOLD).await.unwrap().note_success().await;
    client
        .bind(OperationKind::Authorization, Duration::ZERO)
        .await
        .unwrap()
        .note_success()
        .await;
    backup.note_success().await;
    assert_eq!(
        client
            .active_endpoint(OperationKind::Authorization)
            .await
            .unwrap()
            .name(),
        "primary"
    );
    assert!(!client
        .circuit_open("primary", OperationKind::Authorization)
        .unwrap());
}
