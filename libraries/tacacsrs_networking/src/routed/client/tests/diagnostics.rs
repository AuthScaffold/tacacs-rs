use super::*;

#[tokio::test(start_paused = true)]
async fn diagnostics_sample_reconnect_backoff_without_renewing_or_connecting() {
    use crate::routed::{ConnectionCacheState, ConnectionRetirementReason, ReconnectBlockReason};
    let client = controlled_client(ControlledConnector::default());
    let initial = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(initial.generation, None);
    assert_eq!(initial.cache_state, ConnectionCacheState::Absent);
    assert!(initial.reconnect.allowed);
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 0);
    let bound = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    bound
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..10 {
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(snapshot.generation, Some(1));
        assert_eq!(snapshot.cache_state, ConnectionCacheState::Draining);
        assert_eq!(snapshot.bindings, 1);
        assert_eq!(snapshot.reconnect.blocked_by, Some(ReconnectBlockReason::ConnectionBackoff));
        assert_eq!(snapshot.reconnect.eligible_in, Some(Duration::from_millis(150)));
        assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
        assert_eq!(
            snapshot.last_retirement.unwrap().reason,
            ConnectionRetirementReason::TransportFailure
        );
        assert!(!snapshot.operations[OperationKind::Authorization.index()].trial_in_progress);
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    drop(bound);
    tokio::time::advance(Duration::from_millis(150)).await;
    let due = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(due.reconnect.allowed);
    assert_eq!(due.reconnect.eligible_in, Some(Duration::ZERO));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    let trial = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    for _ in 0..10 {
        assert!(
            client.endpoint_diagnostics(HOLD).next().unwrap().operations
                [OperationKind::Authorization.index()]
            .trial_in_progress
        );
    }
    let waiting = client.bind(OperationKind::Authorization, HOLD);
    tokio::pin!(waiting);
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    trial.note_success().await;
    assert!(waiting.await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn diagnostics_explain_failure_evidence_completion_and_refresh_cooldown() {
    use crate::routed::{ConnectionRetirementReason, OperationFailureKind, ReconnectBlockReason};
    let client = controlled_client(ControlledConnector::default());
    client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    let timed = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    drop(timed.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
    drop(timed);
    let partial = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        partial.operations[0].recent_failure.unwrap().kind,
        OperationFailureKind::ServerError
    );
    assert_eq!(
        partial.operations[1].recent_failure.unwrap().kind,
        OperationFailureKind::ServerTimeout
    );
    assert_eq!(partial.operations[2].recent_failure, None);
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_success()
        .await;
    let cleared = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(cleared
        .operations
        .iter()
        .all(|operation| operation.recent_failure.is_none()));
    assert_eq!(cleared.last_completed_result.unwrap().operation, OperationKind::Accounting);
    error_each_operation(&client).await;
    let aggregate = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        aggregate.last_retirement.unwrap().reason,
        ConnectionRetirementReason::AggregateFailure
    );
    assert!(aggregate
        .operations
        .iter()
        .all(|operation| operation.recent_failure.is_some()));
    assert!(aggregate.reconnect.allowed);
    error_each_operation(&client).await;
    let limited = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(limited.generation, Some(2));
    assert_eq!(limited.last_retirement.unwrap().generation, 2);
    assert_eq!(limited.reconnect.blocked_by, Some(ReconnectBlockReason::RefreshCooldown));
    assert_eq!(limited.reconnect.eligible_in, Some(HOLD));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[tokio::test(start_paused = true)]
async fn diagnostics_observe_idle_expiry_without_arming_or_postponing_it() {
    use crate::routed::{ConnectionCacheState, ConnectionRetirementReason};
    let client = distinct_pair();
    let request = client.request(OperationKind::Authorization);
    request.bind(HOLD).await.unwrap().note_server_error().await;
    request.bind(HOLD).await.unwrap().note_server_error().await;
    let warm = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
    assert_eq!(warm.cache_state, ConnectionCacheState::WarmIdle);
    assert_eq!(warm.idle_evict_in, Some(Duration::from_secs(60)));
    tokio::time::advance(Duration::from_micros(59_999_500)).await;
    for _ in 0..10 {
        let snapshot = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
        assert_eq!(snapshot.idle_evict_in, Some(Duration::from_micros(500)));
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| !operation.preferred));
    }
    tokio::time::advance(Duration::from_micros(500)).await;
    wait_for_retired(&client, 1).await;
    let expired = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
    assert_eq!(expired.cache_state, ConnectionCacheState::Absent);
    assert_eq!(expired.idle_evict_in, None);
    assert_eq!(expired.last_retirement.unwrap().reason, ConnectionRetirementReason::IdleExpiry);
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[tokio::test(start_paused = true)]
async fn diagnostics_identify_retirement_cutoffs_and_terminal_eligibility() {
    use crate::routed::{ConnectionCacheState, ConnectionRetirementReason, ReconnectBlockReason};
    let client = controlled_client(ControlledConnector::default());
    let _held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let replacement = client.with_endpoints(vec![]).await;
    client.retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());
    let retiring = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(retiring.cache_state, ConnectionCacheState::Draining);
    assert_eq!(retiring.retirement_cutoff_in, Some(HOLD));
    assert_eq!(
        retiring.last_retirement.unwrap().reason,
        ConnectionRetirementReason::ConfigurationRemoved
    );
    client.close();
    let retired = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(!retired.reconnect.allowed);
    assert_eq!(retired.reconnect.blocked_by, Some(ReconnectBlockReason::EndpointRetired));
    assert_eq!(retired.reconnect.eligible_in, None);
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}
