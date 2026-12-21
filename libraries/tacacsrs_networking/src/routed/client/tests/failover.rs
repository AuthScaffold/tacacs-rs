use super::*;

#[tokio::test]
async fn operations_share_one_connection_per_endpoint() {
    let client = distinct_pair();
    let mut bindings = Vec::new();
    for operation in OperationKind::ALL {
        bindings.push(client.bind(operation, HOLD).await.unwrap());
    }
    for binding in &bindings {
        assert_eq!(binding.endpoint().name(), "primary");
        assert!(Arc::ptr_eq(binding.cached_connection(), bindings[0].cached_connection()));
    }
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn error_moves_only_failing_operation_and_reuses_backup_connection() {
    let client = distinct_pair();
    let authorization = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    authorization.note_operation_failure().await;

    let moved = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    assert_eq!(moved.endpoint().name(), "secondary");
    let stayed = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert_eq!(stayed.endpoint().name(), "primary");
    assert!(Arc::ptr_eq(stayed.cached_connection(), accounting.cached_connection()));

    stayed.note_operation_failure().await;
    let joined = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert_eq!(joined.endpoint().name(), "secondary");
    assert!(Arc::ptr_eq(joined.cached_connection(), moved.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);

    // Authentication still prefers the primary, so its connection stays open.
    drop((authorization, accounting, stayed));
    let authentication = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    assert_eq!(authentication.endpoint().name(), "primary");
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn proven_transport_failure_moves_every_operation_to_shared_backup() {
    let client = distinct_pair();
    let authorization = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    authorization.note_success().await;
    authorization
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();
    // The other operation sees the same broken stream. Its report is stale.
    accounting
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();

    let mut next = Vec::new();
    for operation in OperationKind::ALL {
        let binding = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(binding.endpoint().name(), "secondary");
        assert!(client.catalog.endpoints[0].circuit(operation).is_open());
        next.push(binding);
    }
    assert!(!Arc::ptr_eq(next[0].cached_connection(), authorization.cached_connection()));
    assert!(Arc::ptr_eq(next[0].cached_connection(), next[2].cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[tokio::test(start_paused = true)]
async fn stale_unproven_transport_failure_still_moves_the_operation() {
    let client = distinct_pair();
    let deadline = || crate::RequestDeadline::after(Duration::from_secs(60)).unwrap();
    let authentication = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    // The first connection never works. Accounting fails first, and
    // authorization reconnects before the authentication report arrives.
    accounting.observe_failure(deadline()).fail();
    let reconnected = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    assert_eq!(reconnected.endpoint().name(), "secondary");
    authentication.observe_failure(deadline()).fail();

    let retried = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    assert_eq!(retried.endpoint().name(), "secondary");
    let current = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(current.cached_connection(), reconnected.cached_connection()));

    // A stale failure does not move an operation after a newer
    // connection to the endpoint has worked.
    let stale = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    current.note_success().await;
    client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap()
        .observe_failure(deadline())
        .fail();
    tokio::time::advance(HOLD).await;
    let replacement = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    assert_eq!(replacement.endpoint().name(), "primary");
    replacement.note_success().await;
    stale.observe_failure(deadline()).fail();
    let after_stale = client
        .bind(OperationKind::Authorization, HOLD)
        .await
        .unwrap();
    assert_eq!(
        client
            .active_endpoint(OperationKind::Authorization)
            .await
            .unwrap()
            .name(),
        "primary"
    );
    after_stale.note_success().await;
    assert_eq!(
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .endpoint()
            .name(),
        "primary"
    );
}

#[tokio::test]
async fn primary_outage_converges_every_operation_on_one_backup_connection() {
    let client = distinct_pair();
    let mut old = Vec::new();
    for operation in OperationKind::ALL {
        let binding = client.bind(operation, HOLD).await.unwrap();
        binding.note_success().await;
        old.push(client.bind(operation, HOLD).await.unwrap());
    }
    *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
    for binding in &old {
        binding
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
    }

    let mut moved = Vec::new();
    for operation in OperationKind::ALL {
        let binding = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(binding.endpoint().name(), "secondary");
        moved.push(binding);
    }
    for binding in &moved {
        assert!(Arc::ptr_eq(binding.cached_connection(), moved[0].cached_connection()));
    }
}

#[tokio::test]
async fn transport_failure_on_proven_connection_uses_next_endpoint() {
    let client = failover_pair();
    let operation = OperationKind::Authorization;
    let first = client
        .bind(operation, Duration::from_secs(30))
        .await
        .unwrap();
    first.note_success().await;
    let failing = client
        .bind(operation, Duration::from_secs(30))
        .await
        .unwrap();
    failing
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();
    // The proxy also reports the same attempt as failed. The first report wins.
    failing.note_operation_failure().await;

    assert!(client.catalog.endpoints[0].circuit(operation).is_open());
    let next = client
        .bind(operation, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(next.endpoint().name(), "secondary");
    assert!(!Arc::ptr_eq(next.cached_connection(), first.cached_connection()));
    wait_for_retired(&client, 1).await;
}

#[tokio::test]
async fn completion_excludes_late_failure_reports_from_the_same_binding() {
    use crate::routed::AttemptOutcome;

    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let request = client.request(operation);
    let binding = request.bind(HOLD).await.unwrap();
    let failure = binding.observe_failure(crate::RequestDeadline::after(HOLD).unwrap());

    binding.report_outcome(AttemptOutcome::Completed);
    failure.fail();
    binding.report_outcome(AttemptOutcome::ServerError);
    binding.report_outcome(AttemptOutcome::OperationFailure);

    assert_eq!(client.circuit_open("primary", operation), Some(false));
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    assert!(request.state.lock().unwrap().rejected.is_empty());
    let next = client.bind(operation, HOLD).await.unwrap();
    assert!(Arc::ptr_eq(binding.cached_connection(), next.cached_connection()));
}

#[tokio::test]
async fn immediate_failures_move_only_affected_published_routes_after_reload() {
    use crate::routed::AttemptOutcome;

    let operation = OperationKind::Authorization;
    for transport_failure in [false, true] {
        let client = distinct_pair();
        let attempt = client.bind(operation, HOLD).await.unwrap();
        let endpoints = client
            .catalog
            .endpoints
            .iter()
            .map(|slot| slot.endpoint.clone())
            .collect();
        let replacement = client.with_endpoints(endpoints).await;
        client.retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");

        if transport_failure {
            attempt
                .observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
                .fail();
        } else {
            attempt.report_outcome(AttemptOutcome::OperationFailure);
        }

        for affected in OperationKind::ALL {
            let expected = if transport_failure || affected == operation {
                "secondary"
            } else {
                "primary"
            };
            assert_eq!(replacement.active_endpoint(affected).await.unwrap().name(), expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn late_failure_updates_live_catalogs_across_two_reloads() {
    let operation = OperationKind::Authorization;
    for retain_primary in [false, true] {
        let original = distinct_pair();
        let primary = original.catalog.endpoints[0].endpoint.clone();
        let secondary = original.catalog.endpoints[1].endpoint.clone();
        original.set_idle_timeout(Duration::from_secs(1)).unwrap();
        let held = original.bind(operation, HOLD).await.unwrap();
        let other_bindings = [
            original
                .bind(OperationKind::Authentication, HOLD)
                .await
                .unwrap(),
            original
                .bind(OperationKind::Accounting, HOLD)
                .await
                .unwrap(),
        ];
        let cutoff = crate::RequestDeadline::after(HOLD).unwrap();
        let intermediate = original
            .with_endpoints(vec![primary.clone(), secondary.clone()])
            .await;
        original.retire_replaced_until(&intermediate, cutoff);
        let endpoints = if retain_primary {
            vec![primary, secondary]
        } else {
            vec![secondary]
        };
        let latest = intermediate.with_endpoints(endpoints).await;
        intermediate.retire_replaced_until(&latest, cutoff);

        held.note_operation_failure().await;

        for catalog in [&original, &intermediate, &latest] {
            assert_eq!(catalog.active_endpoint(operation).await.unwrap().name(), "secondary");
        }
        assert_eq!(
            intermediate
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "primary"
        );
        for binding in other_bindings {
            binding.note_operation_failure().await;
        }
        drop(held);
        tokio::time::advance(Duration::from_secs(1)).await;
        let reason = if retain_primary {
            wait_for_retired(&original, 1).await;
            crate::routed::ConnectionRetirementReason::IdleExpiry
        } else {
            assert!(original.catalog.endpoints[0].state().connection.is_some());
            crate::routed::ConnectionRetirementReason::ConfigurationRemoved
        };
        let primary = original.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(primary.last_retirement.unwrap().reason, reason);
    }
}

#[tokio::test]
async fn transport_failure_on_unproven_connection_opens_circuit() {
    let client = failover_pair();
    let operation = OperationKind::Authorization;
    let first = client
        .bind(operation, Duration::from_secs(30))
        .await
        .unwrap();
    first
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();

    assert!(client.catalog.endpoints[0].circuit(operation).is_open());
    let next = client
        .bind(operation, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(next.endpoint().name(), "secondary");
}
