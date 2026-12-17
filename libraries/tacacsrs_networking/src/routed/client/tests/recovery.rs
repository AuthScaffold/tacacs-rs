use super::*;

#[tokio::test]
async fn stale_failure_guard_cannot_invalidate_recovered_connection() {
    let client = controlled_client(ControlledConnector::default());
    let circuit = || {
        client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open()
    };
    let stale = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let first = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let expired = crate::RequestDeadline::after(Duration::ZERO).unwrap();
    let delayed = stale.observe_failure(expired);
    drop(first.observe_failure(expired));
    assert!(circuit());
    let recovered = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    // A timeout keeps the shared connection for other packet types.
    assert_eq!(first.connection_generation(), recovered.connection_generation());
    recovered.note_success().await;
    assert!(!circuit());
    drop(delayed);
    assert!(!circuit());
    let next = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(next.connection_generation(), recovered.connection_generation());
    assert!(Arc::ptr_eq(next.cached_connection(), recovered.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn cancelled_failure_guard_keeps_circuit_closed() {
    let client = controlled_client(ControlledConnector::default());
    let bound = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    drop(bound.observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap()));
    assert!(!client.catalog.endpoints[0]
        .operation(OperationKind::Accounting)
        .circuit
        .is_open());
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

    bound
        .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
        .fail();
    assert!(client.catalog.endpoints[0]
        .operation(OperationKind::Accounting)
        .circuit
        .is_open());
}

#[tokio::test]
async fn only_server_is_used_as_last_resort_and_success_closes_circuit() {
    let client = controlled_client(ControlledConnector::default());
    let circuit = || {
        client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open()
    };
    let first = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    first.note_operation_failure().await;
    assert!(circuit());

    let last_resort = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(first.cached_connection(), last_resort.cached_connection()));
    assert!(circuit());
    last_resort.note_success().await;
    assert!(!circuit());
}

#[tokio::test]
async fn intermediate_reply_releases_recovery_admission_without_clearing_circuit() {
    let client = controlled_client(ControlledConnector::default());
    let circuit = || {
        client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open()
    };
    let first = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    first.note_operation_failure().await;
    let challenge = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    challenge.note_intermediate_reply();

    assert!(circuit(), "a challenge does not clear failure evidence");
    let next = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .expect("another request can acquire the released trial");
    assert!(circuit());
    challenge.note_success().await;
    assert!(circuit(), "an old completion cannot resolve a newer trial");
    next.note_success().await;
    assert!(!circuit());
}

#[tokio::test]
async fn multi_prompt_recovery_restores_the_preferred_server() {
    let client = distinct_pair();
    let operation = OperationKind::Authentication;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let backup = client.bind(operation, HOLD).await.unwrap();
    assert_eq!(backup.endpoint().name(), "secondary");
    backup.note_success().await;

    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(trial.endpoint().name(), "primary");
    trial.note_intermediate_reply();
    trial.note_intermediate_reply();
    assert!(client.circuit_open("primary", operation).unwrap());

    trial.note_success().await;
    assert!(!client.circuit_open("primary", operation).unwrap());
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
}

#[tokio::test]
async fn released_trial_failure_cannot_overwrite_a_newer_trial() {
    #[derive(Clone, Copy)]
    enum Kind {
        ServerError,
        OperationFailure,
        ServerTimeout,
    }

    for kind in [
        Kind::ServerError,
        Kind::OperationFailure,
        Kind::ServerTimeout,
    ] {
        let client = distinct_pair();
        let operation = OperationKind::Authentication;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let challenged = client.bind(operation, Duration::ZERO).await.unwrap();
        challenged.note_intermediate_reply();
        let newer = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(newer.endpoint().name(), "primary");

        match kind {
            Kind::ServerError => challenged.note_server_error().await,
            Kind::OperationFailure => challenged.note_operation_failure().await,
            Kind::ServerTimeout => drop(
                challenged.observe_failure(crate::RequestDeadline::at(tokio::time::Instant::now())),
            ),
        }
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
        assert!(client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .trial_active());
        newer.note_success().await;
        assert_eq!(client.circuit_open("primary", operation), Some(false));
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }
}

#[tokio::test]
async fn last_resort_success_does_not_close_newer_failure() {
    let client = controlled_client(ControlledConnector::default());
    let first = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    first.note_operation_failure().await;
    let stale = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    stale.note_operation_failure().await;
    let current = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    stale.note_success().await;
    let state = client.catalog.endpoints[0].operation(OperationKind::Accounting);
    assert!(state.circuit.is_open());
    current.note_success().await;
    assert!(!state.circuit.is_open());
}

#[tokio::test]
async fn healthy_alternative_is_preferred_over_open_circuit() {
    let endpoint = |name| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let client = RoutedClient::with_connector(
        vec![endpoint("primary"), endpoint("secondary")],
        ControlledConnector::default(),
    );
    let primary = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(primary.endpoint().name(), "primary");
    primary.note_operation_failure().await;
    for _ in 0..3 {
        let next = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(next.endpoint().name(), "secondary");
        next.note_success().await;
    }
}

#[tokio::test]
async fn own_connection_failure_does_not_suppress_completed_fallback() {
    let pair = distinct_pair();
    let mut endpoints = pair
        .catalog
        .endpoints
        .iter()
        .map(|slot| slot.endpoint.clone())
        .collect::<Vec<_>>();
    endpoints.push(Endpoint::new(
        "third",
        PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.3:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    ));
    let client = pair.with_endpoints(endpoints).await;
    pair.retire_replaced(&client).await;
    *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
    let request = client.request(OperationKind::Authorization);
    let second = request.bind(HOLD).await.unwrap();
    assert_eq!(second.endpoint().name(), "secondary");
    second.note_server_error().await;
    let third = request.bind(HOLD).await.unwrap();
    assert_eq!(third.endpoint().name(), "third");
    third.note_success().await;
    assert_eq!(
        client
            .active_endpoint(OperationKind::Authorization)
            .await
            .unwrap()
            .name(),
        "third"
    );
    assert!(client
        .circuit_open("secondary", OperationKind::Authorization)
        .unwrap());
}

#[tokio::test]
async fn stale_recovery_success_cannot_promote_an_open_circuit() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let initial = client.bind(operation, HOLD).await.unwrap();
    initial.note_operation_failure().await;
    let backup = client.bind(operation, HOLD).await.unwrap();
    backup.note_success().await;
    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    client.catalog.endpoints[0]
        .operation(operation)
        .circuit
        .open();
    trial.note_success().await;
    assert!(client.circuit_open("primary", operation).unwrap());
    assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
    assert!(client.catalog.endpoints[1].state().connection.is_some());
}

#[tokio::test]
async fn last_resort_cannot_bypass_an_active_recovery_trial() {
    let client = controlled_client(ControlledConnector::default());
    let operation = OperationKind::Authorization;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    let pending = client.bind(operation, HOLD);
    tokio::pin!(pending);
    assert!(futures::poll!(pending.as_mut()).is_pending());
    trial.note_success().await;
    assert!(pending.await.is_ok());
}

#[tokio::test]
async fn waiting_request_retries_when_either_recovery_trial_finishes() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    client
        .bind_excluding(operation, HOLD, &[1])
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    client
        .bind_excluding(operation, HOLD, &[0])
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let _primary_trial = client.bind(operation, Duration::ZERO).await.unwrap();
    let backup_trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(backup_trial.endpoint().name(), "secondary");

    let waiting = client.bind(operation, HOLD);
    tokio::pin!(waiting);
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    backup_trial.note_success().await;
    let Poll::Ready(Ok(binding)) = futures::poll!(waiting.as_mut()) else {
        panic!("the second trial made an endpoint usable");
    };
    assert_eq!(binding.endpoint().name(), "secondary");
}

#[tokio::test(start_paused = true)]
async fn ordered_retry_can_wait_for_an_untried_recovery_trial() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    client
        .bind_excluding(operation, HOLD, &[0])
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let trial = client.bind(operation, Duration::ZERO).await.unwrap();
    assert_eq!(trial.endpoint().name(), "secondary");
    let request = client.request(operation);
    let initial = request.bind(HOLD).await.unwrap();
    assert_eq!(initial.endpoint().name(), "primary");
    initial.note_server_error().await;

    assert!(request.has_untried());
    let retry = request.bind(HOLD);
    tokio::pin!(retry);
    assert!(futures::poll!(retry.as_mut()).is_pending());
    trial.note_success().await;
    let Poll::Ready(Ok(binding)) = futures::poll!(retry.as_mut()) else {
        panic!("the alternate became usable after its recovery trial");
    };
    assert_eq!(binding.endpoint().name(), "secondary");
}

#[tokio::test]
async fn bind_retries_when_a_trial_finishes_during_selection() {
    let pair = distinct_pair();
    let client = RoutedClient::with_connector(
        pair.catalog
            .endpoints
            .iter()
            .map(|slot| slot.endpoint.clone())
            .collect(),
        ControlledConnector {
            block_first: true,
            fail_first: true,
            ..Default::default()
        },
    );
    let operation = OperationKind::Authorization;
    let circuit = &client.catalog.endpoints[0].operation(operation).circuit;
    circuit.open();
    let trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
    let waiting = client.bind(operation, HOLD);
    tokio::pin!(waiting);
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    client.connector.entered.notified().await;

    assert!(trial.succeed().is_some());
    client.connector.release.notify_one();
    let binding = waiting.await.unwrap();
    assert_eq!(binding.endpoint().name(), "primary");
}

#[tokio::test(start_paused = true)]
async fn untried_endpoints_exclude_expired_catalog_entries_and_closed_clients() {
    let client = distinct_pair();
    let operation = OperationKind::Authorization;
    let request = client.request(operation);
    assert_eq!(request.bind(HOLD).await.unwrap().endpoint().name(), "primary");
    let replacement = client
        .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
        .await;
    let cutoff = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    client.retire_replaced_until(&replacement, cutoff);
    assert!(request.has_untried(), "the backup is still usable before the cutoff");

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!request.has_untried(), "the retired backup cannot receive a retry");
    let new_request = replacement.request(operation);
    assert!(new_request.has_untried());
    replacement.close();
    assert!(!new_request.has_untried());
}

#[tokio::test]
async fn closing_the_client_wakes_a_last_resort_trial_waiter() {
    let client = controlled_client(ControlledConnector::default());
    let operation = OperationKind::Authorization;
    client
        .bind(operation, HOLD)
        .await
        .unwrap()
        .note_operation_failure()
        .await;
    let _trial = client.bind(operation, Duration::ZERO).await.unwrap();
    let pending = client.bind(operation, HOLD);
    tokio::pin!(pending);
    assert!(futures::poll!(pending.as_mut()).is_pending());
    client.close();
    assert!(pending.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn active_and_released_trial_errors_restart_recovery_interval_and_use_healthy_alternate() {
    for released_by_challenge in [false, true] {
        let client = distinct_pair();
        let operation = OperationKind::Authentication;
        let primary_initial = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(primary_initial.endpoint().name(), "primary");
        primary_initial.note_operation_failure().await;

        // Warm secondary and ensure other operations remain isolated on primary.
        let secondary_warm = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(secondary_warm.endpoint().name(), "secondary");
        secondary_warm.note_success().await;
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "primary"
        );

        tokio::time::advance(HOLD).await;

        let trial_request = client.request(operation);
        let trial = trial_request.bind(HOLD).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        if released_by_challenge {
            trial.note_intermediate_reply();
        }
        trial.note_server_error().await;
        if !released_by_challenge {
            let fallback = trial_request.bind(HOLD).await.unwrap();
            assert_eq!(fallback.endpoint().name(), "secondary");
            fallback.note_success().await;
        }
        drop(trial);

        let primary_snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        let auth_snapshot = &primary_snapshot.operations[operation.index()];
        assert!(auth_snapshot.on_hold);
        assert!(!auth_snapshot.trial_in_progress);
        assert_eq!(auth_snapshot.recovery_eligible_in, Some(HOLD));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "primary"
        );

        // Subsequent requests before the restarted interval use the healthy alternate.
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..3 {
            let next = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(next.endpoint().name(), "secondary");
            next.note_success().await;
        }

        // Once the restarted interval elapses, primary becomes eligible for recovery again.
        tokio::time::advance(HOLD - Duration::from_secs(1)).await;
        let recovered = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(recovered.endpoint().name(), "primary");
        recovered.note_success().await;
        assert_eq!(client.circuit_open("primary", operation), Some(false));
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }
}

#[tokio::test(start_paused = true)]
async fn fenced_stale_trial_observations_release_admission_without_restarting_recovery_timer() {
    #[derive(Clone, Copy)]
    enum StaleFence {
        FixedOriginReplacedGeneration,
        ReplacedTransportEpoch,
    }

    #[derive(Clone, Copy)]
    enum StaleOutcome {
        ServerError,
        OperationFailure,
        TransportFailure,
        ServerDeadline,
    }

    for fence in [
        StaleFence::FixedOriginReplacedGeneration,
        StaleFence::ReplacedTransportEpoch,
    ] {
        for released_by_challenge in [false, true] {
            for outcome in [
                StaleOutcome::ServerError,
                StaleOutcome::OperationFailure,
                StaleOutcome::TransportFailure,
                StaleOutcome::ServerDeadline,
            ] {
                let connector = ControlledConnector {
                    fixed_origin: std::sync::atomic::AtomicBool::new(matches!(
                        fence,
                        StaleFence::FixedOriginReplacedGeneration
                    )),
                    ..Default::default()
                };
                let endpoint = |name, host| {
                    Endpoint::new(
                        name,
                        PreparedEndpoint::new(
                            crate::ServerAddress::new(host, 49).unwrap(),
                            crate::PreparedTransport::Tcp,
                            false,
                            None,
                            ConnectOptions::default(),
                        ),
                        OperationKind::ALL,
                    )
                };
                let primary = endpoint("primary", "127.0.0.1");
                let secondary = endpoint("secondary", "127.0.0.2");
                let client = RoutedClient::with_connector(
                    vec![primary.clone(), secondary.clone()],
                    connector,
                );
                let operation = OperationKind::Authorization;

                client
                    .bind(operation, HOLD)
                    .await
                    .unwrap()
                    .note_operation_failure()
                    .await;
                tokio::time::advance(HOLD).await;

                let stale_trial = client.bind(operation, HOLD).await.unwrap();
                assert_eq!(stale_trial.endpoint().name(), "primary");
                if released_by_challenge {
                    stale_trial.note_intermediate_reply();
                }

                let _gen2_guard = match fence {
                    StaleFence::FixedOriginReplacedGeneration => {
                        // Detach generation 1 on the same EndpointSlot via configuration removal
                        // without calling circuit.open(), then connect generation 2 on Accounting.
                        let without_primary = client.with_endpoints(vec![secondary.clone()]).await;
                        client.retire_replaced(&without_primary).await;
                        let gen2 = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
                        assert_eq!(gen2.endpoint().name(), "primary");
                        assert_eq!(gen2.connection_generation(), 2);
                        Some(gen2)
                    }
                    StaleFence::ReplacedTransportEpoch => {
                        let _new_epoch = client.connector.transport_source.advance();
                        None
                    }
                };

                tokio::time::advance(Duration::from_secs(1)).await;

                match outcome {
                    StaleOutcome::ServerError => stale_trial.note_server_error().await,
                    StaleOutcome::OperationFailure => {
                        stale_trial.note_operation_failure().await;
                    }
                    StaleOutcome::TransportFailure => {
                        stale_trial
                            .observe_failure(
                                crate::RequestDeadline::after(Duration::from_secs(60)).unwrap(),
                            )
                            .fail();
                    }
                    StaleOutcome::ServerDeadline => {
                        drop(stale_trial.observe_failure(crate::RequestDeadline::at(
                            tokio::time::Instant::now(),
                        )));
                    }
                }
                drop(stale_trial);

                let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
                let op_snapshot = &snapshot.operations[operation.index()];
                assert!(op_snapshot.on_hold);
                assert!(
                    !op_snapshot.trial_in_progress,
                    "an ignored or fenced outcome must still release unconsumed trial admission on drop"
                );
                assert_eq!(
                    op_snapshot.recovery_eligible_in,
                    Some(Duration::ZERO),
                    "a fenced stale observation must not restart opened_at"
                );

                // Generation 2 (or the new epoch) can immediately run its due recovery trial.
                let fresh_trial = client.bind(operation, HOLD).await.unwrap();
                assert_eq!(fresh_trial.endpoint().name(), "primary");
                fresh_trial.note_success().await;
                assert_eq!(client.circuit_open("primary", operation), Some(false));
            }
        }
    }
}
