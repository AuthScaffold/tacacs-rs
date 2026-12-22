use super::*;

#[tokio::test(start_paused = true)]
async fn server_deadline_during_transport_setup_is_a_connection_failure() {
    use crate::routed::classify_anyhow_exchange_error;

    let client = controlled_client(ControlledConnector {
        connecting: std::sync::atomic::AtomicBool::new(true),
        ..ControlledConnector::default()
    });
    let op = OperationKind::Authorization;
    let setup = client.bind(op, HOLD).await.unwrap();
    let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let server_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let result = setup
        .run_exchange_deadlines(
            caller_deadline,
            server_deadline,
            classify_anyhow_exchange_error,
            |_| async { std::future::pending::<anyhow::Result<()>>().await },
        )
        .await;
    assert!(result.is_err());
    drop(setup);
    tokio::task::yield_now().await;

    let slot = &client.catalog.endpoints[0];
    for operation in OperationKind::ALL {
        assert!(
            slot.circuit(operation).is_open(),
            "setup expiry must open every operation's circuit, not only {operation:?}"
        );
    }
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
    let diagnostics = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        diagnostics.reconnect.blocked_by,
        Some(crate::routed::ReconnectBlockReason::ConnectionBackoff),
        "setup expiry must start the endpoint-wide reconnect backoff"
    );
}

#[tokio::test(start_paused = true)]
async fn deferred_setup_timeout_opens_only_the_current_operation_circuit() {
    use crate::{DeadlineElapsed, RequestDeadline};
    use crate::single_connect::SharedConnectionCache;
    use crate::transport_observation::{PendingConnect, SetupProgress};

    enum Case {
        Current,
        EarlierCaller,
        Abandoned,
        AbandonedAfterObservation,
        OwnerExpiredWhilePublishing,
        ReplacedTransport,
        NewCircuitRevision,
        RecordedTransportFailure,
    }

    for case in [
        Case::Current,
        Case::EarlierCaller,
        Case::Abandoned,
        Case::AbandonedAfterObservation,
        Case::OwnerExpiredWhilePublishing,
        Case::ReplacedTransport,
        Case::NewCircuitRevision,
        Case::RecordedTransportFailure,
    ] {
        let client = controlled_client(ControlledConnector::default());
        let operation = OperationKind::Accounting;
        let bound = client.bind(operation, HOLD).await.unwrap();
        let cache = Arc::new(SharedConnectionCache::default());
        let slot = Arc::<PendingConnect>::default();
        let owner_budget =
            matches!(case, Case::AbandonedAfterObservation | Case::OwnerExpiredWhilePublishing)
                .then(|| {
                    RequestDeadline::after(Duration::from_secs(5))
                        .unwrap()
                        .into()
                });
        let setup = SetupProgress::shared(&cache, &slot, owner_budget);
        setup
            .start(client.connector.transport_source.current_origin())
            .unwrap();
        let publish = setup.hold_ready_poll();
        let completed_at = tokio::time::Instant::now();
        let server = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        let caller = if matches!(case, Case::EarlierCaller) {
            RequestDeadline::after(Duration::from_secs(5)).unwrap()
        } else {
            server
        };
        let mut exchange = Box::pin(bound.run_exchange_deadlines(
            caller,
            server,
            crate::routed::classify_anyhow_exchange_error,
            |_| std::future::pending::<anyhow::Result<()>>(),
        ));
        assert!(futures::poll!(&mut exchange).is_pending());
        if matches!(case, Case::Abandoned) {
            tokio::time::advance(Duration::from_secs(1)).await;
            setup.cancel(true);
        }
        tokio::time::advance(server.remaining()).await;
        assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
        drop(bound);
        assert_eq!(client.circuit_open("primary", operation), Some(false));

        match case {
            Case::AbandonedAfterObservation => setup.cancel(true),
            Case::ReplacedTransport => {
                let _new_origin = client.connector.transport_source.advance();
            }
            Case::NewCircuitRevision => {
                let circuit = client.catalog.endpoints[0].circuit(operation);
                circuit.open();
                assert!(circuit
                    .try_begin_recovery(Duration::ZERO)
                    .unwrap()
                    .succeed()
                    .is_some());
            }
            Case::RecordedTransportFailure => client.connector.set_transport_failed(true),
            _ => {}
        }
        publish(completed_at);

        for observed in OperationKind::ALL {
            assert_eq!(
                client.circuit_open("primary", observed),
                Some(matches!(case, Case::Current) && observed == operation),
            );
        }
        assert!(client
            .endpoint_diagnostics(HOLD)
            .next()
            .unwrap()
            .last_retirement
            .is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn deferred_setup_timeout_follows_the_published_retained_endpoint() {
    use crate::{DeadlineElapsed, RequestDeadline};
    use crate::single_connect::SharedConnectionCache;
    use crate::transport_observation::{PendingConnect, SetupProgress};

    enum Case {
        Retained,
        SettledBeforePublication,
        Removed,
        Replaced,
    }

    for case in [
        Case::Retained,
        Case::SettledBeforePublication,
        Case::Removed,
        Case::Replaced,
    ] {
        let prepared = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        );
        let unrelated = Endpoint::new("other", prepared.clone(), [OperationKind::Authorization]);
        let primary = Endpoint::new("primary", prepared.clone(), OperationKind::ALL);
        let backup = Endpoint::new("backup", prepared.clone(), OperationKind::ALL);
        let client = RoutedClient::with_connector(
            vec![unrelated, primary.clone(), backup.clone()],
            ControlledConnector::default(),
        );
        let old_catalog = Arc::downgrade(&client.catalog);
        let old_slot = Arc::clone(&client.catalog.endpoints[1]);
        let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert_eq!(bound.index(), 1);

        let cache = Arc::new(SharedConnectionCache::default());
        let slot = Arc::<PendingConnect>::default();
        let setup = SetupProgress::shared(&cache, &slot, None);
        setup
            .start(client.connector.transport_source.current_origin())
            .unwrap();
        let mut settle = Some(setup.hold_ready_poll());
        let completed_at = tokio::time::Instant::now();
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let mut exchange = Box::pin(bound.run_exchange_deadlines(
            deadline,
            deadline,
            crate::routed::classify_anyhow_exchange_error,
            |_| std::future::pending::<anyhow::Result<()>>(),
        ));
        assert!(futures::poll!(&mut exchange).is_pending());
        tokio::time::advance(deadline.remaining()).await;
        assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
        drop(bound);
        assert_eq!(client.circuit_open("primary", OperationKind::Accounting), Some(false));

        let endpoints = match case {
            Case::Retained | Case::SettledBeforePublication => vec![primary, backup],
            Case::Removed => vec![backup],
            Case::Replaced => vec![
                Endpoint::new("primary", prepared, OperationKind::ALL),
                backup,
            ],
        };
        let replacement = client.with_endpoints(endpoints).await;
        if matches!(case, Case::SettledBeforePublication) {
            settle.take().unwrap()(completed_at);
        }
        client.retire_replaced_until(&replacement, RequestDeadline::after(HOLD).unwrap());
        let newest = if matches!(case, Case::Retained) {
            let endpoints = replacement
                .catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect();
            let newest = replacement.with_endpoints(endpoints).await;
            replacement.retire_replaced_until(&newest, RequestDeadline::after(HOLD).unwrap());
            newest
        } else {
            replacement.clone()
        };
        drop(client);
        assert!(old_catalog.upgrade().is_none());
        if let Some(settle) = settle {
            settle(completed_at);
        }

        let retained = matches!(case, Case::Retained | Case::SettledBeforePublication);
        for operation in OperationKind::ALL {
            let on_hold = retained && operation == OperationKind::Accounting;
            assert_eq!(old_slot.circuit(operation).is_open(), on_hold);
            assert_eq!(
                replacement.circuit_open("primary", operation),
                (!matches!(case, Case::Removed)).then_some(on_hold),
            );
        }
        let active = replacement
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap();
        assert_eq!(
            active.name(),
            if matches!(case, Case::Replaced) {
                "primary"
            } else {
                "backup"
            }
        );
        assert_eq!(
            newest
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            active.name()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn caller_first_inner_timeout_and_late_poll_preserve_connection_and_circuit() {
    use std::future::Future;
    use std::task::Poll;

    use crate::routed::classify_anyhow_exchange_error;

    let client = distinct_pair();
    let op = OperationKind::Accounting;

    // Unproven backup connection: inner exchange enforces exec_deadline and returns Ok(Err(TimedOut))
    // right as caller_deadline expires while server_deadline still has time left.
    let unproven = client.bind(op, HOLD).await.unwrap();
    let initial_gen = unproven.connection_generation();
    let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let server_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let result: Result<Result<(), crate::FixedExchangeError>, crate::DeadlineElapsed> = unproven
        .run_exchange_deadlines(
            caller_deadline,
            server_deadline,
            crate::FixedExchangeError::exchange_failure,
            |exec_deadline| async move {
                let Err(elapsed) = exec_deadline
                    .deadline()
                    .run(tokio::time::sleep(Duration::from_secs(10)))
                    .await
                else {
                    unreachable!();
                };
                Err(crate::FixedExchangeError::outcome_unknown(elapsed))
            },
        )
        .await;
    assert!(matches!(result, Ok(Err(_))));
    assert!(
        !client.catalog.endpoints[0].circuit(op).is_open(),
        "caller-first inner timeout must not open an unproven backup circuit"
    );
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

    // Proven backup connection: inner timeout and late poll past both deadlines keep the
    // shared connection attached and circuit closed.
    unproven.note_success().await;
    let proven = client.bind(op, HOLD).await.unwrap();
    assert_eq!(proven.connection_generation(), initial_gen);

    let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let server_deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let late_exchange = proven.run_exchange_deadlines(
        caller_deadline,
        server_deadline,
        classify_anyhow_exchange_error,
        |_| async { std::future::pending::<anyhow::Result<()>>().await },
    );
    tokio::pin!(late_exchange);
    std::future::poll_fn(|cx| {
        assert!(late_exchange.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // Advance past BOTH caller_deadline (1s) and server_deadline (2s) before polling again.
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(late_exchange.await.is_err());
    assert!(
        !client.catalog.endpoints[0].circuit(op).is_open(),
        "resuming after both deadlines must not blame the server when caller_deadline came first"
    );
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    let rebound = client.bind(op, HOLD).await.unwrap();
    assert_eq!(rebound.connection_generation(), initial_gen);

    // Upstream transport failure before caller_deadline still detaches the connection.
    let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let server_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let transport_err: Result<anyhow::Result<()>, crate::DeadlineElapsed> = rebound
        .run_exchange_deadlines(
            caller_deadline,
            server_deadline,
            classify_anyhow_exchange_error,
            |_| async { Err(anyhow::anyhow!("upstream reset")) },
        )
        .await;
    assert!(matches!(transport_err, Ok(Err(_))));
    tokio::task::yield_now().await;
    let reconnected = client.bind(op, HOLD).await.unwrap();
    assert_eq!(reconnected.endpoint().name(), "secondary");
    assert!(!Arc::ptr_eq(reconnected.cached_connection(), rebound.cached_connection()));
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
}

#[tokio::test(start_paused = true)]
async fn deferred_setup_timeout_settles_grace_period_catalog_across_two_reloads_after_removal() {
    use crate::{DeadlineElapsed, RequestDeadline};
    use crate::single_connect::SharedConnectionCache;
    use crate::transport_observation::{PendingConnect, SetupProgress};

    let original = distinct_pair();
    original.set_idle_timeout(Duration::from_secs(1)).unwrap();
    let primary_endpoint = original.catalog.endpoints[0].endpoint.clone();
    let secondary_endpoint = original.catalog.endpoints[1].endpoint.clone();
    let primary_slot = Arc::clone(&original.catalog.endpoints[0]);
    let old_catalog = Arc::downgrade(&original.catalog);

    // Move Authentication and Authorization off primary so Accounting is the sole active route on primary.
    for op in [OperationKind::Authentication, OperationKind::Authorization] {
        original
            .bind(op, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
    }

    let bound = original
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap();
    assert_eq!(bound.endpoint().name(), "primary");
    let cache = Arc::new(SharedConnectionCache::default());
    let pending_slot = Arc::<PendingConnect>::default();
    let setup = SetupProgress::shared(&cache, &pending_slot, None);
    setup
        .start(original.connector.transport_source.current_origin())
        .unwrap();
    let settle = setup.hold_ready_poll();
    let completed_at = tokio::time::Instant::now();
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let mut exchange = Box::pin(bound.run_exchange_deadlines(
        deadline,
        deadline,
        crate::routed::classify_anyhow_exchange_error,
        |_| std::future::pending::<anyhow::Result<()>>(),
    ));
    assert!(futures::poll!(&mut exchange).is_pending());
    tokio::time::advance(deadline.remaining()).await;
    assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
    drop(bound);

    // Reload 1 keeps primary; Reload 2 removes primary while intermediate stays live in its grace period.
    let cutoff = RequestDeadline::after(HOLD).unwrap();
    let intermediate = original
        .with_endpoints(vec![primary_endpoint, secondary_endpoint.clone()])
        .await;
    original.retire_replaced_until(&intermediate, cutoff);
    let latest = intermediate.with_endpoints(vec![secondary_endpoint]).await;
    intermediate.retire_replaced_until(&latest, cutoff);
    drop(original);
    assert!(old_catalog.upgrade().is_none());
    assert_eq!(
        intermediate
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap()
            .name(),
        "primary"
    );

    settle(completed_at);

    assert!(primary_slot.circuit(OperationKind::Accounting).is_open());
    assert_eq!(
        intermediate
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap()
            .name(),
        "secondary"
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_retired(&intermediate, 1).await;
    let state = primary_slot.state();
    assert!(state.connection.is_none());
    assert_eq!(
        state.last_retirement.unwrap().reason,
        crate::routed::ConnectionRetirementReason::ConfigurationRemoved
    );
}

#[tokio::test(start_paused = true)]
async fn paired_immediate_and_deferred_setup_timeouts_match_and_differ_from_session_timeout() {
    use crate::{DeadlineElapsed, RequestDeadline};
    use crate::single_connect::SharedConnectionCache;
    use crate::transport_observation::{PendingConnect, SetupProgress};

    // Hold setup completion timestamp, deadline, and pre-existing failure evidence constant,
    // varying only whether setup completion publishes before or after the server deadline.
    for publish_before_deadline in [true, false] {
        let client = distinct_pair();
        for op in [OperationKind::Authentication, OperationKind::Authorization] {
            client
                .bind(op, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }

        let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert_eq!(bound.endpoint().name(), "primary");
        let cache = Arc::new(SharedConnectionCache::default());
        let pending_slot = Arc::<PendingConnect>::default();
        let setup = SetupProgress::shared(&cache, &pending_slot, None);
        setup
            .start(client.connector.transport_source.current_origin())
            .unwrap();
        let publish = setup.hold_ready_poll();
        let started_at = tokio::time::Instant::now();
        let completed_at = started_at + Duration::from_secs(1);
        let deadline = RequestDeadline::at(started_at + Duration::from_secs(5));
        let mut exchange = Box::pin(bound.run_exchange_deadlines(
            deadline,
            deadline,
            crate::routed::classify_anyhow_exchange_error,
            |_| std::future::pending::<anyhow::Result<()>>(),
        ));
        assert!(futures::poll!(&mut exchange).is_pending());

        if publish_before_deadline {
            tokio::time::advance(Duration::from_secs(1)).await;
            publish(completed_at);
            tokio::time::advance(Duration::from_secs(4)).await;
            assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
            drop(bound);
        } else {
            tokio::time::advance(Duration::from_secs(5)).await;
            assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
            drop(bound);
            publish(completed_at);
        }

        let primary = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(primary.last_retirement, None);
        assert!(primary.reconnect.allowed);
        assert!(primary.operations[OperationKind::Accounting.index()].on_hold);
        assert_eq!(
            primary.operations[OperationKind::Accounting.index()].recent_failure,
            None,
            "setup-phase timely timeout must remain operation-only regardless of publication timing"
        );
        for op in [OperationKind::Authentication, OperationKind::Authorization] {
            assert!(!primary.operations[op.index()].on_hold);
            assert_eq!(client.active_endpoint(op).await.unwrap().name(), "primary");
        }
        assert_eq!(
            client
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "secondary"
        );
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    }

    // By contrast, an established session-phase timeout with the same prior ServerError
    // evidence contributes ServerTimeout evidence and retires the shared generation.
    let session_client = distinct_pair();
    for op in [OperationKind::Authentication, OperationKind::Authorization] {
        session_client
            .bind(op, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
    }
    let session_bound = session_client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap();
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let result = session_bound
        .run_exchange_deadlines(
            deadline,
            deadline,
            crate::routed::classify_anyhow_exchange_error,
            |_| std::future::pending::<anyhow::Result<()>>(),
        )
        .await;
    assert!(matches!(result, Err(DeadlineElapsed { .. })));
    drop(session_bound);
    wait_for_retired(&session_client, 1).await;
    let primary = session_client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        primary.last_retirement.map(|record| record.reason),
        Some(crate::routed::ConnectionRetirementReason::AggregateFailure)
    );
}
