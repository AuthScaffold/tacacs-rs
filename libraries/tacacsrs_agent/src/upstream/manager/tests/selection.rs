use super::*;

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn test_server_selection_wraps_to_later_server() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let third = Arc::new(FakeConnection {
        address: "server-c:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });

    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (first.address.clone(), Arc::clone(&first)),
        (second.address.clone(), Arc::clone(&second)),
        (third.address.clone(), Arc::clone(&third)),
    ])));

    let state = UpstreamManager::new(
        vec![
            test_server("server-a:49"),
            test_server("server-b:49"),
            test_server("server-c:49"),
        ],
        connector,
        Duration::from_millis(25),
        test_health(),
    );

    let bound = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(bound.attempt().server_address(), "server-c:49");
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn test_connections_open_lazily_in_preference_order() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let third = Arc::new(FakeConnection {
        address: "server-c:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });

    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (first.address.clone(), Arc::clone(&first)),
        (second.address.clone(), Arc::clone(&second)),
        (third.address.clone(), Arc::clone(&third)),
    ])));

    let state = UpstreamManager::new(
        vec![
            test_server("server-a:49"),
            test_server("server-b:49"),
            test_server("server-c:49"),
        ],
        Arc::clone(&connector) as Arc<UpstreamConnector>,
        Duration::from_millis(25),
        test_health(),
    );

    state.warm_connections();

    assert_eq!(connector.connect_attempts_for(&first.address).await, 0);
    assert_eq!(connector.connect_attempts_for(&second.address).await, 0);
    assert_eq!(connector.connect_attempts_for(&third.address).await, 0);

    let bound = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(bound.attempt().server_address(), second.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 1);
    assert_eq!(connector.connect_attempts_for(&second.address).await, 1);
}

#[tokio::test]
async fn operation_failure_does_not_move_other_operation_cursors() {
    let primary = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let backup = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (primary.address.clone(), Arc::clone(&primary)),
        (backup.address.clone(), Arc::clone(&backup)),
    ])));
    let state = UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        connector,
        Duration::from_secs(30),
        test_health(),
    );

    let authentication = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("primary authentication route");
    authentication.note_operation_failure().await;

    let authorization = state
        .bind_server_for_operation(OperationKind::Authorization)
        .await
        .expect("authorization route remains on primary");
    let failed_over_authentication = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("authentication route uses backup");

    assert_eq!(authorization.attempt().server_address(), primary.address);
    assert_eq!(failed_over_authentication.attempt().server_address(), backup.address);
}

#[tokio::test(start_paused = true)]
async fn real_request_recovers_a_higher_priority_operation_route() {
    let primary = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let backup = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (primary.address.clone(), Arc::clone(&primary)),
        (backup.address.clone(), Arc::clone(&backup)),
    ])));
    let state = UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        connector,
        Duration::from_secs(5),
        test_health(),
    );

    let initial = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("initial primary route");
    initial.note_operation_failure().await;
    let fallback = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("fallback route");
    assert_eq!(fallback.attempt().server_address(), backup.address);

    let captured = state
        .capture_request(crate::config::PolicyService::ClientApi, OperationKind::Authentication);
    state.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::default(),
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    tokio::time::advance(Duration::from_secs(5)).await;
    let current = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .unwrap();
    assert_eq!(current.attempt().server_address(), backup.address);
    let recovery = state.bind_request(&captured).await.expect("recovery trial");
    assert_eq!(recovery.attempt().server_address(), primary.address);
    recovery.note_success().await;

    let restored = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("restored primary route");
    assert_eq!(restored.attempt().server_address(), primary.address);
}

#[tokio::test(start_paused = true)]
async fn stale_failure_does_not_invalidate_a_recovered_connection() {
    let primary = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([(
        primary.address.clone(),
        Arc::clone(&primary),
    )])));
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::clone(&connector) as Arc<UpstreamConnector>,
        Duration::from_secs(5),
        test_health(),
    );

    let stale_binding = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("initial binding");
    stale_binding.note_operation_failure().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let recovered = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("recovered binding");
    recovered.note_success().await;

    stale_binding.note_operation_failure().await;
    let current = state
        .bind_server_for_operation(OperationKind::Authentication)
        .await
        .expect("current connection remains available");

    assert_eq!(current.binding.connection_generation(), recovered.binding.connection_generation());
    // An ERROR keeps the shared connection, so recovery reuses it.
    assert_eq!(connector.connect_attempts_for(&primary.address).await, 1);
}

#[tokio::test(start_paused = true)]
async fn known_backoff_rejects_arrivals_without_waiting_behind_a_queue_head() {
    use crate::config::PolicyService;
    use crate::upstream::AdmissionError;

    let connector = Arc::new(FakeConnector::new(HashMap::new()));
    let manager = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector.clone() as Arc<UpstreamConnector>,
        Duration::from_secs(30),
        test_health(),
    );
    let request = || manager.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    let first = request();
    let permit = first.admit(1).await.unwrap();
    let _queued = request().reserve(1).unwrap();
    assert!(permit
        .scope_wire_activation(manager.bind_request(&first))
        .await
        .is_err());
    let now = tokio::time::Instant::now();
    assert!(matches!(request().admit(1).await, Err(AdmissionError::Unavailable { .. })));
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert_eq!(connector.connect_attempts_for("server-a:49").await, 1);
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio synchronization.
async fn aggregate_exhaustion_marks_upstreams_unavailable() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (first.address.clone(), first),
        (second.address.clone(), second),
    ])));
    let health = test_health();
    let state = UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        connector,
        Duration::from_millis(25),
        health.clone(),
    );

    let result = state.bind_server_for_new_session().await;

    assert!(result.is_err());
    assert_eq!(health.snapshot().upstream_availability(), crate::UpstreamAvailability::Unavailable,);
    assert!(health
        .snapshot()
        .degradation_reasons()
        .contains(&crate::DegradationReason::UpstreamsUnavailable));
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio synchronization.
async fn material_server_reload_resets_availability_to_unknown() {
    let connection = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector =
        Arc::new(FakeConnector::new(HashMap::from([(connection.address.clone(), connection)])));
    let health = test_health();
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector,
        Duration::from_millis(25),
        health.clone(),
    );
    state
        .bind_server_for_new_session()
        .await
        .expect("the server must bind");
    assert_eq!(health.snapshot().upstream_availability(), crate::UpstreamAvailability::Available,);

    state
        .reload_servers(vec![test_server("server-a:49"), test_server("server-b:49")])
        .await
        .expect("the reload must succeed");

    assert_eq!(health.snapshot().upstream_availability(), crate::UpstreamAvailability::Unknown,);
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn test_concurrent_failover_coalesces_connection_attempts() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(false),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });

    let connector = Arc::new(
        FakeConnector::new(HashMap::from([
            (first.address.clone(), Arc::clone(&first)),
            (second.address.clone(), Arc::clone(&second)),
        ]))
        .with_connect_delay(Duration::from_millis(25)),
    );

    let state = Arc::new(UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        Arc::clone(&connector) as Arc<UpstreamConnector>,
        Duration::from_millis(200),
        test_health(),
    ));

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let state = Arc::clone(&state);
        tasks.push(tokio::spawn(async move {
            let bound = state.bind_server_for_new_session().await.unwrap();
            bound.attempt().server_address().to_owned()
        }));
    }

    for task in tasks {
        assert_eq!(task.await.unwrap(), second.address);
    }

    assert_eq!(connector.connect_attempts_for(&first.address).await, 1);
    assert_eq!(connector.connect_attempts_for(&second.address).await, 1);
    assert_eq!(
        connector.max_in_flight_connects(),
        2,
        "independent cold pools can initialize concurrently"
    );
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks.
async fn shutdown_suppresses_only_delivered_connection_failures() {
    struct FailingJoinConnector {
        connection: Arc<FakeConnection>,
        error: fn() -> anyhow::Error,
    }

    #[async_trait]
    impl tacacsrs_networking::routed::EndpointConnector for FailingJoinConnector {
        type Connection = dyn crate::upstream::UpstreamConnection;
        type Attempt = dyn crate::upstream::UpstreamAttempt;

        fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
            Arc::clone(connection).start_attempt()
        }
        fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
            connection.shared_transport_epoch()
        }
        fn transport_failure_origin(
            &self,
            connection: &Self::Connection,
        ) -> Option<tacacsrs_networking::TransportOrigin> {
            connection.transport_failure_origin()
        }

        async fn connect(
            &self,
            _: tacacsrs_networking::PreparedEndpoint,
            _: OperationKind,
        ) -> anyhow::Result<Arc<Self::Connection>> {
            Ok(self.connection.clone())
        }

        async fn retire(&self, _: &Self::Connection) {}

        fn close(&self, connection: &Self::Connection) {
            connection.close();
        }

        async fn close_and_join(
            &self,
            connection: &Self::Connection,
            _: tacacsrs_networking::RequestDeadline,
        ) -> anyhow::Result<()> {
            connection.close();
            Err((self.error)())
        }
    }

    async fn shutdown_with(error: fn() -> anyhow::Error) -> anyhow::Result<()> {
        let state = UpstreamManager::from_connector(
            vec![Arc::new(test_server("server-a:49"))],
            PreparedProxyPolicy::unobfuscated(),
            RuntimePolicy::default(),
            FailingJoinConnector {
                connection: Arc::new(FakeConnection {
                    address: "server-a:49".to_owned(),
                    usable: AtomicBool::new(true),
                    fail_next_request: AtomicBool::new(false),
                }),
                error,
            },
            test_health(),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap();
        let _bound = state.bind_server_for_new_session().await.unwrap();
        state
            .close_and_join(tacacsrs_networking::RequestDeadline::after(Duration::ZERO).unwrap())
            .await
    }

    shutdown_with(|| {
        anyhow::anyhow!("failed to read TACACS+ packet header")
            .context(tacacsrs_networking::ConnectionFailure)
    })
    .await
    .unwrap();

    let error = shutdown_with(|| anyhow::anyhow!("join upstream driver"))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "join upstream driver");
}
