use super::*;

#[test]
fn materialized_secret_changes_generated_server_equality() {
    let first = materialized_server(b"first-secret-material");
    let replacement = materialized_server(b"replacement-secret");
    assert_ne!(first, replacement);
}

#[tokio::test]
async fn caller_expiry_is_not_an_upstream_failure() {
    use tacacsrs_logging::{FailureOutcome, FaultCode};
    use crate::config::PolicyService;

    let manager = UpstreamManager::new(
        vec![test_server("primary:49")],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(1),
        test_health(),
    );
    let runtime = manager.current_runtime();
    let server = &runtime.server_set.servers[0];
    for service in [PolicyService::ClientApi, PolicyService::TacacsProxy] {
        for (fault, outcome) in [
            (FaultCode::RequestDeadlineElapsed, FailureOutcome::FailoverRescued),
            (FaultCode::ServerTimeout, FailureOutcome::TerminalFailure),
        ] {
            server.record_failure(
                service,
                1,
                OperationKind::Accounting,
                fault,
                outcome,
                &"elapsed",
            );
        }
    }
    let mut buckets = Vec::new();
    server
        .failure_rollup
        .drain_suppressed(|b| buckets.push((b.fault, b.total, b.failover_rescued)));
    assert_eq!(buckets.len(), 2);
    assert!(buckets.contains(&(FaultCode::ServerTimeout, 2, 0)));
    assert!(buckets.contains(&(FaultCode::RequestDeadlineElapsed, 2, 0)));
}

#[tokio::test]
async fn operational_statistics_follow_published_endpoint_identity() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = test_server(&listener.local_addr().unwrap().to_string());
    drop(listener);
    let state = UpstreamManager::new(
        vec![server.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(1),
        test_health(),
    );
    let first = state.statistics();
    let original_runtime = state.current_runtime();
    let old_endpoint = original_runtime.server_set.servers[0]
        .endpoint
        .prepared()
        .clone();
    state.reload_servers(vec![server.clone()]).await.unwrap();
    assert_eq!(state.statistics().servers[0].counter_epoch, first.servers[0].counter_epoch);
    let mut changed = server.clone();
    changed.timeout += 1;
    state.reload_servers(vec![changed]).await.unwrap();
    let replacement = state.statistics();
    assert!(replacement.runtime_generation > first.runtime_generation);
    assert_ne!(replacement.servers[0].counter_epoch, first.servers[0].counter_epoch);
    let old_counters = old_endpoint.counters();
    let client = tacacsrs_networking::TacacsClient::connect_prepared(old_endpoint)
        .await
        .unwrap();
    assert!(client.open_conversation().await.is_err());
    assert_eq!(old_counters.snapshot().connection_failures, 1);
    assert_eq!(state.statistics().servers[0].statistics.connection_failures, 0);
    let before_rejection = state.statistics();
    let mut invalid = server;
    invalid.source_interface = Some("invalid/name".to_owned());
    assert!(state.reload_servers(vec![invalid]).await.is_err());
    let mut after_rejection = state.statistics();
    // Observation time changes even when a rejected update changes no runtime state.
    after_rejection.servers[0]
        .diagnostics
        .as_mut()
        .unwrap()
        .connection_policy
        .as_mut()
        .unwrap()
        .observed_at = before_rejection.servers[0]
        .diagnostics
        .as_ref()
        .unwrap()
        .connection_policy
        .as_ref()
        .unwrap()
        .observed_at;
    assert_eq!(after_rejection, before_rejection);
    state.reload_servers(vec![]).await.unwrap();
    assert!(state.statistics().servers.is_empty());
    assert_eq!(
        original_runtime.server_set.servers[0]
            .counters
            .snapshot()
            .connection_failures,
        1
    );
}

#[tokio::test]
async fn failed_preparation_keeps_routes_policy_and_cached_connections() {
    let server = test_server("192.0.2.70:49");
    let connection = Arc::new(FakeConnection {
        address: "192.0.2.70:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([(
        connection.address.clone(),
        Arc::clone(&connection),
    )])));
    let state = UpstreamManager::new(
        vec![server.clone()],
        connector.clone(),
        Duration::from_secs(1),
        test_health(),
    );
    let bound = state.bind_server_for_new_session().await.unwrap();
    let previous = state.current_runtime();
    let mut changed = server.clone();
    changed.timeout = 9;
    let invalid = tacacsrs_config::TacacsPlusServerBuilder::new(
        "invalid",
        REQUIRED_SERVER_TYPES,
        "192.0.2.71",
        449,
    )
    .with_tls13_epsk_psk_only("client", b"short".to_vec())
    .build();
    assert!(state
        .reload_shared_servers_with_proxy_downstream_obfuscation(
            vec![Arc::new(changed), Arc::new(invalid)],
            PreparedProxyPolicy::unobfuscated(),
        )
        .await
        .is_err());
    assert!(Arc::ptr_eq(&previous, &state.current_runtime()));
    assert!(connection.usable.load(Ordering::Relaxed));
    let current = state.bind_server_for_new_session().await.unwrap();
    assert!(std::ptr::eq(bound.attempt(), current.attempt()));
    assert_eq!(connector.connect_attempts_for("192.0.2.70:49").await, 1);

    state.reload_servers(vec![server]).await.unwrap();
    assert!(Arc::ptr_eq(
        &previous.server_set.servers[0],
        &state.current_runtime().server_set.servers[0]
    ));
}

#[test]
fn inline_shared_secret_change_prevents_runtime_server_reuse() {
    let mut first = test_server("192.0.2.70:49");
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("first-secret".to_owned()));
    let same = first.clone();

    let mut replacement = test_server("192.0.2.70:49");
    replacement.shared_secret =
        Some(tacacsrs_secrets::SecretString::new("replacement-secret".to_owned()));
    assert_eq!(first, same);
    assert_ne!(first, replacement);
}

#[tokio::test]
async fn historical_identity_does_not_coalesce_recreated_shared_source_owner() {
    let server = Arc::new(test_server("192.0.2.70:49"));
    let state = UpstreamManager::new_shared(
        vec![server.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(1),
        test_health(),
    );
    let first = state.current_server_set().servers[0].endpoint.clone();
    state.reload_shared_servers(Vec::new()).await.unwrap();
    state
        .reload_shared_servers(vec![server.clone()])
        .await
        .unwrap();
    let second = state.current_server_set().servers[0].endpoint.clone();
    assert!(!first.same_identity(&second));
}

#[tokio::test]
async fn resolved_rotation_replaces_new_bindings_and_preserves_existing_snapshots() {
    let first = Arc::new(materialized_server(b"first-secret-material"));
    let second = Arc::new(materialized_server(b"second-secret-material"));
    let rollback = Arc::new(materialized_server(b"first-secret-material"));
    let connection = Arc::new(FakeConnection {
        address: "192.0.2.70:449".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([(
        connection.address.clone(),
        Arc::clone(&connection),
    )])));
    let state = UpstreamManager::new_shared(
        vec![Arc::clone(&first)],
        connector,
        Duration::from_secs(1),
        test_health(),
    );

    let first_binding = state
        .bind_server_for_new_session()
        .await
        .expect("the first server must bind");
    state
        .reload_shared_servers(vec![second])
        .await
        .expect("the replacement server must apply");
    connection.usable.store(true, Ordering::Relaxed);
    let second_binding = state
        .bind_server_for_new_session()
        .await
        .expect("the replacement server must bind");
    state
        .reload_shared_servers(vec![rollback])
        .await
        .expect("the first server must apply again");
    connection.usable.store(true, Ordering::Relaxed);
    let rollback_binding = state
        .bind_server_for_new_session()
        .await
        .expect("the restored server must bind");

    assert_eq!(bound_secret(&first_binding), b"first-secret-material");
    assert_eq!(bound_secret(&second_binding), b"second-secret-material");
    assert_eq!(bound_secret(&rollback_binding), b"first-secret-material");
    assert_eq!(bound_secret(&first_binding), b"first-secret-material");
}

#[tokio::test]
async fn proxy_binding_uses_server_and_obfuscation_from_one_runtime_generation() {
    let first = Arc::new(test_server("192.0.2.70:49"));
    let second = Arc::new(test_server("192.0.2.71:49"));
    let connection = Arc::new(FakeConnection {
        address: "192.0.2.70:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let connector = Arc::new(BlockingConnector {
        connection,
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let prepare = |secret: &str| {
        tacacsrs_config::proxy_policy::prepare_proxy_policy(
            &tacacsrs_config::tacacsrs::LocalServices {
                tacacs_proxy_enabled: true,
                proxy_credential_source: tacacsrs_config::tacacsrs::ProxyCredentialSource::Inline,
                proxy_shared_secret: Some(tacacsrs_secrets::SecretString::new(secret.to_owned())),
                ..Default::default()
            },
            None,
        )
        .unwrap()
    };
    let first_policy = prepare("first-proxy-secret");
    let second_policy = prepare("second-proxy-secret");
    let state = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![first],
            first_policy.clone(),
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::default(),
                Duration::from_secs(1),
            )
            .expect("test runtime policy"),
            connector,
            test_health(),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .expect("test endpoints must prepare"),
    );

    let binding = {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            state
                .bind_proxy_server_for_new_session(OperationKind::Accounting)
                .await
        })
    };
    started.notified().await;
    state
        .reload_shared_servers_with_proxy_downstream_obfuscation(
            vec![second],
            second_policy.clone(),
        )
        .await
        .expect("the replacement runtime generation must publish");
    release.notify_one();

    let (bound_server, bound_policy) = binding
        .await
        .expect("the binding task must stop")
        .expect("the proxy server must bind");
    assert_eq!(bound_server.server().address, "192.0.2.70");
    assert_eq!(bound_policy, first_policy);
    assert_eq!(state.proxy_transport_settings().downstream_obfuscation(), &second_policy);
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn reload_preserves_unchanged_cached_connection() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });

    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (first.address.clone(), Arc::clone(&first)),
        (second.address.clone(), Arc::clone(&second)),
    ])));

    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::clone(&connector) as Arc<UpstreamConnector>,
        Duration::from_millis(25),
        test_health(),
    );

    let initial = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(initial.attempt().server_address(), first.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 1);

    state
        .reload_servers(vec![test_server("server-a:49"), test_server("server-b:49")])
        .await
        .unwrap();

    let bound = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(bound.attempt().server_address(), first.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 1);
    assert_eq!(connector.connect_attempts_for(&second.address).await, 0);
}

#[tokio::test(start_paused = true)]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn reload_reconnects_modified_server_without_closing_a_captured_binding() {
    let first = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let second = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });

    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (first.address.clone(), Arc::clone(&first)),
        (second.address.clone(), Arc::clone(&second)),
    ])));

    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::clone(&connector) as Arc<UpstreamConnector>,
        Duration::from_millis(25),
        test_health(),
    );

    let initial = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(initial.attempt().server_address(), first.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 1);

    let mut modified = test_server("server-a:49");
    modified.timeout = 10;
    state
        .reload_servers(vec![modified, test_server("server-b:49")])
        .await
        .unwrap();

    let bound = state.bind_server_for_new_session().await.unwrap();
    assert_eq!(bound.attempt().server_address(), first.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 2);
    assert_eq!(connector.connect_attempts_for(&second.address).await, 0);
    assert!(first.usable.load(Ordering::Relaxed));
    drop(initial);
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!first.usable.load(Ordering::Relaxed));
}
