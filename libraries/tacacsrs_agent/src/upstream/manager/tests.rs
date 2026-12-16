use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tacacsrs_config::keystore::SymmetricKeyInlineDefinition;
use tacacsrs_config::{EpskSupportedHash, TacacsPlusServer, Tls13Epsk, TlsClientClientIdentity};
use tokio::sync::Notify;

use super::{BoundServer, PublicationCandidate, UpstreamManager};
use crate::config::{FailoverStrategy, OperationPolicies, PreparedProxyPolicy, RuntimePolicy};
use crate::runtime::{REQUIRED_SERVER_TYPES, RuntimeHealthPublisher};
use crate::EnabledServices;
use crate::test_support::{FakeConnection, FakeConnector};
use crate::upstream::UpstreamConnector;
use crate::upstream::OperationKind;

struct BlockingConnector {
    connection: Arc<FakeConnection>,
    started: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl tacacsrs_networking::routed::EndpointConnector for BlockingConnector {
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

    async fn retire(&self, connection: &Self::Connection) {
        connection.stop_accepting_new_sessions().await;
    }
    fn close(&self, connection: &Self::Connection) {
        connection.close();
    }
    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        connection.close_and_join(deadline).await
    }

    async fn connect(
        &self,
        _endpoint: tacacsrs_networking::PreparedEndpoint,
        _operation: OperationKind,
    ) -> anyhow::Result<Arc<dyn crate::upstream::UpstreamConnection>> {
        self.started.notify_one();
        self.release.notified().await;
        Ok(Arc::clone(&self.connection) as Arc<dyn crate::upstream::UpstreamConnection>)
    }
}

fn test_server(address: &str) -> TacacsPlusServer {
    let (host, port) = match address.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().unwrap_or(49)),
        None => (address.to_owned(), 49),
    };
    tacacsrs_config::TacacsPlusServer {
        name: address.to_owned(),
        server_type: REQUIRED_SERVER_TYPES,
        address: host,
        port,
        shared_secret: None,
        timeout: 5,
        single_connection: false,
        max_connections: 4,
        max_in_flight_per_connection: 56,
        congestion_control: tacacsrs_config::tacacsrs::CongestionControlMode::Adaptive,
        domain_name: None,
        sni_enabled: None,
        client_identity: None,
        server_authentication: None,
        source_ip: None,
        source_interface: None,
        vrf_instance: None,
        egress_interface: None,
        binding_policy: tacacsrs_config::tacacsrs::BindingPolicy::BestEffort,
    }
}

fn materialized_server(secret: &[u8]) -> TacacsPlusServer {
    let mut server = test_server("192.0.2.70:449");
    server.name = "rotation-test".to_owned();
    server.client_identity = Some(TlsClientClientIdentity {
        credentials_reference: None,
        certificate: None,
        tls13_epsk: Some(Tls13Epsk {
            inline_definition: Some(SymmetricKeyInlineDefinition {
                key_format: None,
                cleartext_symmetric_key: Some(tacacsrs_secrets::SecretBytes::new(secret.to_vec())),
            }),
            central_keystore_reference: None,
            external_identity: "client".to_owned(),
            hash: EpskSupportedHash::Sha256,
            context: None,
            target_protocol: None,
            target_kdf: None,
            psk_dhe_ke_groups: Vec::new(),
        }),
    });
    server
}

#[tokio::test]
async fn diagnostics_are_read_only_filtered_bounded_and_secret_free() {
    let connector = Arc::new(FakeConnector::new(HashMap::new()));
    let mut server = test_server("192.0.2.10:49");
    server.shared_secret =
        Some(tacacsrs_secrets::SecretString::new("diagnostics-secret-sentinel".to_owned()));
    let state = UpstreamManager::new(
        vec![server, test_server("192.0.2.11:49")],
        connector.clone() as Arc<UpstreamConnector>,
        Duration::from_secs(1),
        RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
    );
    let json = state
        .diagnostics_json(Some("192.0.2.10:49"), 120 * 1024)
        .unwrap();
    assert!(!json.contains("diagnostics-secret-sentinel"));
    assert!(!json.contains("shared-secret"));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let servers = parsed["ietf-system-tacacs-plus:tacacs-plus"]["server"]
        .as_array()
        .unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0]["tacacsrs:diagnostics"]["state"], "not-attempted");
    assert_eq!(servers[0]["statistics"]["connection-opens"], "0");
    let policy = &servers[0]["tacacsrs:diagnostics"]["connection-policy"];
    assert_eq!(policy["cache-state"], "absent");
    assert_eq!(policy["cold-reconnect-allowed"], true);
    assert_eq!(policy["reconnect-eligible-in-milliseconds"], "0");
    assert!(policy.get("generation").is_none());
    assert!(state.diagnostics_json(Some("missing"), 120 * 1024).is_err());
    assert!(state.diagnostics_json(None, 16).is_err());
    assert_eq!(connector.connect_attempts_for("192.0.2.10:49").await, 0);
    assert!(tacacsrs_config::parse_yang_json(&json).is_err());
}

#[tokio::test(start_paused = true)]
async fn diagnostics_project_backoff_without_resetting_it_or_starting_a_trial() {
    let connector = Arc::new(FakeConnector::new(HashMap::new()));
    let state = UpstreamManager::new(
        vec![test_server("192.0.2.10:49")],
        connector.clone() as Arc<UpstreamConnector>,
        Duration::from_secs(5),
        test_health(),
    );
    assert!(state
        .bind_server_for_operation(OperationKind::Authorization)
        .await
        .is_err());
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..10 {
        let value: serde_json::Value =
            serde_json::from_str(&state.diagnostics_json(None, 120 * 1024).unwrap()).unwrap();
        let diagnostics =
            &value["ietf-system-tacacs-plus:tacacs-plus"]["server"][0]["tacacsrs:diagnostics"];
        assert_eq!(
            diagnostics["connection-policy"]["cold-reconnect-blocked-by"],
            "connection-backoff"
        );
        assert_eq!(diagnostics["connection-policy"]["reconnect-eligible-in-milliseconds"], "150");
        assert_eq!(diagnostics["connection-policy"]["consecutive-connect-failures"], "1");
        assert_eq!(diagnostics["connection-policy"]["generation"], "1");
        assert!(diagnostics["routing"]
            .as_array()
            .unwrap()
            .iter()
            .all(|route| route["recovery-trial-in-progress"] == false));
    }
    tokio::time::advance(Duration::from_millis(150)).await;
    let value: serde_json::Value =
        serde_json::from_str(&state.diagnostics_json(None, 120 * 1024).unwrap()).unwrap();
    assert_eq!(
        value["ietf-system-tacacs-plus:tacacs-plus"]["server"][0]["tacacsrs:diagnostics"]
            ["connection-policy"]["cold-reconnect-allowed"],
        true
    );
    assert_eq!(connector.connect_attempts_for("192.0.2.10:49").await, 1);
}

fn bound_secret(bound: &BoundServer<super::ServiceConnector>) -> &[u8] {
    bound
        .server()
        .client_identity
        .as_ref()
        .and_then(|identity| identity.tls13_epsk.as_ref())
        .and_then(|epsk| epsk.inline_definition.as_ref())
        .and_then(|inline| inline.cleartext_symmetric_key.as_ref())
        .expect("the shared secret must be resolved")
        .expose_secret()
}

#[test]
fn materialized_secret_changes_generated_server_equality() {
    let first = materialized_server(b"first-secret-material");
    let replacement = materialized_server(b"replacement-secret");
    assert_ne!(first, replacement);
}

#[tokio::test]
async fn review_round22_caller_expiry_is_not_an_upstream_failure() {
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

fn test_health() -> RuntimeHealthPublisher {
    RuntimeHealthPublisher::new(EnabledServices::CLIENT_API)
}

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
async fn credential_validity_bounds_leases_and_rechecks_waiting_publication() {
    use crate::config::PolicyService;
    use crate::runtime::CredentialLifetime;
    use tacacsrs_credential_resolution::CredentialValidity;
    let connection = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::new(FakeConnector::new(HashMap::from([(
            connection.address.clone(),
            connection.clone(),
        )]))),
        Duration::from_secs(30),
        test_health(),
    );
    let lifetime = CredentialLifetime::new(
        CredentialValidity::new(None, Some(std::time::SystemTime::now() + Duration::from_secs(2)))
            .unwrap(),
    )
    .unwrap();
    state
        .reload_shared_servers_with_retirement(
            PublicationCandidate::new(
                vec![Arc::new(test_server("server-a:49"))],
                PreparedProxyPolicy::unobfuscated(),
                Some(lifetime),
                None,
                || None,
            ),
            None,
        )
        .await
        .unwrap();
    let captured = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    assert_eq!(captured.deadline().expires_at(), lifetime.deadline.unwrap());
    state.bind_request(&captured).await.unwrap();
    let generation = state.current_runtime().generation;
    let guard = state.catalog_reload_lock.lock().await;
    let pending = state.reload_shared_servers_with_retirement(
        PublicationCandidate::new(
            vec![Arc::new(test_server("server-a:49"))],
            PreparedProxyPolicy::unobfuscated(),
            Some(lifetime),
            None,
            || None,
        ),
        None,
    );
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(state.bind_request(&captured).await.is_err());
    let current = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    assert!(state.bind_request(&current).await.is_err());
    drop(guard);
    assert!(pending.await.is_err());
    assert_eq!(state.current_runtime().generation, generation);
}

#[tokio::test(start_paused = true)]
async fn cancelled_catalog_publication_keeps_capacity_through_payload_drop() {
    use crate::runtime::candidate_preparation::test_support::{
        CancellationBoundary, cancel_publication, publication_candidate,
    };

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let guard = state.catalog_reload_lock.lock().await;
    for boundary in CancellationBoundary::ALL {
        let (candidate, observation) = publication_candidate().await;
        cancel_publication(state.reload_shared_servers_with_retirement(candidate, None), boundary)
            .await;
        observation.assert_disposed(1);
    }
    drop(guard);
}

#[tokio::test(start_paused = true)]
async fn cancelled_prepared_publication_keeps_capacity_through_payload_drop() {
    use crate::runtime::candidate_preparation::test_support::{
        CancellationBoundary, cancel_publication, publication_candidate,
    };

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    for boundary in [
        CancellationBoundary::Waiting,
        CancellationBoundary::AdmissionTimeout,
        CancellationBoundary::OuterTimeout,
    ] {
        let (candidate, observation) = publication_candidate().await;
        state.publication.pause_prepared_client();
        cancel_publication(state.reload_shared_servers_with_retirement(candidate, None), boundary)
            .await;
        observation.assert_disposed(1);
        assert_eq!(state.server_count(), 0);
    }
}

#[tokio::test]
async fn cancelled_publication_seals_registered_work_without_releasing_its_capacity() {
    use crate::runtime::candidate_preparation::test_support::{
        CancellationBoundary, cancel_publication, publication_candidate,
    };

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let guard = state.catalog_reload_lock.lock().await;
    let (candidate, observation) = publication_candidate().await;
    let worker = candidate
        .preparation
        .as_ref()
        .unwrap()
        .scope
        .register()
        .unwrap();
    cancel_publication(
        state.reload_shared_servers_with_retirement(candidate, None),
        CancellationBoundary::Waiting,
    )
    .await;
    observation.assert_disposed(0);
    assert!(worker.register().is_none());
    drop(worker);
    assert_eq!(observation.slot.available_permits(), 1);
    drop(guard);
}

#[tokio::test]
async fn rejected_publication_keeps_capacity_through_payload_drop() {
    use crate::runtime::candidate_preparation::test_support::publication_candidate;

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    state.closed.store(true, Ordering::Release);
    let (candidate, observation) = publication_candidate().await;
    assert!(state
        .reload_shared_servers_with_retirement(candidate, None)
        .await
        .is_err());
    observation.assert_disposed(1);
}

#[tokio::test]
async fn invalid_prepared_publication_keeps_capacity_through_payload_drop() {
    use crate::runtime::candidate_preparation::test_support::publication_candidate;

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let (mut candidate, observation) = publication_candidate().await;
    candidate
        .servers
        .push(Arc::new(materialized_server(b"short")));
    assert!(state
        .reload_shared_servers_with_retirement(candidate, None)
        .await
        .is_err());
    observation.assert_disposed(1);
    assert_eq!(state.server_count(), 0);
}

#[tokio::test]
async fn expired_prepared_publication_keeps_capacity_through_payload_drop() {
    use crate::runtime::candidate_preparation::test_support::publication_candidate;

    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let (mut candidate, observation) = publication_candidate().await;
    candidate.validity = Some(crate::runtime::CredentialLifetime {
        deadline: Some(tokio::time::Instant::now()),
        ..crate::runtime::CredentialLifetime::unbounded()
    });
    let error = state
        .reload_shared_servers_with_retirement(candidate, None)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Credential validity expired before publication");
    observation.assert_disposed(1);
    assert_eq!(state.server_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn shutdown_wakes_admission_and_rejects_reload_and_captured_routes() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    let connection = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::new(FakeConnector::new(HashMap::from([(
            connection.address.clone(),
            connection.clone(),
        )]))),
        Duration::from_secs(30),
        test_health(),
    );
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_packets_per_second(1)
        .unwrap();
    state.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let lease = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    let active = lease.admit(1).await.unwrap();
    let _bound = active
        .scope_wire_activation(state.bind_request(&lease))
        .await
        .unwrap();
    let next = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    let _front = next.reserve(1).unwrap();
    let pending = next.admit(1);
    tokio::pin!(pending);
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    state
        .close_and_join(tacacsrs_networking::RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
    assert!(matches!(pending.await, Err(AdmissionError::Closed)));
    assert!(state.bind_request(&lease).await.is_err());
    assert!(state
        .reload_servers(vec![test_server("server-b:49")])
        .await
        .is_err());
    assert!(!connection.usable.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn review_round6_rate_admission_uses_caller_budget_before_endpoint_selection() {
    use crate::config::{PolicyService, RequestLimits};

    for continuation in [false, true] {
        let mut first = test_server("192.0.2.1:49");
        first.timeout = 1;
        let state = UpstreamManager::new(
            vec![first],
            Arc::new(FakeConnector::new(HashMap::new())),
            Duration::from_secs(30),
            test_health(),
        );
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap()
            .with_request_timeout(Duration::from_secs(30))
            .unwrap();
        state.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let lease =
            state.capture_request(PolicyService::TacacsProxy, OperationKind::Authentication);
        drop(
            lease
                .admit_continuation_at(1, lease.deadline())
                .await
                .unwrap(),
        );
        let result = if continuation {
            lease.admit_continuation_at(1, lease.deadline()).await
        } else {
            state
                .current_runtime()
                .admission
                .acquire(OperationKind::Authentication, Duration::from_secs(30))
                .await
        };
        assert!(result.is_ok(), "an unrelated endpoint timeout cut short local rate admission");
    }
}

#[tokio::test(start_paused = true)]
async fn deadline_cancels_connection_setup_and_releases_reconnect_lock() {
    use crate::config::RequestLimits;

    let release = Arc::new(Notify::new());
    let connector = Arc::new(BlockingConnector {
        connection: Arc::new(FakeConnection {
            address: "server-a:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        }),
        started: Arc::new(Notify::new()),
        release: release.clone(),
    });
    let health = test_health();
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector,
        Duration::from_secs(30),
        health.clone(),
    );
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(1))
        .unwrap();
    state.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let started = tokio::time::Instant::now();
    let error = state.bind_server_for_new_session().await.err().unwrap();
    assert!(error.is::<tacacsrs_networking::DeadlineElapsed>());
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(
        health.snapshot().upstream_availability(),
        crate::runtime::UpstreamAvailability::Unknown
    );
    release.notify_one();
    state.bind_server_for_new_session().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn immediate_retirement_blocks_old_bindings_without_replacing_admission() {
    let old = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let fresh = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (old.address.clone(), old.clone()),
        (fresh.address.clone(), fresh.clone()),
    ])));
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector,
        Duration::from_secs(30),
        test_health(),
    );
    let retained =
        state.capture_request(crate::PolicyService::ClientApi, OperationKind::Accounting);
    state.bind_request(&retained).await.unwrap();
    state
        .reload_shared_servers_with_retirement(
            PublicationCandidate::new(
                Vec::new(),
                PreparedProxyPolicy::unobfuscated(),
                None,
                None,
                || None,
            ),
            Some(tacacsrs_networking::RequestDeadline::at(tokio::time::Instant::now())),
        )
        .await
        .unwrap();
    assert_eq!(state.server_count(), 0);
    assert!(!old.usable.load(Ordering::Acquire));
    assert!(state.bind_request(&retained).await.is_err());
    state
        .reload_servers(vec![test_server("server-b:49")])
        .await
        .unwrap();
    let restored =
        state.capture_request(crate::PolicyService::ClientApi, OperationKind::Accounting);
    assert!(Arc::ptr_eq(&retained.runtime.admission, &restored.runtime.admission));
    state.bind_request(&restored).await.unwrap();
    assert!(fresh.usable.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn captured_request_keeps_policy_while_admission_waits() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    for service in [PolicyService::ClientApi, PolicyService::TacacsProxy] {
        let connector = Arc::new(FakeConnector::new(
            ["server-a:49", "server-b:49"]
                .into_iter()
                .map(|address| {
                    (
                        address.to_owned(),
                        Arc::new(FakeConnection {
                            address: address.to_owned(),
                            usable: AtomicBool::new(true),
                            fail_next_request: AtomicBool::new(false),
                        }),
                    )
                })
                .collect(),
        ));
        let state = UpstreamManager::new(
            vec![test_server("server-a:49")],
            connector,
            Duration::from_secs(30),
            test_health(),
        );
        let policy = |body, pps, queued| {
            let limits = RequestLimits::new(body, 4)
                .unwrap()
                .with_max_packets_per_second(pps)
                .unwrap()
                .with_max_queued_requests(queued);
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
        };
        state.reload_runtime_policy(policy(1024, 2, 3));
        let captured = state.capture_request(service, OperationKind::Authentication);
        let first = captured
            .admit_continuation_at(1, captured.deadline())
            .await
            .unwrap();
        let second = captured
            .admit_continuation_at(1, captured.deadline())
            .await
            .unwrap();
        let waiting = async {
            let permit = captured.admit(768).await.unwrap();
            let bound = permit
                .scope_wire_activation(state.bind_request(&captured))
                .await?;
            Ok::<_, anyhow::Error>((permit, bound))
        };
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(waiting.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;

        state
            .reload_servers(vec![test_server("server-b:49")])
            .await
            .unwrap();
        state.reload_runtime_policy(policy(512, 1, 0));
        let current = state.capture_request(service, OperationKind::Authentication);
        assert_ne!(captured.generation(), current.generation());
        assert!(Arc::ptr_eq(&captured.runtime.admission, &current.runtime.admission));
        assert_ne!(captured.runtime.runtime_policy, current.runtime.runtime_policy);
        assert!(matches!(
            current.validate_body_length(768),
            Err(AdmissionError::BodyTooLarge { maximum: 512, .. })
        ));
        captured.validate_body_length(768).unwrap();
        assert!(matches!(current.admit(1).await, Err(AdmissionError::Full)));

        drop((first, second));
        tokio::time::advance(Duration::from_secs(1)).await;
        let (retained_permit, retained) = waiting.await.unwrap();
        assert_eq!(retained.attempt().server_address(), "server-a:49");
        tokio::time::advance(Duration::from_secs(1)).await;
        let replacement = state.bind_request(&current).await.unwrap();
        assert_eq!(replacement.attempt().server_address(), "server-b:49");
        drop(retained_permit);
        tokio::time::advance(Duration::from_secs(1)).await;
        state
            .capture_request(service, OperationKind::Authentication)
            .admit(1)
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn captured_lease_admission_outlives_manager() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    for service in [PolicyService::ClientApi, PolicyService::TacacsProxy] {
        let connector = Arc::new(FakeConnector::new(HashMap::new()));
        let manager = Arc::new(UpstreamManager::new(
            vec![test_server("server-a:49")],
            connector.clone(),
            Duration::from_secs(30),
            test_health(),
        ));
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap()
            .with_max_queued_requests(1);
        assert!(manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap(),
        ));
        let captured = manager.capture_request(service, OperationKind::Accounting);
        let deadline = captured.deadline().expires_at();
        let owner = Arc::downgrade(&manager);
        drop(manager);
        assert!(owner.upgrade().is_none());

        assert!(matches!(
            captured.reserve(1025),
            Err(AdmissionError::BodyTooLarge {
                actual: 1025,
                maximum: 1024
            })
        ));
        let active = captured
            .admit_continuation_at(1024, captured.deadline())
            .await
            .unwrap();
        let waiting = async {
            let permit = captured.admit(1).await.unwrap();
            permit
                .scope_wire_activation(captured.runtime.admission.dispatch(
                    captured.operation,
                    captured.deadline(),
                    async { Ok(()) },
                ))
                .await?;
            Ok::<_, anyhow::Error>(permit)
        };
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(waiting.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(matches!(captured.admit(1).await, Err(AdmissionError::Full)));
        drop(active);
        tokio::time::advance(Duration::from_secs(1)).await;
        let admitted = waiting.await.unwrap();
        drop(admitted);
        assert_eq!(captured.deadline().expires_at(), deadline);
        tokio::time::advance(deadline - tokio::time::Instant::now()).await;
        assert!(matches!(captured.reserve(0), Err(AdmissionError::CapacityTimeout { .. })));
        assert_eq!(connector.connect_attempts_for("server-a:49").await, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn binding_outcomes_outlive_router_and_manager() {
    use crate::config::PolicyService;
    use crate::upstream::OperationRouter;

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
        (primary.address.clone(), primary.clone()),
        (backup.address.clone(), backup.clone()),
    ])));
    let manager = Arc::new(UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        connector,
        Duration::from_secs(5),
        test_health(),
    ));
    let client = manager.current_server_set().client.clone();
    let router = OperationRouter::new(manager.clone(), PolicyService::ClientApi);
    let request = router.capture_request(OperationKind::Authentication);
    let initial = request.bind().await.unwrap();
    initial.note_operation_failure().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let recovery_request = router.capture_request(OperationKind::Authentication);
    let recovery = recovery_request.bind().await.unwrap();
    assert_eq!(recovery.attempt().server_address(), primary.address);
    let owner = Arc::downgrade(&manager);
    drop(initial);
    drop(request);
    drop(recovery_request);
    drop(router);
    drop(manager);
    assert!(owner.upgrade().is_none());

    recovery.note_success().await;
    let restored = client
        .bind(OperationKind::Authentication, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(restored.attempt().server_address(), primary.address);
    restored.note_operation_failure().await;
    let fallback = client
        .bind(OperationKind::Authentication, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(fallback.attempt().server_address(), backup.address);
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

#[tokio::test]
async fn review_round4_budget_identity_follows_destination_not_server_name() {
    let mut original = test_server("192.0.2.1:49");
    original.single_connection = true;
    original.name = "original".into();
    let state = UpstreamManager::new(
        vec![original.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let first = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    let mut renamed = original;
    renamed.name = "renamed".into();
    state.reload_servers(vec![renamed.clone()]).await.unwrap();
    let second = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    renamed.address = "192.0.2.2".into();
    state.reload_servers(vec![renamed]).await.unwrap();
    let third = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    second.set_configured_max(1);
    let cap = state.active_snapshot.read().unwrap().server_set.servers[0]
        .counters
        .snapshot()
        .diagnostics
        .scale_out_max_connections;
    assert_eq!(
        (Arc::ptr_eq(&first, &second), !Arc::ptr_eq(&second, &third), cap),
        (true, true, Some(4)),
        "renaming must retain capacity; repointing must isolate it"
    );
}

#[tokio::test]
async fn review_round12_alias_material_charges_shared_transport_once_and_each_name_twice() {
    use crate::runtime::candidate_preparation::CandidateAdmission;
    let mut server = test_server("192.0.2.1:49");
    server.single_connection = true;
    server.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-material".into()));
    let entries: Vec<_> = ["a", "second", "third"]
        .into_iter()
        .map(|name| {
            let mut entry = server.clone();
            entry.name = name.to_owned();
            Arc::new(entry)
        })
        .collect();
    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let expected =
        u64::try_from("fixture-material".len() + 2 * ("a".len() + "second".len() + "third".len()))
            .unwrap();
    let mut charges = Vec::new();
    for _ in 0..2 {
        let admission =
            CandidateAdmission::new(crate::config::RuntimeCandidateLimits::default()).unwrap();
        let preparation = admission
            .acquire(&Arc::new(tokio::sync::Semaphore::new(1)))
            .await
            .unwrap();
        let mut candidate = state.capture_upstream_reload(entries.clone());
        candidate.preparation = Some(preparation.clone());
        let prepared = state.prepare_candidate(candidate).await.unwrap();
        charges.push(
            preparation
                .with_ledger(|budget| Ok(budget.charges()))
                .unwrap(),
        );
        state
            .reload_shared_servers_with_retirement(prepared, None)
            .await
            .unwrap();
    }
    assert_eq!(
        charges,
        [(0, expected, expected), (expected, 0, expected)],
        "initial and unchanged alias catalogs must have the same retained charge"
    );
}

#[tokio::test]
async fn review_round11_cap_only_reload_preserves_route_identity() {
    let mut server = test_server("192.0.2.1:49");
    server.single_connection = true;
    let state = UpstreamManager::new(
        vec![server.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let first = state.current_runtime();
    server.max_connections = 1;
    state.reload_servers(vec![server]).await.unwrap();
    let current = state.current_runtime();
    assert!(
        first.server_set.servers[0]
            .endpoint
            .same_identity(&current.server_set.servers[0].endpoint),
        "capacity-only reload reset the operation circuit owner"
    );
    assert_eq!(
        current.server_set.servers[0]
            .counters
            .snapshot()
            .diagnostics
            .shared_max_connections,
        Some(1)
    );
}

#[tokio::test]
async fn review_round10_dedicated_entry_neither_clamps_nor_reports_a_pool() {
    let mut pooled = test_server("192.0.2.1:49");
    pooled.single_connection = true;
    pooled.max_connections = 16;
    let mut dedicated = pooled.clone();
    dedicated.name = "dedicated".into();
    dedicated.single_connection = false;
    dedicated.max_connections = 1;
    let manager = UpstreamManager::new(
        vec![dedicated, pooled],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let snapshot = manager.active_snapshot.read().unwrap();
    let caps: Vec<_> = snapshot
        .server_set
        .servers
        .iter()
        .map(|s| {
            let d = s.counters.snapshot().diagnostics;
            (d.shared_max_connections, d.pooled_connections_in_use)
        })
        .collect();
    assert_eq!(caps, [(None, None), (Some(16), Some(0))]);
}

#[tokio::test]
async fn review_round4_same_destination_entries_share_the_lowest_cap() {
    let mut first = test_server("192.0.2.1:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "first".into();
    let mut second = first.clone();
    second.name = "second".into();
    second.max_connections = 2;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first.clone(), second],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let caps = state
        .active_snapshot
        .read()
        .unwrap()
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .scale_out_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2)], "aliases did not share the lowest configured cap");
    state.reload_servers(vec![first]).await.unwrap();
    assert_eq!(
        state.active_snapshot.read().unwrap().server_set.servers[0]
            .counters
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
}

#[tokio::test]
async fn destination_budget_normalizes_dns_case_but_preserves_routing_context() {
    let mut first = test_server("AAA.EXAMPLE.:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "first".into();
    let mut second = test_server("aaa.example.:49");
    second.single_connection = true;
    second.shared_secret = first.shared_secret.clone();
    second.name = "second".into();
    second.max_connections = 2;
    let mut relative = test_server("aaa.example:49");
    relative.single_connection = true;
    relative.shared_secret = first.shared_secret.clone();
    relative.name = "relative".into();
    relative.max_connections = 3;
    let mut routed = second.clone();
    routed.name = "different-route".into();
    routed.source_ip = Some("192.0.2.10".into());
    routed.max_connections = 1;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second, &relative, &routed],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first, second, relative, routed],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let caps = state
        .active_snapshot
        .read()
        .unwrap()
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .shared_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2), Some(3), Some(1)]);
}

#[tokio::test]
async fn review_round5_binding_failure_policy_does_not_split_socket_capacity() {
    let mut first = test_server("192.0.2.1:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "strict".into();
    first.binding_policy = tacacsrs_config::tacacsrs::BindingPolicy::Strict;
    let mut second = first.clone();
    second.name = "best-effort".into();
    second.binding_policy = tacacsrs_config::tacacsrs::BindingPolicy::BestEffort;
    second.max_connections = 2;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first, second],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let snapshot = state.active_snapshot.read().unwrap();
    let caps = snapshot
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .shared_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2)], "failure handling split identical routing constraints");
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

#[tokio::test]
#[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
async fn reload_drops_removed_or_modified_cached_connection() {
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
    assert_eq!(bound.attempt().server_address(), second.address);
    assert_eq!(connector.connect_attempts_for(&first.address).await, 2);
    assert!(!first.usable.load(Ordering::Relaxed));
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
