//! Local client API bridge to managed upstream TACACS+ connections.
//!
//! Accounting and authorization use the same routing and failover mechanisms.
//! Each operation has separate request and reply types. This module keeps the
//! local request model in the client API service. Only TACACS+ messages cross
//! the server boundary.

use std::sync::Arc;

use crate::config::PolicyService;
use crate::upstream::OperationRouter;
use crate::upstream::manager::UpstreamManager;
use tacacsrs_networking::routed::EndpointConnector;

mod accounting;
mod authentication;
mod authorization;
mod routed;

#[cfg(test)]
mod routing_tests;

/// Sends local client API operations through selected server connections.
///
/// The bridge holds an [`OperationRouter`], not the whole upstream manager. It
/// can select servers and record outcomes. It cannot read proxy settings or
/// change the runtime configuration.
pub(crate) struct UpstreamBridge<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    router: OperationRouter<Connector>,
}

impl<Connector: EndpointConnector> Clone for UpstreamBridge<Connector> {
    fn clone(&self) -> Self {
        Self {
            router: self.router.clone(),
        }
    }
}

impl<Connector: EndpointConnector> UpstreamBridge<Connector> {
    /// Creates a client API bridge for the shared upstream manager.
    pub(crate) fn new(upstream_manager: Arc<UpstreamManager<Connector>>) -> Self {
        Self {
            router: OperationRouter::new(upstream_manager, PolicyService::ClientApi),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use tacacsrs_config::TacacsPlusServer;
    use tacacsrs_protocol::operations::{AuthenticationResponseStatus, PapAuthenticationOperation};
    use tacacsrs_secrets::SecretBytes;

    use super::UpstreamBridge;
    use crate::runtime::{REQUIRED_SERVER_TYPES, RuntimeHealthPublisher};
    use crate::test_support::{FakeConnection, FakeConnector, build_authorization_request};
    use crate::upstream::UpstreamConnector;
    use crate::upstream::manager::UpstreamManager;
    use crate::EnabledServices;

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
            connection_selection:
                tacacsrs_config::tacacsrs::ConnectionSelectionMode::LatencyPreferred,
            congestion_control: tacacsrs_config::tacacsrs::CongestionControlMode::ActiveProbing,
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

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
    async fn test_authorization_request_uses_configured_upstream_server() {
        let connection = Arc::new(FakeConnection {
            address: "server:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([(
            "server:49".to_owned(),
            Arc::clone(&connection),
        )])));

        let state = Arc::new(UpstreamManager::new(
            vec![test_server("server:49")],
            Arc::clone(&connector) as Arc<UpstreamConnector>,
            Duration::from_millis(200),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let bridge = UpstreamBridge::new(Arc::clone(&state));

        let response = bridge
            .execute_authorization_request(build_authorization_request())
            .await
            .unwrap();

        assert_eq!(response.server, "server:49");
        assert_eq!(connector.connect_attempts_for("server:49").await, 1);
    }

    #[tokio::test]
    async fn test_pap_authentication_uses_configured_upstream_server() {
        let connection = Arc::new(FakeConnection {
            address: "server:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([(
            "server:49".to_owned(),
            Arc::clone(&connection),
        )])));
        let state = Arc::new(UpstreamManager::new(
            vec![test_server("server:49")],
            Arc::clone(&connector) as Arc<UpstreamConnector>,
            Duration::from_millis(200),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let bridge = UpstreamBridge::new(state);

        let response = bridge
            .execute_pap_authentication_request(PapAuthenticationOperation {
                user: "admin".to_owned(),
                password: SecretBytes::new(b"secret".to_vec()),
                port: "tty0".to_owned(),
                remote_address: "192.0.2.1".to_owned(),
                privilege_level: tacacsrs_protocol::privilege::PrivilegeLevel::MAX,
            })
            .await
            .unwrap();

        assert_eq!(response.server, "server:49");
        assert_eq!(response.status, AuthenticationResponseStatus::Pass);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Tokio tasks or time.
    async fn test_authorization_failure_returns_service_error_and_fails_over() {
        let primary = Arc::new(FakeConnection {
            address: "primary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(true),
        });
        let secondary = Arc::new(FakeConnection {
            address: "secondary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([
            ("primary:49".to_owned(), Arc::clone(&primary)),
            ("secondary:49".to_owned(), Arc::clone(&secondary)),
        ])));

        let state = Arc::new(UpstreamManager::new(
            vec![test_server("primary:49"), test_server("secondary:49")],
            Arc::clone(&connector) as Arc<UpstreamConnector>,
            Duration::from_millis(200),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let bridge = UpstreamBridge::new(Arc::clone(&state));

        let error = bridge
            .execute_authorization_request(build_authorization_request())
            .await
            .unwrap_err();
        assert_eq!(error.server.as_deref(), Some("primary:49"));
        assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);

        let response = bridge
            .execute_authorization_request(build_authorization_request())
            .await
            .unwrap();
        assert_eq!(response.server, "secondary:49");
    }

    #[tokio::test]
    async fn test_request_without_configured_servers_returns_waiting_error() {
        let state = Arc::new(UpstreamManager::new(
            Vec::new(),
            Arc::new(FakeConnector::new(HashMap::new())) as Arc<UpstreamConnector>,
            Duration::from_millis(200),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let bridge = UpstreamBridge::new(Arc::clone(&state));

        let error = bridge
            .execute_authorization_request(build_authorization_request())
            .await
            .unwrap_err();

        assert_eq!(
            error.facts.retry_advice(),
            tacacsrs_protocol::failure::RetryAdvice::AfterRecovery
        );
        assert!(error.message.contains("waiting for initial configuration"));
    }

    #[tokio::test]
    async fn burst_failures_emit_single_first_edge_warning_and_flush_exact_rollup_without_user_or_secrets(
    ) {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("sonic"),
            "info",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        let connection = Arc::new(FakeConnection {
            address: "accounting-error:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([(
            "accounting-error:49".to_owned(),
            Arc::clone(&connection),
        )])));

        let mut server = test_server("accounting-error:49");
        server.shared_secret =
            Some(tacacsrs_secrets::SecretString::new("super-secret-shared-key".to_owned()));
        let state = Arc::new(UpstreamManager::new(
            vec![server],
            Arc::clone(&connector) as Arc<UpstreamConnector>,
            Duration::from_secs(60),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let bridge = UpstreamBridge::new(Arc::clone(&state));

        for _ in 0..50 {
            let req = tacacsrs_protocol::operations::AccountingOperation {
                user: "alice-sensitive-user".to_owned(),
                port: "ttyS0".to_owned(),
                remote_address: "198.51.100.77".to_owned(),
                command: "configure".to_owned(),
                command_arguments: vec!["--password=cli-secret-arg".to_owned()],
            };
            let resp = bridge.execute_accounting_request(req).await.unwrap();
            assert_eq!(resp.status, tacacsrs_protocol::operations::AccountingResponseStatus::Error);
        }

        // During the 50-request server ERROR storm, only 1 first-edge upstream.request.failed warning is emitted.
        let before_flush = capture.records();
        let edge_warnings: Vec<_> = before_flush
            .iter()
            .filter(|r| r["event"] == "upstream.request.failed")
            .collect();
        assert_eq!(edge_warnings.len(), 1);
        assert_eq!(edge_warnings[0]["code"], "SERVER_REPLY_ERROR");
        assert_eq!(edge_warnings[0]["server"]["name"], "accounting-error:49");
        assert_eq!(edge_warnings[0]["operation"], "accounting");
        assert_eq!(edge_warnings[0]["surface"], "client_api");

        // Flush the 10-second rollup window and verify exact counts.
        state.flush_failure_rollups(10);
        let after_flush = capture.records();
        let summaries: Vec<_> = after_flush
            .iter()
            .filter(|r| r["event"] == "upstream.failure.summary")
            .collect();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0]["code"], "SERVER_REPLY_ERROR");
        assert_eq!(summaries[0]["server"]["name"], "accounting-error:49");
        assert_eq!(summaries[0]["operation"], "accounting");
        assert_eq!(summaries[0]["window_secs"], 10);
        assert_eq!(summaries[0]["count"], 50);
        assert_eq!(summaries[0]["suppressed"], 49);
        assert_eq!(summaries[0]["terminal_failures"], 50);

        for record in &after_flush {
            let text = record.to_string();
            assert!(!text.contains("super-secret-shared-key"));
            assert!(!text.contains("cli-secret-arg"));
            assert!(!text.contains("alice-sensitive-user"));
            assert!(!text.contains("ttyS0"));
            assert!(!text.contains("198.51.100.77"));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn provisional_error_failover_and_aggregate_retirement_emit_circuit_and_evidence_logs() {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("sonic"),
            "info",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        // 1. Provisional ERROR on accounting-error:49 followed by failover success on secondary:49
        // must log routing.circuit.opened (reason = provisional_server_error) + preference shift.
        let primary = Arc::new(FakeConnection {
            address: "accounting-error:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let secondary = Arc::new(FakeConnection {
            address: "secondary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([
            ("accounting-error:49".to_owned(), Arc::clone(&primary)),
            ("secondary:49".to_owned(), Arc::clone(&secondary)),
        ])));

        let limits = crate::config::RequestLimits::new(1024, 16).unwrap();
        let policy = crate::config::RuntimePolicy::new(
            crate::config::FailoverStrategy::OrderedSafeRetry,
            crate::config::FailoverStrategy::default(),
            crate::config::OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap();
        let mut s1 = test_server("accounting-error:49");
        s1.server_type = tacacsrs_config::TacacsPlusServerType::AUTHORIZATION
            | tacacsrs_config::TacacsPlusServerType::ACCOUNTING;
        let mut s2 = test_server("secondary:49");
        s2.server_type = s1.server_type;

        let manager = Arc::new(
            UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                vec![Arc::new(s1), Arc::new(s2)],
                crate::config::PreparedProxyPolicy::unobfuscated(),
                policy,
                connector.clone(),
                RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
                Default::default(),
            )
            .unwrap(),
        );
        let bridge = UpstreamBridge::new(Arc::clone(&manager));

        let acct_resp = bridge
            .execute_accounting_request(tacacsrs_protocol::operations::AccountingOperation {
                user: "admin".to_owned(),
                port: "tty0".to_owned(),
                remote_address: "192.0.2.1".to_owned(),
                command: "reload".to_owned(),
                command_arguments: Vec::new(),
            })
            .await
            .unwrap();
        assert_eq!(acct_resp.server, "secondary:49");

        // 2. Now trigger a server timeout on the remaining supported operation (authorization) on
        // accounting-error:49 to trip AggregateFailure retirement across {Authorization, Accounting}.
        let router = crate::upstream::OperationRouter::new(
            Arc::clone(&manager),
            crate::config::PolicyService::ClientApi,
        );
        let bound_authz = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        assert_eq!(bound_authz.attempt().server_address(), "accounting-error:49");
        let caller_deadline =
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let server_deadline =
            tacacsrs_networking::RequestDeadline::after(Duration::from_millis(50)).unwrap();
        let _ = bound_authz
            .run_exchange_deadlines(
                caller_deadline,
                server_deadline,
                crate::upstream::UpstreamRequestError::exchange_failure,
                |_| std::future::pending::<Result<(), crate::upstream::UpstreamRequestError>>(),
            )
            .await;
        drop(bound_authz);

        let records = capture.records();
        let provisional_open = records
            .iter()
            .find(|r| {
                r["event"] == "routing.circuit.opened" && r["reason"] == "provisional_server_error"
            })
            .expect("provisional ERROR failover must log routing.circuit.opened");
        assert_eq!(provisional_open["server"]["name"], "accounting-error:49");
        assert_eq!(provisional_open["operation"], "accounting");
        assert_eq!(provisional_open["cooldown_ms"], 30_000);

        let retired = records
            .iter()
            .find(|r| {
                r["event"] == "routing.connection.retired" && r["reason"] == "aggregate-failure"
            })
            .expect("aggregate failure must log routing.connection.retired with evidence");
        assert_eq!(retired["server"]["name"], "accounting-error:49");
        assert_eq!(retired["cooldown_ms"], 30_000);
        assert_eq!(retired["evidence"]["accounting"]["kind"], "server-error");
        assert_eq!(retired["evidence"]["authorization"]["kind"], "server-timeout");
    }

    #[tokio::test]
    async fn deferred_failover_terminal_classification_retiring_server_flushes_and_last_resort_suppression(
    ) {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("sonic"),
            "info",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        let primary = Arc::new(FakeConnection {
            address: "accounting-error:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let secondary = Arc::new(FakeConnection {
            address: "secondary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([
            ("accounting-error:49".to_owned(), Arc::clone(&primary)),
            ("secondary:49".to_owned(), Arc::clone(&secondary)),
        ])));

        let limits = crate::config::RequestLimits::new(1024, 16).unwrap();
        let policy = crate::config::RuntimePolicy::new(
            crate::config::FailoverStrategy::DeferredFailover,
            crate::config::FailoverStrategy::DeferredFailover,
            crate::config::OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap();
        let manager = Arc::new(
            UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                vec![
                    Arc::new(test_server("accounting-error:49")),
                    Arc::new(test_server("secondary:49")),
                ],
                crate::config::PreparedProxyPolicy::unobfuscated(),
                policy,
                connector,
                RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
                Default::default(),
            )
            .unwrap(),
        );
        let bridge = UpstreamBridge::new(Arc::clone(&manager));

        // 1. Thread 4: Under DeferredFailover, even though secondary:49 is
        // untried, accounting-error:49's ERROR reply is returned terminally to the caller and
        // must be counted under terminal_failures rather than failover_rescued.
        for _ in 0..3 {
            let resp = bridge
                .execute_accounting_request(tacacsrs_protocol::operations::AccountingOperation {
                    user: "admin".to_owned(),
                    port: "tty0".to_owned(),
                    remote_address: "192.0.2.1".to_owned(),
                    command: "show".to_owned(),
                    command_arguments: Vec::new(),
                })
                .await
                .unwrap();
            assert_eq!(resp.status, tacacsrs_protocol::operations::AccountingResponseStatus::Error);
        }
        manager.flush_failure_rollups(10);

        // 2. Thread 5: Capture a BoundServer before reload removes accounting-error:49, record
        // failures after removal, and verify both periodic flush (while held) and Drop flush work.
        let router = crate::upstream::OperationRouter::new(
            Arc::clone(&manager),
            crate::config::PolicyService::ClientApi,
        );
        let held_bound = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        assert_eq!(held_bound.attempt().server_address(), "accounting-error:49");
        manager
            .reload_shared_servers(vec![Arc::new(test_server("secondary:49"))])
            .await
            .unwrap();
        for _ in 0..4 {
            held_bound.record_failure(
                crate::config::PolicyService::ClientApi,
                1,
                crate::upstream::OperationKind::Authorization,
                tacacsrs_logging::FaultCode::ServerTimeout,
                tacacsrs_logging::FailureOutcome::TerminalFailure,
                &"late timeout on retiring server",
            );
        }
        // Periodic flush while held_bound is still alive must drain the retiring server's rollup!
        manager.flush_failure_rollups(10);
        // Record 2 more failures right before dropping the last reference -> Drop must flush them!
        for _ in 0..2 {
            held_bound.record_failure(
                crate::config::PolicyService::ClientApi,
                1,
                crate::upstream::OperationKind::Authentication,
                tacacsrs_logging::FaultCode::ConnClosedMidFlight,
                tacacsrs_logging::FailureOutcome::TerminalFailure,
                &"final failure before drop",
            );
        }
        drop(held_bound);

        // 3. Thread 7: Repeated last-resort operation failures on the only remaining server
        // (secondary:49) must emit routing.circuit.opened only ONCE on the closed->open edge.
        for _ in 0..6 {
            let bound = router
                .capture_request(crate::upstream::OperationKind::Authorization)
                .bind()
                .await
                .unwrap();
            bound.note_operation_failure().await;
        }

        let records = capture.records();
        let first_edge = records
            .iter()
            .find(|r| {
                r["event"] == "upstream.request.failed"
                    && r["server"]["name"] == "accounting-error:49"
                    && r["operation"] == "accounting"
            })
            .expect("first-edge warning for accounting-error:49");
        assert_eq!(first_edge["disposition"], "terminal");

        let acct_summary = records
            .iter()
            .find(|r| {
                r["event"] == "upstream.failure.summary"
                    && r["server"]["name"] == "accounting-error:49"
                    && r["operation"] == "accounting"
            })
            .expect("DeferredFailover summary for accounting-error:49");
        assert_eq!(acct_summary["terminal_failures"], 3);
        assert_eq!(acct_summary["failover_rescued"], 0);

        let retiring_tick_summary = records
            .iter()
            .find(|r| {
                r["event"] == "upstream.failure.summary"
                    && r["server"]["name"] == "accounting-error:49"
                    && r["operation"] == "authorization"
            })
            .expect("periodic flush must include retiring server");
        assert_eq!(retiring_tick_summary["count"], 4);

        let retiring_drop_summary = records
            .iter()
            .find(|r| {
                r["event"] == "upstream.failure.summary"
                    && r["server"]["name"] == "accounting-error:49"
                    && r["operation"] == "authentication"
            })
            .expect("Drop must flush final suppressed failures on retiring server");
        assert_eq!(retiring_drop_summary["count"], 2);

        let secondary_circuit_opens: Vec<_> = records
            .iter()
            .filter(|r| {
                r["event"] == "routing.circuit.opened"
                    && r["server"]["name"] == "secondary:49"
                    && r["operation"] == "authorization"
            })
            .collect();
        assert_eq!(
            secondary_circuit_opens.len(),
            1,
            "repeated last-resort failures on an already-open circuit must not spam routing.circuit.opened"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn caller_deadline_expiry_and_stale_recovery_permit_do_not_misreport_server_timeout_or_recovery(
    ) {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("sonic"),
            "info",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        let primary = Arc::new(FakeConnection {
            address: "primary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let secondary = Arc::new(FakeConnection {
            address: "secondary:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector = Arc::new(FakeConnector::new(HashMap::from([
            ("primary:49".to_owned(), Arc::clone(&primary)),
            ("secondary:49".to_owned(), Arc::clone(&secondary)),
        ])));
        let state = Arc::new(UpstreamManager::new(
            vec![test_server("primary:49"), test_server("secondary:49")],
            connector as Arc<UpstreamConnector>,
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
        ));
        let router = crate::upstream::OperationRouter::new(
            Arc::clone(&state),
            crate::config::PolicyService::ClientApi,
        );

        // 1. Caller deadline expiring before server deadline must classify as RequestDeadlineElapsed.
        let bound_caller_first = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        let caller_short =
            tacacsrs_networking::RequestDeadline::after(Duration::from_millis(20)).unwrap();
        let server_long =
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let caller_elapsed = bound_caller_first
            .run_exchange_deadlines(
                caller_short,
                server_long,
                crate::upstream::UpstreamRequestError::exchange_failure,
                |_| std::future::pending::<Result<(), crate::upstream::UpstreamRequestError>>(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            crate::upstream::UpstreamRequestError::outcome_unknown(caller_elapsed).fault_code(),
            tacacsrs_logging::FaultCode::RequestDeadlineElapsed
        );
        drop(bound_caller_first);

        // Server deadline expiring before caller deadline must classify as ServerTimeout.
        let bound_server_first = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        let caller_long =
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let server_short =
            tacacsrs_networking::RequestDeadline::after(Duration::from_millis(20)).unwrap();
        let server_elapsed = bound_server_first
            .run_exchange_deadlines(
                caller_long,
                server_short,
                crate::upstream::UpstreamRequestError::exchange_failure,
                |_| std::future::pending::<Result<(), crate::upstream::UpstreamRequestError>>(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            crate::upstream::UpstreamRequestError::outcome_unknown(server_elapsed).fault_code(),
            tacacsrs_logging::FaultCode::ServerTimeout
        );
        drop(bound_server_first);

        // 2. Stale recovery permit superseded by a newer failure must NOT emit routing.circuit.recovered.
        // Note: `bound_server_first` above already opened `primary:49`'s authorization circuit.
        tokio::time::advance(Duration::from_secs(30)).await;
        let stale_trial = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        assert_eq!(stale_trial.attempt().server_address(), "primary:49");
        stale_trial.report_outcome(tacacsrs_networking::routed::AttemptOutcome::Challenge);

        let newer_trial = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        assert_eq!(newer_trial.attempt().server_address(), "primary:49");
        newer_trial.note_operation_failure().await;
        drop(newer_trial);

        stale_trial.report_outcome(tacacsrs_networking::routed::AttemptOutcome::Completed);
        drop(stale_trial);
        assert!(
            capture
                .records()
                .iter()
                .all(|r| r["event"] != "routing.circuit.recovered"),
            "stale recovery permit must not emit routing.circuit.recovered while circuit stays open"
        );

        // A genuine subsequent recovery trial DOES close the circuit and emit routing.circuit.recovered.
        tokio::time::advance(Duration::from_secs(30)).await;
        let valid_trial = router
            .capture_request(crate::upstream::OperationKind::Authorization)
            .bind()
            .await
            .unwrap();
        assert_eq!(valid_trial.attempt().server_address(), "primary:49");
        valid_trial.report_outcome(tacacsrs_networking::routed::AttemptOutcome::Completed);
        drop(valid_trial);

        let recovered: Vec<_> = capture
            .records()
            .into_iter()
            .filter(|r| r["event"] == "routing.circuit.recovered")
            .collect();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0]["server"]["name"], "primary:49");
        assert_eq!(recovered[0]["operation"], "authorization");
    }
}
