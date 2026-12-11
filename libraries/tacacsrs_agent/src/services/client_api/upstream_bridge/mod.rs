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
}
