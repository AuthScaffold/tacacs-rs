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
        connection_selection: tacacsrs_config::tacacsrs::ConnectionSelectionMode::LatencyPreferred,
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

fn test_health() -> RuntimeHealthPublisher {
    RuntimeHealthPublisher::new(EnabledServices::CLIENT_API)
}

mod admission;
mod diagnostics;
mod identity;
mod publication;
mod selection;
mod socket_budget;
