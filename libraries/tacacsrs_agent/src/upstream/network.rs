use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_networking::{PreparedEndpoint, TacacsClient};

use super::connection::UpstreamConnection;
#[cfg(test)]
use super::connection::UpstreamConnector;
use super::{OperationKind, UpstreamRequestError, UpstreamRevocation};
use crate::runtime::{ProxyLoopGuard, RuntimePolicyView};

/// Production connector backed by [`tacacsrs_networking`].
///
/// Reuses the native transport context prepared before generation publication.
#[derive(Debug, Clone)]
pub(crate) struct NetworkUpstreamConnector {
    proxy_loop_guard: ProxyLoopGuard,
    revocation: UpstreamRevocation,
    runtime_policy: Option<RuntimePolicyView>,
}

impl NetworkUpstreamConnector {
    pub(crate) const fn new(
        proxy_loop_guard: ProxyLoopGuard,
        revocation: UpstreamRevocation,
    ) -> Self {
        Self {
            proxy_loop_guard,
            revocation,
            runtime_policy: None,
        }
    }

    pub(crate) fn with_runtime_policy(mut self, runtime_policy: RuntimePolicyView) -> Self {
        self.runtime_policy = Some(runtime_policy);
        self
    }

    #[cfg(test)]
    pub(crate) fn erased(self) -> Arc<UpstreamConnector> {
        Arc::new(ErasedNetworkConnector(self))
    }
}

#[async_trait]
impl tacacsrs_networking::routed::EndpointConnector for NetworkUpstreamConnector {
    type Connection = TacacsUpstreamConnection;

    async fn retire(&self, connection: &Self::Connection) {
        connection.close();
        connection.stop_accepting_new_sessions().await;
    }
    fn transport_observation(
        &self,
        connection: &Self::Connection,
    ) -> tacacsrs_networking::TransportObservation {
        connection.transport_observation()
    }
    fn connection_failed(&self, connection: &Self::Connection) -> bool {
        connection.connection_failed()
    }
    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        connection.shared_transport_epoch()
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
        endpoint: PreparedEndpoint,
        _operation: OperationKind,
    ) -> anyhow::Result<Arc<Self::Connection>> {
        let address = endpoint.address().to_string();
        let endpoint = match &self.runtime_policy {
            Some(policy) => {
                let current = policy.current();
                let view = policy.clone();
                endpoint
                    .with_preflight(current.connect_preflight())
                    .with_packet_body_limit(tacacsrs_networking::PacketBodyLimit::dynamic(
                        move || view.current().max_packet_body_length(),
                    ))
            }
            None => endpoint,
        };
        let endpoint = self
            .revocation
            .attach(endpoint.with_connection_guard(self.proxy_loop_guard.clone()))
            .with_context(|| format!("Refused a new connection to {address}"))?;
        let connection = TacacsClient::connect_prepared(endpoint)
            .await?
            .with_routed_failover();

        Ok(Arc::new(TacacsUpstreamConnection {
            server_address: address,
            connection,
        }))
    }
}

/// Wraps a configured network client for the service state machine.
///
/// The routed client shares one connection per server across
/// authentication, authorization, and accounting. The agent only runs
/// request/reply flows and controls failover.
pub(crate) struct TacacsUpstreamConnection {
    /// The `host:port` address of the TACACS+ server.
    server_address: String,
    /// The adaptive client connection.
    connection: TacacsClient,
}

#[cfg(test)]
struct ErasedNetworkConnector(NetworkUpstreamConnector);

#[cfg(test)]
#[async_trait]
impl tacacsrs_networking::routed::EndpointConnector for ErasedNetworkConnector {
    type Connection = dyn UpstreamConnection;

    async fn retire(&self, connection: &Self::Connection) {
        connection.close();
        connection.stop_accepting_new_sessions().await;
    }
    fn transport_observation(
        &self,
        connection: &Self::Connection,
    ) -> tacacsrs_networking::TransportObservation {
        connection.transport_observation()
    }
    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        connection.shared_transport_epoch()
    }
    fn connection_failed(&self, connection: &Self::Connection) -> bool {
        connection.connection_failed()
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
        endpoint: PreparedEndpoint,
        operation: OperationKind,
    ) -> anyhow::Result<Arc<dyn UpstreamConnection>> {
        tacacsrs_networking::routed::EndpointConnector::connect(&self.0, endpoint, operation)
            .await
            .map(|connection| connection as Arc<dyn UpstreamConnection>)
    }
}

#[async_trait]
impl UpstreamConnection for TacacsUpstreamConnection {
    fn transport_observation(&self) -> tacacsrs_networking::TransportObservation {
        tacacsrs_networking::TransportObservation::default()
    }

    fn shared_transport_epoch(&self) -> Option<u64> {
        self.connection.shared_transport_epoch()
    }

    fn connection_failed(&self) -> bool {
        self.connection.transport_failed()
    }

    fn server_address(&self) -> &str {
        &self.server_address
    }

    async fn stop_accepting_new_sessions(&self) {
        self.connection.stop_accepting_new_sessions().await;
    }

    fn close(&self) {
        self.connection.close();
    }

    async fn close_and_join(
        &self,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        self.connection.close_and_join(deadline).await
    }

    async fn open_conversation(&self) -> anyhow::Result<tacacsrs_networking::ClientConversation> {
        self.connection
            .open_conversation()
            .await
            .with_context(|| format!("Failed to open a session on {}", self.server_address))
    }

    async fn send_accounting(
        &self,
        exchange: &AccountingExchange,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AccountingReply, UpstreamRequestError> {
        self.send_accounting_observed(
            exchange,
            deadline,
            &tacacsrs_networking::TransportObservation::default(),
        )
        .await
    }

    async fn open_conversation_observed(
        &self,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> anyhow::Result<tacacsrs_networking::ClientConversation> {
        self.connection
            .open_conversation_observed(observation)
            .await
            .with_context(|| format!("Failed to open a session on {}", self.server_address))
    }

    async fn send_accounting_observed(
        &self,
        exchange: &AccountingExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AccountingReply, UpstreamRequestError> {
        log_session_start(
            "accounting",
            &self.server_address,
            &format!("body_length={}", exchange.request_body().wire_length()),
        );

        let response = self
            .connection
            .execute_classified_observed_until(exchange, deadline, observation)
            .await;

        match &response {
            Ok(resp) => {
                log_protocol_reply(
                    "Accounting",
                    &self.server_address,
                    &resp.status,
                    &resp.server_msg,
                );
            }
            Err(error) => {
                log_session_failure("Accounting", &self.server_address, error);
            }
        }

        response.map_err(|error| {
            UpstreamRequestError::from_fixed(
                error,
                shared_failure_context("accounting", &self.server_address),
            )
        })
    }

    async fn authenticate_pap(
        &self,
        exchange: &PapAuthenticationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AuthenticationReply, UpstreamRequestError> {
        self.authenticate_pap_observed(
            exchange,
            deadline,
            &tacacsrs_networking::TransportObservation::default(),
        )
        .await
    }

    async fn authenticate_pap_observed(
        &self,
        exchange: &PapAuthenticationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AuthenticationReply, UpstreamRequestError> {
        self.connection
            .execute_classified_observed_until(exchange, deadline, observation)
            .await
            .map_err(|error| {
                UpstreamRequestError::from_fixed(
                    error,
                    shared_failure_context("PAP authentication", &self.server_address),
                )
            })
    }

    async fn send_authorization(
        &self,
        exchange: &AuthorizationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AuthorizationReply, UpstreamRequestError> {
        self.send_authorization_observed(
            exchange,
            deadline,
            &tacacsrs_networking::TransportObservation::default(),
        )
        .await
    }

    async fn send_authorization_observed(
        &self,
        exchange: &AuthorizationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AuthorizationReply, UpstreamRequestError> {
        log_session_start(
            "authorization",
            &self.server_address,
            &format!("body_length={}", exchange.request_body().wire_length()),
        );

        let response = self
            .connection
            .execute_classified_observed_until(exchange, deadline, observation)
            .await;

        match &response {
            Ok(resp) => {
                log_protocol_reply(
                    "Authorization",
                    &self.server_address,
                    &resp.status,
                    &resp.server_msg,
                );
            }
            Err(error) => {
                log_session_failure("Authorization", &self.server_address, error);
            }
        }

        response.map_err(|error| {
            UpstreamRequestError::from_fixed(
                error,
                shared_failure_context("authorization", &self.server_address),
            )
        })
    }
}

fn log_session_start(operation: &'static str, server_address: &str, summary: &str) {
    log::debug!("Starting a TACACS+ session on {server_address} for {operation} ({summary})");
}

fn log_protocol_reply<Status: std::fmt::Debug>(
    operation: &'static str,
    server_address: &str,
    status: &Status,
    server_msg: &str,
) {
    log::debug!(
        "{operation} reply from {server_address}: status={status:?}, server_msg={}",
        if server_msg.is_empty() {
            "(empty)"
        } else {
            server_msg
        },
    );
}

fn log_session_failure(
    operation: &'static str,
    server_address: &str,
    error: &tacacsrs_networking::FixedExchangeError,
) {
    log::warn!("{operation} request to {server_address} failed: {error:#}");
}

fn shared_failure_context(operation: &'static str, server_address: &str) -> String {
    format!("Failed to send an {operation} request to {server_address}")
}
