#[cfg(test)]
use std::sync::Arc;

use async_trait::async_trait;
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_networking::{ClientConversation, ExchangeDeadline};
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;

use super::UpstreamRequestError;

#[async_trait]
/// Provides one persistent connection to a TACACS+ server.
///
/// This trait separates the service failover state from network I/O. Production
/// code wraps a [`tacacsrs_networking::TacacsClient`]. Tests use fakes to
/// simulate failures, servers that permit one session, and connection delays.
pub(crate) trait UpstreamConnection: Send + Sync {
    #[cfg(test)]
    fn start_attempt(self: Arc<Self>) -> Arc<dyn UpstreamAttempt>;
    fn shared_transport_epoch(&self) -> Option<u64>;
    fn transport_failure_origin(&self) -> Option<tacacsrs_networking::TransportOrigin>;
    #[cfg(test)]
    fn tracks_wire_slots(&self) -> bool {
        false
    }

    /// Stops this cached connection from accepting new TACACS+ sessions.
    ///
    /// Existing sessions can finish through the networking runtime. The service
    /// calls this method when a datastore reload removes or replaces a server.
    async fn stop_accepting_new_sessions(&self);

    fn close(&self);

    #[cfg(test)]
    fn close_for_bounded_drain(&self) {
        self.close();
    }

    async fn close_and_join(
        &self,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()>;
}

/// Performs one routed attempt with its own transport origin.
#[async_trait]
pub(crate) trait UpstreamAttempt: tacacsrs_networking::routed::EndpointAttempt {
    /// Returns the `host:port` address string for this upstream server.
    fn server_address(&self) -> &str;

    /// Creates a raw TACACS+ packet session within the selected exchange deadline.
    ///
    /// The caller sends and receives TACACS+ packets through the returned
    /// session. The caller marks the session complete when proxying stops.
    ///
    /// # Errors
    ///
    /// Returns an error if a new upstream session cannot be created.
    async fn open_conversation(
        &self,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        self.open_conversation_for(super::OperationKind::Authentication, deadline)
            .await
    }

    /// Creates a raw TACACS+ packet session scheduled under `operation`.
    async fn open_conversation_for(
        &self,
        operation: super::OperationKind,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        let _ = operation;
        self.open_conversation(deadline).await
    }

    /// Sends one accounting request and returns the server's reply.
    ///
    /// # Errors
    ///
    /// Returns an error if the session cannot be created or the accounting
    /// exchange fails at the TACACS+ protocol level.
    async fn send_accounting(
        &self,
        exchange: &AccountingExchange,
        deadline: ExchangeDeadline,
    ) -> Result<AccountingReply, UpstreamRequestError>;

    /// Runs one fixed PAP authentication exchange.
    async fn authenticate_pap(
        &self,
        exchange: &PapAuthenticationExchange,
        deadline: ExchangeDeadline,
    ) -> Result<AuthenticationReply, UpstreamRequestError>;

    /// Sends one authorization request and returns the server's reply.
    ///
    /// # Errors
    ///
    /// Returns an error if the session cannot be created or the authorization
    /// exchange fails at the TACACS+ protocol level.
    async fn send_authorization(
        &self,
        exchange: &AuthorizationExchange,
        deadline: ExchangeDeadline,
    ) -> Result<AuthorizationReply, UpstreamRequestError>;
}

#[cfg(test)]
pub(crate) type UpstreamConnector = dyn tacacsrs_networking::routed::EndpointConnector<
    Connection = dyn UpstreamConnection,
    Attempt = dyn UpstreamAttempt,
>;
