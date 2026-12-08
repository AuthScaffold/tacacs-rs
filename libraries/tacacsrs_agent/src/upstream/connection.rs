use async_trait::async_trait;
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_networking::ClientConversation;
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;

use super::UpstreamRequestError;

#[async_trait]
/// Provides one persistent connection to a TACACS+ server.
///
/// This trait separates the service failover state from network I/O. Production
/// code wraps a [`tacacsrs_networking::TacacsClient`]. Tests use fakes to
/// simulate failures, servers that permit one session, and connection delays.
pub(crate) trait UpstreamConnection: Send + Sync {
    /// Returns the `host:port` address string for this upstream server.
    fn server_address(&self) -> &str;

    fn transport_observation(&self) -> tacacsrs_networking::TransportObservation {
        tacacsrs_networking::TransportObservation::from_origin(
            tacacsrs_networking::TransportOrigin::fixed(Some(0)),
        )
    }

    fn shared_transport_epoch(&self) -> Option<u64> {
        Some(0)
    }

    fn connection_failed(&self) -> bool {
        false
    }

    /// Stops this cached connection from accepting new TACACS+ sessions.
    ///
    /// Existing sessions can finish through the networking runtime. The service
    /// calls this method when a datastore reload removes or replaces a server.
    async fn stop_accepting_new_sessions(&self);

    fn close(&self);

    async fn close_and_join(
        &self,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()>;

    /// Creates a raw TACACS+ packet session against this upstream server.
    ///
    /// The caller sends and receives TACACS+ packets through the returned
    /// session. The caller marks the session complete when proxying stops.
    ///
    /// # Errors
    ///
    /// Returns an error if a new upstream session cannot be created.
    async fn open_conversation(&self) -> anyhow::Result<ClientConversation>;

    async fn open_conversation_observed(
        &self,
        _observation: &tacacsrs_networking::TransportObservation,
    ) -> anyhow::Result<ClientConversation> {
        self.open_conversation().await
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
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AccountingReply, UpstreamRequestError>;

    async fn send_accounting_observed(
        &self,
        exchange: &AccountingExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        _observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AccountingReply, UpstreamRequestError> {
        self.send_accounting(exchange, deadline).await
    }

    /// Runs one fixed PAP authentication exchange.
    async fn authenticate_pap(
        &self,
        exchange: &PapAuthenticationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AuthenticationReply, UpstreamRequestError>;

    async fn authenticate_pap_observed(
        &self,
        exchange: &PapAuthenticationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        _observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AuthenticationReply, UpstreamRequestError> {
        self.authenticate_pap(exchange, deadline).await
    }

    /// Sends one authorization request and returns the server's reply.
    ///
    /// # Errors
    ///
    /// Returns an error if the session cannot be created or the authorization
    /// exchange fails at the TACACS+ protocol level.
    async fn send_authorization(
        &self,
        exchange: &AuthorizationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AuthorizationReply, UpstreamRequestError>;

    async fn send_authorization_observed(
        &self,
        exchange: &AuthorizationExchange,
        deadline: tacacsrs_networking::RequestDeadline,
        _observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<AuthorizationReply, UpstreamRequestError> {
        self.send_authorization(exchange, deadline).await
    }
}

#[cfg(test)]
pub(crate) type UpstreamConnector =
    dyn tacacsrs_networking::routed::EndpointConnector<Connection = dyn UpstreamConnection>;
