//! Connection factories for the routed client.

use std::sync::Arc;

use async_trait::async_trait;

use crate::{PreparedEndpoint, RequestDeadline, TacacsClient};

use super::{EndpointAttempt, NativeAttempt, OperationKind};

/// Supplies shared endpoint connections and their retirement behavior.
///
/// The routed client caches one connection per endpoint. Every operation that
/// routes to the endpoint uses that connection, so it must accept
/// authentication, authorization, and accounting sessions.
#[async_trait]
pub trait EndpointConnector: Send + Sync + 'static {
    /// Shared connection handle used by the caller's exchange implementation.
    type Connection: Send + Sync + ?Sized + 'static;

    /// Attempt-scoped I/O and its originating transport identity.
    type Attempt: EndpointAttempt + ?Sized;

    /// Establishes a connection from prepared transport inputs.
    ///
    /// `operation` names the operation whose binding started this attempt.
    /// Use it for diagnostics only. The connection serves every operation.
    /// Native clients account for transport activation themselves. A custom
    /// transport factory should call [`crate::admission::notify_wire_slot_acquired`]
    /// when it acquires actual setup capacity; creating a lazy owner is not
    /// transport activation. The owned setup task retains the initiating caller's
    /// admission context, and its setup guard cancels it when that caller stops waiting.
    ///
    /// # Errors
    /// Returns an error if connection establishment fails.
    async fn connect(
        &self,
        endpoint: PreparedEndpoint,
        operation: OperationKind,
    ) -> anyhow::Result<Arc<Self::Connection>>;

    /// Creates one attempt for a binding using the captured connection owner.
    ///
    /// The attempt must capture the origin of its own I/O before reporting an
    /// outcome. It must not infer the origin from a later connection.
    fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt>;

    /// Retires cached sessions while allowing existing sessions to finish.
    async fn retire(&self, connection: &Self::Connection);

    /// Returns the recorded failure's origin, or `None` when no failure is recorded.
    ///
    /// Reconnecting owners must retain the origin of the failed transport.
    /// Sampling the owner's current transport can attribute an old failure to
    /// a replacement. This method can run while the origin is locked, so it
    /// must not acquire or advance the origin's tracker.
    fn transport_failure_origin(
        &self,
        connection: &Self::Connection,
    ) -> Option<crate::TransportOrigin>;

    /// Identifies the current reusable transport, or excludes dedicated sessions.
    ///
    /// Owners that reconnect internally must change this epoch for each transport.
    /// Return `None` when sessions do not share one transport.
    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64>;

    /// Permanently rejects new work on this connection owner.
    fn close(&self, connection: &Self::Connection);

    /// Stops new work when the pool owns a bounded drain of this generation.
    /// A connector wrapping a native client should call
    /// [`TacacsClient::close_for_bounded_drain`] so queued logins can wait for
    /// the scheduled release rather than treating the socket as pinned.
    fn close_for_bounded_drain(&self, connection: &Self::Connection) {
        self.close(connection);
    }

    /// Closes and joins the connection within the supplied retirement budget.
    ///
    /// # Errors
    /// Returns a task or I/O failure after completing resource cleanup.
    /// Implementations must stop admitting work, force cleanup at expiry, and
    /// retain cleanup ownership if this future is cancelled.
    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: RequestDeadline,
    ) -> anyhow::Result<()>;
}

/// Native TACACS+ connection factory without host configuration dependencies.
///
/// An optional revocation verifier is attached to every endpoint that the
/// connector opens. See [`crate::revocation`].
#[derive(Clone, Default)]
pub struct NativeConnector {
    revocation_verifier: Option<Arc<dyn crate::RevocationVerifier>>,
    operation_weights: Option<Arc<crate::SharedOperationWeights>>,
}

impl NativeConnector {
    /// Creates a connector without a revocation verifier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks certificate TLS servers with `verifier` on each new connection.
    #[must_use]
    pub fn with_revocation_verifier(
        mut self,
        verifier: Arc<dyn crate::RevocationVerifier>,
    ) -> Self {
        self.revocation_verifier = Some(verifier);
        self
    }

    /// Shares live-updatable Smooth WRR operation weights across all clients opened by this connector.
    #[must_use]
    pub fn with_operation_weights(mut self, weights: Arc<crate::SharedOperationWeights>) -> Self {
        self.operation_weights = Some(weights);
        self
    }
}

impl std::fmt::Debug for NativeConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeConnector")
            .field("revocation_verifier", &self.revocation_verifier.is_some())
            .finish()
    }
}

#[async_trait]
impl EndpointConnector for NativeConnector {
    type Connection = TacacsClient;
    type Attempt = NativeAttempt;

    async fn connect(
        &self,
        endpoint: PreparedEndpoint,
        _operation: OperationKind,
    ) -> anyhow::Result<Arc<Self::Connection>> {
        let endpoint = match &self.revocation_verifier {
            Some(verifier) => endpoint.with_revocation_verifier(Arc::clone(verifier)),
            None => endpoint,
        };
        let mut client = TacacsClient::connect_prepared(endpoint)
            .await?
            .with_routed_failover();
        if let Some(ref weights) = self.operation_weights {
            client = client.with_operation_weights(Arc::clone(weights));
        }
        Ok(Arc::new(client))
    }

    async fn retire(&self, connection: &Self::Connection) {
        connection.close();
        connection.stop_accepting_new_sessions().await;
    }

    fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
        Arc::new(NativeAttempt::new(Arc::clone(connection)))
    }

    fn transport_failure_origin(
        &self,
        connection: &Self::Connection,
    ) -> Option<crate::TransportOrigin> {
        connection.transport_failure_origin()
    }

    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        connection.shared_transport_epoch()
    }

    fn close(&self, connection: &Self::Connection) {
        connection.close();
    }

    fn close_for_bounded_drain(&self, connection: &Self::Connection) {
        connection.close_for_bounded_drain();
    }

    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: RequestDeadline,
    ) -> anyhow::Result<()> {
        connection.close_and_join(deadline).await
    }
}
