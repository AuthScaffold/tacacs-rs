//! Attempt-scoped access to an endpoint's transport.

use std::sync::Arc;

use tacacsrs_protocol::exchange::FixedExchange;

use crate::{ClientConversation, FixedExchangeError, ObservedTransport, RequestDeadline, TacacsClient};

/// A routed attempt that identifies its session, setup, or failed transport.
///
/// The origin may be absent until transport setup actually starts. Implementations
/// must retain the originating identity after an internal reconnect. Each binding
/// creates a separate attempt for its exchange.
///
/// The phase decides how an elapsed server deadline is recorded. Expiry while
/// the attempt opens a TCP or TLS transport is a connection failure for the
/// whole endpoint. Expiry after the attempt holds a session is an operation
/// timeout.
pub trait EndpointAttempt: Send + Sync + 'static {
    /// Returns the captured session, started attempt, or recorded transport-failure origin and its phase.
    fn observed_transport(&self) -> Option<ObservedTransport>;
}

/// A native client attempt whose sessions capture their transport origin.
pub struct NativeAttempt {
    client: Arc<TacacsClient>,
    observation: crate::TransportObservation,
}

impl NativeAttempt {
    /// Creates an attempt over a shared native client owner.
    #[must_use]
    pub fn new(client: Arc<TacacsClient>) -> Self {
        Self {
            client,
            observation: crate::TransportObservation::default(),
        }
    }

    /// Executes one fixed exchange within an absolute deadline.
    ///
    /// # Errors
    /// Returns a classified setup, I/O, deadline, or response validation failure.
    pub async fn execute_classified_until<Exchange: FixedExchange>(
        &self,
        exchange: &Exchange,
        deadline: RequestDeadline,
    ) -> Result<Exchange::Reply, FixedExchangeError> {
        self.client
            .execute_classified_observed_until(exchange, deadline, &self.observation)
            .await
    }

    /// Opens a raw conversation and captures its transport origin.
    ///
    /// # Errors
    /// Returns an error if session creation fails.
    pub async fn open_conversation(&self) -> anyhow::Result<ClientConversation> {
        self.client
            .open_conversation_observed(&self.observation)
            .await
    }
}

impl EndpointAttempt for NativeAttempt {
    fn observed_transport(&self) -> Option<ObservedTransport> {
        self.observation.observed()
    }
}
