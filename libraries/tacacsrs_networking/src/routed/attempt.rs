//! Attempt-scoped access to an endpoint's transport.

use std::sync::{Arc, Mutex, PoisonError};

use tacacsrs_protocol::exchange::FixedExchange;

use crate::{ClientConversation, ExchangeDeadline, FixedExchangeError, ObservedTransport, TacacsClient};
use crate::client::{DispatchCapacity, DispatchGrant};
use crate::admission::AdmissionContext;
use crate::scheduler::CapacityWait;

/// A routed attempt that identifies its session, setup, or failed transport.
///
/// The origin may be absent until transport setup actually starts. Implementations
/// must retain the originating identity after an internal reconnect. Each binding
/// creates a separate attempt for its exchange.
///
/// The phase and completion time decide how an elapsed server deadline is
/// recorded. Native setup settles its own outcome while a poll is active.
/// Authoritative setup expiry is an endpoint-wide connection failure. Expiry
/// after timely transport setup before the attempt holds a session opens only
/// the operation's circuit without adding aggregate evidence, regardless of
/// whether setup published before or after the deadline. Expiry in
/// [`crate::TransportPhase::Session`] can contribute aggregate failure evidence
/// unless withdrawal or the classified result proves the packet was never sent.
///
/// A server deadline while no transport has been assigned opens only the
/// operation's circuit. The cached client generation and circuit revision fence
/// that capacity-wait outcome; it supplies no aggregate transport evidence.
pub trait EndpointAttempt: Send + Sync + 'static {
    /// Exposes native pool capacity to the routed dispatcher. Custom transports
    /// without a shared pool start their exchange directly.
    fn native_attempt(&self) -> Option<&NativeAttempt> {
        None
    }

    /// Returns the captured session, started attempt, or recorded transport-failure origin and its phase.
    fn observed_transport(&self) -> Option<ObservedTransport>;
}

/// A native client attempt whose sessions capture their transport origin.
///
/// A routed grant can open one exchange or conversation. Activation consumes
/// the grant even if it fails or is cancelled. Obtain a new binding for a retry.
pub struct NativeAttempt {
    client: Arc<TacacsClient>,
    observation: crate::TransportObservation,
    activation: Mutex<Activation>,
}

enum Activation {
    Direct,
    Reserved(DispatchGrant, AdmissionContext),
    Consumed,
}

impl Activation {
    fn take(&mut self) -> anyhow::Result<Option<(DispatchGrant, AdmissionContext)>> {
        match std::mem::replace(self, Self::Consumed) {
            Self::Direct => {
                *self = Self::Direct;
                Ok(None)
            }
            Self::Consumed => Err(crate::PacketNotSent::new(
                tacacsrs_logging::FaultCode::InvalidClientRequest,
                "The routed attempt has already consumed its dispatch grant",
            )
            .into()),
            Self::Reserved(grant, admission) => Ok(Some((grant, admission))),
        }
    }
}

impl NativeAttempt {
    /// Creates an attempt over a shared native client owner.
    #[must_use]
    pub fn new(client: Arc<TacacsClient>) -> Self {
        Self {
            client,
            observation: crate::TransportObservation::default(),
            activation: Mutex::new(Activation::Direct),
        }
    }

    pub(super) async fn try_dispatch(
        &self,
        admission: &AdmissionContext,
    ) -> anyhow::Result<Option<CapacityWait>> {
        match self.client.try_dispatch_session(&self.observation).await? {
            DispatchCapacity::Granted(grant) => {
                let mut activation = self
                    .activation
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                anyhow::ensure!(
                    matches!(*activation, Activation::Direct),
                    "The attempt already received a dispatch grant"
                );
                *activation = Activation::Reserved(grant, admission.clone());
                Ok(None)
            }
            DispatchCapacity::Busy(changed) => Ok(Some(changed)),
        }
    }

    async fn open_reserved(
        &self,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<Option<crate::session::ClientSession>> {
        let grant = self
            .activation
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        let Some((grant, admission)) = grant else {
            return Ok(None);
        };
        self.client
            .open_grant(grant, deadline, &self.observation, &admission)
            .await
            .map(Some)
    }

    /// Executes one fixed exchange within an absolute deadline.
    ///
    /// A bare request deadline limits the caller. Pass an [`ExchangeDeadline`]
    /// to identify a server deadline that can affect routing.
    ///
    /// # Errors
    /// Returns a classified setup, I/O, deadline, or response validation failure.
    pub async fn execute_classified_until<Exchange: FixedExchange>(
        &self,
        exchange: &Exchange,
        deadline: impl Into<ExchangeDeadline>,
    ) -> Result<Exchange::Reply, FixedExchangeError> {
        let deadline = deadline.into();
        if let Some(session) = self
            .open_reserved(deadline)
            .await
            .map_err(FixedExchangeError::not_sent)?
        {
            return crate::client::execute_session_until(session, exchange, deadline).await;
        }
        self.client
            .execute_classified_observed_until(exchange, deadline, &self.observation)
            .await
    }

    /// Opens a raw conversation within the exchange budget and captures its transport origin.
    ///
    /// Pass the budget supplied by the routed exchange so setup can report a
    /// server deadline before releasing the pending dial slot.
    ///
    /// ```compile_fail
    /// use tacacsrs_networking::routed::NativeAttempt;
    ///
    /// async fn open_without_budget(attempt: &NativeAttempt) {
    ///     let _conversation = attempt.open_conversation().await;
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns an error if session creation fails or the deadline expires.
    pub async fn open_conversation(
        &self,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        self.open_conversation_for(crate::routed::OperationKind::Authentication, deadline)
            .await
    }

    /// Opens a raw conversation scheduled under `operation` within `deadline`.
    ///
    /// # Errors
    /// Returns an error if session creation fails or the deadline expires.
    pub async fn open_conversation_for(
        &self,
        operation: crate::routed::OperationKind,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        if let Some(session) = self.open_reserved(deadline).await? {
            return Ok(ClientConversation::new(session));
        }
        self.client
            .open_conversation_observed_for(operation, &self.observation, deadline)
            .await
    }
}

impl EndpointAttempt for NativeAttempt {
    fn native_attempt(&self) -> Option<&NativeAttempt> {
        Some(self)
    }

    fn observed_transport(&self) -> Option<ObservedTransport> {
        self.observation.observed()
    }
}
