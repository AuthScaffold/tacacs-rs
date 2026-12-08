//! Shared operation helpers for [`UpstreamBridge`].

use std::num::NonZeroU32;

use async_trait::async_trait;
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_networking::routed::EndpointConnector;
use tacacsrs_protocol::failure::{DeliveryState, FailureCategory, FailureFacts, FailurePhase};
use tacacsrs_protocol::failure::ServiceError;
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};

use super::UpstreamBridge;
use crate::upstream::{
    AttemptFailureKind, OperationKind, RequestRouting, UpstreamConnection, UpstreamRequestError,
};

/// Operation-specific hooks used by the client API upstream bridge.
///
/// Accounting and authorization have different request, reply, and send types.
/// They use the same server selection, failure recording, and failover behavior.
/// This trait keeps the operation-specific implementations small and typed.
#[async_trait]
pub(super) trait RoutedOperation: Send + Sync + 'static {
    /// Client API request type for the operation.
    type Request: Send + Sync;
    type Exchange: FixedExchange;
    /// Client API response type for the operation.
    type Response: Send;

    /// Lowercase operation name for log messages.
    const NAME: &'static str;
    /// Operation name with display capitalization for log messages.
    const DISPLAY_NAME: &'static str;
    /// TACACS+ operation used for routing and circuit isolation.
    const OPERATION: OperationKind;
    /// Sends the operation through the selected server connection.
    async fn send<Connection: UpstreamConnection + ?Sized>(
        connection: &Connection,
        exchange: &Self::Exchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<Self::Response, UpstreamRequestError>;

    /// Returns whether a valid response reports an operational server error.
    fn is_server_error(response: &Self::Response) -> bool;

    /// Prepares the immutable body before admission.
    fn prepare(request: &Self::Request) -> Result<Self::Exchange, UpstreamRequestError>;

    fn contributes_operation_health(
        _exchange: &Self::Exchange,
    ) -> Result<bool, UpstreamRequestError> {
        Ok(true)
    }
}

/// One client API request that the failover executor can retry.
struct RoutedAttempt<'request, Operation, Connector: EndpointConnector>
where
    Operation: RoutedOperation,
{
    routing: RequestRouting<Connector>,
    exchange: &'request Operation::Exchange,
}

impl<Operation: RoutedOperation, Connector: EndpointConnector>
    RoutedAttempt<'_, Operation, Connector>
{
    fn with_attempt_context(&self, mut error: ServiceError, attempt_index: usize) -> ServiceError {
        error.runtime_generation = Some(self.routing.generation());
        error.attempt = u32::try_from(attempt_index)
            .ok()
            .and_then(|index| index.checked_add(1))
            .and_then(NonZeroU32::new);
        error
    }
}

#[async_trait]
impl<Operation, Connector: EndpointConnector> FailoverAttempt
    for RoutedAttempt<'_, Operation, Connector>
where
    Operation: RoutedOperation,
    Connector::Connection: UpstreamConnection,
{
    type Value = Operation::Response;
    type Error = ServiceError;

    fn can_retry(&self) -> bool {
        self.routing.has_untried()
    }

    async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error> {
        let bound_server = match self.routing.bind().await {
            Ok(bound_server) => bound_server,
            Err(error) => {
                log::warn!("Failed to bind a client API request to a TACACS+ server: {error:#}");
                let category = if error.is::<tacacsrs_networking::DeadlineElapsed>() {
                    FailureCategory::Deadline
                } else {
                    FailureCategory::Unavailable
                };
                let error = ServiceError::new(
                    error.to_string(),
                    FailureFacts::new(category, FailurePhase::Routing, DeliveryState::NotSent),
                );
                return Attempt::Aborted(self.with_attempt_context(error, attempt_index));
            }
        };

        log::debug!(
            "Sending an {} request to {} (server index {}, attempt {})",
            Operation::NAME,
            bound_server.connection.server_address(),
            bound_server.index,
            attempt_index + 1,
        );

        let deadline = self.routing.deadline();
        if let Err(error) = deadline.check() {
            let error = ServiceError::new(
                error.to_string(),
                FailureFacts::new(
                    FailureCategory::Deadline,
                    FailurePhase::Upstream,
                    DeliveryState::NotSent,
                ),
            )
            .with_server(bound_server.connection.server_address());
            return Attempt::Aborted(self.with_attempt_context(error, attempt_index));
        }
        let server_deadline = self
            .routing
            .attempt_server_deadline(attempt_index, &bound_server);
        let response = bound_server
            .run_exchange_deadlines(
                deadline,
                server_deadline,
                |error: &UpstreamRequestError| {
                    if error.kind() == AttemptFailureKind::InvalidRequest {
                        tacacsrs_networking::routed::ExchangeFailure::LocalRejection
                    } else if error.is_timeout() {
                        tacacsrs_networking::routed::ExchangeFailure::TimedOut
                    } else {
                        tacacsrs_networking::routed::ExchangeFailure::Upstream
                    }
                },
                |attempt_deadline| {
                    Operation::send(
                        &*bound_server.connection,
                        self.exchange,
                        attempt_deadline,
                        bound_server.transport_observation(),
                    )
                },
            )
            .await
            .map_err(UpstreamRequestError::outcome_unknown)
            .and_then(std::convert::identity);
        match response {
            Ok(response) if Operation::is_server_error(&response) => {
                bound_server.note_server_error().await;
                Attempt::Rejected(response)
            }
            Ok(response) => {
                bound_server.note_success().await;
                Attempt::Accepted(response)
            }
            Err(error) if error.kind() == AttemptFailureKind::InvalidRequest => Attempt::Aborted(
                self.with_attempt_context(
                    error
                        .into_service_error()
                        .with_server(bound_server.connection.server_address()),
                    attempt_index,
                ),
            ),
            Err(error) => {
                log::warn!(
                    "{} request failed on {}: {error:#}",
                    Operation::DISPLAY_NAME,
                    bound_server.connection.server_address(),
                );
                let disposition = match error.kind() {
                    AttemptFailureKind::NotSent => AttemptDisposition::NotSent,
                    AttemptFailureKind::OutcomeUnknown => AttemptDisposition::OutcomeUnknown,
                    AttemptFailureKind::InvalidRequest => {
                        unreachable!("invalid requests return before failure recording")
                    }
                };
                let service_error = self.with_attempt_context(
                    error
                        .into_service_error()
                        .with_server(bound_server.connection.server_address()),
                    attempt_index,
                );
                Attempt::Failed {
                    error: service_error,
                    disposition,
                }
            }
        }
    }
}

impl<Connector: EndpointConnector> UpstreamBridge<Connector>
where
    Connector::Connection: UpstreamConnection,
{
    /// Runs one client API operation against the selected TACACS+ server.
    ///
    /// The networking layer selects dedicated or single-connection behavior.
    /// The captured request binds a server, and that binding records the outcome.
    /// The shared failover executor decides whether another server receives the request.
    pub(super) async fn execute_operation<Operation>(
        &self,
        request: Operation::Request,
    ) -> Result<Operation::Response, ServiceError>
    where
        Operation: RoutedOperation,
    {
        self.execute_preparing::<Operation>(move || Operation::prepare(&request))
            .await
    }

    pub(super) async fn execute_preparing<Operation>(
        &self,
        prepare: impl FnOnce() -> Result<Operation::Exchange, UpstreamRequestError> + Send,
    ) -> Result<Operation::Response, ServiceError>
    where
        Operation: RoutedOperation,
    {
        let routing = self.router.capture_request(Operation::OPERATION);
        let check_deadline = || {
            routing.deadline().check().map_err(|error| {
                ServiceError::new(
                    error.to_string(),
                    FailureFacts::new(
                        FailureCategory::Deadline,
                        FailurePhase::Admission,
                        DeliveryState::NotSent,
                    ),
                )
                .with_runtime_generation(routing.generation())
            })
        };
        check_deadline()?;
        let prepared = prepare();
        check_deadline()?;
        let exchange = prepared.map_err(UpstreamRequestError::into_service_error)?;
        if !Operation::contributes_operation_health(&exchange)
            .map_err(UpstreamRequestError::into_service_error)?
        {
            routing.exclude_operation_health();
        }
        let body_length = exchange.request_body().as_bytes().len();
        let _admission_permit = routing.admit(body_length).await.map_err(|error| {
            error
                .into_service_error()
                .with_runtime_generation(routing.generation())
        })?;

        let plan = routing.failover_plan();
        let generation = routing.generation();
        let mut attempt = RoutedAttempt::<Operation, Connector> {
            routing,
            exchange: &exchange,
        };

        match run_with_failover(plan, &mut attempt).await {
            FailoverOutcome::Accepted(response) | FailoverOutcome::Rejected(response) => {
                Ok(response)
            }
            FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => Err(error),
            FailoverOutcome::NoAttempt => Err(ServiceError::new(
                format!("No TACACS+ server completed the {} request", Operation::NAME),
                FailureFacts::new(
                    FailureCategory::Unavailable,
                    FailurePhase::Routing,
                    DeliveryState::NotSent,
                ),
            )
            .with_runtime_generation(generation)),
        }
    }
}
