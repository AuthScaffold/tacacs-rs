//! Shared operation helpers for [`UpstreamBridge`].

use std::num::NonZeroU32;

use async_trait::async_trait;
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_networking::routed::{AttemptOutcome, EndpointAttempt as _, EndpointConnector};
use tacacsrs_protocol::failure::{DeliveryState, FailureCategory, FailureFacts, FailurePhase};
use tacacsrs_protocol::failure::ServiceError;
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};

use super::UpstreamBridge;
use crate::upstream::{OperationKind, RequestRouting, UpstreamAttempt, UpstreamRequestError};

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

    /// Lowercase operation name for error messages.
    const NAME: &'static str;
    /// TACACS+ operation used for routing and circuit isolation.
    const OPERATION: OperationKind;
    /// Sends the operation through the selected server attempt.
    async fn send<Attempt: UpstreamAttempt + ?Sized>(
        attempt: &Attempt,
        exchange: &Self::Exchange,
        deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<Self::Response, UpstreamRequestError>;

    /// Returns whether a valid response reports an operational server error.
    fn is_server_error(response: &Self::Response) -> bool;
    fn outcome(response: &Self::Response) -> tacacsrs_protocol::operations::OperationOutcome;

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
    plan: tacacsrs_networking::retry::FailoverPlan,
    exchange: &'request Operation::Exchange,
    purpose: RequestPurpose,
    overload_fault: tacacsrs_logging::FaultCode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestPurpose {
    Operation,
    ReachabilityProbe,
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

    fn classify_failure_outcome(
        &self,
        attempt_index: usize,
        disposition: AttemptDisposition,
    ) -> tacacsrs_logging::FailureOutcome {
        if self.plan.retry_after(attempt_index + 1, disposition) && self.routing.has_untried() {
            tacacsrs_logging::FailureOutcome::FailoverRescued
        } else {
            tacacsrs_logging::FailureOutcome::TerminalFailure
        }
    }
}

#[async_trait]
impl<Operation, Connector: EndpointConnector> FailoverAttempt
    for RoutedAttempt<'_, Operation, Connector>
where
    Operation: RoutedOperation,
    Connector::Attempt: UpstreamAttempt,
{
    type Value = Operation::Response;
    type Error = ServiceError;

    fn can_retry(&self) -> bool {
        self.routing.has_untried()
    }

    async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error> {
        let mut rebound_after_cancel = false;
        loop {
            let bound_server = match self.routing.bind().await {
                Ok(bound_server) => bound_server,
                Err(error) => {
                    let (category, fault) = crate::upstream::classify_binding_failure(&error);
                    if category == FailureCategory::Overloaded {
                        self.overload_fault = fault;
                        let service_error = ServiceError::new(
                            error.to_string(),
                            FailureFacts::new(
                                FailureCategory::Overloaded,
                                FailurePhase::Admission,
                                DeliveryState::NotSent,
                            ),
                        )
                        .with_runtime_generation(self.routing.generation());
                        return Attempt::NoCapacity(service_error);
                    }
                    if category == FailureCategory::Cancelled {
                        return Attempt::Aborted(
                            ServiceError::new(
                                error.to_string(),
                                FailureFacts::new(
                                    category,
                                    FailurePhase::Admission,
                                    DeliveryState::NotSent,
                                ),
                            )
                            .with_runtime_generation(self.routing.generation()),
                        );
                    }
                    if self.purpose == RequestPurpose::Operation {
                        self.routing
                            .record_local_rejection(fault, &format_args!("{error:#}"));
                    }
                    let error = ServiceError::new(
                        error.to_string(),
                        FailureFacts::new(category, FailurePhase::Routing, DeliveryState::NotSent),
                    );
                    return Attempt::Failed {
                        error: self.with_attempt_context(error, attempt_index),
                        disposition: AttemptDisposition::NotSent,
                    };
                }
            };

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
                .with_server(bound_server.attempt().server_address());
                return Attempt::Failed {
                    error: self.with_attempt_context(error, attempt_index),
                    disposition: AttemptDisposition::NotSent,
                };
            }
            let server_deadline = bound_server.server_deadline();
            let response = bound_server
                .run_exchange_deadlines(
                    deadline,
                    server_deadline,
                    UpstreamRequestError::exchange_failure,
                    |attempt_deadline| {
                        Operation::send(bound_server.attempt(), self.exchange, attempt_deadline)
                    },
                )
                .await
                .map_err(|elapsed| {
                    let sent = bound_server
                        .attempt()
                        .observed_transport()
                        .is_some_and(|obs| {
                            obs.phase == tacacsrs_networking::TransportPhase::Session
                        });
                    if sent {
                        UpstreamRequestError::outcome_unknown(elapsed)
                    } else {
                        UpstreamRequestError::not_sent(elapsed)
                    }
                })
                .and_then(std::convert::identity);
            match response {
                Ok(response) if self.purpose == RequestPurpose::ReachabilityProbe => {
                    return Attempt::Accepted(response);
                }
                Ok(response) if Operation::is_server_error(&response) => {
                    bound_server.report_outcome(AttemptOutcome::ServerError);
                    let outcome = self
                        .classify_failure_outcome(attempt_index, AttemptDisposition::ServerError);
                    bound_server.record_failure(
                        crate::config::PolicyService::ClientApi,
                        self.routing.generation(),
                        Operation::OPERATION,
                        tacacsrs_logging::FaultCode::ServerReplyError,
                        outcome,
                        &"TACACS+ server returned ERROR status",
                    );
                    return Attempt::Rejected(response);
                }
                Ok(response) => {
                    bound_server.report_outcome(AttemptOutcome::Completed);
                    return Attempt::Accepted(response);
                }
                Err(error)
                    if !rebound_after_cancel
                        && error.is_setup_cancelled()
                        && bound_server.allow_rebind_after_setup_cancel() =>
                {
                    rebound_after_cancel = true;
                }
                Err(error) => {
                    let is_overload = error.is_local_overload();
                    if is_overload
                        && self.purpose == RequestPurpose::Operation
                        && self.routing.has_untried()
                    {
                        continue;
                    }
                    let disposition = error.disposition();
                    if self.purpose == RequestPurpose::Operation && !is_overload {
                        if let Some(disp) = disposition {
                            let outcome = self.classify_failure_outcome(attempt_index, disp);
                            bound_server.record_failure(
                                crate::config::PolicyService::ClientApi,
                                self.routing.generation(),
                                Operation::OPERATION,
                                error.fault_code(),
                                outcome,
                                &error,
                            );
                        }
                    }
                    let base_error = error.into_service_error();
                    let service_error = if is_overload {
                        base_error.with_runtime_generation(self.routing.generation())
                    } else {
                        self.with_attempt_context(
                            base_error.with_server(bound_server.attempt().server_address()),
                            attempt_index,
                        )
                    };
                    return match disposition {
                        Some(disposition) => Attempt::Failed {
                            error: service_error,
                            disposition,
                        },
                        None if is_overload => Attempt::NoCapacity(service_error),
                        None => Attempt::Aborted(service_error),
                    };
                }
            }
        }
    }
}

impl<Connector: EndpointConnector> UpstreamBridge<Connector>
where
    Connector::Attempt: UpstreamAttempt,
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
        self.execute_preparing::<Operation>(RequestPurpose::Operation, move || {
            Operation::prepare(&request)
        })
        .await
    }

    pub(super) async fn execute_preparing<Operation>(
        &self,
        purpose: RequestPurpose,
        prepare: impl FnOnce() -> Result<Operation::Exchange, UpstreamRequestError> + Send,
    ) -> Result<Operation::Response, ServiceError>
    where
        Operation: RoutedOperation,
    {
        let ingress = (purpose == RequestPurpose::Operation)
            .then(|| self.router.begin_ingress(Operation::OPERATION));
        let routing = self.router.capture_request(Operation::OPERATION);
        let result = async {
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
            let admission_permit = routing.admit(body_length).await.map_err(|error| {
                if purpose == RequestPurpose::Operation {
                    let fault = crate::upstream::telemetry::classify_admission_fault(&error);
                    routing.record_local_rejection(fault, &error);
                }
                error
                    .into_service_error()
                    .with_runtime_generation(routing.generation())
            })?;

            let plan = routing.failover_plan();
            let generation = routing.generation();
            let mut attempt = RoutedAttempt::<Operation, Connector> {
                routing,
                plan,
                exchange: &exchange,
                purpose,
                overload_fault: tacacsrs_logging::FaultCode::AdmissionQueueFull,
            };

            match admission_permit
                .scope_wire_activation(run_with_failover(plan, &mut attempt))
                .await
            {
                FailoverOutcome::Accepted(response) | FailoverOutcome::Rejected(response) => {
                    Ok(response)
                }
                FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => {
                    if purpose == RequestPurpose::Operation
                        && error.facts.category() == FailureCategory::Overloaded
                    {
                        attempt
                            .routing
                            .record_local_rejection(attempt.overload_fault, &error.message);
                    }
                    Err(error)
                }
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
        .await;
        if let Some(ingress) = ingress {
            match &result {
                Ok(response) => ingress.complete(Operation::outcome(response)),
                Err(_) => ingress.fail(),
            }
        }
        result
    }
}
