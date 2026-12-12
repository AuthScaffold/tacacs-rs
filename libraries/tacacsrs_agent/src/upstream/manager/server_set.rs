//! Immutable configured server snapshots used by routing decisions.

use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use async_trait::async_trait;

use tacacsrs_config::{TacacsPlusServer, TacacsPlusServerExt};
use tacacsrs_networking::routed::{
    AttemptOutcome, BoundEndpoint, EndpointConnector, ExchangeFailure, RoutedClient,
};
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::{ActiveTurn, ExecutionBudget, RequestDeadline};

use super::prepared_server::PreparedServer;
use crate::config::{PolicyService, PreparedProxyPolicy, RuntimePolicy};
use crate::upstream::admission::AdmissionRegistry;
use crate::upstream::admission::AdmissionError;
use crate::upstream::OperationKind;
#[cfg(test)]
use crate::upstream::{UpstreamConnection, UpstreamConnector};

/// Immutable routing inputs published as one generation.
pub(super) struct RuntimeRoutingSnapshot<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    pub(super) generation: u64,
    pub(super) availability_generation: u64,
    pub(super) server_set: Arc<ServerSet<Connector>>,
    pub(super) proxy_downstream_obfuscation: PreparedProxyPolicy,
    pub(super) runtime_policy: Arc<RuntimePolicy>,
    pub(super) admission: Arc<AdmissionRegistry>,
    pub(super) credential_lifetime: crate::runtime::CredentialLifetime,
}

/// One request's immutable routing, execution budget, and retry-policy inputs.
pub(crate) struct RoutingLease<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    pub(super) runtime: Arc<RuntimeRoutingSnapshot<Connector>>,
    pub(super) operation: OperationKind,
    plan: FailoverPlan,
    budget: ExecutionBudget,
    initial_turn: ActiveTurn,
    prompt_idle_timeout: Duration,
    pub(super) request: tacacsrs_networking::routed::RoutedRequest<Connector>,
}

impl<Connector: EndpointConnector> RoutingLease<Connector> {
    pub(crate) fn has_untried(&self) -> bool {
        self.request.has_untried()
    }

    pub(crate) fn exclude_operation_health(&self) {
        self.request.exclude_operation_health();
    }

    pub(super) fn new(
        runtime: Arc<RuntimeRoutingSnapshot<Connector>>,
        service: PolicyService,
        operation: OperationKind,
    ) -> Self {
        let captured_at = tokio::time::Instant::now();
        let plan = runtime
            .runtime_policy
            .failover_plan(service, runtime.server_set.client.eligible_count(operation));
        let budget = ExecutionBudget::new(
            runtime.runtime_policy.limits(operation).request_timeout(),
            runtime.credential_lifetime.deadline,
        );
        let initial_turn = budget.start_turn_at(captured_at);
        let prompt_idle_timeout = runtime.runtime_policy.authentication_prompt_idle_timeout();
        let request = runtime.server_set.client.request(operation);
        Self {
            runtime,
            operation,
            plan,
            budget,
            initial_turn,
            prompt_idle_timeout,
            request,
        }
    }

    pub(crate) const fn failover_plan(&self) -> FailoverPlan {
        self.plan
    }

    pub(crate) const fn budget(&self) -> ExecutionBudget {
        self.budget
    }

    pub(crate) const fn initial_turn(&self) -> ActiveTurn {
        self.initial_turn
    }

    pub(crate) const fn deadline(&self) -> RequestDeadline {
        self.initial_turn.deadline()
    }

    pub(crate) const fn prompt_idle_timeout(&self) -> Duration {
        self.prompt_idle_timeout
    }

    pub(crate) fn attempt_server_deadline(
        &self,
        attempt_index: usize,
        bound: &BoundServer<Connector>,
    ) -> RequestDeadline {
        let server_budget = ExecutionBudget::new(self.budget.total(), None);
        let turn = if attempt_index == 0 {
            server_budget.start_turn_at(self.initial_turn.started_at())
        } else {
            server_budget.start_turn()
        };
        turn.deadline().capped(bound.timeout_duration())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.runtime.generation
    }

    pub(crate) const fn operation(&self) -> OperationKind {
        self.operation
    }

    pub(crate) fn reserve_at(
        &self,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<tacacsrs_networking::admission::QueueTicket, AdmissionError> {
        self.validate_body_length(body_length)?;
        let runtime = &self.runtime;
        let operation = self.operation;
        if runtime.server_set.client.eligible_count(operation) == 0 {
            return Err(AdmissionError::NoEligibleServer { operation });
        }
        let immediate = runtime.server_set.client.has_immediate_capacity(operation);
        runtime.admission.reserve(operation, deadline, immediate)
    }

    pub(crate) fn reserve(
        &self,
        body_length: usize,
    ) -> Result<tacacsrs_networking::admission::QueueTicket, AdmissionError> {
        self.reserve_at(body_length, self.deadline())
    }

    pub(crate) async fn admit_reserved_at(
        &self,
        reservation: tacacsrs_networking::admission::QueueTicket,
        deadline: RequestDeadline,
    ) -> Result<crate::upstream::AdmissionPermit, AdmissionError> {
        let runtime = &self.runtime;
        let operation = self.operation;
        let wait_timeout = runtime
            .server_set
            .client
            .active_endpoint(operation)
            .await
            .and_then(|endpoint| endpoint.prepared().connection_timeout())
            .unwrap_or(Duration::ZERO);
        let immediate = runtime.server_set.client.has_immediate_capacity(operation);
        runtime
            .admission
            .admit_reserved(operation, reservation, deadline, wait_timeout, immediate)
            .await
    }

    pub(crate) async fn admit(
        &self,
        body_length: usize,
    ) -> Result<crate::upstream::AdmissionPermit, AdmissionError> {
        self.admit_at(body_length, self.deadline()).await
    }

    pub(crate) async fn admit_at(
        &self,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<crate::upstream::AdmissionPermit, AdmissionError> {
        let reservation = self.reserve_at(body_length, deadline)?;
        self.admit_reserved_at(reservation, deadline).await
    }

    pub(crate) async fn admit_continuation_at(
        &self,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<crate::upstream::AdmissionPermit, AdmissionError> {
        self.validate_body_length(body_length)?;
        let runtime = &self.runtime;
        let operation = self.operation;
        let wait_timeout = runtime
            .server_set
            .client
            .active_endpoint(operation)
            .await
            .and_then(|endpoint| endpoint.prepared().connection_timeout())
            .unwrap_or(Duration::ZERO);
        runtime
            .admission
            .admit_continuation(operation, deadline, wait_timeout)
            .await
    }

    pub(crate) fn validate_body_length(&self, body_length: usize) -> Result<(), AdmissionError> {
        let maximum = self
            .runtime
            .runtime_policy
            .limits(self.operation)
            .max_body_length();
        if body_length > maximum {
            return Err(AdmissionError::BodyTooLarge {
                actual: body_length,
                maximum,
            });
        }
        Ok(())
    }
}

/// Source metadata and the networking-owned catalog published with it.
pub(super) struct ServerSet<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    pub(super) servers: Vec<Arc<PreparedServer>>,
    pub(super) client: RoutedClient<Connector>,
}

#[cfg(test)]
pub(crate) struct ServiceConnector(pub(crate) Arc<UpstreamConnector>);

#[cfg(test)]
#[async_trait]
impl EndpointConnector for ServiceConnector {
    type Connection = dyn UpstreamConnection;
    type Attempt = dyn crate::upstream::UpstreamAttempt;

    async fn connect(
        &self,
        endpoint: tacacsrs_networking::PreparedEndpoint,
        operation: OperationKind,
    ) -> anyhow::Result<Arc<Self::Connection>> {
        self.0.connect(endpoint, operation).await
    }

    async fn retire(&self, connection: &Self::Connection) {
        self.0.retire(connection).await;
    }

    fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
        self.0.start_attempt(connection)
    }

    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        self.0.shared_transport_epoch(connection)
    }

    fn has_immediate_capacity(&self, connection: &Self::Connection) -> bool {
        self.0.has_immediate_capacity(connection)
    }

    fn transport_failure_origin(
        &self,
        connection: &Self::Connection,
    ) -> Option<tacacsrs_networking::TransportOrigin> {
        self.0.transport_failure_origin(connection)
    }

    fn close(&self, connection: &Self::Connection) {
        connection.close();
    }

    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: RequestDeadline,
    ) -> anyhow::Result<()> {
        connection.close_and_join(deadline).await
    }
}

/// Result of binding an IPC request to a TACACS+ server.
///
/// Contains the server index for failover records and the request connection.
pub(crate) struct BoundServer<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    pub(super) prepared: Arc<PreparedServer>,
    pub(super) binding: BoundEndpoint<Connector>,
    /// Index in the service server list.
    #[cfg(test)]
    pub(crate) index: usize,
}

impl<Connector: EndpointConnector> BoundServer<Connector> {
    pub(crate) fn attempt(&self) -> &Connector::Attempt {
        self.binding.attempt()
    }

    #[cfg(test)]
    pub(crate) fn connection_generation(&self) -> u64 {
        self.binding.connection_generation()
    }

    pub(crate) fn report_outcome(&self, outcome: AttemptOutcome) {
        self.binding.report_outcome(outcome);
    }

    #[inline]
    pub(crate) fn record_failure(
        &self,
        service: PolicyService,
        config_gen: u64,
        operation: OperationKind,
        fault: tacacsrs_logging::FaultCode,
        outcome: tacacsrs_logging::FailureOutcome,
        detail: &dyn std::fmt::Display,
    ) {
        self.prepared
            .record_failure(service, config_gen, operation, fault, outcome, detail);
    }

    #[cfg(test)]
    pub(crate) async fn note_operation_failure(&self) {
        self.binding.note_operation_failure().await;
    }

    #[cfg(test)]
    pub(crate) async fn note_success(&self) {
        self.binding.note_success().await;
    }

    /// Executes one upstream exchange bounded by `caller_deadline` and `server_deadline`.
    pub(crate) async fn run_exchange_deadlines<Output, Error, Fut>(
        &self,
        caller_deadline: tacacsrs_networking::RequestDeadline,
        server_deadline: tacacsrs_networking::RequestDeadline,
        classify_error: impl FnOnce(&Error) -> ExchangeFailure,
        make_exchange: impl FnOnce(tacacsrs_networking::ExchangeDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, tacacsrs_networking::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        self.binding
            .run_exchange_deadlines(caller_deadline, server_deadline, classify_error, make_exchange)
            .await
    }

    /// Returns the configured upstream server selected for this request.
    pub(crate) fn server(&self) -> &TacacsPlusServer {
        &self.prepared.server
    }

    /// Returns the timeout configured on the selected upstream server.
    pub(crate) fn timeout_duration(&self) -> Duration {
        self.server().timeout_duration()
    }
}

impl<Connector: EndpointConnector> ServerSet<Connector> {
    pub(super) fn new(servers: Vec<Arc<PreparedServer>>, connector: Connector) -> Self {
        let client = RoutedClient::with_connector(
            servers
                .iter()
                .map(|server| server.endpoint.clone())
                .collect(),
            connector,
        );
        Self { servers, client }
    }

    pub(super) fn server_count(&self) -> usize {
        self.servers.len()
    }

    pub(super) fn retire_replaced_until(&self, replacement: &Self, deadline: RequestDeadline) {
        self.client
            .retire_replaced_until(&replacement.client, deadline);
    }
}
