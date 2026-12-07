//! Immutable configured server snapshots used by routing decisions.

use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use async_trait::async_trait;

use tacacsrs_config::{TacacsPlusServer, TacacsPlusServerExt};
use tacacsrs_networking::routed::{BoundEndpoint, EndpointConnector, RoutedClient};
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::{ExecutionBudget, RequestDeadline};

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
    initial_deadline: RequestDeadline,
    prompt_idle_timeout: Duration,
}

impl<Connector: EndpointConnector> RoutingLease<Connector> {
    pub(super) fn new(
        runtime: Arc<RuntimeRoutingSnapshot<Connector>>,
        service: PolicyService,
        operation: OperationKind,
    ) -> Self {
        let plan = runtime
            .runtime_policy
            .failover_plan(service, runtime.server_set.client.eligible_count(operation));
        let budget = ExecutionBudget::new(
            runtime.runtime_policy.limits(operation).request_timeout(),
            runtime.credential_lifetime.deadline,
        );
        let initial_deadline = budget.start_turn().deadline();
        let prompt_idle_timeout = runtime.runtime_policy.authentication_prompt_idle_timeout();
        Self {
            runtime,
            operation,
            plan,
            budget,
            initial_deadline,
            prompt_idle_timeout,
        }
    }

    pub(crate) const fn failover_plan(&self) -> FailoverPlan {
        self.plan
    }

    pub(crate) const fn budget(&self) -> ExecutionBudget {
        self.budget
    }

    pub(crate) const fn deadline(&self) -> RequestDeadline {
        self.initial_deadline
    }

    pub(crate) const fn prompt_idle_timeout(&self) -> Duration {
        self.prompt_idle_timeout
    }

    pub(crate) fn server_budget(&self, bound: &BoundServer<Connector>) -> Duration {
        bound.timeout_duration().min(self.budget.total())
    }

    pub(crate) fn generation(&self) -> u64 {
        self.runtime.generation
    }

    pub(crate) fn reserve_at(
        &self,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<tacacsrs_networking::admission::AdmissionReservation, AdmissionError> {
        self.validate_body_length(body_length)?;
        let runtime = &self.runtime;
        let operation = self.operation;
        if runtime.server_set.client.eligible_count(operation) == 0 {
            return Err(AdmissionError::NoEligibleServer { operation });
        }
        runtime.admission.reserve(operation, deadline)
    }

    pub(crate) fn reserve(
        &self,
        body_length: usize,
    ) -> Result<tacacsrs_networking::admission::AdmissionReservation, AdmissionError> {
        self.reserve_at(body_length, self.deadline())
    }

    pub(crate) async fn admit_reserved_at(
        &self,
        reservation: tacacsrs_networking::admission::AdmissionReservation,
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
        runtime
            .admission
            .admit_reserved(operation, reservation, deadline, wait_timeout)
            .await
    }

    #[cfg(test)]
    pub(crate) async fn admit_reserved(
        &self,
        reservation: tacacsrs_networking::admission::AdmissionReservation,
    ) -> Result<crate::upstream::AdmissionPermit, AdmissionError> {
        self.admit_reserved_at(reservation, self.deadline()).await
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

    async fn connect(
        &self,
        endpoint: tacacsrs_networking::PreparedEndpoint,
        operation: OperationKind,
    ) -> anyhow::Result<Arc<Self::Connection>> {
        self.0.connect(endpoint, operation).await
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
    pub(super) server: Arc<TacacsPlusServer>,
    pub(super) binding: BoundEndpoint<Connector>,
    /// Index in the service server list.
    pub(crate) index: usize,
    /// Server connection for this request.
    pub(crate) connection: Arc<Connector::Connection>,
}

impl<Connector: EndpointConnector> BoundServer<Connector> {
    /// Records failure for this binding's connection generation and operation.
    pub(crate) async fn note_server_failure(&self) {
        self.binding.note_server_failure().await;
    }

    /// Completes this binding's recovery trial after a successful request.
    pub(crate) async fn note_success(&self) {
        self.binding.note_success().await;
    }

    /// Executes one upstream exchange bounded by `caller_deadline` and `server_deadline`.
    pub(crate) async fn run_exchange_deadlines<Output, Error, Fut>(
        &self,
        caller_deadline: tacacsrs_networking::RequestDeadline,
        server_deadline: tacacsrs_networking::RequestDeadline,
        is_local_rejection: impl FnOnce(&Error) -> bool,
        make_exchange: impl FnOnce(tacacsrs_networking::RequestDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, tacacsrs_networking::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        self.binding
            .run_exchange_deadlines(
                caller_deadline,
                server_deadline,
                is_local_rejection,
                make_exchange,
            )
            .await
    }

    /// Executes one upstream exchange bounded by `caller_deadline` and a fresh `server_budget`.
    pub(crate) async fn run_exchange<Output, Error, Fut>(
        &self,
        caller_deadline: tacacsrs_networking::RequestDeadline,
        server_budget: Duration,
        is_local_rejection: impl FnOnce(&Error) -> bool,
        make_exchange: impl FnOnce(tacacsrs_networking::RequestDeadline) -> Fut,
    ) -> Result<Result<Output, Error>, tacacsrs_networking::DeadlineElapsed>
    where
        Fut: std::future::Future<Output = Result<Output, Error>>,
    {
        self.binding
            .run_exchange(caller_deadline, server_budget, is_local_rejection, make_exchange)
            .await
    }

    /// Returns the configured upstream server selected for this request.
    pub(crate) fn server(&self) -> &TacacsPlusServer {
        &self.server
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
