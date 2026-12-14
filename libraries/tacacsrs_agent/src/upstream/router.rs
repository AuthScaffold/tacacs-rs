//! Per-service view over the shared upstream manager.
//!
//! [`UpstreamManager`] holds state for every local service. A service must not
//! see all of it. [`OperationRouter`] binds one [`PolicyService`] identity at
//! construction and captures immutable request inputs. [`RequestRouting`] uses
//! its lease for admission and its manager for binding and availability updates.
//! [`BoundServer`] records outcomes through the networking binding.
//!
//! This keeps `PolicyService` out of every call site and stops a service from
//! reading state that belongs to another service.

use std::sync::Arc;

use crate::config::PolicyService;

use super::admission::{AdmissionError, AdmissionPermit};
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::routed::EndpointConnector;
use super::manager::{BoundServer, RoutingLease, UpstreamManager};
use super::OperationKind;

/// Routing and admission entry point for one local service.
pub(crate) struct OperationRouter<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    manager: Arc<UpstreamManager<Connector>>,
    service: PolicyService,
}

/// Captures one request's routing inputs across all of its attempts.
pub(crate) struct RequestRouting<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    manager: Arc<UpstreamManager<Connector>>,
    service: PolicyService,
    lease: RoutingLease<Connector>,
}

impl<Connector: EndpointConnector> Clone for OperationRouter<Connector> {
    fn clone(&self) -> Self {
        Self {
            manager: self.manager.clone(),
            service: self.service,
        }
    }
}

impl<Connector: EndpointConnector> RequestRouting<Connector> {
    pub(crate) fn generation(&self) -> u64 {
        self.lease.generation()
    }

    pub(crate) const fn operation(&self) -> OperationKind {
        self.lease.operation()
    }

    #[inline]
    pub(crate) fn record_local_rejection(
        &self,
        fault: tacacsrs_logging::FaultCode,
        detail: &dyn std::fmt::Display,
    ) {
        self.manager.record_local_rejection(
            self.service,
            self.lease.generation(),
            self.lease.operation(),
            fault,
            detail,
        );
    }

    pub(crate) fn reserve(
        &self,
        body_length: usize,
    ) -> Result<tacacsrs_networking::admission::QueueTicket, AdmissionError> {
        self.lease.reserve(body_length)
    }

    pub(crate) async fn admit_reserved_at(
        &self,
        reservation: tacacsrs_networking::admission::QueueTicket,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.lease.admit_reserved_at(reservation, deadline).await
    }

    pub(crate) fn budget(&self) -> tacacsrs_networking::ExecutionBudget {
        self.lease.budget()
    }

    pub(crate) fn initial_turn(&self) -> tacacsrs_networking::ActiveTurn {
        self.lease.initial_turn()
    }

    pub(crate) fn deadline(&self) -> tacacsrs_networking::RequestDeadline {
        self.lease.deadline()
    }

    pub(crate) fn prompt_idle_timeout(&self) -> std::time::Duration {
        self.lease.prompt_idle_timeout()
    }

    pub(crate) fn attempt_server_deadline(
        &self,
        attempt_index: usize,
        bound: &BoundServer<Connector>,
    ) -> tacacsrs_networking::RequestDeadline {
        self.lease.attempt_server_deadline(attempt_index, bound)
    }

    pub(crate) fn failover_plan(&self) -> FailoverPlan {
        self.lease.failover_plan()
    }

    pub(crate) fn has_untried(&self) -> bool {
        self.lease.has_untried()
    }

    pub(crate) fn exclude_operation_health(&self) {
        self.lease.exclude_operation_health();
    }

    pub(crate) async fn bind(&self) -> anyhow::Result<BoundServer<Connector>> {
        self.manager.bind_request(&self.lease).await
    }

    pub(crate) async fn admit(
        &self,
        body_length: usize,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.lease.admit(body_length).await
    }

    pub(crate) async fn admit_continuation_at(
        &self,
        body_length: usize,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.lease
            .admit_continuation_at(body_length, deadline)
            .await
    }

    pub(crate) fn validate_body_length(&self, body_length: usize) -> Result<(), AdmissionError> {
        self.lease.validate_body_length(body_length)
    }
}

impl<Connector: EndpointConnector> OperationRouter<Connector> {
    pub(crate) fn current_generation(&self) -> u64 {
        self.manager.current_generation()
    }

    /// Binds a service identity to the shared upstream manager.
    pub(crate) const fn new(
        manager: Arc<UpstreamManager<Connector>>,
        service: PolicyService,
    ) -> Self {
        Self { manager, service }
    }

    pub(crate) fn capture_request(&self, operation: OperationKind) -> RequestRouting<Connector> {
        RequestRouting {
            manager: Arc::clone(&self.manager),
            service: self.service,
            lease: self.manager.capture_request(self.service, operation),
        }
    }

    #[inline]
    pub(crate) fn record_local_rejection(
        &self,
        operation: OperationKind,
        config_gen: u64,
        fault: tacacsrs_logging::FaultCode,
        detail: &dyn std::fmt::Display,
    ) {
        self.manager
            .record_local_rejection(self.service, config_gen, operation, fault, detail);
    }

    pub(crate) fn begin_ingress(
        &self,
        operation: OperationKind,
    ) -> crate::upstream::ingress::IngressGuard<'_> {
        self.manager.ingress.begin(self.service, operation)
    }

    pub(crate) fn start_ingress(
        &self,
        operation: OperationKind,
    ) -> crate::upstream::ingress::IngressRequest {
        self.manager.ingress.start(self.service, operation)
    }

    pub(crate) fn max_packet_body_length(&self) -> std::num::NonZeroU32 {
        self.manager.max_packet_body_length()
    }

    pub(crate) fn max_proxy_sessions_per_connection(&self) -> usize {
        self.manager.max_proxy_sessions_per_connection()
    }
}
