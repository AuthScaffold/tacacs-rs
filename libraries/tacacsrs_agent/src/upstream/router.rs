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

use std::sync::{Arc, Mutex};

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
    lease: RoutingLease<Connector>,
    attempted_servers: Mutex<Vec<usize>>,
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

    pub(crate) fn reserve(
        &self,
        body_length: usize,
    ) -> Result<tacacsrs_networking::admission::AdmissionReservation, AdmissionError> {
        self.lease.reserve(body_length)
    }

    pub(crate) async fn admit_reserved_at(
        &self,
        reservation: tacacsrs_networking::admission::AdmissionReservation,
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

    pub(crate) async fn bind(&self) -> anyhow::Result<BoundServer<Connector>> {
        let excluded = self
            .attempted_servers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let bound = self
            .manager
            .bind_request_excluding(&self.lease, &excluded)
            .await?;
        let mut attempted = self
            .attempted_servers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !attempted.contains(&bound.index) {
            attempted.push(bound.index);
        }
        Ok(bound)
    }

    pub(crate) async fn admit(
        &self,
        body_length: usize,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.lease.admit(body_length).await
    }

    pub(crate) async fn admit_at(
        &self,
        body_length: usize,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        self.lease.admit_at(body_length, deadline).await
    }
}

impl<Connector: EndpointConnector> OperationRouter<Connector> {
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
            lease: self.manager.capture_request(self.service, operation),
            attempted_servers: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn max_packet_body_length(&self) -> std::num::NonZeroU32 {
        self.manager.max_packet_body_length()
    }

    pub(crate) fn max_proxy_sessions_per_connection(&self) -> usize {
        self.manager.max_proxy_sessions_per_connection()
    }
}
