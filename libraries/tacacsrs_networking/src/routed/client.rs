//! Endpoint selection, reconnect serialization, and binding outcomes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::bail;

use super::{Endpoint, EndpointAttempt, EndpointConnector, NativeConnector, OperationKind};
use super::binding::BoundEndpoint;
use super::catalog::Catalog;
use super::circuit::RecoveryPermit;
use super::endpoint::{AcquireFailure, AcquireFailureKind, Acquisition, CachedConnection, EndpointSlot};
use super::lifecycle::{EndpointLifecycle, RoutingRuntime};
use super::request::{AttemptState, RoutedRequest};

/// A routed client with one immutable catalog and shared operation state.
///
/// Clones retain the catalog. [`Self::with_endpoints`] creates a replacement
/// without changing existing requests. No agent, listener, or schema is required.
pub struct RoutedClient<Connector: EndpointConnector = NativeConnector> {
    pub(super) catalog: Arc<Catalog<Connector>>,
    pub(super) connector: Arc<Connector>,
    pub(super) runtime: Arc<RoutingRuntime<Connector>>,
    #[cfg(test)]
    drop_checkpoint: Option<Arc<std::sync::Barrier>>,
}

impl<Connector: EndpointConnector> Clone for RoutedClient<Connector> {
    fn clone(&self) -> Self {
        Self {
            catalog: Arc::clone(&self.catalog),
            connector: Arc::clone(&self.connector),
            runtime: Arc::clone(&self.runtime),
            #[cfg(test)]
            drop_checkpoint: self.drop_checkpoint.clone(),
        }
    }
}

#[cfg(test)]
impl<Connector: EndpointConnector> Drop for RoutedClient<Connector> {
    fn drop(&mut self) {
        if let Some(checkpoint) = &self.drop_checkpoint {
            checkpoint.wait();
            checkpoint.wait();
        }
    }
}

impl RoutedClient {
    /// Creates a native routed client without opening connections.
    #[must_use]
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self::with_connector(endpoints, NativeConnector::new())
    }
}

impl<Connector: EndpointConnector> RoutedClient<Connector> {
    /// Reads the circuit state without connecting or changing endpoint selection.
    #[must_use]
    pub fn circuit_open(&self, name: &str, operation: OperationKind) -> Option<bool> {
        self.catalog
            .endpoints
            .iter()
            .find(|slot| slot.endpoint.name() == name && slot.endpoint.supports(operation))
            .map(|slot| slot.operation(operation).circuit.is_open())
    }

    /// Creates a routed client with a host-supplied connection factory.
    pub fn with_connector(endpoints: Vec<Endpoint>, connector: Connector) -> Self {
        let connector = Arc::new(connector);
        let runtime = Arc::new(RoutingRuntime::default());
        let slots = Self::prepare_slots(endpoints, &[], &connector, &runtime);
        let catalog = Arc::new(Catalog::new(slots));
        runtime.set_initial_catalog(&catalog);
        Self {
            catalog,
            connector,
            runtime,
            #[cfg(test)]
            drop_checkpoint: None,
        }
    }

    fn prepare_slots(
        endpoints: Vec<Endpoint>,
        previous: &[Arc<EndpointSlot<Connector>>],
        connector: &Arc<Connector>,
        runtime: &Arc<RoutingRuntime<Connector>>,
    ) -> Vec<Arc<EndpointSlot<Connector>>> {
        let mut slots: Vec<Arc<EndpointSlot<Connector>>> = Vec::with_capacity(endpoints.len());
        for endpoint in endpoints {
            let slot = if let Some(slot) = previous
                .iter()
                .find(|s| s.endpoint.same_identity(&endpoint))
            {
                Arc::clone(slot)
            } else if let Some(owner) = slots
                .iter()
                .chain(previous)
                .find(|s| s.endpoint.shares_pool(&endpoint))
            {
                Arc::new(owner.alias(endpoint))
            } else {
                let lifecycle =
                    Arc::new(EndpointLifecycle::for_endpoint(connector.clone(), &endpoint));
                runtime.register(lifecycle.clone());
                Arc::new(EndpointSlot::new(endpoint, lifecycle, Arc::downgrade(runtime)))
            };
            slots.push(slot);
        }
        slots
    }

    /// Builds a replacement catalog, retaining state for cloned endpoint identities.
    ///
    /// Each operation starts at the first endpoint in the new order whose
    /// circuit is closed. The previous active endpoint stays active only while
    /// every endpoint before it has an open circuit, so a reload that adds or
    /// moves a healthy server ahead of the current one uses that server.
    #[allow(clippy::unused_async, reason = "Retain the async catalog construction API.")]
    pub async fn with_endpoints(&self, endpoints: Vec<Endpoint>) -> Self {
        let slots =
            Self::prepare_slots(endpoints, &self.catalog.endpoints, &self.connector, &self.runtime);
        let replacement = Self {
            catalog: Arc::new(Catalog::new(slots)),
            connector: Arc::clone(&self.connector),
            runtime: Arc::clone(&self.runtime),
            #[cfg(test)]
            drop_checkpoint: None,
        };
        replacement
            .catalog
            .inherit_preferences(&self.catalog, false);
        replacement
    }

    /// Returns the number of endpoints eligible for the operation.
    #[must_use]
    pub fn eligible_count(&self, operation: OperationKind) -> usize {
        self.catalog.route(operation).indices.len()
    }

    /// Bounds scheduled grants by one per eligible endpoint plus one replacement
    /// per pooled endpoint if a connection closes before transmission.
    #[must_use]
    pub fn scheduled_attempt_limit(&self, operation: OperationKind) -> usize {
        self.catalog.route(operation).scheduled_attempts
    }

    /// Returns the current preferred endpoint for the operation.
    #[allow(
        clippy::unused_async,
        reason = "Retain the async routing API while reading state without yielding."
    )]
    pub async fn active_endpoint(&self, operation: OperationKind) -> Option<&Endpoint> {
        let route = self.catalog.route(operation);
        route
            .active_index()
            .map(|index| &self.catalog.endpoints[index].endpoint)
    }

    /// Retires cached connections absent from a published replacement catalog.
    ///
    /// Existing bindings retain their connection handles and can finish.
    /// Retained endpoints that no operation routes to in the replacement also
    /// retire their idle connection, either now or when their last binding ends.
    pub async fn retire_replaced(&self, replacement: &Self) {
        self.runtime
            .publish_replacement(&self.catalog, &replacement.catalog);
        for index in 0..replacement.catalog.endpoints.len() {
            replacement.schedule_unused(index, true);
        }
        for slot in self.catalog.endpoints.iter().filter(|old| {
            !replacement
                .catalog
                .endpoints
                .iter()
                .any(|new| old.shares_pool(new))
        }) {
            let cached = {
                let mut state = slot.state();
                state.detach(super::ConnectionRetirementReason::ConfigurationRemoved)
            };
            if let Some(cached) = cached {
                crate::telemetry::log_connection_retired(
                    slot.endpoint.prepared().log_identity(),
                    cached.generation,
                    super::ConnectionRetirementReason::ConfigurationRemoved,
                    None,
                    None,
                    None,
                );
                self.connector.retire(&cached.connection).await;
            }
        }
    }

    /// Reports whether an endpoint has an active or unfinished retirement lifecycle.
    #[must_use]
    pub fn retains_endpoint(&self, endpoint: &Endpoint) -> bool {
        self.runtime.retains_endpoint(endpoint)
    }

    /// Schedules terminal retirement of removed endpoints without delaying publication.
    /// Existing captured catalogs can use them only until the supplied deadline.
    pub fn retire_replaced_until(&self, replacement: &Self, deadline: crate::RequestDeadline) {
        self.retire_replaced_with_deadlines(replacement, |_| deadline);
    }

    /// Selects a terminal retirement deadline from each removed endpoint's name.
    ///
    /// Already-retiring historical endpoints are also considered. Retained endpoint
    /// identities and unpublished candidates are excluded. The selector runs synchronously
    /// and must not block. Earlier cutoffs cannot be extended by a later call.
    pub fn retire_replaced_with_deadlines(
        &self,
        replacement: &Self,
        mut deadline: impl FnMut(&str) -> crate::RequestDeadline,
    ) {
        self.runtime
            .publish_replacement(&self.catalog, &replacement.catalog);
        for index in 0..replacement.catalog.endpoints.len() {
            replacement.schedule_unused(index, true);
        }
        let historical = self.runtime.retiring_endpoints();
        for slot in self.catalog.endpoints.iter().filter(|old| {
            !replacement
                .catalog
                .endpoints
                .iter()
                .any(|new| old.shares_pool(new))
        }) {
            let retired_generation = {
                let mut state = slot.state();
                let generation = state.connection.as_ref().map(|cached| cached.generation);
                if let Some(generation) = generation {
                    state.record_retirement(
                        generation,
                        super::ConnectionRetirementReason::ConfigurationRemoved,
                    );
                }
                generation
            };
            if let Some(generation) = retired_generation {
                crate::telemetry::log_connection_retired(
                    slot.endpoint.prepared().log_identity(),
                    generation,
                    super::ConnectionRetirementReason::ConfigurationRemoved,
                    None,
                    None,
                    None,
                );
            }
            slot.lifecycle.record_retired_name(slot.endpoint.name());
            slot.lifecycle.retire(deadline(slot.endpoint.name()));
        }
        for lifecycle in historical.into_iter().filter(|historical| {
            !self
                .catalog
                .endpoints
                .iter()
                .chain(&replacement.catalog.endpoints)
                .any(|slot| Arc::ptr_eq(&slot.lifecycle, historical))
        }) {
            for name in lifecycle.retired_names() {
                lifecycle.retire(deadline(&name));
            }
        }
    }

    /// Permanently rejects work in this client and all related replacement catalogs.
    pub fn close(&self) {
        self.runtime.close();
    }

    /// Rejects new work and schedules immediate owned cleanup without waiting.
    /// Use [`Self::close_and_join`] to confirm cleanup completion.
    pub fn cancel(&self) {
        self.runtime.cancel();
    }

    /// Closes and joins current and previously removed endpoints under one budget.
    ///
    /// # Errors
    /// Returns a connector or task failure after completing other cleanup.
    pub async fn close_and_join(&self, deadline: crate::RequestDeadline) -> anyhow::Result<()> {
        self.runtime.close_and_join(deadline).await
    }

    /// Selects an eligible endpoint and obtains its shared connection.
    ///
    /// Each call tries eligible endpoints in three passes. It makes at most one connection attempt per endpoint:
    ///
    /// 1. Try open circuits due for recovery in configuration order. Each endpoint allows one trial at a time for this operation.
    /// 2. Try closed circuits in route order from the preferred position.
    /// 3. Only if no healthy route remains, try open circuits without waiting for `recovery_interval`.
    ///
    /// All operations that select one endpoint share its cached connection. Circuits and the active position are kept for each operation.
    ///
    /// After a successful recovery or last-resort exchange, [`BoundEndpoint::note_success`] closes the circuit. The endpoint becomes active if it precedes the active endpoint or the active endpoint's circuit is open.
    ///
    /// # Errors
    /// Returns an error if no endpoint is eligible or available for the operation.
    pub async fn bind(
        &self,
        operation: OperationKind,
        recovery_interval: Duration,
    ) -> anyhow::Result<BoundEndpoint<Connector>> {
        self.bind_excluding(operation, recovery_interval, &[]).await
    }

    /// Selects an eligible endpoint while excluding every supplied endpoint.
    ///
    /// Pass the endpoint indices already tried for the current request so a
    /// retry attempt does not revisit them in any selection pass. Prefer a
    /// captured [`RoutedRequest`] to retain both exclusions and provisional outcomes.
    ///
    /// # Errors
    /// Returns an error if no endpoint is eligible or available for the operation.
    pub async fn bind_excluding(
        &self,
        operation: OperationKind,
        recovery_interval: Duration,
        excluded: &[usize],
    ) -> anyhow::Result<BoundEndpoint<Connector>> {
        let request = self.request(operation);
        request
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempted
            .extend_from_slice(excluded);
        request.bind(recovery_interval).await
    }

    /// Captures routing state for one operation and its safe retries.
    #[must_use]
    pub fn request(&self, operation: OperationKind) -> RoutedRequest<Connector> {
        RoutedRequest::new(self.clone(), operation)
    }

    pub(super) fn has_untried(&self, operation: OperationKind, attempted: &[usize]) -> bool {
        if self.runtime.ensure_open().is_err() {
            return false;
        }
        self.catalog.route(operation).indices.iter().any(|index| {
            let Some(slot) = self.untried_endpoint(*index, attempted) else {
                return false;
            };
            if slot.operation(operation).circuit.trial_active() {
                return true;
            }
            let state = slot.state();
            state.connection.is_some() || state.health.can_connect()
        })
    }

    pub(super) fn untried_endpoint(
        &self,
        index: usize,
        attempted: &[usize],
    ) -> Option<&EndpointSlot<Connector>> {
        let slot = &self.catalog.endpoints[index];
        (!attempted.contains(&index) && slot.lifecycle.ensure_open().is_ok()).then_some(slot)
    }

    pub(super) async fn bind_attempt(
        &self,
        operation: OperationKind,
        recovery_interval: Duration,
        request: Arc<Mutex<AttemptState>>,
    ) -> anyhow::Result<Option<BoundEndpoint<Connector>>> {
        let mut capacity = Vec::new();
        let mut waiting = None;
        loop {
            let result = self
                .scan_endpoints(operation, recovery_interval, Arc::clone(&request), &mut capacity)
                .await?;
            if result.is_some() || capacity.is_empty() {
                if let Some(guard) = waiting {
                    crate::admission::WireWaitGuard::finish_pre_session_wait(guard);
                }
                return Ok(result);
            }
            let deadline =
                crate::admission::current_slot_deadline().map(crate::ExchangeDeadline::from);
            crate::admission::WireWaitGuard::enter_or_resume(&mut waiting, deadline)?;
            let changed = std::future::poll_fn(|cx| {
                if capacity
                    .iter_mut()
                    .any(|changed| changed.as_mut().poll(cx).is_ready())
                {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            });
            if let Some(deadline) = deadline {
                deadline.run(changed).await?;
            } else {
                changed.await;
            }
            capacity.clear();
        }
    }

    async fn scan_endpoints(
        &self,
        operation: OperationKind,
        recovery_interval: Duration,
        request: Arc<Mutex<AttemptState>>,
        capacity: &mut Vec<crate::client::CapacityWait>,
    ) -> anyhow::Result<Option<BoundEndpoint<Connector>>> {
        #[derive(Clone, Copy)]
        enum SelectionPass {
            ScheduledRecovery,
            Available,
            LastResort,
        }

        self.runtime.ensure_open()?;
        let route = self.catalog.route(operation);
        if route.indices.is_empty() {
            bail!("No configured TACACS+ server supports {}", operation.name());
        }
        let start = route.state().position;
        let mut attempted = request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempted
            .clone();
        for pass in [
            SelectionPass::ScheduledRecovery,
            SelectionPass::Available,
            SelectionPass::LastResort,
        ] {
            let prior_waits = capacity.len();
            for offset in 0..route.indices.len() {
                let position = match pass {
                    SelectionPass::ScheduledRecovery => offset,
                    SelectionPass::Available | SelectionPass::LastResort => {
                        (start + offset) % route.indices.len()
                    }
                };
                let index = route.indices[position];
                let Some(slot) = self.untried_endpoint(index, &attempted) else {
                    continue;
                };
                let circuit = &slot.operation(operation).circuit;
                let trial_interval = match pass {
                    SelectionPass::ScheduledRecovery => Some(recovery_interval),
                    SelectionPass::Available => None,
                    SelectionPass::LastResort => Some(Duration::ZERO),
                };
                // A busy probe must not fence an earlier trial waiting at a prompt.
                let probe = crate::admission::dispatching()
                    || crate::admission::current_slot_deadline().is_some();
                let (recovery, revision) = match trial_interval {
                    Some(interval) if !probe => {
                        let Some(permit) = circuit.try_begin_recovery(interval) else {
                            continue;
                        };
                        let revision = permit.revision();
                        (Some(permit), revision)
                    }
                    Some(interval) => {
                        let Some(revision) = circuit.recovery_revision(interval) else {
                            continue;
                        };
                        (None, revision)
                    }
                    None => {
                        let Some(revision) = circuit.closed_revision() else {
                            continue;
                        };
                        (None, revision)
                    }
                };
                attempted.push(index);
                if matches!(pass, SelectionPass::LastResort) {
                    tracing::debug!(
                        server.name = slot.endpoint.name(),
                        server.addr = %slot.endpoint.prepared().address(),
                        operation = operation.name(),
                        "Using open-circuit server as last resort"
                    );
                }
                let acquired = slot
                    .acquire(&self.connector, operation, recovery_interval, &self.catalog)
                    .await;
                let record_attempt = || {
                    request
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .attempted
                        .push(index);
                };
                match acquired {
                    Ok(Acquisition::Ready(cached)) => {
                        let mut binding = self.binding(
                            index,
                            operation,
                            cached,
                            recovery,
                            revision,
                            Arc::clone(&request),
                        );
                        if let Some(deadline) = crate::admission::current_slot_deadline() {
                            deadline.check()?;
                            if let Some(native) = binding.attempt().native_attempt() {
                                match native.try_dispatch().await {
                                    Ok(None) => {}
                                    Ok(Some(changed)) => {
                                        capacity.push(changed);
                                        continue;
                                    }
                                    Err(source) => {
                                        deadline.check()?;
                                        self.runtime.ensure_open()?;
                                        record_attempt();
                                        if let Some(observed) = native.observed_transport() {
                                            self.note_connect_failure(
                                                index,
                                                operation,
                                                AcquireFailure {
                                                    generation: binding.connection_generation(),
                                                    source,
                                                    kind: AcquireFailureKind::Cached(
                                                        observed.origin,
                                                    ),
                                                },
                                                revision,
                                                &request,
                                            );
                                        } else if super::is_anyhow_setup_cancelled(&source)
                                            && binding.allow_rebind_after_setup_cancel()
                                        {
                                            capacity.push(Box::pin(std::future::ready(())));
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                        if probe && trial_interval.is_some() && !binding.claim_recovery() {
                            continue;
                        }
                        record_attempt();
                        if !capacity.is_empty() {
                            crate::admission::record_capacity_spill();
                        }
                        if attempted.len() > 1 {
                            crate::admission::begin_alternate_selection();
                        }
                        return Ok(Some(binding));
                    }
                    Ok(Acquisition::Unavailable) => record_attempt(),
                    Ok(Acquisition::Busy(changed)) => capacity.push(changed),
                    Err(error) => {
                        record_attempt();
                        if matches!(
                            error.kind,
                            super::endpoint::AcquireFailureKind::AdmissionRejected
                        ) {
                            if error
                                .source
                                .chain()
                                .any(|cause| cause.is::<crate::admission::QueueFullError>())
                            {
                                continue;
                            }
                            return Err(error.source);
                        }
                        if matches!(
                            error.kind,
                            super::endpoint::AcquireFailureKind::ConnectLockTimeout
                        ) {
                            if let Some(caller) = crate::admission::current_slot_deadline() {
                                caller.check()?;
                            }
                            request
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .setup_wait_error = Some(error.source);
                            continue;
                        }
                        let pass_label = match pass {
                            SelectionPass::ScheduledRecovery => "scheduled_recovery",
                            SelectionPass::Available => "available",
                            SelectionPass::LastResort => "last_resort",
                        };
                        tracing::debug!(
                            server.name = slot.endpoint.name(),
                            server.addr = %slot.endpoint.prepared().address(),
                            operation = operation.name(),
                            selection_pass = pass_label,
                            error = %format_args!("{:#}", error.source),
                            "Routed endpoint connection acquire failed"
                        );
                        self.note_connect_failure(index, operation, error, revision, &request);
                    }
                }
            }
            // Only a busy closed circuit prevents an early last-resort trial.
            // Waits from scheduled recovery alone do not imply a healthy route.
            if matches!(pass, SelectionPass::Available) && capacity.len() > prior_waits {
                break;
            }
        }
        Ok(None)
    }

    fn binding(
        &self,
        index: usize,
        operation: OperationKind,
        cached: CachedConnection<Connector::Connection>,
        recovery: Option<RecoveryPermit>,
        revision: u64,
        request: Arc<Mutex<AttemptState>>,
    ) -> BoundEndpoint<Connector> {
        BoundEndpoint::new(self.clone(), index, operation, cached, recovery, revision, request)
    }

    /// Retires an endpoint's shared connection when nothing can use it.
    ///
    /// The connection stays while any operation route prefers the endpoint or
    /// any binding still holds a connection from it. After a reload, the check
    /// uses the routes of the newest catalog that retains the endpoint. The
    /// last binding to drop repeats this check.
    pub(super) fn retire_if_unused(&self, index: usize) {
        self.schedule_unused(index, false);
    }

    /// Sets the retention interval for unused, non-preferred connections.
    ///
    /// Existing idle deadlines are recalculated from their original idle start.
    ///
    /// # Errors
    /// Returns an error when the interval cannot fit the monotonic clock.
    pub fn set_idle_timeout(&self, timeout: Duration) -> anyhow::Result<()> {
        crate::RequestDeadline::after(timeout)?;
        self.runtime.set_idle_timeout(timeout);
        let slots = self.runtime.with_catalogs(|catalogs| {
            let mut slots = Vec::new();
            for catalog in catalogs.live() {
                for slot in &catalog.endpoints {
                    if !slots.iter().any(|existing| Arc::ptr_eq(existing, slot)) {
                        slots.push(Arc::clone(slot));
                    }
                }
            }
            if !catalogs.is_published(&self.catalog) {
                for slot in &self.catalog.endpoints {
                    if !slots.iter().any(|existing| Arc::ptr_eq(existing, slot)) {
                        slots.push(Arc::clone(slot));
                    }
                }
            }
            slots
        });
        for slot in slots {
            slot.schedule_unused(Some(&self.catalog), true);
        }
        Ok(())
    }

    fn schedule_unused(&self, index: usize, reschedule: bool) {
        let slot = &self.catalog.endpoints[index];
        slot.schedule_unused(Some(&self.catalog), reschedule);
    }
}

#[cfg(test)]
mod tests;
