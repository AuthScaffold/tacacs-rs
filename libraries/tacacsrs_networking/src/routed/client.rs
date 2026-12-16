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
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Poll;

    use async_trait::async_trait;
    use tokio::sync::Notify;

    use crate::{ConnectOptions, PreparedEndpoint};
    use super::*;

    #[tokio::test]
    async fn lazy_factory_retains_priority_until_actual_transport_activation() {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default(),
        );
        let counters = endpoint.counters();
        let sockets = endpoint.socket_budget();
        let client = RoutedClient::new(vec![Endpoint::new("lazy", endpoint, OperationKind::ALL)]);
        let budget = crate::admission::OperationQueueBudget::new(1);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let earlier = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let mut owner =
            Box::pin(earlier.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
        assert!(futures::poll!(&mut owner).is_pending());
        assert_eq!(sockets.connections_in_use(), 0);
        assert_eq!(counters.snapshot().connection_opens, 0);
        assert!(matches!(budget.reserve(deadline), Err(crate::admission::AdmissionError::Full)));
        drop(owner.await.unwrap());
        assert_eq!(sockets.connections_in_use(), 0);
        drop(earlier);
        assert_eq!(budget.snapshot().active, 0);
        client.close_and_join(deadline).await.unwrap();
    }

    #[tokio::test]
    async fn preflight_owner_does_not_consume_followers_queue_rank() {
        use crate::admission::OperationQueueBudget;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default().with_preflight(crate::ConnectPreflight::AccountingWatchdog),
        );
        let client =
            RoutedClient::new(vec![Endpoint::new("preflight", endpoint, OperationKind::ALL)]);
        let budget = OperationQueueBudget::new(1);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let owner = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let mut owner_bind =
            Box::pin(owner.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
        assert!(futures::poll!(&mut owner_bind).is_pending());
        let (mut peer, _) = listener.accept().await.unwrap();
        assert!(matches!(
            crate::PacketReader::new(None).read_packet(&mut peer).await,
            crate::PacketReadResult::Success(_)
        ));
        let follower = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        {
            let mut follower_bind = Box::pin(
                follower.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)),
            );
            assert!(futures::poll!(&mut follower_bind).is_pending());
            assert_eq!(budget.snapshot().queued, 1);
            assert_eq!(budget.snapshot().active, 1);
            assert_eq!(budget.snapshot().queue_full_rejections, 0);
        }
        drop(owner_bind);
        drop((owner, follower));
        assert_eq!(budget.snapshot().queued, 0);
        assert_eq!(budget.snapshot().active, 0);
        client.close_and_join(deadline).await.unwrap();
    }

    fn test_setup_deadline() -> crate::ExchangeDeadline {
        crate::RequestDeadline::after(Duration::from_secs(60))
            .unwrap()
            .into()
    }

    #[tokio::test(start_paused = true)]
    async fn review_regression_connect_lock_preserves_caller_deadline() {
        let client = controlled_client(ControlledConnector {
            block_first: true,
            ..Default::default()
        });
        let mut owner = Box::pin(client.bind(OperationKind::Accounting, HOLD));
        assert!(futures::poll!(&mut owner).is_pending());
        let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let budget = crate::admission::OperationQueueBudget::new(1);
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let mut follower =
            Box::pin(permit.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)));
        assert!(futures::poll!(&mut follower).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        let error = follower.await.err().unwrap();
        assert!(
            error.is::<crate::DeadlineElapsed>(),
            "caller expiry was incorrectly changed to upstream unavailability: {error:#}"
        );
        assert_eq!(budget.snapshot().wait_expiries, 1);
        drop(owner);
    }

    #[tokio::test(start_paused = true)]
    async fn review_round3_server_lock_expiry_remains_a_deadline_without_a_backup() {
        for scoped in [true, false] {
            let endpoint = PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default().with_timeout(Duration::from_secs(1)),
            );
            let client = RoutedClient::with_connector(
                vec![Endpoint::new("primary", endpoint, OperationKind::ALL)],
                ControlledConnector {
                    block_first: true,
                    ..Default::default()
                },
            );
            let mut owner = std::pin::pin!(client.bind(OperationKind::Accounting, HOLD));
            assert!(futures::poll!(&mut owner).is_pending());
            let deadline = crate::RequestDeadline::after(Duration::from_secs(30)).unwrap();
            let budget = crate::admission::OperationQueueBudget::new(1);
            let permit = budget
                .reserve(deadline)
                .unwrap()
                .into_dispatch_permit(deadline)
                .unwrap();
            let error = if scoped {
                permit
                    .scope_wire_activation(client.bind(OperationKind::Accounting, HOLD))
                    .await
                    .err()
                    .unwrap()
            } else {
                client
                    .bind(OperationKind::Accounting, HOLD)
                    .await
                    .err()
                    .unwrap()
            };
            assert!(
                error.is::<crate::DeadlineElapsed>(),
                "server-stage lock expiry became unavailability (scoped={scoped}): {error:#}"
            );
            assert!(error
                .downcast_ref::<crate::DeadlineElapsed>()
                .unwrap()
                .is_server_authoritative());
            assert!(deadline.check().is_ok());
        }
    }

    #[tokio::test]
    async fn review_round3_lazy_binding_preserves_an_existing_queue_reservation() {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default(),
        );
        let counters = endpoint.counters();
        let client = RoutedClient::new(vec![Endpoint::new("lazy", endpoint, OperationKind::ALL)]);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let budget = crate::admission::OperationQueueBudget::new(1);
        let permit = budget
            .reserve_queued(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                let _binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
                assert_eq!(counters.snapshot().connection_opens, 0);
                assert_eq!(
                    budget.snapshot().queued,
                    1,
                    "constructing a lazy client must not consume a wire reservation"
                );
                assert!(budget.reserve(deadline).is_err());
                crate::admission::notify_wire_slot_acquired();
                assert_eq!(budget.snapshot().queued, 0);
            })
            .await;
    }

    #[tokio::test]
    async fn preflight_physical_wait_obeys_zero_queue_without_marking_upstream_failed() {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default()
                .with_preflight(crate::ConnectPreflight::AccountingWatchdog)
                .with_pool_options(
                    crate::PoolOptions::new(1, 56, crate::CongestionControl::Adaptive).unwrap(),
                ),
        );
        let counters = endpoint.counters();
        let draining =
            crate::scheduler::TurnScheduler::with_budget(endpoint.socket_budget(), Arc::default());
        let _occupied = draining.claim_test_permit().unwrap();
        let client =
            RoutedClient::new(vec![Endpoint::new("preflight", endpoint, OperationKind::ALL)]);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let budget = crate::admission::OperationQueueBudget::new(0);
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let error = deadline
            .run(permit.scope_wire_activation(client.bind(OperationKind::Accounting, HOLD)))
            .await
            .unwrap()
            .err()
            .unwrap();
        assert!(error
            .chain()
            .any(|cause| cause.is::<crate::admission::QueueFullError>()));
        drop(permit);
        assert_eq!(budget.snapshot().queue_full_rejections, 1);
        assert_eq!(counters.snapshot().connection_opens, 0);
        assert!(
            client
                .endpoint_diagnostics(HOLD)
                .next()
                .unwrap()
                .reconnect
                .allowed
        );
    }

    #[derive(Default)]
    struct ControlledConnector {
        preflight_eligible: std::sync::atomic::AtomicBool,
        dial_source: std::sync::Mutex<Option<PreparedEndpoint>>,
        attempts: AtomicUsize,
        retired: AtomicUsize,
        entered: Notify,
        release: Notify,
        block_first: bool,
        fail_first: bool,
        transport_failure: std::sync::Mutex<Option<crate::TransportOrigin>>,
        refused_host: std::sync::Mutex<Option<String>>,
        transport_epoch: std::sync::atomic::AtomicU64,
        transport_source: crate::TransportEpoch,
        connecting: std::sync::atomic::AtomicBool,
        fixed_origin: std::sync::atomic::AtomicBool,
    }

    struct ControlledAttempt {
        origin: crate::TransportOrigin,
        override_origin: std::sync::Mutex<Option<crate::TransportOrigin>>,
        connecting: bool,
    }

    impl ControlledAttempt {
        fn set_origin_override(&self, origin: crate::TransportOrigin) {
            *self.override_origin.lock().unwrap() = Some(origin);
        }
    }

    impl ControlledConnector {
        fn set_transport_failed(&self, failed: bool) {
            let origin = failed.then(|| self.transport_source.current_origin());
            *self.transport_failure.lock().unwrap() = origin;
        }
    }

    impl super::super::EndpointAttempt for ControlledAttempt {
        fn observed_transport(&self) -> Option<crate::ObservedTransport> {
            let origin = self
                .override_origin
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| self.origin.clone());
            let phase = if self.connecting {
                crate::TransportPhase::Connecting
            } else if origin.has_setup_stamp() {
                origin.setup_phase()
            } else {
                crate::TransportPhase::Session
            };
            Some(crate::ObservedTransport { origin, phase })
        }
    }

    #[async_trait]
    impl EndpointConnector for ControlledConnector {
        type Connection = usize;
        type Attempt = ControlledAttempt;

        async fn connect(
            &self,
            endpoint: PreparedEndpoint,
            _operation: OperationKind,
        ) -> anyhow::Result<Arc<usize>> {
            self.preflight_eligible
                .store(endpoint.supports_accounting(), Ordering::Release);
            *self.dial_source.lock().unwrap() = Some(endpoint.clone());
            let attempt = self.attempts.fetch_add(1, Ordering::AcqRel) + 1;
            if self.refused_host.lock().unwrap().as_deref() == Some(&*endpoint.address().host()) {
                bail!("injected connection refusal");
            }
            if attempt == 1 {
                if self.block_first {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                if self.fail_first {
                    bail!("injected connection failure");
                }
            }
            Ok(Arc::new(attempt))
        }

        async fn retire(&self, _connection: &usize) {
            self.retired.fetch_add(1, Ordering::AcqRel);
        }

        fn transport_failure_origin(&self, _connection: &usize) -> Option<crate::TransportOrigin> {
            self.transport_failure.lock().unwrap().clone()
        }

        fn shared_transport_epoch(&self, _connection: &usize) -> Option<u64> {
            Some(self.transport_epoch.load(Ordering::Acquire))
        }

        fn start_attempt(&self, _connection: &Arc<usize>) -> Arc<Self::Attempt> {
            let origin = if self.fixed_origin.load(Ordering::Acquire) {
                crate::TransportOrigin::fixed(Some(self.transport_epoch.load(Ordering::Acquire)))
            } else {
                let origin = self.transport_source.current_origin();
                origin.confirm_shared();
                origin
            };
            let connecting = self.connecting.load(Ordering::Acquire);
            Arc::new(ControlledAttempt {
                origin,
                override_origin: std::sync::Mutex::new(None),
                connecting,
            })
        }

        fn close(&self, _connection: &usize) {}

        async fn close_and_join(
            &self,
            _connection: &usize,
            _deadline: crate::RequestDeadline,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }

    fn controlled_client(connector: ControlledConnector) -> RoutedClient<ControlledConnector> {
        RoutedClient::with_connector(
            vec![Endpoint::new(
                "primary",
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )],
            connector,
        )
    }

    #[tokio::test]
    async fn retired_native_owner_does_not_abort_the_dispatch_scan() {
        let endpoints = ["127.0.0.1", "127.0.0.2"].map(|host| {
            Endpoint::new(
                host,
                PreparedEndpoint::new(
                    crate::ServerAddress::new(host, 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    true,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        });
        let client = RoutedClient::new(endpoints.into());
        let op = OperationKind::Authorization;
        let primary = client.bind(op, HOLD).await.unwrap();
        primary.cached_connection().close();
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let permit = crate::admission::OperationQueueBudget::new(1)
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let backup = permit
            .scope_wire_activation(client.bind(op, HOLD))
            .await
            .unwrap();
        assert_eq!(backup.index(), 1);
        assert_eq!(client.circuit_open("127.0.0.1", op), Some(false));
    }

    fn blocked_factory_pair() -> RoutedClient<ControlledConnector> {
        let pair = distinct_pair();
        RoutedClient::with_connector(
            pair.catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect(),
            ControlledConnector {
                block_first: true,
                ..Default::default()
            },
        )
    }

    #[tokio::test]
    async fn busy_healthy_pool_prevents_early_last_resort_trial() {
        let client = blocked_factory_pair();
        let op = OperationKind::Accounting;
        let held = &client.catalog.endpoints[1].operation(op).circuit;
        held.open();
        let rate = std::num::NonZeroU32::new(1).unwrap();
        let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let mut request = Box::pin(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)));
        assert!(futures::poll!(&mut request).is_pending());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        client.connector.release.notify_one();
        let binding = request.await.unwrap().unwrap();
        assert_eq!(binding.index(), 0);
        assert!(held.is_open());
    }

    #[tokio::test]
    async fn busy_factory_does_not_supersede_a_challenged_recovery_trial() {
        let client = blocked_factory_pair();
        let op = OperationKind::Authentication;
        let circuit = &client.catalog.endpoints[0].operation(op).circuit;
        circuit.open();
        let mut trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        trial.release_admission();
        let rate = std::num::NonZeroU32::new(1).unwrap();
        let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let backup = scheduler
            .dispatch(op, deadline, true, client.bind(op, Duration::ZERO))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(backup.index(), 1);
        client.connector.release.notify_one();
        assert!(trial.succeed().is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn unleased_background_backup_expires_after_idle_timeout() {
        let client = blocked_factory_pair();
        client.set_idle_timeout(Duration::from_secs(5)).unwrap();
        let rate = std::num::NonZeroU32::new(1).unwrap();
        let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let mut request =
            Box::pin(scheduler.dispatch(op, deadline, true, client.bind_excluding(op, HOLD, &[0])));
        assert!(futures::poll!(&mut request).is_pending());
        drop(request);
        client.connector.release.notify_one();
        tokio::task::yield_now().await;
        let backup = &client.catalog.endpoints[1];
        assert!(backup.state().connection.is_some());
        assert!(backup.state().unused_since.is_some());
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(backup.state().connection.is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(backup.state().connection.is_none());
    }

    #[tokio::test]
    async fn busy_factory_is_skipped_and_publishes_without_the_initiating_request() {
        background_factory(false).await;
    }

    #[tokio::test]
    async fn failed_background_factory_advances_all_supported_routes() {
        background_factory(true).await;
    }

    async fn background_factory(fail_first: bool) {
        let endpoints = ["primary", "backup"].map(|name| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::new(name, 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        });
        let client = RoutedClient::with_connector(
            endpoints.into(),
            ControlledConnector {
                block_first: true,
                fail_first,
                ..Default::default()
            },
        );
        let rate = std::num::NonZeroU32::new(1).unwrap();
        let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Accounting;
        let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
        {
            let request = client.request(op);
            let backup = scheduler
                .dispatch(op, deadline, true, request.bind(HOLD))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(backup.index(), 1);
        }
        client.connector.release.notify_one();
        if fail_first {
            deadline
                .run(async {
                    while !client.catalog.endpoints[0].operation(op).circuit.is_open() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            for kind in OperationKind::ALL {
                assert_eq!(client.active_endpoint(kind).await.unwrap().name(), "backup");
            }
            assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
            return;
        }
        // The primary must publish without the first request, even though
        // the backup just spent the last aggregate token.
        let preferred = deadline.run(client.bind(op, HOLD)).await.unwrap().unwrap();
        assert_eq!(preferred.index(), 0);
        assert_eq!(*preferred.cached_connection().as_ref(), 1);
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn discarded_replacement_releases_speculative_lifecycle() {
        let client = controlled_client(ControlledConnector::default());
        let endpoint = Endpoint::new(
            "discarded",
            PreparedEndpoint::new(
                crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let replacement = client.with_endpoints(vec![endpoint.clone()]).await;
        assert!(client.retains_endpoint(&endpoint));
        drop(replacement);
        assert!(!client.retains_endpoint(&endpoint));
    }

    #[derive(Debug)]
    struct DisposalLedger {
        bytes: Arc<std::sync::atomic::AtomicU64>,
    }

    impl crate::PreparationPayloadLedger for DisposalLedger {
        fn reserve(&self, bytes: u64) -> anyhow::Result<()> {
            self.bytes.fetch_add(bytes, Ordering::SeqCst);
            Ok(())
        }

        fn release(&self, bytes: u64) {
            self.bytes.fetch_sub(bytes, Ordering::SeqCst);
        }
    }

    async fn assert_concurrent_disposal(shared_catalog: bool) {
        let bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ledger = Arc::new(DisposalLedger {
            bytes: bytes.clone(),
        });
        let weak_ledger = Arc::downgrade(&ledger);
        let payload = crate::PreparationPayload::new(ledger);
        let name = "discarded";
        payload.retain(name.len() * 2).unwrap();
        let mut prepared = PreparedEndpoint::new(
            crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        );
        prepared.preparation_payload = payload;
        let endpoint = Endpoint::new(name, prepared, OperationKind::ALL);
        let observer = RoutedClient::with_connector(Vec::new(), ControlledConnector::default());
        let mut first = observer.with_endpoints(vec![endpoint.clone()]).await;
        let mut second = if shared_catalog {
            first.clone()
        } else {
            first.with_endpoints(vec![endpoint.clone()]).await
        };
        assert_eq!(Arc::ptr_eq(&first.catalog, &second.catalog), shared_catalog);
        assert!(Arc::ptr_eq(&first.catalog.endpoints[0], &second.catalog.endpoints[0]));
        let lifecycle = Arc::downgrade(&first.catalog.endpoints[0].lifecycle);
        let slot = Arc::downgrade(&first.catalog.endpoints[0]);
        let checkpoint = Arc::new(std::sync::Barrier::new(3));
        first.drop_checkpoint = Some(checkpoint.clone());
        second.drop_checkpoint = Some(checkpoint.clone());

        let (retained_during_drop, charged_during_drop) = std::thread::scope(|scope| {
            scope.spawn(move || drop(first));
            scope.spawn(move || drop(second));
            checkpoint.wait();
            let retained = observer.retains_endpoint(&endpoint)
                && lifecycle.upgrade().is_some()
                && slot.upgrade().is_some()
                && weak_ledger.upgrade().is_some();
            let charged = bytes.load(Ordering::SeqCst);
            checkpoint.wait();
            (retained, charged)
        });

        assert!(retained_during_drop);
        assert_eq!(charged_during_drop, u64::try_from(name.len() * 2).unwrap());
        assert!(slot.upgrade().is_none());
        assert!(
            !observer.retains_endpoint(&endpoint),
            "the final slot owner must unregister its unused lifecycle"
        );
        assert!(lifecycle.upgrade().is_none(), "the lifecycle name owner must drop");
        assert!(weak_ledger.upgrade().is_some());
        assert_eq!(bytes.load(Ordering::SeqCst), charged_during_drop);
        drop(endpoint);
        assert_eq!(bytes.load(Ordering::SeqCst), 0);
        assert!(weak_ledger.upgrade().is_none());
    }

    /// Both old catalog-count checks finish before either client releases its catalog.
    #[tokio::test]
    async fn concurrent_disposal_of_final_client_clones() {
        assert_concurrent_disposal(true).await;
    }

    /// Both old slot-count scans finish before either catalog releases the shared slot.
    #[tokio::test]
    async fn concurrent_disposal_of_catalogs_sharing_slot() {
        assert_concurrent_disposal(false).await;
    }

    #[tokio::test]
    async fn disposal_of_one_catalog_preserves_reused_slot_and_connection() {
        let first = controlled_client(ControlledConnector::default());
        let endpoint = first.catalog.endpoints[0].endpoint.clone();
        let replacement = first.with_endpoints(vec![endpoint.clone()]).await;
        let observer = first.with_endpoints(Vec::new()).await;
        drop(first);
        assert!(observer.retains_endpoint(&endpoint));

        let binding = replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let remaining = replacement.clone();
        drop(replacement);
        assert!(observer.retains_endpoint(&endpoint));
        let reused = remaining
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(binding.cached_connection(), reused.cached_connection()));
        assert_eq!(observer.connector.attempts.load(Ordering::SeqCst), 1);
        drop(binding);
        drop(reused);
        drop(remaining);
        assert!(observer.retains_endpoint(&endpoint));
        observer
            .close_and_join(crate::RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
    }

    #[test]
    fn disposal_of_slot_after_runtime_releases_lifecycle() {
        let client = controlled_client(ControlledConnector::default());
        let slot = client.catalog.endpoints[0].clone();
        let runtime = Arc::downgrade(&client.runtime);
        let lifecycle = Arc::downgrade(&slot.lifecycle);
        drop(client);
        assert!(runtime.upgrade().is_none());
        assert!(lifecycle.upgrade().is_some());
        drop(slot);
        assert!(lifecycle.upgrade().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn per_endpoint_retirement_preserves_unrelated_grace_and_retained_identity() {
        use crate::RequestDeadline;
        let endpoint = |name, operation| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                [operation],
            )
        };
        let retained = endpoint("retained", OperationKind::Authorization);
        let client = RoutedClient::with_connector(
            vec![
                endpoint("urgent", OperationKind::Authentication),
                endpoint("grace", OperationKind::Accounting),
                retained.clone(),
            ],
            ControlledConnector::default(),
        );
        let original = client
            .bind(OperationKind::Authorization, Duration::ZERO)
            .await
            .unwrap();
        let replacement = client
            .with_endpoints(vec![
                endpoint("urgent", OperationKind::Authentication),
                endpoint("grace", OperationKind::Accounting),
                retained,
            ])
            .await;
        let now = tokio::time::Instant::now();
        let mut selected = Vec::new();
        client.retire_replaced_with_deadlines(&replacement, |name| {
            selected.push(name.to_owned());
            RequestDeadline::at(if name == "urgent" {
                now
            } else {
                now + Duration::from_secs(5)
            })
        });
        assert_eq!(selected, ["urgent", "grace"]);
        client.retire_replaced_until(
            &replacement,
            RequestDeadline::after(Duration::from_secs(60)).unwrap(),
        );
        assert!(client
            .bind(OperationKind::Authentication, Duration::ZERO)
            .await
            .is_err());
        client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .is_err());
        let unchanged = client
            .bind(OperationKind::Authorization, Duration::ZERO)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(original.cached_connection(), unchanged.cached_connection()));
        for operation in OperationKind::ALL {
            replacement.bind(operation, Duration::ZERO).await.unwrap();
        }
        replacement
            .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_prefers_an_earlier_endpoint_with_a_closed_circuit() {
        let endpoint = |name: &str, port: u16| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let (a, b) = (endpoint("a", 49), endpoint("b", 50));
        let client = RoutedClient::with_connector(
            vec![a.clone(), b.clone()],
            ControlledConnector::default(),
        );
        let operation = OperationKind::Authorization;
        client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .open();
        let _advanced = client.catalog.route(operation).advance_if_active(0);
        let active = |client: &RoutedClient<ControlledConnector>, operation| {
            let route = client.catalog.route(operation);
            route
                .active_index()
                .map(|index| client.catalog.endpoints[index].endpoint.name().to_owned())
        };

        let kept = client.with_endpoints(vec![a.clone(), b.clone()]).await;
        assert_eq!(active(&kept, operation).as_deref(), Some("b"));
        assert_eq!(active(&kept, OperationKind::Authentication).as_deref(), Some("a"));

        let inserted = kept.with_endpoints(vec![endpoint("c", 51), a, b]).await;
        assert_eq!(active(&inserted, operation).as_deref(), Some("c"));
        assert_eq!(active(&inserted, OperationKind::Authentication).as_deref(), Some("c"));
    }

    #[tokio::test(start_paused = true)]
    async fn selective_retirement_reaches_older_generations_but_not_unpublished_candidates() {
        use crate::RequestDeadline;
        let endpoint = || {
            Endpoint::new(
                "primary",
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let first = RoutedClient::with_connector(vec![endpoint()], ControlledConnector::default());
        let second = first.with_endpoints(vec![endpoint()]).await;
        first.retire_replaced_until(
            &second,
            RequestDeadline::after(Duration::from_secs(60)).unwrap(),
        );
        let third = second.with_endpoints(vec![endpoint()]).await;
        let candidate = third.with_endpoints(vec![endpoint()]).await;
        first
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        second
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        second.retire_replaced_with_deadlines(&third, |_| {
            RequestDeadline::at(tokio::time::Instant::now())
        });
        assert!(first
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .is_err());
        assert!(second
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .is_err());
        third
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        candidate
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        third
            .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stale_failure_guard_cannot_invalidate_recovered_connection() {
        let client = controlled_client(ControlledConnector::default());
        let circuit = || {
            client.catalog.endpoints[0]
                .operation(OperationKind::Accounting)
                .circuit
                .is_open()
        };
        let stale = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let first = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let expired = crate::RequestDeadline::after(Duration::ZERO).unwrap();
        let delayed = stale.observe_failure(expired);
        drop(first.observe_failure(expired));
        assert!(circuit());
        let recovered = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        // A timeout keeps the shared connection for other packet types.
        assert_eq!(first.connection_generation(), recovered.connection_generation());
        recovered.note_success().await;
        assert!(!circuit());
        drop(delayed);
        assert!(!circuit());
        let next = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(next.connection_generation(), recovered.connection_generation());
        assert!(Arc::ptr_eq(next.cached_connection(), recovered.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn cancelled_failure_guard_keeps_circuit_closed() {
        let client = controlled_client(ControlledConnector::default());
        let bound = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        drop(
            bound.observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap()),
        );
        assert!(!client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open());
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

        bound
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
        assert!(client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open());
    }

    #[tokio::test]
    async fn only_server_is_used_as_last_resort_and_success_closes_circuit() {
        let client = controlled_client(ControlledConnector::default());
        let circuit = || {
            client.catalog.endpoints[0]
                .operation(OperationKind::Accounting)
                .circuit
                .is_open()
        };
        let first = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        first.note_operation_failure().await;
        assert!(circuit());

        let last_resort = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(first.cached_connection(), last_resort.cached_connection()));
        assert!(circuit());
        last_resort.note_success().await;
        assert!(!circuit());
    }

    #[tokio::test]
    async fn intermediate_reply_releases_recovery_admission_without_clearing_circuit() {
        let client = controlled_client(ControlledConnector::default());
        let circuit = || {
            client.catalog.endpoints[0]
                .operation(OperationKind::Accounting)
                .circuit
                .is_open()
        };
        let first = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        first.note_operation_failure().await;
        let challenge = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        challenge.note_intermediate_reply();

        assert!(circuit(), "a challenge does not clear failure evidence");
        let next = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .expect("another request can acquire the released trial");
        assert!(circuit());
        challenge.note_success().await;
        assert!(circuit(), "an old completion cannot resolve a newer trial");
        next.note_success().await;
        assert!(!circuit());
    }

    #[tokio::test]
    async fn multi_prompt_recovery_restores_the_preferred_server() {
        let client = distinct_pair();
        let operation = OperationKind::Authentication;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let backup = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(backup.endpoint().name(), "secondary");
        backup.note_success().await;

        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        trial.note_intermediate_reply();
        trial.note_intermediate_reply();
        assert!(client.circuit_open("primary", operation).unwrap());

        trial.note_success().await;
        assert!(!client.circuit_open("primary", operation).unwrap());
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }

    #[tokio::test]
    async fn released_trial_failure_cannot_overwrite_a_newer_trial() {
        #[derive(Clone, Copy)]
        enum Kind {
            ServerError,
            OperationFailure,
            ServerTimeout,
        }

        for kind in [
            Kind::ServerError,
            Kind::OperationFailure,
            Kind::ServerTimeout,
        ] {
            let client = distinct_pair();
            let operation = OperationKind::Authentication;
            client
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_operation_failure()
                .await;
            let challenged = client.bind(operation, Duration::ZERO).await.unwrap();
            challenged.note_intermediate_reply();
            let newer = client.bind(operation, Duration::ZERO).await.unwrap();
            assert_eq!(newer.endpoint().name(), "primary");

            match kind {
                Kind::ServerError => challenged.note_server_error().await,
                Kind::OperationFailure => challenged.note_operation_failure().await,
                Kind::ServerTimeout => drop(
                    challenged
                        .observe_failure(crate::RequestDeadline::at(tokio::time::Instant::now())),
                ),
            }
            assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
            assert!(client.catalog.endpoints[0]
                .operation(operation)
                .circuit
                .trial_active());
            newer.note_success().await;
            assert_eq!(client.circuit_open("primary", operation), Some(false));
            assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
        }
    }

    #[tokio::test]
    async fn last_resort_success_does_not_close_newer_failure() {
        let client = controlled_client(ControlledConnector::default());
        let first = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        first.note_operation_failure().await;
        let stale = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        stale.note_operation_failure().await;
        let current = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        stale.note_success().await;
        let state = client.catalog.endpoints[0].operation(OperationKind::Accounting);
        assert!(state.circuit.is_open());
        current.note_success().await;
        assert!(!state.circuit.is_open());
    }

    #[tokio::test]
    async fn healthy_alternative_is_preferred_over_open_circuit() {
        let endpoint = |name| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let client = RoutedClient::with_connector(
            vec![endpoint("primary"), endpoint("secondary")],
            ControlledConnector::default(),
        );
        let primary = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(primary.endpoint().name(), "primary");
        primary.note_operation_failure().await;
        for _ in 0..3 {
            let next = client
                .bind(OperationKind::Accounting, Duration::from_secs(30))
                .await
                .unwrap();
            assert_eq!(next.endpoint().name(), "secondary");
            next.note_success().await;
        }
    }

    fn failover_pair() -> RoutedClient<ControlledConnector> {
        let endpoint = |name| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        RoutedClient::with_connector(
            vec![endpoint("primary"), endpoint("secondary")],
            ControlledConnector::default(),
        )
    }

    const HOLD: Duration = Duration::from_secs(30);

    #[tokio::test(start_paused = true)]
    async fn diagnostics_sample_reconnect_backoff_without_renewing_or_connecting() {
        use super::super::{ConnectionCacheState, ConnectionRetirementReason, ReconnectBlockReason};
        let client = controlled_client(ControlledConnector::default());
        let initial = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(initial.generation, None);
        assert_eq!(initial.cache_state, ConnectionCacheState::Absent);
        assert!(initial.reconnect.allowed);
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 0);
        let bound = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        bound
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..10 {
            let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
            assert_eq!(snapshot.generation, Some(1));
            assert_eq!(snapshot.cache_state, ConnectionCacheState::Draining);
            assert_eq!(snapshot.bindings, 1);
            assert_eq!(
                snapshot.reconnect.blocked_by,
                Some(ReconnectBlockReason::ConnectionBackoff)
            );
            assert_eq!(snapshot.reconnect.eligible_in, Some(Duration::from_millis(150)));
            assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
            assert_eq!(
                snapshot.last_retirement.unwrap().reason,
                ConnectionRetirementReason::TransportFailure
            );
            assert!(!snapshot.operations[OperationKind::Authorization.index()].trial_in_progress);
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        drop(bound);
        tokio::time::advance(Duration::from_millis(150)).await;
        let due = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert!(due.reconnect.allowed);
        assert_eq!(due.reconnect.eligible_in, Some(Duration::ZERO));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        let trial = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        for _ in 0..10 {
            assert!(
                client.endpoint_diagnostics(HOLD).next().unwrap().operations
                    [OperationKind::Authorization.index()]
                .trial_in_progress
            );
        }
        let waiting = client.bind(OperationKind::Authorization, HOLD);
        tokio::pin!(waiting);
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        trial.note_success().await;
        assert!(waiting.await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostics_explain_failure_evidence_completion_and_refresh_cooldown() {
        use super::super::{ConnectionRetirementReason, OperationFailureKind, ReconnectBlockReason};
        let client = controlled_client(ControlledConnector::default());
        client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        let timed = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        drop(timed.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
        drop(timed);
        let partial = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            partial.operations[0].recent_failure.unwrap().kind,
            OperationFailureKind::ServerError
        );
        assert_eq!(
            partial.operations[1].recent_failure.unwrap().kind,
            OperationFailureKind::ServerTimeout
        );
        assert_eq!(partial.operations[2].recent_failure, None);
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_success()
            .await;
        let cleared = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert!(cleared
            .operations
            .iter()
            .all(|operation| operation.recent_failure.is_none()));
        assert_eq!(cleared.last_completed_result.unwrap().operation, OperationKind::Accounting);
        error_each_operation(&client).await;
        let aggregate = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            aggregate.last_retirement.unwrap().reason,
            ConnectionRetirementReason::AggregateFailure
        );
        assert!(aggregate
            .operations
            .iter()
            .all(|operation| operation.recent_failure.is_some()));
        assert!(aggregate.reconnect.allowed);
        error_each_operation(&client).await;
        let limited = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(limited.generation, Some(2));
        assert_eq!(limited.last_retirement.unwrap().generation, 2);
        assert_eq!(limited.reconnect.blocked_by, Some(ReconnectBlockReason::RefreshCooldown));
        assert_eq!(limited.reconnect.eligible_in, Some(HOLD));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostics_observe_idle_expiry_without_arming_or_postponing_it() {
        use super::super::{ConnectionCacheState, ConnectionRetirementReason};
        let client = distinct_pair();
        let request = client.request(OperationKind::Authorization);
        request.bind(HOLD).await.unwrap().note_server_error().await;
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let warm = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
        assert_eq!(warm.cache_state, ConnectionCacheState::WarmIdle);
        assert_eq!(warm.idle_evict_in, Some(Duration::from_secs(60)));
        tokio::time::advance(Duration::from_micros(59_999_500)).await;
        for _ in 0..10 {
            let snapshot = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
            assert_eq!(snapshot.idle_evict_in, Some(Duration::from_micros(500)));
            assert!(snapshot
                .operations
                .iter()
                .all(|operation| !operation.preferred));
        }
        tokio::time::advance(Duration::from_micros(500)).await;
        wait_for_retired(&client, 1).await;
        let expired = client.endpoint_diagnostics(HOLD).nth(1).unwrap();
        assert_eq!(expired.cache_state, ConnectionCacheState::Absent);
        assert_eq!(expired.idle_evict_in, None);
        assert_eq!(expired.last_retirement.unwrap().reason, ConnectionRetirementReason::IdleExpiry);
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostics_identify_retirement_cutoffs_and_terminal_eligibility() {
        use super::super::{ConnectionCacheState, ConnectionRetirementReason, ReconnectBlockReason};
        let client = controlled_client(ControlledConnector::default());
        let _held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let replacement = client.with_endpoints(vec![]).await;
        client.retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());
        let retiring = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(retiring.cache_state, ConnectionCacheState::Draining);
        assert_eq!(retiring.retirement_cutoff_in, Some(HOLD));
        assert_eq!(
            retiring.last_retirement.unwrap().reason,
            ConnectionRetirementReason::ConfigurationRemoved
        );
        client.close();
        let retired = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert!(!retired.reconnect.allowed);
        assert_eq!(retired.reconnect.blocked_by, Some(ReconnectBlockReason::EndpointRetired));
        assert_eq!(retired.reconnect.eligible_in, None);
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn own_connection_failure_does_not_suppress_completed_fallback() {
        let pair = distinct_pair();
        let mut endpoints = pair
            .catalog
            .endpoints
            .iter()
            .map(|slot| slot.endpoint.clone())
            .collect::<Vec<_>>();
        endpoints.push(Endpoint::new(
            "third",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.3:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        ));
        let client = pair.with_endpoints(endpoints).await;
        pair.retire_replaced(&client).await;
        *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
        let request = client.request(OperationKind::Authorization);
        let second = request.bind(HOLD).await.unwrap();
        assert_eq!(second.endpoint().name(), "secondary");
        second.note_server_error().await;
        let third = request.bind(HOLD).await.unwrap();
        assert_eq!(third.endpoint().name(), "third");
        third.note_success().await;
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "third"
        );
        assert!(client
            .circuit_open("secondary", OperationKind::Authorization)
            .unwrap());
    }

    #[tokio::test]
    async fn stale_recovery_success_cannot_promote_an_open_circuit() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let initial = client.bind(operation, HOLD).await.unwrap();
        initial.note_operation_failure().await;
        let backup = client.bind(operation, HOLD).await.unwrap();
        backup.note_success().await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .open();
        trial.note_success().await;
        assert!(client.circuit_open("primary", operation).unwrap());
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
        assert!(client.catalog.endpoints[1].state().connection.is_some());
    }

    #[tokio::test]
    async fn last_resort_cannot_bypass_an_active_recovery_trial() {
        let client = controlled_client(ControlledConnector::default());
        let operation = OperationKind::Authorization;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        let pending = client.bind(operation, HOLD);
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        trial.note_success().await;
        assert!(pending.await.is_ok());
    }

    #[tokio::test]
    async fn waiting_request_retries_when_either_recovery_trial_finishes() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind_excluding(operation, HOLD, &[1])
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        client
            .bind_excluding(operation, HOLD, &[0])
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let _primary_trial = client.bind(operation, Duration::ZERO).await.unwrap();
        let backup_trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(backup_trial.endpoint().name(), "secondary");

        let waiting = client.bind(operation, HOLD);
        tokio::pin!(waiting);
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        backup_trial.note_success().await;
        let Poll::Ready(Ok(binding)) = futures::poll!(waiting.as_mut()) else {
            panic!("the second trial made an endpoint usable");
        };
        assert_eq!(binding.endpoint().name(), "secondary");
    }

    #[tokio::test(start_paused = true)]
    async fn ordered_retry_can_wait_for_an_untried_recovery_trial() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind_excluding(operation, HOLD, &[0])
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(trial.endpoint().name(), "secondary");
        let request = client.request(operation);
        let initial = request.bind(HOLD).await.unwrap();
        assert_eq!(initial.endpoint().name(), "primary");
        initial.note_server_error().await;

        assert!(request.has_untried());
        let retry = request.bind(HOLD);
        tokio::pin!(retry);
        assert!(futures::poll!(retry.as_mut()).is_pending());
        trial.note_success().await;
        let Poll::Ready(Ok(binding)) = futures::poll!(retry.as_mut()) else {
            panic!("the alternate became usable after its recovery trial");
        };
        assert_eq!(binding.endpoint().name(), "secondary");
    }

    #[tokio::test]
    async fn bind_retries_when_a_trial_finishes_during_selection() {
        let pair = distinct_pair();
        let client = RoutedClient::with_connector(
            pair.catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect(),
            ControlledConnector {
                block_first: true,
                fail_first: true,
                ..Default::default()
            },
        );
        let operation = OperationKind::Authorization;
        let circuit = &client.catalog.endpoints[0].operation(operation).circuit;
        circuit.open();
        let trial = circuit.try_begin_recovery(Duration::ZERO).unwrap();
        let waiting = client.bind(operation, HOLD);
        tokio::pin!(waiting);
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        client.connector.entered.notified().await;

        assert!(trial.succeed().is_some());
        client.connector.release.notify_one();
        let binding = waiting.await.unwrap();
        assert_eq!(binding.endpoint().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn untried_endpoints_exclude_expired_catalog_entries_and_closed_clients() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        assert_eq!(request.bind(HOLD).await.unwrap().endpoint().name(), "primary");
        let replacement = client
            .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
            .await;
        let cutoff = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        client.retire_replaced_until(&replacement, cutoff);
        assert!(request.has_untried(), "the backup is still usable before the cutoff");

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!request.has_untried(), "the retired backup cannot receive a retry");
        let new_request = replacement.request(operation);
        assert!(new_request.has_untried());
        replacement.close();
        assert!(!new_request.has_untried());
    }

    #[tokio::test]
    async fn closing_the_client_wakes_a_last_resort_trial_waiter() {
        let client = controlled_client(ControlledConnector::default());
        let operation = OperationKind::Authorization;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let _trial = client.bind(operation, Duration::ZERO).await.unwrap();
        let pending = client.bind(operation, HOLD);
        tokio::pin!(pending);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        client.close();
        assert!(pending.await.is_err());
    }

    async fn error_each_operation(client: &RoutedClient<ControlledConnector>) {
        for operation in OperationKind::ALL {
            client
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn accounting_completion_and_unobserved_operations_prevent_refresh() {
        let client = controlled_client(ControlledConnector::default());
        for _ in 0..5 {
            for operation in [OperationKind::Authentication, OperationKind::Authorization] {
                client
                    .bind(operation, HOLD)
                    .await
                    .unwrap()
                    .note_server_error()
                    .await;
            }
            client
                .bind(OperationKind::Accounting, HOLD)
                .await
                .unwrap()
                .note_success()
                .await;
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        assert!(client.catalog.endpoints[0].state().connection.is_some());
    }

    #[tokio::test]
    async fn a_single_supported_operation_cannot_trigger_aggregate_refresh() {
        let all = controlled_client(ControlledConnector::default());
        let endpoint = Endpoint::new(
            "authorization-only",
            all.catalog.endpoints[0].endpoint.prepared().clone(),
            [OperationKind::Authorization],
        );
        let client = all.with_endpoints(vec![endpoint]).await;
        for _ in 0..10 {
            client
                .bind(OperationKind::Authorization, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_failures_retire_once_and_failed_reconnects_obey_shared_backoff() {
        let client = controlled_client(ControlledConnector::default());
        error_each_operation(&client).await;
        wait_for_retired(&client, 1).await;
        assert!(client.catalog.endpoints[0].state().connection.is_none());
        error_each_operation(&client).await;
        wait_for_retired(&client, 2).await;
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
        for operation in OperationKind::ALL {
            assert!(client.bind(operation, HOLD).await.is_err());
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        tokio::time::advance(HOLD).await;
        let (authn, authz, acct) = tokio::join!(
            client.bind(OperationKind::Authentication, HOLD),
            client.bind(OperationKind::Authorization, HOLD),
            client.bind(OperationKind::Accounting, HOLD),
        );
        assert!(authn.is_err() && authz.is_err() && acct.is_err());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
        for _ in 0..10 {
            assert!(client
                .bind(OperationKind::Authentication, HOLD)
                .await
                .is_err());
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
        tokio::time::advance(HOLD).await;
        *client.connector.refused_host.lock().unwrap() = None;
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_success()
            .await;
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_evidence_expires_and_server_timeouts_count_without_replay() {
        let client = controlled_client(ControlledConnector::default());
        client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        tokio::time::advance(HOLD + Duration::from_secs(1)).await;
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        let timed = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        drop(timed.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
        wait_for_retired(&client, 1).await;
        assert!(client.catalog.endpoints[0].state().connection.is_none());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_completion_preserves_pending_aggregate_failures() {
        let client = controlled_client(ControlledConnector::default());
        for operation in [OperationKind::Authentication, OperationKind::Authorization] {
            client
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
        let watchdog = client.request(OperationKind::Accounting);
        watchdog.exclude_operation_health();
        watchdog.bind(HOLD).await.unwrap().note_success().await;
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        for operation in [OperationKind::Authentication, OperationKind::Authorization] {
            assert!(snapshot.operations[operation.index()]
                .recent_failure
                .is_some());
        }
        assert!(snapshot.last_completed_result.is_none());

        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        wait_for_retired(&client, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn probe_rejections_and_old_transport_epochs_do_not_complete_the_failure_set() {
        let client = controlled_client(ControlledConnector::default());
        client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        assert!(client.catalog.endpoints[0].state().connection.is_some());
        let probe = client.request(OperationKind::Accounting);
        probe.exclude_operation_health();
        probe.bind(HOLD).await.unwrap().note_server_error().await;
        assert!(client.catalog.endpoints[0].state().connection.is_some());
        client
            .connector
            .transport_epoch
            .fetch_add(1, Ordering::AcqRel);
        let _new_transport = client.connector.transport_source.advance();
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        assert!(client.catalog.endpoints[0].state().connection.is_some());
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        wait_for_retired(&client, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn all_error_requests_reuse_connections_without_moving_preferences() {
        let client = distinct_pair();
        for _ in 0..20 {
            let request = client.request(OperationKind::Authorization);
            for expected in ["primary", "secondary"] {
                let binding = request.bind(HOLD).await.unwrap();
                assert_eq!(binding.endpoint().name(), expected);
                binding.note_server_error().await;
            }
            assert!(request.bind(HOLD).await.is_err());
            assert_eq!(
                client
                    .active_endpoint(OperationKind::Authorization)
                    .await
                    .unwrap()
                    .name(),
                "primary"
            );
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn completed_alternative_promotes_only_its_operation_and_recovers_primary() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let backup = request.bind(HOLD).await.unwrap();
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
        backup.note_success().await;
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "secondary");
        assert_eq!(
            client
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "primary"
        );
        tokio::time::advance(HOLD).await;
        let recovered = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(recovered.endpoint().name(), "primary");
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_success()
            .await;
        recovered.note_success().await;
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn a_rejected_old_transport_cannot_commit_a_later_fallback_preference() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        let primary = request.bind(HOLD).await.unwrap();
        primary.note_server_error().await;
        client
            .connector
            .transport_epoch
            .fetch_add(1, Ordering::AcqRel);
        let _new_transport = client.connector.transport_source.advance();
        let backup = request.bind(HOLD).await.unwrap();
        backup.note_success().await;
        assert!(!client.circuit_open("primary", operation).unwrap());
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_eviction_uses_last_release_and_live_policy_without_a_new_request() {
        let client = distinct_pair();
        let error_request = || client.request(OperationKind::Authorization);
        let request = error_request();
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let backup = request.bind(HOLD).await.unwrap();
        let original = Arc::clone(backup.cached_connection());
        backup.note_server_error().await;
        drop(backup);
        tokio::time::advance(Duration::from_secs(59)).await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        let request = error_request();
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let reused = request.bind(HOLD).await.unwrap();
        assert!(Arc::ptr_eq(&original, reused.cached_connection()));
        reused.note_server_error().await;
        drop(reused);
        tokio::time::advance(Duration::from_secs(20)).await;
        client.set_idle_timeout(Duration::from_secs(30)).unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for_retired(&client, 1).await;
        assert!(client.catalog.endpoints[0].state().connection.is_some());
        assert!(client.catalog.endpoints[1].state().connection.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_eviction_protects_active_bindings_and_zero_evicts_on_release() {
        let client = distinct_pair();
        let request = client.request(OperationKind::Authorization);
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let backup = request.bind(HOLD).await.unwrap();
        client.set_idle_timeout(Duration::ZERO).unwrap();
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        drop(backup);
        wait_for_retired(&client, 1).await;
    }

    #[tokio::test(start_paused = true)]
    async fn idle_eviction_survives_the_final_binding_of_a_replaced_catalog() {
        let original = distinct_pair();
        original.set_idle_timeout(Duration::from_secs(1)).unwrap();
        let held = original
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap();
        let primary = original.catalog.endpoints[0].endpoint.clone();
        let secondary = original.catalog.endpoints[1].endpoint.clone();
        let replacement = original.with_endpoints(vec![secondary, primary]).await;
        original.retire_replaced_until(
            &replacement,
            crate::RequestDeadline::after(Duration::from_secs(10)).unwrap(),
        );
        drop(original);
        drop(held);
        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for_retired(&replacement, 1).await;
        assert!(replacement.catalog.endpoints[1]
            .state()
            .connection
            .is_none());
    }

    #[tokio::test]
    async fn stale_fallback_completion_does_not_override_a_newer_primary_result() {
        let client = distinct_pair();
        let request = client.request(OperationKind::Authorization);
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let backup = request.bind(HOLD).await.unwrap();
        let newer = client.request(OperationKind::Authorization);
        newer.bind(HOLD).await.unwrap().note_server_error().await;
        newer.bind(HOLD).await.unwrap().note_success().await;
        client
            .bind(OperationKind::Authorization, Duration::ZERO)
            .await
            .unwrap()
            .note_success()
            .await;
        backup.note_success().await;
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "primary"
        );
        assert!(!client
            .circuit_open("primary", OperationKind::Authorization)
            .unwrap());
    }

    fn split_roles() -> RoutedClient<ControlledConnector> {
        let pair = distinct_pair();
        let primary = &pair.catalog.endpoints[0].endpoint;
        let auth = primary.pool_alias("auth", [OperationKind::Authentication]);
        let acct = primary.pool_alias("acct", [OperationKind::Accounting]);
        RoutedClient::with_connector(
            vec![auth, acct, pair.catalog.endpoints[1].endpoint.clone()],
            ControlledConnector::default(),
        )
    }

    #[tokio::test]
    async fn review_round12_alias_evidence_is_visible_only_for_eligible_operations() {
        let client = split_roles();
        client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
        let rows = client.endpoint_diagnostics(HOLD).collect::<Vec<_>>();
        let acct = OperationKind::Accounting.index();
        assert!(rows[1].operations[acct].recent_failure.is_some());
        assert!(
            rows[0].operations[acct].recent_failure.is_none(),
            "ineligible route borrowed accounting failure evidence"
        );
    }

    #[tokio::test]
    async fn review_round12_circuit_events_use_each_affected_route() {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let slot = tacacsrs_logging::DeviceMetadataSlot::new(tacacsrs_logging::DeviceIdentity {
            host: "test".into(),
            hwsku: None,
            role: None,
            deployment_id: None,
            subtype: None,
        });
        let subscriber =
            tacacsrs_logging::build_subscriber("agent", None, "info", slot, capture.clone())
                .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);
        let client = split_roles();
        let auth = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        auth.observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
            .fail();
        let records = capture.records();
        let names: Vec<_> = records
            .iter()
            .filter(|r| r["event"] == "routing.circuit.opened")
            .map(|r| r["server"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["auth", "acct"]);
    }

    #[tokio::test]
    async fn review_round11_pool_preflight_uses_all_compatible_roles() {
        let client = split_roles();
        let _auth = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        assert!(
            client.connector.preflight_eligible.load(Ordering::Acquire),
            "auth-first selection suppressed watchdog for the accounting alias"
        );
    }

    #[tokio::test]
    async fn review_round11_historical_deadline_uses_last_published_name() {
        let client = controlled_client(ControlledConnector::default());
        let _held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let renamed = client
            .with_endpoints(vec![client.catalog.endpoints[0]
                .endpoint
                .pool_alias("renamed", OperationKind::ALL)])
            .await;
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let source = client
            .connector
            .dial_source
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let existing = source.for_dial();
        assert_eq!(existing.server_name(), Some("primary"));
        client.retire_replaced_until(&renamed, deadline);
        assert_eq!(source.for_dial().server_name(), Some("renamed"));
        assert_eq!(existing.server_name(), Some("primary"));
        let empty = renamed.with_endpoints(Vec::new()).await;
        renamed.retire_replaced_until(&empty, deadline);
        let next = empty.with_endpoints(Vec::new()).await;
        let mut names = Vec::new();
        empty.retire_replaced_with_deadlines(&next, |name| {
            names.push(name.to_owned());
            deadline
        });
        assert_eq!(names, ["renamed"]);
    }

    #[tokio::test]
    async fn review_round11_pool_transport_failure_advances_both_aliases() {
        let client = split_roles();
        let auth = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        auth.observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
            .fail();
        assert_eq!(client.circuit_open("acct", OperationKind::Accounting), Some(true));
        assert_eq!(
            client
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "secondary"
        );
    }

    #[tokio::test]
    async fn review_round11_split_role_errors_retire_the_shared_generation() {
        let client = split_roles();
        for kind in [OperationKind::Authentication, OperationKind::Accounting] {
            client
                .bind(kind, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
        assert_eq!(client.connector.attempts.load(Ordering::Relaxed), 1);
        assert!(
            client.catalog.endpoints[0].state().connection.is_none(),
            "the pool evaluated only the last alias's operation mask"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn review_round11_unsent_session_deadline_has_no_reply_failure_evidence() {
        let client = distinct_pair();
        let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let result = bound
            .run_exchange_deadlines(
                crate::RequestDeadline::after(HOLD).unwrap(),
                deadline,
                crate::routed::classify_anyhow_exchange_error,
                |_| async {
                    tokio::time::sleep_until(deadline.expires_at()).await;
                    Err::<(), anyhow::Error>(
                        crate::PacketNotSent::from_source(
                            tacacsrs_logging::FaultCode::RequestDeadlineElapsed,
                            crate::DeadlineElapsed::server(),
                        )
                        .into(),
                    )
                },
            )
            .await;
        assert!(matches!(result, Ok(Err(_))));
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        let accounting = &snapshot.operations[OperationKind::Accounting.index()];
        assert!(accounting.on_hold);
        assert!(accounting.recent_failure.is_none(), "unsent packet counted as wire failure");
    }

    fn distinct_pair() -> RoutedClient<ControlledConnector> {
        let endpoint = |name, host| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::new(host, 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        RoutedClient::with_connector(
            vec![
                endpoint("primary", "127.0.0.1"),
                endpoint("secondary", "127.0.0.2"),
            ],
            ControlledConnector::default(),
        )
    }

    #[tokio::test]
    async fn operations_share_one_connection_per_endpoint() {
        let client = distinct_pair();
        let mut bindings = Vec::new();
        for operation in OperationKind::ALL {
            bindings.push(client.bind(operation, HOLD).await.unwrap());
        }
        for binding in &bindings {
            assert_eq!(binding.endpoint().name(), "primary");
            assert!(Arc::ptr_eq(binding.cached_connection(), bindings[0].cached_connection()));
        }
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn error_moves_only_failing_operation_and_reuses_backup_connection() {
        let client = distinct_pair();
        let authorization = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        authorization.note_operation_failure().await;

        let moved = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        assert_eq!(moved.endpoint().name(), "secondary");
        let stayed = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert_eq!(stayed.endpoint().name(), "primary");
        assert!(Arc::ptr_eq(stayed.cached_connection(), accounting.cached_connection()));

        stayed.note_operation_failure().await;
        let joined = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert_eq!(joined.endpoint().name(), "secondary");
        assert!(Arc::ptr_eq(joined.cached_connection(), moved.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);

        // Authentication still prefers the primary, so its connection stays open.
        drop((authorization, accounting, stayed));
        let authentication = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        assert_eq!(authentication.endpoint().name(), "primary");
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn proven_transport_failure_moves_every_operation_to_shared_backup() {
        let client = distinct_pair();
        let authorization = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        authorization.note_success().await;
        authorization
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
        // The other operation sees the same broken stream. Its report is stale.
        accounting
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();

        let mut next = Vec::new();
        for operation in OperationKind::ALL {
            let binding = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(binding.endpoint().name(), "secondary");
            assert!(client.catalog.endpoints[0]
                .operation(operation)
                .circuit
                .is_open());
            next.push(binding);
        }
        assert!(!Arc::ptr_eq(next[0].cached_connection(), authorization.cached_connection()));
        assert!(Arc::ptr_eq(next[0].cached_connection(), next[2].cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_unproven_transport_failure_still_moves_the_operation() {
        let client = distinct_pair();
        let deadline = || crate::RequestDeadline::after(Duration::from_secs(60)).unwrap();
        let authentication = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        let accounting = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        // The first connection never works. Accounting fails first, and
        // authorization reconnects before the authentication report arrives.
        accounting.observe_failure(deadline()).fail();
        let reconnected = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        assert_eq!(reconnected.endpoint().name(), "secondary");
        authentication.observe_failure(deadline()).fail();

        let retried = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        assert_eq!(retried.endpoint().name(), "secondary");
        let current = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(current.cached_connection(), reconnected.cached_connection()));

        // A stale failure does not move an operation after a newer
        // connection to the endpoint has worked.
        let stale = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        current.note_success().await;
        client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap()
            .observe_failure(deadline())
            .fail();
        tokio::time::advance(HOLD).await;
        let replacement = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        assert_eq!(replacement.endpoint().name(), "primary");
        replacement.note_success().await;
        stale.observe_failure(deadline()).fail();
        let after_stale = client
            .bind(OperationKind::Authorization, HOLD)
            .await
            .unwrap();
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authorization)
                .await
                .unwrap()
                .name(),
            "primary"
        );
        after_stale.note_success().await;
        assert_eq!(
            client
                .bind(OperationKind::Authorization, HOLD)
                .await
                .unwrap()
                .endpoint()
                .name(),
            "primary"
        );
    }

    #[tokio::test]
    async fn primary_outage_converges_every_operation_on_one_backup_connection() {
        let client = distinct_pair();
        let mut old = Vec::new();
        for operation in OperationKind::ALL {
            let binding = client.bind(operation, HOLD).await.unwrap();
            binding.note_success().await;
            old.push(client.bind(operation, HOLD).await.unwrap());
        }
        *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
        for binding in &old {
            binding
                .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
                .fail();
        }

        let mut moved = Vec::new();
        for operation in OperationKind::ALL {
            let binding = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(binding.endpoint().name(), "secondary");
            moved.push(binding);
        }
        for binding in &moved {
            assert!(Arc::ptr_eq(binding.cached_connection(), moved[0].cached_connection()));
        }
    }

    async fn wait_for_retired(client: &RoutedClient<ControlledConnector>, expected: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.connector.retired.load(Ordering::Acquire) < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retirement did not run");
    }

    #[tokio::test]
    async fn transport_failure_on_proven_connection_uses_next_endpoint() {
        let client = failover_pair();
        let operation = OperationKind::Authorization;
        let first = client
            .bind(operation, Duration::from_secs(30))
            .await
            .unwrap();
        first.note_success().await;
        let failing = client
            .bind(operation, Duration::from_secs(30))
            .await
            .unwrap();
        failing
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
        // The proxy also reports the same attempt as failed. The first report wins.
        failing.note_operation_failure().await;

        assert!(client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .is_open());
        let next = client
            .bind(operation, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(next.endpoint().name(), "secondary");
        assert!(!Arc::ptr_eq(next.cached_connection(), first.cached_connection()));
        wait_for_retired(&client, 1).await;
    }

    #[tokio::test]
    async fn completion_excludes_late_failure_reports_from_the_same_binding() {
        use super::super::AttemptOutcome;

        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        let binding = request.bind(HOLD).await.unwrap();
        let failure = binding.observe_failure(crate::RequestDeadline::after(HOLD).unwrap());

        binding.report_outcome(AttemptOutcome::Completed);
        failure.fail();
        binding.report_outcome(AttemptOutcome::ServerError);
        binding.report_outcome(AttemptOutcome::OperationFailure);

        assert_eq!(client.circuit_open("primary", operation), Some(false));
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
        assert!(request.state.lock().unwrap().rejected.is_empty());
        let next = client.bind(operation, HOLD).await.unwrap();
        assert!(Arc::ptr_eq(binding.cached_connection(), next.cached_connection()));
    }

    #[tokio::test]
    async fn immediate_failures_move_only_affected_published_routes_after_reload() {
        use super::super::AttemptOutcome;

        let operation = OperationKind::Authorization;
        for transport_failure in [false, true] {
            let client = distinct_pair();
            let attempt = client.bind(operation, HOLD).await.unwrap();
            let endpoints = client
                .catalog
                .endpoints
                .iter()
                .map(|slot| slot.endpoint.clone())
                .collect();
            let replacement = client.with_endpoints(endpoints).await;
            client
                .retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());
            assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");

            if transport_failure {
                attempt
                    .observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
                    .fail();
            } else {
                attempt.report_outcome(AttemptOutcome::OperationFailure);
            }

            for affected in OperationKind::ALL {
                let expected = if transport_failure || affected == operation {
                    "secondary"
                } else {
                    "primary"
                };
                assert_eq!(replacement.active_endpoint(affected).await.unwrap().name(), expected);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_failure_updates_live_catalogs_across_two_reloads() {
        let operation = OperationKind::Authorization;
        for retain_primary in [false, true] {
            let original = distinct_pair();
            let primary = original.catalog.endpoints[0].endpoint.clone();
            let secondary = original.catalog.endpoints[1].endpoint.clone();
            original.set_idle_timeout(Duration::from_secs(1)).unwrap();
            let held = original.bind(operation, HOLD).await.unwrap();
            let other_bindings = [
                original
                    .bind(OperationKind::Authentication, HOLD)
                    .await
                    .unwrap(),
                original
                    .bind(OperationKind::Accounting, HOLD)
                    .await
                    .unwrap(),
            ];
            let cutoff = crate::RequestDeadline::after(HOLD).unwrap();
            let intermediate = original
                .with_endpoints(vec![primary.clone(), secondary.clone()])
                .await;
            original.retire_replaced_until(&intermediate, cutoff);
            let endpoints = if retain_primary {
                vec![primary, secondary]
            } else {
                vec![secondary]
            };
            let latest = intermediate.with_endpoints(endpoints).await;
            intermediate.retire_replaced_until(&latest, cutoff);

            held.note_operation_failure().await;

            for catalog in [&original, &intermediate, &latest] {
                assert_eq!(catalog.active_endpoint(operation).await.unwrap().name(), "secondary");
            }
            assert_eq!(
                intermediate
                    .active_endpoint(OperationKind::Accounting)
                    .await
                    .unwrap()
                    .name(),
                "primary"
            );
            for binding in other_bindings {
                binding.note_operation_failure().await;
            }
            drop(held);
            tokio::time::advance(Duration::from_secs(1)).await;
            wait_for_retired(&original, 1).await;
            let primary = original.endpoint_diagnostics(HOLD).next().unwrap();
            assert_eq!(
                primary.last_retirement.unwrap().reason,
                super::super::ConnectionRetirementReason::IdleExpiry
            );
        }
    }

    #[tokio::test]
    async fn transport_failure_on_unproven_connection_opens_circuit() {
        let client = failover_pair();
        let operation = OperationKind::Authorization;
        let first = client
            .bind(operation, Duration::from_secs(30))
            .await
            .unwrap();
        first
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();

        assert!(client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .is_open());
        let next = client
            .bind(operation, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(next.endpoint().name(), "secondary");
    }

    #[tokio::test]
    async fn recovered_preferred_endpoint_retires_backup_connection() {
        let client = failover_pair();
        client.set_idle_timeout(Duration::ZERO).unwrap();
        let operation = OperationKind::Accounting;
        let primary = client.bind(operation, HOLD).await.unwrap();
        primary.note_operation_failure().await;
        let backup = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(backup.endpoint().name(), "secondary");
        backup.note_success().await;
        // The other operations still use the primary connection.
        assert!(client.catalog.endpoints[0].state().connection.is_some());

        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        assert!(Arc::ptr_eq(trial.cached_connection(), primary.cached_connection()));
        trial.note_success().await;
        // The backup stays cached while a binding still holds it.
        tokio::task::yield_now().await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        assert!(client.catalog.endpoints[1].state().connection.is_some());
        drop(backup);
        wait_for_retired(&client, 1).await;

        assert!(client.catalog.endpoints[1].state().connection.is_none());
        let next = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(next.endpoint().name(), "primary");
        assert!(Arc::ptr_eq(next.cached_connection(), trial.cached_connection()));
    }

    #[tokio::test]
    async fn reload_retires_the_connection_of_an_endpoint_that_no_operation_routes_to() {
        let endpoint = |name: &str, port: u16| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let retained = endpoint("b", 50);
        let client =
            RoutedClient::with_connector(vec![retained.clone()], ControlledConnector::default());
        client.set_idle_timeout(Duration::ZERO).unwrap();
        let held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        for operation in OperationKind::ALL {
            let binding = client.bind(operation, HOLD).await.unwrap();
            assert!(Arc::ptr_eq(binding.cached_connection(), held.cached_connection()));
        }

        let replacement = client
            .with_endpoints(vec![endpoint("a", 49), retained])
            .await;
        client.retire_replaced(&replacement).await;
        // The old catalog still routes to "b", but its binding must not keep the connection.
        tokio::task::yield_now().await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        drop(held);
        wait_for_retired(&client, 1).await;
        assert!(replacement.catalog.endpoints[1]
            .state()
            .connection
            .is_none());
        let next = replacement
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap();
        assert_eq!(next.endpoint().name(), "a");
    }

    #[tokio::test(start_paused = true)]
    async fn retained_recovery_wins_over_a_prepared_fallback_before_or_after_publication() {
        for published_before_reply in [false, true] {
            let client = distinct_pair();
            let operation = OperationKind::Authorization;
            client
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_operation_failure()
                .await;
            client
                .bind(OperationKind::Accounting, HOLD)
                .await
                .unwrap()
                .note_operation_failure()
                .await;
            let trial = client.bind(operation, Duration::ZERO).await.unwrap();
            assert_eq!(trial.endpoint().name(), "primary");
            trial.note_intermediate_reply();
            let replacement = client
                .with_endpoints(
                    client
                        .catalog
                        .endpoints
                        .iter()
                        .map(|slot| slot.endpoint.clone())
                        .collect(),
                )
                .await;
            assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "secondary");

            if published_before_reply {
                client.retire_replaced(&replacement).await;
            }
            trial.note_success().await;
            if !published_before_reply {
                client.retire_replaced(&replacement).await;
            }

            assert_eq!(replacement.circuit_open("primary", operation), Some(false));
            assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
            assert_eq!(
                replacement
                    .active_endpoint(OperationKind::Accounting)
                    .await
                    .unwrap()
                    .name(),
                "secondary"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn current_recovery_closes_its_circuit_after_the_route_revision_changes() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        let backup = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(backup.endpoint().name(), "secondary");
        backup.note_operation_failure().await;

        trial.note_success().await;

        assert_eq!(client.circuit_open("primary", operation), Some(false));
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn retained_recovery_does_not_apply_rejections_from_the_old_catalog() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind_excluding(operation, HOLD, &[0])
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let request = client.request(operation);
        let initial = request.bind(HOLD).await.unwrap();
        assert_eq!(initial.endpoint().name(), "primary");
        initial.note_server_error().await;
        let trial = request.bind(HOLD).await.unwrap();
        assert_eq!(trial.endpoint().name(), "secondary");
        let replacement = client
            .with_endpoints(
                client
                    .catalog
                    .endpoints
                    .iter()
                    .map(|slot| slot.endpoint.clone())
                    .collect(),
            )
            .await;
        client.retire_replaced(&replacement).await;

        trial.note_success().await;

        assert_eq!(replacement.circuit_open("primary", operation), Some(false));
        assert_eq!(replacement.circuit_open("secondary", operation), Some(false));
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn removed_fallback_cannot_apply_old_rejections_to_retained_primary() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        request.bind(HOLD).await.unwrap().note_server_error().await;
        let fallback = request.bind(HOLD).await.unwrap();
        assert_eq!(fallback.endpoint().name(), "secondary");
        let primary = client.catalog.endpoints[0].endpoint.clone();
        let replacement = client.with_endpoints(vec![primary]).await;
        client.retire_replaced_until(&replacement, crate::RequestDeadline::after(HOLD).unwrap());

        fallback.note_success().await;

        assert_eq!(replacement.circuit_open("primary", operation), Some(false));
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "primary");
        assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn retained_recovery_with_a_stale_transport_cannot_reconcile_preference() {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        let trial = client.bind(operation, Duration::ZERO).await.unwrap();
        let replacement = client
            .with_endpoints(
                client
                    .catalog
                    .endpoints
                    .iter()
                    .map(|slot| slot.endpoint.clone())
                    .collect(),
            )
            .await;
        client.retire_replaced(&replacement).await;
        let _new_transport = client.connector.transport_source.advance();

        trial.note_success().await;

        assert_eq!(replacement.circuit_open("primary", operation), Some(true));
        assert_eq!(replacement.active_endpoint(operation).await.unwrap().name(), "secondary");
    }

    #[tokio::test]
    async fn backup_recovery_does_not_displace_healthy_preferred_endpoint() {
        let client = failover_pair();
        client.set_idle_timeout(Duration::ZERO).unwrap();
        let operation = OperationKind::Accounting;
        let primary = client.bind(operation, HOLD).await.unwrap();
        primary.note_operation_failure().await;
        let backup = client.bind(operation, HOLD).await.unwrap();
        backup.note_operation_failure().await;
        // Both circuits are open. The primary recovers through its trial first.
        let primary_trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(primary_trial.endpoint().name(), "primary");
        primary_trial.note_success().await;
        let backup_trial = client.bind(operation, Duration::ZERO).await.unwrap();
        assert_eq!(backup_trial.endpoint().name(), "secondary");
        backup_trial.note_success().await;

        let next = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(next.endpoint().name(), "primary");
        assert!(Arc::ptr_eq(next.cached_connection(), primary.cached_connection()));
        drop(backup);
        drop(backup_trial);
        wait_for_retired(&client, 1).await;
        assert!(client.catalog.endpoints[1].state().connection.is_none());
    }

    #[test]
    fn failure_guard_can_be_dropped_outside_runtime_context() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let endpoint = |name| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                [OperationKind::Accounting],
            )
        };
        let client = runtime.block_on(async {
            RoutedClient::with_connector(
                vec![endpoint("primary"), endpoint("secondary")],
                ControlledConnector::default(),
            )
        });
        client.set_idle_timeout(Duration::ZERO).unwrap();
        let bound = runtime
            .block_on(client.bind(OperationKind::Accounting, Duration::ZERO))
            .unwrap();
        drop(bound.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
        // No route prefers the primary now, so dropping its last binding retires it.
        drop(bound);
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(1), async {
                while client.connector.retired.load(Ordering::Acquire) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        });
        assert!(client.catalog.endpoints[0]
            .operation(OperationKind::Accounting)
            .circuit
            .is_open());
    }

    #[tokio::test]
    async fn removed_endpoint_closes_at_cutoff_without_closing_replacement() {
        use tokio::io::AsyncReadExt;
        use crate::RequestDeadline;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            "server",
            PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let client = RoutedClient::new(vec![endpoint.clone()]);
        let old = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let _old_session = old
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .unwrap();
        let (mut old_peer, _) = listener.accept().await.unwrap();
        let replacement = client
            .with_endpoints(vec![Endpoint::new(
                "replacement",
                endpoint.prepared().clone(),
                OperationKind::ALL,
            )])
            .await;
        let current = replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let _current_session = current
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .unwrap();
        let (mut current_peer, _) = listener.accept().await.unwrap();
        client.retire_replaced_until(
            &replacement,
            RequestDeadline::after(Duration::from_millis(25)).unwrap(),
        );
        client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), old_peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .is_err());
        replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        replacement
            .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
        assert_eq!(current_peer.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(client
            .bind(OperationKind::Authorization, Duration::ZERO)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn shutdown_joins_connections_retained_across_multiple_catalogs() {
        use crate::RequestDeadline;
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = || {
            Endpoint::new(
                "server",
                PreparedEndpoint::new(
                    listener.local_addr().unwrap().try_into().unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let mut client = RoutedClient::new(vec![endpoint()]);
        let mut held = Vec::new();
        let mut peers = Vec::new();
        for _generation in 0..4 {
            let bound = client
                .bind(OperationKind::Accounting, Duration::ZERO)
                .await
                .unwrap();
            let session = bound
                .attempt()
                .open_conversation(test_setup_deadline())
                .await
                .unwrap();
            peers.push(listener.accept().await.unwrap().0);
            held.push((bound, session));
            let replacement = client.with_endpoints(vec![endpoint()]).await;
            client.retire_replaced_until(
                &replacement,
                RequestDeadline::after(Duration::from_secs(30)).unwrap(),
            );
            client = replacement;
        }
        client
            .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
        for mut peer in peers {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
        for (bound, _session) in held {
            assert!(bound
                .attempt()
                .open_conversation(test_setup_deadline())
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn terminal_close_cancels_parked_bind_and_rejects_replacement_catalogs() {
        use crate::RequestDeadline;

        let client = controlled_client(ControlledConnector {
            block_first: true,
            ..Default::default()
        });
        let pending = client.bind(OperationKind::Accounting, Duration::ZERO);
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
        client.connector.entered.notified().await;
        client
            .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
            .await
            .unwrap();
        assert!(pending.await.is_err());
        let replacement = client
            .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
            .await;
        assert!(replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .is_err());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn concurrent_bindings_share_one_connection_attempt() {
        let client = controlled_client(ControlledConnector {
            block_first: true,
            ..Default::default()
        });
        let first_client = client.clone();
        let first = tokio::spawn(async move {
            first_client
                .bind(OperationKind::Accounting, Duration::from_secs(30))
                .await
        });
        client.connector.entered.notified().await;
        let second = client.bind(OperationKind::Accounting, Duration::from_secs(30));
        tokio::pin!(second);
        assert!(futures::poll!(&mut second).is_pending());
        client.connector.release.notify_one();
        let first = first.await.unwrap().unwrap();
        let second = second.await.unwrap();
        assert!(Arc::ptr_eq(first.cached_connection(), second.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn cancelling_connect_releases_reconnect_serialization() {
        let client = controlled_client(ControlledConnector {
            block_first: true,
            ..Default::default()
        });
        {
            let pending = client.bind(OperationKind::Accounting, Duration::from_secs(30));
            tokio::pin!(pending);
            assert!(futures::poll!(&mut pending).is_pending());
            tokio::time::timeout(Duration::from_secs(1), client.connector.entered.notified())
                .await
                .unwrap();
        }
        let binding = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(**binding.cached_connection(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn late_connection_failure_cannot_evict_a_new_connection() {
        let client = controlled_client(ControlledConnector {
            fail_first: true,
            ..Default::default()
        });
        let slot = &client.catalog.endpoints[0];
        let failure = slot
            .acquire(&client.connector, OperationKind::Accounting, HOLD, &client.catalog)
            .await
            .err()
            .unwrap();
        // Immediate overtake before `note_connect_failure` is blocked by backoff armed under `connect_lock`.
        assert!(client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .is_err());
        tokio::time::advance(Duration::from_millis(250)).await;
        let recovered = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        let revision = slot.operation(OperationKind::Accounting).circuit.revision();
        let request = client.request(OperationKind::Accounting);
        client.note_connect_failure(
            0,
            OperationKind::Accounting,
            failure,
            revision,
            &request.state,
        );
        let current = client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(current.cached_connection(), recovered.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn detected_cached_transport_failure_retires_owner_allows_immediate_recovery_then_backs_off_on_repeat_failure(
    ) {
        let client = controlled_client(ControlledConnector::default());
        let binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        binding.note_success().await;
        client.connector.set_transport_failed(true);

        assert!(client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .is_err());
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(snapshot.cache_state, super::super::ConnectionCacheState::Draining);
        assert_eq!(
            snapshot.last_retirement.unwrap().reason,
            super::super::ConnectionRetirementReason::TransportFailure
        );
        // Productive connection drop permits one immediate reconnect attempt (no 30s all-cold outage),
        // while still marking all operations on hold so backup servers take precedence.
        assert!(snapshot.reconnect.allowed);
        assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| operation.on_hold));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);

        // If the immediate replacement attempt also fails (upstream genuinely down),
        // exponential ConnectionBackoff engages immediately.
        *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
        assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
        let backed_off = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            backed_off.reconnect.blocked_by,
            Some(super::super::ReconnectBlockReason::ConnectionBackoff)
        );
        assert_eq!(backed_off.reconnect.eligible_in, Some(Duration::from_millis(500)));
        assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);

        *client.connector.refused_host.lock().unwrap() = None;
        client.connector.set_transport_failed(false);
        tokio::time::advance(Duration::from_millis(500)).await;
        let replacement = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert!(!Arc::ptr_eq(binding.cached_connection(), replacement.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn stale_cached_failure_does_not_retire_a_new_transport() {
        let client = controlled_client(ControlledConnector::default());
        let binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let slot = &client.catalog.endpoints[0];
        client.connector.set_transport_failed(true);
        let failure = slot
            .acquire(&client.connector, OperationKind::Accounting, HOLD, &client.catalog)
            .await
            .err()
            .unwrap();

        let _replacement = client.connector.transport_source.advance();
        let request = client.request(OperationKind::Accounting);
        client.note_connect_failure(
            0,
            OperationKind::Accounting,
            failure,
            slot.operation(OperationKind::Accounting).circuit.revision(),
            &request.state,
        );
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert!(snapshot.last_retirement.is_none());
        assert!(snapshot.reconnect.allowed);
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| !operation.on_hold));

        let current = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert!(Arc::ptr_eq(binding.cached_connection(), current.cached_connection()));
    }

    #[tokio::test(start_paused = true)]
    async fn cached_failure_report_does_not_apply_a_different_failure_record() {
        let client = controlled_client(ControlledConnector::default());
        let _binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let slot = &client.catalog.endpoints[0];
        client.connector.set_transport_failed(true);
        let failure = slot
            .acquire(&client.connector, OperationKind::Accounting, HOLD, &client.catalog)
            .await
            .err()
            .unwrap();

        let replacement = crate::TransportEpoch::default().advance();
        *client.connector.transport_failure.lock().unwrap() = Some(replacement);
        let request = client.request(OperationKind::Accounting);
        client.note_connect_failure(
            0,
            OperationKind::Accounting,
            failure,
            slot.operation(OperationKind::Accounting).circuit.revision(),
            &request.state,
        );
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert!(snapshot.last_retirement.is_none());
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| !operation.on_hold));

        assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
        assert_eq!(
            client
                .endpoint_diagnostics(HOLD)
                .next()
                .unwrap()
                .last_retirement
                .unwrap()
                .reason,
            super::super::ConnectionRetirementReason::TransportFailure
        );
    }

    #[tokio::test]
    async fn binding_created_before_cached_failure_reports_the_failed_transport() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            "native",
            PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                crate::PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let client = RoutedClient::new(vec![endpoint]);
        let first = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let _active = first
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let pending = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();

        drop(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            while first
                .cached_connection()
                .transport_failure_origin()
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the active transport failure must be recorded");
        let observation = pending.observe_failure(crate::RequestDeadline::after(HOLD).unwrap());
        assert!(pending
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .is_err());
        observation.fail();

        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            snapshot.last_retirement.unwrap().reason,
            super::super::ConnectionRetirementReason::TransportFailure
        );
        assert_eq!(
            snapshot.reconnect.blocked_by,
            Some(super::super::ReconnectBlockReason::ConnectionBackoff)
        );
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| operation.on_hold));
    }

    #[tokio::test]
    async fn native_cached_transport_failure_is_retired_without_an_attempt_report() {
        use tacacsrs_protocol::accounting::reply::AccountingReply;
        use tacacsrs_protocol::accounting::request::AccountingRequest;
        use tacacsrs_protocol::body::TacacsBodyTrait;
        use tacacsrs_protocol::enumerations::{
            TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationMethod,
            TacacsAuthenticationService, TacacsAuthenticationType, TacacsFlags,
        };
        use tacacsrs_protocol::exchange::accounting::AccountingExchange;
        use tacacsrs_protocol::packet::{Packet, PacketTrait};
        use crate::{PacketReader, PacketReadResult, PacketWriter, PacketWriteResult, RequestDeadline};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint::new(
            "native",
            PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                crate::PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let reader = PacketReader::new(None);
            let PacketReadResult::Success(request) = reader.read_packet(&mut stream).await else {
                panic!("the initial request must decode");
            };
            let body = AccountingReply {
                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                server_msg: String::new(),
                data: String::new(),
            }
            .to_bytes()
            .unwrap();
            let mut header = request.header().clone();
            header.seq_no += 1;
            header.flags =
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
            header.length = u32::try_from(body.len()).unwrap();
            assert!(matches!(
                PacketWriter::new(None)
                    .write_packet(&mut stream, Packet::new(header, body).unwrap())
                    .await,
                PacketWriteResult::Success
            ));
            assert!(matches!(reader.read_packet(&mut stream).await, PacketReadResult::Success(_)));
        });
        let exchange = AccountingExchange::new(AccountingRequest {
            flags: TacacsAccountingFlags::START,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNotSet,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
            user: "cache-test".to_owned(),
            port: "test".to_owned(),
            rem_address: "127.0.0.1".to_owned(),
            args: vec!["task_id=cache-test".to_owned()],
        })
        .unwrap();
        let client = RoutedClient::new(vec![endpoint]);
        let first = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        first
            .attempt()
            .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
            .await
            .unwrap();
        first.note_success().await;
        let failed = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert!(failed
            .attempt()
            .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
            .await
            .is_err());
        peer.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while failed
                .cached_connection()
                .transport_failure_origin()
                .is_none()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the shared driver must record the transport failure");

        assert!(client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .is_err());
        let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            snapshot.last_retirement.unwrap().reason,
            super::super::ConnectionRetirementReason::TransportFailure
        );
        // Productive session prior to drop grants one immediate recovery ticket while holding circuits.
        assert!(snapshot.reconnect.allowed);
        assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
        assert!(snapshot
            .operations
            .iter()
            .all(|operation| operation.on_hold));
        assert!(failed
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .is_err());
        // Follow-up bind adopts lazy replacement generation 2; dialing the closed listener
        // fails and enters exponential ConnectionBackoff.
        let replacement = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        assert!(replacement
            .attempt()
            .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
            .await
            .is_err());
        replacement
            .observe_failure(RequestDeadline::after(HOLD).unwrap())
            .fail();
        let after_retry = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            after_retry.reconnect.blocked_by,
            Some(super::super::ReconnectBlockReason::ConnectionBackoff)
        );
    }

    #[tokio::test]
    async fn catalog_replacement_reuses_only_retained_endpoint_identities() {
        let client = controlled_client(ControlledConnector::default());
        let original = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let retained = client
            .with_endpoints(vec![original.endpoint().clone()])
            .await;
        client.retire_replaced(&retained).await;
        let reused = retained
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(original.cached_connection(), reused.cached_connection()));
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

        let replacement = client
            .with_endpoints(vec![Endpoint::new(
                original.endpoint().name(),
                original.endpoint().prepared().clone(),
                OperationKind::ALL,
            )])
            .await;
        let fresh = replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(original.cached_connection(), fresh.cached_connection()));
        client.retire_replaced(&replacement).await;
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
        let old_request = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        old_request.note_operation_failure().await;
        let current = replacement
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(fresh.cached_connection(), current.cached_connection()));
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
    }

    #[tokio::test]
    async fn catalog_retains_order_and_operation_eligibility() {
        let first = Endpoint::new(
            "accounting",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            [OperationKind::Accounting],
        );
        let second = Endpoint::new(
            "all",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.2:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let client = RoutedClient::new(vec![first, second]);
        assert_eq!(client.eligible_count(OperationKind::Accounting), 2);
        assert_eq!(client.eligible_count(OperationKind::Authentication), 1);
        assert_eq!(
            client
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "accounting"
        );
        assert_eq!(
            client
                .active_endpoint(OperationKind::Authentication)
                .await
                .unwrap()
                .name(),
            "all"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn bind_excluding_skips_excluded_endpoints_in_every_selection_pass() {
        let client = distinct_pair();
        let operation = OperationKind::Authentication;

        // A proven connection is still unusable after transport failure.
        let primary = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(primary.index(), 0);
        primary.note_success().await;
        client
            .bind(operation, HOLD)
            .await
            .unwrap()
            .observe_failure(crate::RequestDeadline::after(Duration::from_secs(60)).unwrap())
            .fail();
        assert!(client.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .is_open());
        let reconnect = client.bind_excluding(operation, HOLD, &[0]).await.unwrap();
        assert_eq!(reconnect.endpoint().name(), "secondary");

        // Pass 1 (due recovery trial): once primary's circuit is open, excluding index 0
        // skips primary even after recovery_interval elapses, leaving its permit for the next request.
        reconnect.note_operation_failure().await;
        tokio::time::advance(HOLD).await;
        let retry_after_interval = client.bind_excluding(operation, HOLD, &[0]).await.unwrap();
        assert_eq!(retry_after_interval.endpoint().name(), "secondary");
        let later_request = client.bind(operation, HOLD).await.unwrap();
        assert_eq!(later_request.endpoint().name(), "primary");
        later_request.note_operation_failure().await;

        // Pass 3 (last resort): when both circuits are open, unexcluded endpoints are preferred first.
        retry_after_interval.note_operation_failure().await;
        let last_resort = client.bind_excluding(operation, HOLD, &[1]).await.unwrap();
        assert_eq!(last_resort.endpoint().name(), "primary");
    }

    #[tokio::test(start_paused = true)]
    async fn failed_recovery_trial_restarts_interval_after_concurrent_reconnect() {
        let client = distinct_pair();
        let auth = OperationKind::Authentication;
        let acct = OperationKind::Accounting;
        let deadline = || crate::RequestDeadline::after(Duration::from_secs(60)).unwrap();

        let initial = client.bind(auth, HOLD).await.unwrap();
        initial.note_operation_failure().await;
        tokio::time::advance(HOLD).await;

        // Authentication starts a recovery trial on primary while Accounting
        // experiences a transport failure and reconnects primary to a new generation.
        let trial = client.bind(auth, HOLD).await.unwrap();
        assert_eq!(trial.endpoint().name(), "primary");
        let acct_binding = client.bind(acct, HOLD).await.unwrap();
        acct_binding.note_success().await;
        client
            .bind(acct, HOLD)
            .await
            .unwrap()
            .observe_failure(deadline())
            .fail();
        let reconnected = client.bind(acct, HOLD).await.unwrap();
        assert!(!Arc::ptr_eq(reconnected.cached_connection(), trial.cached_connection()));

        // The recovery trial fails with a server ERROR on the older generation.
        // Drop must not leave opened_at expired for the next Authentication request.
        trial.note_operation_failure().await;
        drop(trial);

        let next = client.bind(auth, HOLD).await.unwrap();
        assert_eq!(next.endpoint().name(), "secondary");
    }

    #[tokio::test(start_paused = true)]
    async fn server_deadline_during_transport_setup_is_a_connection_failure() {
        use crate::routed::classify_anyhow_exchange_error;

        let client = controlled_client(ControlledConnector {
            connecting: std::sync::atomic::AtomicBool::new(true),
            ..ControlledConnector::default()
        });
        let op = OperationKind::Authorization;
        let setup = client.bind(op, HOLD).await.unwrap();
        let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let server_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let result = setup
            .run_exchange_deadlines(
                caller_deadline,
                server_deadline,
                classify_anyhow_exchange_error,
                |_| async { std::future::pending::<anyhow::Result<()>>().await },
            )
            .await;
        assert!(result.is_err());
        drop(setup);
        tokio::task::yield_now().await;

        let slot = &client.catalog.endpoints[0];
        for operation in OperationKind::ALL {
            assert!(
                slot.operation(operation).circuit.is_open(),
                "setup expiry must open every operation's circuit, not only {operation:?}"
            );
        }
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
        let diagnostics = client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            diagnostics.reconnect.blocked_by,
            Some(super::super::ReconnectBlockReason::ConnectionBackoff),
            "setup expiry must start the endpoint-wide reconnect backoff"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_setup_timeout_opens_only_the_current_operation_circuit() {
        use crate::{DeadlineElapsed, RequestDeadline};
        use crate::single_connect::SharedConnectionCache;
        use crate::transport_observation::{PendingConnect, SetupProgress};

        enum Case {
            Current,
            EarlierCaller,
            Abandoned,
            AbandonedAfterObservation,
            OwnerExpiredWhilePublishing,
            ReplacedTransport,
            NewCircuitRevision,
            RecordedTransportFailure,
        }

        for case in [
            Case::Current,
            Case::EarlierCaller,
            Case::Abandoned,
            Case::AbandonedAfterObservation,
            Case::OwnerExpiredWhilePublishing,
            Case::ReplacedTransport,
            Case::NewCircuitRevision,
            Case::RecordedTransportFailure,
        ] {
            let client = controlled_client(ControlledConnector::default());
            let operation = OperationKind::Accounting;
            let bound = client.bind(operation, HOLD).await.unwrap();
            let cache = Arc::new(SharedConnectionCache::default());
            let slot = Arc::<PendingConnect>::default();
            let owner_budget =
                matches!(case, Case::AbandonedAfterObservation | Case::OwnerExpiredWhilePublishing)
                    .then(|| {
                        RequestDeadline::after(Duration::from_secs(5))
                            .unwrap()
                            .into()
                    });
            let setup = SetupProgress::shared(&cache, &slot, owner_budget);
            setup
                .start(client.connector.transport_source.current_origin())
                .unwrap();
            let publish = setup.hold_ready_poll();
            let completed_at = tokio::time::Instant::now();
            let server = RequestDeadline::after(Duration::from_secs(10)).unwrap();
            let caller = if matches!(case, Case::EarlierCaller) {
                RequestDeadline::after(Duration::from_secs(5)).unwrap()
            } else {
                server
            };
            let mut exchange = Box::pin(bound.run_exchange_deadlines(
                caller,
                server,
                crate::routed::classify_anyhow_exchange_error,
                |_| std::future::pending::<anyhow::Result<()>>(),
            ));
            assert!(futures::poll!(&mut exchange).is_pending());
            if matches!(case, Case::Abandoned) {
                tokio::time::advance(Duration::from_secs(1)).await;
                setup.cancel(true);
            }
            tokio::time::advance(server.remaining()).await;
            assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
            drop(bound);
            assert_eq!(client.circuit_open("primary", operation), Some(false));

            match case {
                Case::AbandonedAfterObservation => setup.cancel(true),
                Case::ReplacedTransport => {
                    let _new_origin = client.connector.transport_source.advance();
                }
                Case::NewCircuitRevision => {
                    let circuit = &client.catalog.endpoints[0].operation(operation).circuit;
                    circuit.open();
                    assert!(circuit
                        .try_begin_recovery(Duration::ZERO)
                        .unwrap()
                        .succeed()
                        .is_some());
                }
                Case::RecordedTransportFailure => client.connector.set_transport_failed(true),
                _ => {}
            }
            publish(completed_at);

            for observed in OperationKind::ALL {
                assert_eq!(
                    client.circuit_open("primary", observed),
                    Some(matches!(case, Case::Current) && observed == operation),
                );
            }
            assert!(client
                .endpoint_diagnostics(HOLD)
                .next()
                .unwrap()
                .last_retirement
                .is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_setup_timeout_follows_the_published_retained_endpoint() {
        use crate::{DeadlineElapsed, RequestDeadline};
        use crate::single_connect::SharedConnectionCache;
        use crate::transport_observation::{PendingConnect, SetupProgress};

        enum Case {
            Retained,
            SettledBeforePublication,
            Removed,
            Replaced,
        }

        for case in [
            Case::Retained,
            Case::SettledBeforePublication,
            Case::Removed,
            Case::Replaced,
        ] {
            let prepared = PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            );
            let unrelated =
                Endpoint::new("other", prepared.clone(), [OperationKind::Authorization]);
            let primary = Endpoint::new("primary", prepared.clone(), OperationKind::ALL);
            let backup = Endpoint::new("backup", prepared.clone(), OperationKind::ALL);
            let client = RoutedClient::with_connector(
                vec![unrelated, primary.clone(), backup.clone()],
                ControlledConnector::default(),
            );
            let old_catalog = Arc::downgrade(&client.catalog);
            let old_slot = Arc::clone(&client.catalog.endpoints[1]);
            let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
            assert_eq!(bound.index(), 1);

            let cache = Arc::new(SharedConnectionCache::default());
            let slot = Arc::<PendingConnect>::default();
            let setup = SetupProgress::shared(&cache, &slot, None);
            setup
                .start(client.connector.transport_source.current_origin())
                .unwrap();
            let mut settle = Some(setup.hold_ready_poll());
            let completed_at = tokio::time::Instant::now();
            let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
            let mut exchange = Box::pin(bound.run_exchange_deadlines(
                deadline,
                deadline,
                crate::routed::classify_anyhow_exchange_error,
                |_| std::future::pending::<anyhow::Result<()>>(),
            ));
            assert!(futures::poll!(&mut exchange).is_pending());
            tokio::time::advance(deadline.remaining()).await;
            assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
            drop(bound);
            assert_eq!(client.circuit_open("primary", OperationKind::Accounting), Some(false));

            let endpoints = match case {
                Case::Retained | Case::SettledBeforePublication => vec![primary, backup],
                Case::Removed => vec![backup],
                Case::Replaced => vec![
                    Endpoint::new("primary", prepared, OperationKind::ALL),
                    backup,
                ],
            };
            let replacement = client.with_endpoints(endpoints).await;
            if matches!(case, Case::SettledBeforePublication) {
                settle.take().unwrap()(completed_at);
            }
            client.retire_replaced_until(&replacement, RequestDeadline::after(HOLD).unwrap());
            let newest = if matches!(case, Case::Retained) {
                let endpoints = replacement
                    .catalog
                    .endpoints
                    .iter()
                    .map(|slot| slot.endpoint.clone())
                    .collect();
                let newest = replacement.with_endpoints(endpoints).await;
                replacement.retire_replaced_until(&newest, RequestDeadline::after(HOLD).unwrap());
                newest
            } else {
                replacement.clone()
            };
            drop(client);
            assert!(old_catalog.upgrade().is_none());
            if let Some(settle) = settle {
                settle(completed_at);
            }

            let retained = matches!(case, Case::Retained | Case::SettledBeforePublication);
            for operation in OperationKind::ALL {
                let on_hold = retained && operation == OperationKind::Accounting;
                assert_eq!(old_slot.operation(operation).circuit.is_open(), on_hold);
                assert_eq!(
                    replacement.circuit_open("primary", operation),
                    (!matches!(case, Case::Removed)).then_some(on_hold),
                );
            }
            let active = replacement
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap();
            assert_eq!(
                active.name(),
                if matches!(case, Case::Replaced) {
                    "primary"
                } else {
                    "backup"
                }
            );
            assert_eq!(
                newest
                    .active_endpoint(OperationKind::Accounting)
                    .await
                    .unwrap()
                    .name(),
                active.name()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn caller_first_inner_timeout_and_late_poll_preserve_connection_and_circuit() {
        use std::future::Future;
        use std::task::Poll;

        use crate::routed::classify_anyhow_exchange_error;

        let client = distinct_pair();
        let op = OperationKind::Accounting;

        // Unproven backup connection: inner exchange enforces exec_deadline and returns Ok(Err(TimedOut))
        // right as caller_deadline expires while server_deadline still has time left.
        let unproven = client.bind(op, HOLD).await.unwrap();
        let initial_gen = unproven.connection_generation();
        let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let server_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let result: Result<Result<(), crate::FixedExchangeError>, crate::DeadlineElapsed> =
            unproven
                .run_exchange_deadlines(
                    caller_deadline,
                    server_deadline,
                    crate::FixedExchangeError::exchange_failure,
                    |exec_deadline| async move {
                        let Err(elapsed) = exec_deadline
                            .deadline()
                            .run(tokio::time::sleep(Duration::from_secs(10)))
                            .await
                        else {
                            unreachable!();
                        };
                        Err(crate::FixedExchangeError::outcome_unknown(elapsed))
                    },
                )
                .await;
        assert!(matches!(result, Ok(Err(_))));
        assert!(
            !client.catalog.endpoints[0].operation(op).circuit.is_open(),
            "caller-first inner timeout must not open an unproven backup circuit"
        );
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);

        // Proven backup connection: inner timeout and late poll past both deadlines keep the
        // shared connection attached and circuit closed.
        unproven.note_success().await;
        let proven = client.bind(op, HOLD).await.unwrap();
        assert_eq!(proven.connection_generation(), initial_gen);

        let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let server_deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let late_exchange = proven.run_exchange_deadlines(
            caller_deadline,
            server_deadline,
            classify_anyhow_exchange_error,
            |_| async { std::future::pending::<anyhow::Result<()>>().await },
        );
        tokio::pin!(late_exchange);
        std::future::poll_fn(|cx| {
            assert!(late_exchange.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Advance past BOTH caller_deadline (1s) and server_deadline (2s) before polling again.
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(late_exchange.await.is_err());
        assert!(
            !client.catalog.endpoints[0].operation(op).circuit.is_open(),
            "resuming after both deadlines must not blame the server when caller_deadline came first"
        );
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        let rebound = client.bind(op, HOLD).await.unwrap();
        assert_eq!(rebound.connection_generation(), initial_gen);

        // Upstream transport failure before caller_deadline still detaches the connection.
        let caller_deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let server_deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let transport_err: Result<anyhow::Result<()>, crate::DeadlineElapsed> = rebound
            .run_exchange_deadlines(
                caller_deadline,
                server_deadline,
                classify_anyhow_exchange_error,
                |_| async { Err(anyhow::anyhow!("upstream reset")) },
            )
            .await;
        assert!(matches!(transport_err, Ok(Err(_))));
        tokio::task::yield_now().await;
        let reconnected = client.bind(op, HOLD).await.unwrap();
        assert_eq!(reconnected.endpoint().name(), "secondary");
        assert!(!Arc::ptr_eq(reconnected.cached_connection(), rebound.cached_connection()));
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn active_and_released_trial_errors_restart_recovery_interval_and_use_healthy_alternate()
    {
        for released_by_challenge in [false, true] {
            let client = distinct_pair();
            let operation = OperationKind::Authentication;
            let primary_initial = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(primary_initial.endpoint().name(), "primary");
            primary_initial.note_operation_failure().await;

            // Warm secondary and ensure other operations remain isolated on primary.
            let secondary_warm = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(secondary_warm.endpoint().name(), "secondary");
            secondary_warm.note_success().await;
            assert_eq!(
                client
                    .active_endpoint(OperationKind::Authorization)
                    .await
                    .unwrap()
                    .name(),
                "primary"
            );

            tokio::time::advance(HOLD).await;

            let trial_request = client.request(operation);
            let trial = trial_request.bind(HOLD).await.unwrap();
            assert_eq!(trial.endpoint().name(), "primary");
            if released_by_challenge {
                trial.note_intermediate_reply();
            }
            trial.note_server_error().await;
            if !released_by_challenge {
                let fallback = trial_request.bind(HOLD).await.unwrap();
                assert_eq!(fallback.endpoint().name(), "secondary");
                fallback.note_success().await;
            }
            drop(trial);

            let primary_snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
            let auth_snapshot = &primary_snapshot.operations[operation.index()];
            assert!(auth_snapshot.on_hold);
            assert!(!auth_snapshot.trial_in_progress);
            assert_eq!(auth_snapshot.recovery_eligible_in, Some(HOLD));
            assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
            assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
            assert_eq!(
                client
                    .active_endpoint(OperationKind::Authorization)
                    .await
                    .unwrap()
                    .name(),
                "primary"
            );

            // Subsequent requests before the restarted interval use the healthy alternate.
            tokio::time::advance(Duration::from_secs(1)).await;
            for _ in 0..3 {
                let next = client.bind(operation, HOLD).await.unwrap();
                assert_eq!(next.endpoint().name(), "secondary");
                next.note_success().await;
            }

            // Once the restarted interval elapses, primary becomes eligible for recovery again.
            tokio::time::advance(HOLD - Duration::from_secs(1)).await;
            let recovered = client.bind(operation, HOLD).await.unwrap();
            assert_eq!(recovered.endpoint().name(), "primary");
            recovered.note_success().await;
            assert_eq!(client.circuit_open("primary", operation), Some(false));
            assert_eq!(client.active_endpoint(operation).await.unwrap().name(), "primary");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fenced_stale_trial_observations_release_admission_without_restarting_recovery_timer() {
        #[derive(Clone, Copy)]
        enum StaleFence {
            FixedOriginReplacedGeneration,
            ReplacedTransportEpoch,
        }

        #[derive(Clone, Copy)]
        enum StaleOutcome {
            ServerError,
            OperationFailure,
            TransportFailure,
            ServerDeadline,
        }

        for fence in [
            StaleFence::FixedOriginReplacedGeneration,
            StaleFence::ReplacedTransportEpoch,
        ] {
            for released_by_challenge in [false, true] {
                for outcome in [
                    StaleOutcome::ServerError,
                    StaleOutcome::OperationFailure,
                    StaleOutcome::TransportFailure,
                    StaleOutcome::ServerDeadline,
                ] {
                    let connector = ControlledConnector {
                        fixed_origin: std::sync::atomic::AtomicBool::new(matches!(
                            fence,
                            StaleFence::FixedOriginReplacedGeneration
                        )),
                        ..Default::default()
                    };
                    let endpoint = |name, host| {
                        Endpoint::new(
                            name,
                            PreparedEndpoint::new(
                                crate::ServerAddress::new(host, 49).unwrap(),
                                crate::PreparedTransport::Tcp,
                                false,
                                None,
                                ConnectOptions::default(),
                            ),
                            OperationKind::ALL,
                        )
                    };
                    let primary = endpoint("primary", "127.0.0.1");
                    let secondary = endpoint("secondary", "127.0.0.2");
                    let client = RoutedClient::with_connector(
                        vec![primary.clone(), secondary.clone()],
                        connector,
                    );
                    let operation = OperationKind::Authorization;

                    client
                        .bind(operation, HOLD)
                        .await
                        .unwrap()
                        .note_operation_failure()
                        .await;
                    tokio::time::advance(HOLD).await;

                    let stale_trial = client.bind(operation, HOLD).await.unwrap();
                    assert_eq!(stale_trial.endpoint().name(), "primary");
                    if released_by_challenge {
                        stale_trial.note_intermediate_reply();
                    }

                    let _gen2_guard = match fence {
                        StaleFence::FixedOriginReplacedGeneration => {
                            // Detach generation 1 on the same EndpointSlot via configuration removal
                            // without calling circuit.open(), then connect generation 2 on Accounting.
                            let without_primary =
                                client.with_endpoints(vec![secondary.clone()]).await;
                            client.retire_replaced(&without_primary).await;
                            let gen2 = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
                            assert_eq!(gen2.endpoint().name(), "primary");
                            assert_eq!(gen2.connection_generation(), 2);
                            Some(gen2)
                        }
                        StaleFence::ReplacedTransportEpoch => {
                            let _new_epoch = client.connector.transport_source.advance();
                            None
                        }
                    };

                    tokio::time::advance(Duration::from_secs(1)).await;

                    match outcome {
                        StaleOutcome::ServerError => stale_trial.note_server_error().await,
                        StaleOutcome::OperationFailure => {
                            stale_trial.note_operation_failure().await;
                        }
                        StaleOutcome::TransportFailure => {
                            stale_trial
                                .observe_failure(
                                    crate::RequestDeadline::after(Duration::from_secs(60)).unwrap(),
                                )
                                .fail();
                        }
                        StaleOutcome::ServerDeadline => {
                            drop(stale_trial.observe_failure(crate::RequestDeadline::at(
                                tokio::time::Instant::now(),
                            )));
                        }
                    }
                    drop(stale_trial);

                    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
                    let op_snapshot = &snapshot.operations[operation.index()];
                    assert!(op_snapshot.on_hold);
                    assert!(
                        !op_snapshot.trial_in_progress,
                        "an ignored or fenced outcome must still release unconsumed trial admission on drop"
                    );
                    assert_eq!(
                        op_snapshot.recovery_eligible_in,
                        Some(Duration::ZERO),
                        "a fenced stale observation must not restart opened_at"
                    );

                    // Generation 2 (or the new epoch) can immediately run its due recovery trial.
                    let fresh_trial = client.bind(operation, HOLD).await.unwrap();
                    assert_eq!(fresh_trial.endpoint().name(), "primary");
                    fresh_trial.note_success().await;
                    assert_eq!(client.circuit_open("primary", operation), Some(false));
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unpublished_candidate_cannot_commit_provisional_rejections_or_evict_preferred_connection(
    ) {
        let published = distinct_pair();
        published.set_idle_timeout(Duration::ZERO).unwrap();
        let operation = OperationKind::Authorization;

        let warm = published.bind(operation, HOLD).await.unwrap();
        assert_eq!(warm.endpoint().name(), "primary");
        warm.note_success().await;
        drop(warm);

        let primary = published.catalog.endpoints[0].endpoint.clone();
        let secondary = published.catalog.endpoints[1].endpoint.clone();

        // Staged candidate in the same order: provisional ERROR + fallback completion cannot open
        // the shared primary circuit or shift the published catalog's active route.
        let staged_same = published
            .with_endpoints(vec![primary.clone(), secondary.clone()])
            .await;
        let candidate_request = staged_same.request(operation);
        let candidate_primary = candidate_request.bind(HOLD).await.unwrap();
        assert_eq!(candidate_primary.endpoint().name(), "primary");
        candidate_primary.note_server_error().await;
        let candidate_fallback = candidate_request.bind(HOLD).await.unwrap();
        assert_eq!(candidate_fallback.endpoint().name(), "secondary");
        candidate_fallback.note_success().await;
        drop((candidate_primary, candidate_fallback));
        // Secondary is not preferred in `published`, so its temporary connection evicts on release,
        // while `primary` remains preferred and keeps its warm connection.
        wait_for_retired(&published, 1).await;

        assert_eq!(published.circuit_open("primary", operation), Some(false));
        assert_eq!(published.active_endpoint(operation).await.unwrap().name(), "primary");
        assert!(published.catalog.endpoints[0].state().connection.is_some());
        assert!(published.catalog.endpoints[1].state().connection.is_none());

        // Staged candidate in reversed order: releasing a binding to primary cannot idle-evict
        // primary while the published catalog still prefers primary.
        let staged_reversed = published
            .with_endpoints(vec![secondary.clone(), primary.clone()])
            .await;
        let reversed_primary = staged_reversed
            .bind_excluding(operation, HOLD, &[0])
            .await
            .unwrap();
        assert_eq!(reversed_primary.endpoint().name(), "primary");
        drop(reversed_primary);
        tokio::task::yield_now().await;

        assert!(published.catalog.endpoints[0].state().connection.is_some());
        assert_eq!(published.connector.retired.load(Ordering::Acquire), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn preference_inheritance_prefers_first_closed_circuit_and_falls_back_to_prior_when_all_open(
    ) {
        let endpoint = |name: &str, port: u16| {
            Endpoint::new(
                name,
                PreparedEndpoint::new(
                    crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                    crate::PreparedTransport::Tcp,
                    false,
                    None,
                    ConnectOptions::default(),
                ),
                OperationKind::ALL,
            )
        };
        let (a, b, c) = (endpoint("a", 49), endpoint("b", 50), endpoint("c", 51));
        let operation = OperationKind::Authorization;

        // Case 1: previous active endpoint ("a") has an open circuit while a later endpoint ("b") is closed.
        let previous_open_active = RoutedClient::with_connector(
            vec![a.clone(), b.clone()],
            ControlledConnector::default(),
        );
        previous_open_active.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .open();
        assert_eq!(
            previous_open_active
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "a"
        );
        let staged_closed = previous_open_active
            .with_endpoints(vec![a.clone(), b.clone()])
            .await;
        assert_eq!(
            staged_closed
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "b"
        );
        previous_open_active.retire_replaced(&staged_closed).await;
        assert_eq!(
            staged_closed
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "b"
        );

        // Case 2: all eligible circuits are open; inherit the previous active endpoint's position ("b"),
        // or fall back to position 0 if the previous active endpoint is absent.
        let all_open = RoutedClient::with_connector(
            vec![a.clone(), b.clone(), c.clone()],
            ControlledConnector::default(),
        );
        all_open.catalog.endpoints[0]
            .operation(operation)
            .circuit
            .open();
        let _ = all_open.catalog.route(operation).advance_if_active(0);
        all_open.catalog.endpoints[1]
            .operation(operation)
            .circuit
            .open();
        all_open.catalog.endpoints[2]
            .operation(operation)
            .circuit
            .open();
        assert_eq!(all_open.active_endpoint(operation).await.unwrap().name(), "b");

        let retained_all_open = all_open
            .with_endpoints(vec![c.clone(), b.clone(), a.clone()])
            .await;
        assert_eq!(
            retained_all_open
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "b"
        );
        all_open.retire_replaced(&retained_all_open).await;
        assert_eq!(
            retained_all_open
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "b"
        );

        let removed_prior = retained_all_open
            .with_endpoints(vec![c.clone(), a.clone()])
            .await;
        assert_eq!(
            removed_prior
                .active_endpoint(operation)
                .await
                .unwrap()
                .name(),
            "c"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_setup_timeout_settles_grace_period_catalog_across_two_reloads_after_removal()
    {
        use crate::{DeadlineElapsed, RequestDeadline};
        use crate::single_connect::SharedConnectionCache;
        use crate::transport_observation::{PendingConnect, SetupProgress};

        let original = distinct_pair();
        original.set_idle_timeout(Duration::from_secs(1)).unwrap();
        let primary_endpoint = original.catalog.endpoints[0].endpoint.clone();
        let secondary_endpoint = original.catalog.endpoints[1].endpoint.clone();
        let primary_slot = Arc::clone(&original.catalog.endpoints[0]);
        let old_catalog = Arc::downgrade(&original.catalog);

        // Move Authentication and Authorization off primary so Accounting is the sole active route on primary.
        for op in [OperationKind::Authentication, OperationKind::Authorization] {
            original
                .bind(op, HOLD)
                .await
                .unwrap()
                .note_operation_failure()
                .await;
        }

        let bound = original
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap();
        assert_eq!(bound.endpoint().name(), "primary");
        let cache = Arc::new(SharedConnectionCache::default());
        let pending_slot = Arc::<PendingConnect>::default();
        let setup = SetupProgress::shared(&cache, &pending_slot, None);
        setup
            .start(original.connector.transport_source.current_origin())
            .unwrap();
        let settle = setup.hold_ready_poll();
        let completed_at = tokio::time::Instant::now();
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let mut exchange = Box::pin(bound.run_exchange_deadlines(
            deadline,
            deadline,
            crate::routed::classify_anyhow_exchange_error,
            |_| std::future::pending::<anyhow::Result<()>>(),
        ));
        assert!(futures::poll!(&mut exchange).is_pending());
        tokio::time::advance(deadline.remaining()).await;
        assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
        drop(bound);

        // Reload 1 keeps primary; Reload 2 removes primary while intermediate stays live in its grace period.
        let cutoff = RequestDeadline::after(HOLD).unwrap();
        let intermediate = original
            .with_endpoints(vec![primary_endpoint, secondary_endpoint.clone()])
            .await;
        original.retire_replaced_until(&intermediate, cutoff);
        let latest = intermediate.with_endpoints(vec![secondary_endpoint]).await;
        intermediate.retire_replaced_until(&latest, cutoff);
        drop(original);
        assert!(old_catalog.upgrade().is_none());
        assert_eq!(
            intermediate
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "primary"
        );

        settle(completed_at);

        assert!(primary_slot
            .operation(OperationKind::Accounting)
            .circuit
            .is_open());
        assert_eq!(
            intermediate
                .active_endpoint(OperationKind::Accounting)
                .await
                .unwrap()
                .name(),
            "secondary"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        wait_for_retired(&intermediate, 1).await;
        assert!(primary_slot.state().connection.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn paired_immediate_and_deferred_setup_timeouts_match_and_differ_from_session_timeout() {
        use crate::{DeadlineElapsed, RequestDeadline};
        use crate::single_connect::SharedConnectionCache;
        use crate::transport_observation::{PendingConnect, SetupProgress};

        // Hold setup completion timestamp, deadline, and pre-existing failure evidence constant,
        // varying only whether setup completion publishes before or after the server deadline.
        for publish_before_deadline in [true, false] {
            let client = distinct_pair();
            for op in [OperationKind::Authentication, OperationKind::Authorization] {
                client
                    .bind(op, HOLD)
                    .await
                    .unwrap()
                    .note_server_error()
                    .await;
            }

            let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
            assert_eq!(bound.endpoint().name(), "primary");
            let cache = Arc::new(SharedConnectionCache::default());
            let pending_slot = Arc::<PendingConnect>::default();
            let setup = SetupProgress::shared(&cache, &pending_slot, None);
            setup
                .start(client.connector.transport_source.current_origin())
                .unwrap();
            let publish = setup.hold_ready_poll();
            let started_at = tokio::time::Instant::now();
            let completed_at = started_at + Duration::from_secs(1);
            let deadline = RequestDeadline::at(started_at + Duration::from_secs(5));
            let mut exchange = Box::pin(bound.run_exchange_deadlines(
                deadline,
                deadline,
                crate::routed::classify_anyhow_exchange_error,
                |_| std::future::pending::<anyhow::Result<()>>(),
            ));
            assert!(futures::poll!(&mut exchange).is_pending());

            if publish_before_deadline {
                tokio::time::advance(Duration::from_secs(1)).await;
                publish(completed_at);
                tokio::time::advance(Duration::from_secs(4)).await;
                assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
                drop(bound);
            } else {
                tokio::time::advance(Duration::from_secs(5)).await;
                assert!(matches!(exchange.await, Err(DeadlineElapsed { .. })));
                drop(bound);
                publish(completed_at);
            }

            let primary = client.endpoint_diagnostics(HOLD).next().unwrap();
            assert_eq!(primary.last_retirement, None);
            assert!(primary.reconnect.allowed);
            assert!(primary.operations[OperationKind::Accounting.index()].on_hold);
            assert_eq!(
                primary.operations[OperationKind::Accounting.index()].recent_failure,
                None,
                "setup-phase timely timeout must remain operation-only regardless of publication timing"
            );
            for op in [OperationKind::Authentication, OperationKind::Authorization] {
                assert!(!primary.operations[op.index()].on_hold);
                assert_eq!(client.active_endpoint(op).await.unwrap().name(), "primary");
            }
            assert_eq!(
                client
                    .active_endpoint(OperationKind::Accounting)
                    .await
                    .unwrap()
                    .name(),
                "secondary"
            );
            assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
        }

        // By contrast, an established session-phase timeout with the same prior ServerError
        // evidence contributes ServerTimeout evidence and retires the shared generation.
        let session_client = distinct_pair();
        for op in [OperationKind::Authentication, OperationKind::Authorization] {
            session_client
                .bind(op, HOLD)
                .await
                .unwrap()
                .note_server_error()
                .await;
        }
        let session_bound = session_client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap();
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let result = session_bound
            .run_exchange_deadlines(
                deadline,
                deadline,
                crate::routed::classify_anyhow_exchange_error,
                |_| std::future::pending::<anyhow::Result<()>>(),
            )
            .await;
        assert!(matches!(result, Err(DeadlineElapsed { .. })));
        drop(session_bound);
        wait_for_retired(&session_client, 1).await;
        let primary = session_client.endpoint_diagnostics(HOLD).next().unwrap();
        assert_eq!(
            primary.last_retirement.map(|record| record.reason),
            Some(super::super::ConnectionRetirementReason::AggregateFailure)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn recovered_trial_rechecks_closed_revision_and_generation_under_route_lock() {
        use super::super::AttemptOutcome;

        #[derive(Debug, Clone, Copy)]
        enum WindowChange {
            ReopenedByConcurrentFailover,
            ReopenedAndReclosedAtNewRevision,
            GenerationRetiredBeforeCircuitLoop,
        }

        for change in [
            WindowChange::ReopenedByConcurrentFailover,
            WindowChange::ReopenedAndReclosedAtNewRevision,
            WindowChange::GenerationRetiredBeforeCircuitLoop,
        ] {
            let endpoint = |name: &str, port: u16| {
                Endpoint::new(
                    name,
                    PreparedEndpoint::new(
                        crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                        crate::PreparedTransport::Tcp,
                        false,
                        None,
                        ConnectOptions::default(),
                    ),
                    OperationKind::ALL,
                )
            };
            let first = endpoint("first", 48);
            let primary = endpoint("primary", 49);
            let secondary = endpoint("secondary", 50);
            let third = endpoint("third", 51);
            let operation = OperationKind::Authorization;

            // Dedicated sessions have no shared origin tracker lock (`fixed_origin: true`).
            let original = RoutedClient::with_connector(
                vec![primary.clone(), secondary.clone(), third.clone()],
                ControlledConnector {
                    fixed_origin: std::sync::atomic::AtomicBool::new(true),
                    ..Default::default()
                },
            );
            original
                .bind(operation, HOLD)
                .await
                .unwrap()
                .note_operation_failure()
                .await;
            assert_eq!(original.active_endpoint(operation).await.unwrap().name(), "secondary");

            let current = original
                .with_endpoints(vec![
                    first.clone(),
                    primary.clone(),
                    secondary.clone(),
                    third.clone(),
                ])
                .await;
            original.retire_replaced_until(
                &current,
                crate::RequestDeadline::after(Duration::from_secs(300)).unwrap(),
            );
            assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "first");

            // On the current catalog, record a provisional ERROR on `first`, then advance to due
            // recovery so the same request claims the recovery trial on `primary`.
            let trial_request = current.request(operation);
            let first_attempt = trial_request.bind(HOLD).await.unwrap();
            assert_eq!(first_attempt.endpoint().name(), "first");
            first_attempt.note_server_error().await;

            tokio::time::advance(HOLD).await;
            let trial = trial_request.bind(HOLD).await.unwrap();
            assert_eq!(trial.endpoint().name(), "primary");
            let generation = trial.connection_generation();

            let primary_slot = Arc::clone(&original.catalog.endpoints[0]);
            let circuit_closed = primary_slot.operation(operation).circuit.trial_changed();
            tokio::pin!(circuit_closed);
            circuit_closed.as_mut().enable();

            // Hold original's route lock on a helper thread so `commit_recovered_preference` pauses
            // right after `permit.succeed()` closes `primary` and before acquiring either route lock.
            let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel(0);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
            let locked_original = original.clone();
            let lock_thread = std::thread::spawn(move || {
                let _guard = locked_original.catalog.route(operation).state();
                locked_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            locked_rx.recv().unwrap();
            let recover_thread = std::thread::spawn(move || {
                trial.report_outcome(AttemptOutcome::Completed);
            });
            circuit_closed.await;

            match change {
                WindowChange::ReopenedByConcurrentFailover => {
                    let concurrent = current.request(operation);
                    concurrent.state.lock().unwrap().attempted.push(0);
                    let reopened_primary = concurrent.bind(HOLD).await.unwrap();
                    assert_eq!(reopened_primary.endpoint().name(), "primary");
                    reopened_primary.note_server_error().await;
                    let settled_secondary = concurrent.bind(HOLD).await.unwrap();
                    assert_eq!(settled_secondary.endpoint().name(), "secondary");
                    settled_secondary.note_success().await;
                }
                WindowChange::ReopenedAndReclosedAtNewRevision => {
                    let concurrent = current.request(operation);
                    concurrent.state.lock().unwrap().attempted.push(0);
                    let reopened_primary = concurrent.bind(HOLD).await.unwrap();
                    assert_eq!(reopened_primary.endpoint().name(), "primary");
                    reopened_primary.note_server_error().await;
                    let settled_secondary = concurrent.bind(HOLD).await.unwrap();
                    assert_eq!(settled_secondary.endpoint().name(), "secondary");
                    settled_secondary.note_success().await;

                    // A newer trial closes `primary` at a later revision without route promotion,
                    // while `current` moves on to `third`. Stale `trial` must not match the new closed revision.
                    let newer_permit = primary_slot
                        .operation(operation)
                        .circuit
                        .try_begin_recovery(Duration::ZERO)
                        .unwrap();
                    let move_to_third = current.request(operation);
                    move_to_third.state.lock().unwrap().attempted.extend([0, 1]);
                    let rej_secondary = move_to_third.bind(HOLD).await.unwrap();
                    assert_eq!(rej_secondary.endpoint().name(), "secondary");
                    rej_secondary.note_server_error().await;
                    let settled_third = move_to_third.bind(HOLD).await.unwrap();
                    assert_eq!(settled_third.endpoint().name(), "third");
                    settled_third.note_success().await;
                    assert!(newer_permit.succeed().is_some());
                }
                WindowChange::GenerationRetiredBeforeCircuitLoop => {
                    let mut state = primary_slot.state();
                    let _detached = primary_slot.detach_failed(
                        &mut state,
                        generation,
                        super::super::ConnectionRetirementReason::TransportFailure,
                    );
                }
            }

            release_tx.send(()).unwrap();
            lock_thread.join().unwrap();
            recover_thread.join().unwrap();

            assert_eq!(
                original.active_endpoint(operation).await.unwrap().name(),
                "secondary",
                "stale recovery completion must not promote primary in the retaining older catalog ({change:?})"
            );
            match change {
                WindowChange::ReopenedByConcurrentFailover => {
                    assert_eq!(current.circuit_open("primary", operation), Some(true));
                    assert_eq!(current.circuit_open("first", operation), Some(false));
                    assert_eq!(
                        current.active_endpoint(operation).await.unwrap().name(),
                        "secondary"
                    );
                    assert_eq!(
                        current
                            .bind(operation, HOLD)
                            .await
                            .unwrap()
                            .endpoint()
                            .name(),
                        "secondary"
                    );
                }
                WindowChange::ReopenedAndReclosedAtNewRevision => {
                    assert_eq!(current.circuit_open("primary", operation), Some(false));
                    assert_eq!(current.circuit_open("first", operation), Some(false));
                    assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "third");
                    assert_eq!(
                        current
                            .bind(operation, HOLD)
                            .await
                            .unwrap()
                            .endpoint()
                            .name(),
                        "third"
                    );
                }
                WindowChange::GenerationRetiredBeforeCircuitLoop => {
                    assert_eq!(current.circuit_open("first", operation), Some(false));
                    assert_eq!(current.active_endpoint(operation).await.unwrap().name(), "first");
                    assert_eq!(
                        current
                            .bind(operation, HOLD)
                            .await
                            .unwrap()
                            .endpoint()
                            .name(),
                        "first"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn routed_generation_replacement_shares_endpoint_max_connections_with_draining_getpass() {
        use std::sync::atomic::AtomicUsize;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tacacsrs_protocol::enumerations::{
            TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
        };
        use tacacsrs_protocol::header::Header;
        use tacacsrs_protocol::packet::{Packet, PacketTrait};

        let make_pkt = |tacacs_type, seq_no, flags, session_id, body: Vec<u8>| {
            Packet::new(
                Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type,
                    seq_no,
                    flags,
                    session_id,
                    length: u32::try_from(body.len()).unwrap(),
                },
                body,
            )
            .unwrap()
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let open_sockets = Arc::new(AtomicUsize::new(0));
        let peak_sockets = Arc::new(AtomicUsize::new(0));

        let open_clone = Arc::clone(&open_sockets);
        let peak_clone = Arc::clone(&peak_sockets);
        let server_task = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let cur = open_clone.fetch_add(1, Ordering::AcqRel) + 1;
                peak_clone.fetch_max(cur, Ordering::AcqRel);

                let open_conn = Arc::clone(&open_clone);
                tokio::spawn(async move {
                    let mut hdr_buf = [0_u8; 12];
                    while stream.read_exact(&mut hdr_buf).await.is_ok() {
                        let hdr = Header::from_bytes(&hdr_buf).unwrap();
                        let mut body = vec![0_u8; hdr.length as usize];
                        stream.read_exact(&mut body).await.unwrap();
                        let reply_body = match hdr.tacacs_type {
                            TacacsType::TacPlusAuthentication => {
                                if hdr.seq_no == 1 && body.first() == Some(&1) {
                                    vec![0x05, 0x00, 0x00, 0x00, 0x00, 0x00]
                                } else if hdr.seq_no == 1 && idx == 0 {
                                    // Second AuthN session on Generation A returns ERROR!
                                    vec![0x07, 0x00, 0x00, 0x00, 0x00, 0x00]
                                } else {
                                    vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
                                }
                            }
                            TacacsType::TacPlusAuthorisation => {
                                if idx == 0 {
                                    vec![0x11, 0x00, 0x00, 0x00, 0x00, 0x00]
                                } else {
                                    vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00]
                                }
                            }
                            TacacsType::TacPlusAccounting => {
                                if idx == 0 {
                                    vec![0x00, 0x00, 0x00, 0x00, 0x11]
                                } else {
                                    vec![0x00, 0x00, 0x00, 0x00, 0x01]
                                }
                            }
                        };
                        let reply_hdr = Header {
                            major_version: hdr.major_version,
                            minor_version: hdr.minor_version,
                            tacacs_type: hdr.tacacs_type,
                            seq_no: hdr.seq_no + 1,
                            flags: TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
                                | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                            session_id: hdr.session_id,
                            length: u32::try_from(reply_body.len()).unwrap(),
                        };
                        stream.write_all(&reply_hdr.to_bytes()).await.unwrap();
                        stream.write_all(&reply_body).await.unwrap();
                    }
                    open_conn.fetch_sub(1, Ordering::AcqRel);
                });
            }
        });

        let pool = crate::PoolOptions::new(1, 8, crate::CongestionControl::Fixed).unwrap();
        let prepared = PreparedEndpoint::new(
            addr.try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default().with_pool_options(pool),
        );
        let client = RoutedClient::new(vec![Endpoint::new("sole", prepared, OperationKind::ALL)]);

        let dl = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        // 1. Open an ASCII login conversation on Generation A and hold it at `GETPASS`.
        let bound_auth = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        let mut conv = bound_auth
            .attempt()
            .open_conversation(dl.into())
            .await
            .unwrap();
        let start_pkt = make_pkt(
            TacacsType::TacPlusAuthentication,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            conv.session_id().unwrap(),
            vec![1, 15, 1, 1, 0, 0, 0, 0],
        );
        let getpass_reply = conv.round_trip_until(start_pkt, dl).await.unwrap();
        assert_eq!(getpass_reply.body()[0], 0x05);

        // 2. Trigger aggregate retirement on Generation A across ALL 3 supported operations!
        for (op, ptype, body) in [
            (
                OperationKind::Authentication,
                TacacsType::TacPlusAuthentication,
                vec![2, 15, 1, 1, 0, 0, 0, 0],
            ),
            (
                OperationKind::Authorization,
                TacacsType::TacPlusAuthorisation,
                vec![6, 15, 1, 1, 0, 0, 0, 0],
            ),
            (
                OperationKind::Accounting,
                TacacsType::TacPlusAccounting,
                vec![0x02, 6, 15, 1, 1, 0, 0, 0, 0],
            ),
        ] {
            let b = client.bind(op, HOLD).await.unwrap();
            let mut c = b.attempt().open_conversation(dl.into()).await.unwrap();
            let pkt = make_pkt(
                ptype,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                c.session_id().unwrap(),
                body,
            );
            let _ = c.round_trip_until(pkt, dl).await.unwrap();
            b.note_server_error().await;
        }
        assert_eq!(
            client
                .endpoint_diagnostics(HOLD)
                .next()
                .unwrap()
                .last_retirement
                .map(|r| r.reason),
            Some(super::super::ConnectionRetirementReason::AggregateFailure),
            "Generation A must be detached by aggregate failure"
        );

        // Generation A is now detached into retirement, while `conv` STILL holds Generation A's socket!
        // 3. Spawn a request on Generation B: it MUST block waiting for Generation A's `max_connections = 1` permit!
        let gen_b_task = {
            let client = client.clone();
            tokio::spawn(async move {
                let b = client
                    .bind(OperationKind::Authorization, HOLD)
                    .await
                    .unwrap();
                assert_eq!(b.connection_generation(), 2);
                let mut c = b.attempt().open_conversation(dl.into()).await.unwrap();
                let pkt = make_pkt(
                    TacacsType::TacPlusAuthorisation,
                    1,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    c.session_id().unwrap(),
                    vec![6, 15, 1, 1, 0, 0, 0, 0],
                );
                c.round_trip_until(pkt, dl).await.unwrap()
            })
        };
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !gen_b_task.is_finished(),
            "Generation B must wait for Generation A's physical socket permit when max_connections=1"
        );
        assert_eq!(peak_sockets.load(Ordering::Acquire), 1);

        // 4. Finish the draining `GETPASS` conversation on Generation A -> closes A's socket -> unblocks Generation B!
        let cont_pkt = make_pkt(
            TacacsType::TacPlusAuthentication,
            3,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            conv.session_id().unwrap(),
            vec![0, 0, 0, 0, 0],
        );
        let pass_reply = conv.round_trip_until(cont_pkt, dl).await.unwrap();
        assert_eq!(pass_reply.body()[0], 0x01);
        drop(conv);
        drop(bound_auth);

        let gen_b_reply = tokio::time::timeout(Duration::from_secs(2), gen_b_task)
            .await
            .expect("Generation B must proceed once Generation A releases its socket permit")
            .unwrap();
        assert_eq!(gen_b_reply.body()[0], 0x01);
        assert_eq!(
            peak_sockets.load(Ordering::Acquire),
            1,
            "peer must NEVER observe > max_connections (1) simultaneous sockets across routed generations"
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn review_round18_vanished_alternate_preserves_queue_refusal() {
        let client = distinct_pair();
        let request = client.request(OperationKind::Accounting);
        let budget = crate::admission::OperationQueueBudget::new(0);
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                let primary = request.bind(HOLD).await.unwrap();
                assert!(crate::admission::enter_wire_wait_guard(Some(deadline.into())).is_err());
                drop(primary);
                assert!(request.has_untried());
                client.catalog.endpoints[1].lifecycle.close();
                let error = request
                    .bind(HOLD)
                    .await
                    .err()
                    .expect("the alternate closed");
                assert!(
                    error
                        .chain()
                        .any(|e| e.is::<crate::admission::QueueFullError>()),
                    "a vanished alternate replaced overload with {error:#}"
                );
            })
            .await;
        drop(permit);
        assert_eq!(budget.snapshot().queue_full_rejections, 1);
    }

    #[tokio::test]
    async fn review_round17_failed_alternate_binding_is_not_a_queue_rejection() {
        let client = distinct_pair();
        *client.connector.refused_host.lock().unwrap() = Some("127.0.0.2".into());
        let request = client.request(OperationKind::Accounting);
        let budget = crate::admission::OperationQueueBudget::new(0);
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let permit = budget
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        permit
            .scope_wire_activation(async {
                let primary = request.bind(HOLD).await.unwrap();
                assert_eq!(primary.endpoint().name(), "primary");
                assert!(crate::admission::enter_wire_wait_guard(Some(deadline.into())).is_err());
                drop(primary);
                let error = request
                    .bind(HOLD)
                    .await
                    .err()
                    .expect("backup refused connection");
                assert!(error.to_string().contains("No TACACS+ server is available"));
            })
            .await;
        drop(permit);
        assert_eq!(budget.snapshot().active, 0);
        assert_eq!(
            budget.snapshot().queue_full_rejections,
            0,
            "a failed alternate binding was attributed to the primary queue"
        );
        assert_eq!(budget.snapshot().capacity_spillovers, 0);
    }

    #[tokio::test]
    async fn max_queued_zero_rejects_followers_contending_on_connect_lock_and_recovery_trial() {
        use crate::admission::{OperationQueueBudget, QueueFullError};

        let budget = OperationQueueBudget::new(0);
        let dl = crate::RequestDeadline::after(Duration::from_secs(10)).unwrap();

        // 1. Contention on `EndpointSlot::connect_lock`:
        let client = controlled_client(ControlledConnector {
            block_first: true,
            ..Default::default()
        });
        let owner = {
            let client = client.clone();
            tokio::spawn(async move { client.bind(OperationKind::Accounting, HOLD).await })
        };
        tokio::time::timeout(Duration::from_secs(1), client.connector.entered.notified())
            .await
            .unwrap();

        let follower_permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        let follower_err = follower_permit
            .scope_wire_activation(client.bind(OperationKind::Accounting, HOLD))
            .await
            .err()
            .expect("follower with max-queued-requests=0 must reject immediately on connect_lock contention");
        assert!(
            follower_err
                .chain()
                .any(|c| c.downcast_ref::<QueueFullError>().is_some()),
            "expected QueueFullError, got: {follower_err:#}"
        );
        drop(follower_permit);
        assert_eq!(budget.snapshot().queue_full_rejections, 1);
        assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
        owner.abort();

        // 2. Contention on `RoutedRequest::bind` recovery trial:
        let trial_client = controlled_client(ControlledConnector::default());
        trial_client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap()
            .note_operation_failure()
            .await;
        // Claim the sole LastResort recovery trial and hold it active.
        let held_trial = trial_client
            .bind(OperationKind::Accounting, HOLD)
            .await
            .unwrap();
        let trial_follower_permit = budget
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        let trial_err = trial_follower_permit
            .scope_wire_activation(trial_client.bind(OperationKind::Accounting, HOLD))
            .await
            .err()
            .expect("follower with max-queued-requests=0 must reject instead of parking behind recovery trial");
        assert!(trial_err
            .chain()
            .any(|c| c.downcast_ref::<QueueFullError>().is_some()));
        drop(trial_follower_permit);
        drop(held_trial);
        assert_eq!(budget.snapshot().queue_full_rejections, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_server_deadline_on_isolated_sibling_does_not_open_circuit_or_detach_primary() {
        let client = distinct_pair();
        let bound_primary = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        bound_primary.note_success().await;

        let _ = client.connector.transport_source.advance();
        // Allocate a sibling origin in the same epoch and mark it as an isolated member failure!
        let sibling_origin = client
            .connector
            .transport_source
            .sibling_origin()
            .expect("generation is open");
        sibling_origin.mark_isolated_member_failure();

        // Simulate delayed `ServerDeadline` polls across multiple operations on that dead isolated sibling!
        for op in [
            OperationKind::Authentication,
            OperationKind::Authorization,
            OperationKind::Accounting,
        ] {
            let bound = client.bind(op, HOLD).await.unwrap();
            bound.attempt().set_origin_override(sibling_origin.clone());
            let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
            let res = bound
                .run_exchange_deadlines(
                    deadline,
                    deadline,
                    crate::routed::classify_anyhow_exchange_error,
                    |_| std::future::pending::<anyhow::Result<()>>(),
                )
                .await;
            assert!(res.is_err());
        }

        // Neither any operation circuit nor the primary generation may be detached!
        for op in OperationKind::ALL {
            assert_eq!(client.circuit_open("primary", op), Some(false));
            assert_eq!(client.active_endpoint(op).await.unwrap().name(), "primary");
        }
        assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn custom_connector_advancing_epoch_on_close_does_not_deadlock() {
        #[derive(Clone, Default)]
        struct EpochAdvancingConnector {
            epoch: crate::TransportEpoch,
        }
        struct EpochAttempt(crate::TransportOrigin);
        impl super::super::EndpointAttempt for EpochAttempt {
            fn observed_transport(&self) -> Option<crate::ObservedTransport> {
                Some(crate::ObservedTransport {
                    origin: self.0.clone(),
                    phase: crate::TransportPhase::Session,
                })
            }
        }
        #[async_trait]
        impl super::super::EndpointConnector for EpochAdvancingConnector {
            type Connection = usize;
            type Attempt = EpochAttempt;

            async fn connect(
                &self,
                _endpoint: PreparedEndpoint,
                _operation: OperationKind,
            ) -> anyhow::Result<Arc<Self::Connection>> {
                let _ = self.epoch.advance();
                Ok(Arc::new(1))
            }
            async fn retire(&self, _connection: &Self::Connection) {}
            fn transport_failure_origin(
                &self,
                _connection: &Self::Connection,
            ) -> Option<crate::TransportOrigin> {
                None
            }
            fn shared_transport_epoch(&self, _connection: &Self::Connection) -> Option<u64> {
                Some(1)
            }
            fn start_attempt(&self, _connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
                let origin = self.epoch.current_origin();
                origin.confirm_shared();
                Arc::new(EpochAttempt(origin))
            }
            fn close(&self, _connection: &Self::Connection) {
                // Previously deadlocked if called while `TransportOrigin::with_current` held `epoch`'s mutex!
                let _ = self.epoch.advance();
            }
            async fn close_and_join(
                &self,
                _connection: &Self::Connection,
                _deadline: crate::RequestDeadline,
            ) -> anyhow::Result<()> {
                let _ = self.epoch.advance();
                Ok(())
            }
        }

        let endpoint = Endpoint::new(
            "primary",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                true,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        );
        let client =
            RoutedClient::with_connector(vec![endpoint], EpochAdvancingConnector::default());
        let bound = client
            .bind(OperationKind::Authentication, HOLD)
            .await
            .unwrap();
        let dl = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        // Reporting TransportFailure invokes `invalidate_failure` under `origin.with_current(...)`
        // and then detaches + calls `connector.close(...)`. Must never deadlock!
        bound.observe_failure(dl).fail();
    }
}
