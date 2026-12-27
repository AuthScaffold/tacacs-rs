//! Endpoint selection, reconnect serialization, and binding outcomes.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::bail;

use crate::admission::AdmissionContext;
use crate::scheduler::{CapacityWait, PhysicalSocketBudget};

use super::{Endpoint, EndpointAttempt, EndpointConnector, NativeConnector, OperationKind};
use super::binding::BoundEndpoint;
use super::catalog::Catalog;
use super::circuit::{OperationCircuit, RecoveryPermit};
use super::endpoint::{AcquireFailure, AcquireFailureKind, Acquisition, EndpointSlot};
use super::lifecycle::{EndpointLifecycle, RoutingRuntime};
use super::request::{RoutedRequest, ScanAttempts};

#[derive(Clone, Copy)]
enum SelectionPass {
    ScheduledRecovery(Duration),
    Available,
    LastResort,
}

enum Wake {
    Capacity(CapacityWait),
    Recovery(OperationKind, Duration),
    Retry,
}

async fn watch<Connector: EndpointConnector>(slot: Arc<EndpointSlot<Connector>>, wake: Wake) {
    let changed = async {
        match wake {
            Wake::Capacity(wait) => wait.wait().await,
            Wake::Retry => {}
            Wake::Recovery(operation, interval) => {
                let circuit = slot.circuit(operation);
                // Subscribe before rechecking eligibility. A trial may have ended
                // during the scan, or it may end before we poll the notification.
                let changed = circuit.trial_changed();
                let state = circuit.snapshot(tokio::time::Instant::now(), interval);
                if state.trial_in_progress {
                    changed.await;
                } else if let Some(delay) = state.recovery_eligible_in {
                    if !delay.is_zero() {
                        let _ = tokio::time::timeout(delay, changed).await;
                    }
                }
            }
        }
    };
    tokio::select! {
        () = changed => {},
        () = slot.lifecycle.wait_closed() => {},
        () = slot.cutoff.expired() => {},
    }
}

struct Subscription<F> {
    signal: Pin<Box<Option<F>>>,
    budget: Option<Arc<PhysicalSocketBudget>>,
}

struct ScanWaits<Connector: EndpointConnector, F> {
    watch: fn(Arc<EndpointSlot<Connector>>, Wake) -> F,
    signals: Vec<Subscription<F>>,
    active: usize,
    capacity_count: usize,
    attempted: ScanAttempts,
}

impl<Connector: EndpointConnector, F: Future<Output = ()>> ScanWaits<Connector, F> {
    fn push(&mut self, slot: &Arc<EndpointSlot<Connector>>, mut wake: Wake) {
        let budget = match &mut wake {
            Wake::Capacity(wait) => wait.budget.take(),
            _ => None,
        };
        let signal = (self.watch)(Arc::clone(slot), wake);
        if let Some(entry) = self.signals.get_mut(self.active) {
            entry.signal.set(Some(signal));
            entry.budget = budget;
        } else {
            self.signals.push(Subscription {
                signal: Box::pin(Some(signal)),
                budget,
            });
        }
        self.active += 1;
    }

    fn ready(&mut self, start: usize, cx: &mut std::task::Context<'_>) -> bool {
        self.signals[start..self.active].iter_mut().any(|entry| {
            entry
                .signal
                .as_mut()
                .as_pin_mut()
                .is_some_and(|signal| signal.poll(cx).is_ready())
        })
    }

    fn clear(&mut self) {
        // Cancel subscriptions before the next probe, but keep their pinned storage.
        for entry in &mut self.signals[..self.active] {
            entry.signal.set(None);
            entry.budget = None;
        }
        self.active = 0;
    }
}

enum CircuitAccess {
    Closed(u64),
    Deferred(u64),
    Claimed(RecoveryPermit),
}

impl CircuitAccess {
    fn revision(&self) -> u64 {
        match self {
            Self::Closed(revision) | Self::Deferred(revision) => *revision,
            Self::Claimed(permit) => permit.revision(),
        }
    }

    fn into_permit(self) -> Option<RecoveryPermit> {
        match self {
            Self::Claimed(permit) => Some(permit),
            Self::Closed(_) | Self::Deferred(_) => None,
        }
    }
}

impl SelectionPass {
    fn indices(self, route: &[usize], preferred: usize) -> impl Iterator<Item = usize> + '_ {
        let start = match self {
            Self::ScheduledRecovery(_) => 0,
            Self::Available | Self::LastResort => preferred,
        };
        route[start..].iter().chain(&route[..start]).copied()
    }

    fn label(self) -> &'static str {
        match self {
            Self::ScheduledRecovery(_) => "scheduled_recovery",
            Self::Available => "available",
            Self::LastResort => "last_resort",
        }
    }

    fn access(
        self,
        circuit: &Arc<OperationCircuit>,
        admission: &AdmissionContext,
    ) -> Option<CircuitAccess> {
        let interval = match self {
            Self::ScheduledRecovery(interval) => interval,
            Self::LastResort => Duration::ZERO,
            Self::Available => return circuit.closed_revision().map(CircuitAccess::Closed),
        };
        // A capacity probe must not supersede an earlier trial parked at a prompt.
        if admission.defer_recovery() {
            circuit
                .recovery_revision(interval)
                .map(CircuitAccess::Deferred)
        } else {
            circuit
                .try_begin_recovery(interval)
                .map(CircuitAccess::Claimed)
        }
    }
}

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
            .map(|slot| slot.circuit(operation).is_open())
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
            let slot = if let Some(slot) = previous.iter().find(|s| {
                s.endpoint.same_identity(&endpoint)
                    && s.cutoff.get().is_none()
                    && s.lifecycle.reusable()
                    && !slots.iter().any(|used| Arc::ptr_eq(used, s))
            }) {
                Arc::clone(slot)
            } else if let Some(owner) = slots
                .iter()
                .chain(previous)
                .find(|s| s.endpoint.shares_pool(&endpoint) && s.lifecycle.reusable())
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
    /// A pool already scheduled for terminal retirement stays available to
    /// captured requests until its cutoff or the last holder drops.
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
                if slot.cutoff.get().is_some() || !slot.lifecycle.reusable() {
                    continue;
                }
                state.detach(super::ConnectionRetirementReason::ConfigurationRemoved)
            };
            if let Some(cached) = cached {
                crate::telemetry::log_connection_retired(
                    &slot.pool_log_identity(),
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
    /// Each removed route has its own cutoff. A shared pool remains open until
    /// its last route is removed and all route grace periods expire.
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
        for lifecycle in self.runtime.retiring_endpoints() {
            lifecycle.shorten_routes(&mut deadline);
        }
        let mut draining = Vec::new();
        for slot in &self.catalog.endpoints {
            let retained = &replacement.catalog.endpoints;
            if retained.iter().any(|new| Arc::ptr_eq(slot, new)) {
                continue;
            }
            if slot.cutoff.get().is_none() {
                slot.cutoff.shorten(deadline(slot.endpoint.name()));
                slot.lifecycle
                    .record_retired_route(slot.endpoint.name(), &slot.cutoff);
            }
            if retained.iter().any(|new| slot.shares_pool(new))
                || draining
                    .iter()
                    .any(|pool| Arc::ptr_eq(pool, &slot.lifecycle))
            {
                continue;
            }
            draining.push(Arc::clone(&slot.lifecycle));
            let retired_generation = {
                let mut state = slot.state();
                let generation = state.connection.as_ref().map(|cached| cached.generation);
                generation.filter(|&generation| {
                    state.record_retirement(
                        generation,
                        super::ConnectionRetirementReason::ConfigurationRemoved,
                    )
                })
            };
            if let Some(generation) = retired_generation {
                crate::telemetry::log_connection_retired(
                    &slot.pool_log_identity(),
                    generation,
                    super::ConnectionRetirementReason::ConfigurationRemoved,
                    None,
                    None,
                    None,
                );
            }
        }
        for lifecycle in draining {
            lifecycle.retire_pool();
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
        request.exclude(excluded);
        request.bind(recovery_interval).await
    }

    /// Captures routing state for one operation and its safe retries.
    #[must_use]
    pub fn request(&self, operation: OperationKind) -> RoutedRequest<Connector> {
        RoutedRequest::new(self.clone(), operation)
    }

    pub(super) fn has_untried(&self, operation: OperationKind, attempted: &ScanAttempts) -> bool {
        if self.runtime.ensure_open().is_err() {
            return false;
        }
        self.catalog.route(operation).indices.iter().any(|index| {
            let Some(slot) = self.untried_endpoint(*index, attempted) else {
                return false;
            };
            if slot.circuit(operation).trial_active() {
                return true;
            }
            let state = slot.state();
            state.connection.is_some() || state.health.can_connect()
        })
    }

    pub(super) fn untried_endpoint(
        &self,
        index: usize,
        attempted: &ScanAttempts,
    ) -> Option<&EndpointSlot<Connector>> {
        let slot = &self.catalog.endpoints[index];
        (!attempted.contains(index) && slot.is_open()).then_some(slot)
    }

    pub(super) async fn bind_attempt(
        &self,
        request: &RoutedRequest<Connector>,
        recovery_interval: Duration,
        admission: &AdmissionContext,
    ) -> anyhow::Result<Option<BoundEndpoint<Connector>>> {
        let mut waits = ScanWaits {
            watch,
            signals: Vec::new(),
            active: 0,
            capacity_count: 0,
            attempted: ScanAttempts::default(),
        };
        let mut demands = crate::scheduler::DispatchDemands::default();
        let mut waiting = None;
        loop {
            let result = self
                .scan_endpoints(request, recovery_interval, admission, &mut waits)
                .await?;
            if result.is_some() || waits.active == 0 {
                if let Some(guard) = waiting {
                    crate::admission::WireWaitGuard::finish_pre_session_wait(guard);
                }
                return Ok(result);
            }
            // Do not charge a queue slot if a skipped route is already usable.
            if poll_fn(|cx| Poll::Ready(waits.ready(waits.capacity_count, cx))).await {
                waits.clear();
                continue;
            }
            let deadline = admission.caller().map(crate::ExchangeDeadline::from);
            admission.enter_or_resume(&mut waiting, deadline)?;
            demands.refresh(
                waits.signals[..waits.capacity_count]
                    .iter()
                    .filter_map(|wait| wait.budget.as_ref()),
            );
            let changed = poll_fn(|cx| {
                if waits.ready(0, cx) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            if let Some(deadline) = deadline {
                deadline.run(changed).await?;
            } else {
                changed.await;
            }
            waits.clear();
        }
    }

    async fn scan_endpoints(
        &self,
        request: &RoutedRequest<Connector>,
        recovery_interval: Duration,
        admission: &AdmissionContext,
        waits: &mut ScanWaits<Connector, impl Future<Output = ()>>,
    ) -> anyhow::Result<Option<BoundEndpoint<Connector>>> {
        self.runtime.ensure_open()?;
        let operation = request.operation;
        let route = self.catalog.route(operation);
        if route.indices.is_empty() {
            bail!("No configured TACACS+ server supports {}", operation.name());
        }
        let start = route.state().position;
        // Busy endpoints are excluded from this scan, but not from the next
        // scan of the same request after a capacity notification.
        #[cfg(test)]
        crate::model_check::wire::step("routing");
        request.reset_attempts(&mut waits.attempted);
        let mut interval = Duration::ZERO;
        for pass in [
            SelectionPass::ScheduledRecovery(recovery_interval),
            SelectionPass::Available,
            SelectionPass::LastResort,
        ] {
            let prior_waits = waits.active;
            for index in pass.indices(&route.indices, start) {
                let Some(slot) = self.untried_endpoint(index, &waits.attempted) else {
                    continue;
                };
                let Some(access) = pass.access(slot.circuit(operation), admission) else {
                    continue;
                };
                let revision = access.revision();
                waits.attempted.insert(index);
                if matches!(pass, SelectionPass::LastResort) {
                    tracing::debug!(
                        server.name = slot.endpoint.name(),
                        server.addr = %slot.endpoint.prepared().address(),
                        operation = operation.name(),
                        "Using open-circuit server as last resort"
                    );
                }
                let acquired = tokio::select! {
                    biased;
                    () = slot.cutoff.expired() => continue,
                    result = slot.acquire(
                        &self.connector,
                        operation,
                        recovery_interval,
                        &self.catalog,
                        admission,
                    ) => result,
                };
                match acquired {
                    Ok(Acquisition::Ready(cached)) => {
                        let deferred = matches!(access, CircuitAccess::Deferred(_));
                        let mut binding = BoundEndpoint::new(
                            self.clone(),
                            index,
                            operation,
                            cached,
                            access.into_permit(),
                            revision,
                            Arc::clone(&request.state),
                        );
                        if !slot.is_open() {
                            continue;
                        }
                        let reserved = tokio::select! {
                            biased;
                            () = slot.cutoff.expired() => continue,
                            result = self.reserve_capacity(request, admission, revision, &binding, waits) => result?,
                        };
                        if !reserved || !slot.is_open() {
                            continue;
                        }
                        if deferred && !binding.claim_recovery() {
                            waits.attempted.remove(index);
                            continue;
                        }
                        request.exclude(&[index]);
                        if waits.active != 0 {
                            admission.record_capacity_spill();
                        }
                        if waits.attempted.count > 1 {
                            admission.begin_alternate_selection();
                        }
                        return Ok(Some(binding));
                    }
                    Ok(Acquisition::Unavailable) => request.exclude(&[index]),
                    Ok(Acquisition::Busy(changed)) => {
                        // A cold factory can itself be waiting for a socket
                        // during WATCHDOG preflight. It owns its own demand.
                        let changed = if operation == OperationKind::Authentication
                            && slot.endpoint.prepared().single_connection()
                        {
                            let budget = slot.endpoint.prepared().socket_budget();
                            let handoff = budget.dispatch_changed();
                            if budget.pinned_by_prompts() {
                                continue;
                            }
                            changed.with_handoff(handoff)
                        } else {
                            changed
                        };
                        waits.push(&self.catalog.endpoints[index], Wake::Capacity(changed));
                    }
                    Err(error) => {
                        if !slot.is_open() {
                            continue;
                        }
                        request.exclude(&[index]);
                        self.handle_acquire_failure(
                            request, admission, pass, index, revision, error,
                        )?;
                    }
                }
            }
            // Only a busy closed circuit prevents an early last-resort trial.
            // Waits from scheduled recovery alone do not imply a healthy route.
            if matches!(pass, SelectionPass::Available) && waits.active > prior_waits {
                interval = recovery_interval;
                break;
            }
        }
        // Busy endpoints already have a capacity signal. Only skipped circuits
        // need a recovery signal; an eligible but busy trial must not wake itself.
        waits.capacity_count = waits.active;
        for &index in &route.indices {
            if self.untried_endpoint(index, &waits.attempted).is_some() {
                waits.push(&self.catalog.endpoints[index], Wake::Recovery(operation, interval));
            }
        }
        Ok(None)
    }

    async fn reserve_capacity(
        &self,
        request: &RoutedRequest<Connector>,
        admission: &AdmissionContext,
        revision: u64,
        binding: &BoundEndpoint<Connector>,
        waits: &mut ScanWaits<Connector, impl Future<Output = ()>>,
    ) -> anyhow::Result<bool> {
        let Some(deadline) = admission.caller() else {
            return Ok(true);
        };
        deadline.check()?;
        let Some(native) = binding.attempt().native_attempt() else {
            return Ok(true);
        };
        match native.try_dispatch(admission).await {
            Ok(None) => return Ok(true),
            Ok(Some(changed)) => {
                // A START at the authentication FIFO head cannot wait for a
                // socket that only a CONTINUE behind it can release. Try the
                // remaining routes, including a last-resort recovery trial.
                if request.operation == OperationKind::Authentication
                    && changed
                        .budget
                        .as_ref()
                        .is_some_and(|budget| budget.pinned_by_prompts())
                {
                    return Ok(false);
                }
                waits.push(&self.catalog.endpoints[binding.index()], Wake::Capacity(changed));
            }
            Err(source) => {
                let index = binding.index();
                deadline.check()?;
                self.runtime.ensure_open()?;
                if !self.catalog.endpoints[index].is_open() {
                    return Ok(false);
                }
                request.exclude(&[index]);
                if let Some(observed) = native.observed_transport() {
                    self.note_connect_failure(
                        index,
                        request.operation,
                        AcquireFailure {
                            generation: binding.connection_generation(),
                            source,
                            kind: AcquireFailureKind::Cached(observed.origin),
                        },
                        revision,
                        &request.state,
                    );
                } else if super::is_anyhow_setup_cancelled(&source)
                    && binding.allow_rebind_after_setup_cancel()
                {
                    waits.push(&self.catalog.endpoints[index], Wake::Retry);
                }
            }
        }
        Ok(false)
    }

    fn handle_acquire_failure(
        &self,
        request: &RoutedRequest<Connector>,
        admission: &AdmissionContext,
        pass: SelectionPass,
        index: usize,
        revision: u64,
        error: AcquireFailure,
    ) -> anyhow::Result<()> {
        match error.kind {
            AcquireFailureKind::AdmissionRejected => {
                if !error
                    .source
                    .chain()
                    .any(|cause| cause.is::<crate::admission::QueueFullError>())
                {
                    return Err(error.source);
                }
            }
            AcquireFailureKind::SetupWaitTimeout => {
                if let Some(caller) = admission.caller() {
                    caller.check()?;
                }
                request.remember_setup_timeout(error.source);
            }
            AcquireFailureKind::Establishment | AcquireFailureKind::Cached(_) => {
                let endpoint = &self.catalog.endpoints[index].endpoint;
                tracing::debug!(
                    server.name = endpoint.name(),
                    server.addr = %endpoint.prepared().address(),
                    operation = request.operation.name(),
                    selection_pass = pass.label(),
                    error = %format_args!("{:#}", error.source),
                    "Routed endpoint connection acquire failed"
                );
                self.note_connect_failure(
                    index,
                    request.operation,
                    error,
                    revision,
                    &request.state,
                );
            }
        }
        Ok(())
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
