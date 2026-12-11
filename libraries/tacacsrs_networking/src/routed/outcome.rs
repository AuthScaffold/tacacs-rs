//! Generation-fenced routing outcomes and preference commits.
//!
//! Failure transitions pin publication, then hold endpoint state before checking the
//! transport origin. They advance affected routes that still prefer the same slot
//! in each live published catalog. Provisional request rejections commit only when
//! the request's captured catalog is the exact current published catalog.
//! Preference commits pin publication, lock origin trackers in address
//! order, then lock route and request state. They use atomic generation fences
//! rather than acquiring endpoint state under those locks, which would invert
//! the failure lock order.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::transport_observation::SetupTimeout;
use crate::{RequestDeadline, TransportOrigin};

use super::{EndpointAttempt, EndpointConnector, OperationKind, RoutedClient};
use super::catalog::{Catalog, Catalogs, OperationRoute};
use super::circuit::RecoveryPermit;
use super::endpoint::{
    AcquireFailure, AcquireFailureKind, CachedConnection, EndpointSlot, EndpointState,
};
use super::lifecycle::RoutingRuntime;
use super::request::{AttemptState, RejectedEndpoint};

/// A validated outcome reported by an upstream exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// An authentication challenge; the exchange is still in progress.
    Challenge,
    /// A terminal non-`ERROR` reply, including a denial.
    Completed,
    /// A validated request-level `ERROR`.
    ServerError,
    /// Operation-level validation failed without proving a transport fault.
    OperationFailure,
}

pub(super) enum ObservedOutcome {
    Reply(AttemptOutcome),
    TransportFailure,
    ServerDeadline(RequestDeadline),
}

pub(super) struct OutcomeReporter<Connector: EndpointConnector> {
    pub(super) client: RoutedClient<Connector>,
    pub(super) index: usize,
    operation: OperationKind,
    generation: u64,
    pub(super) attempt: Arc<Connector::Attempt>,
    request: Arc<Mutex<AttemptState>>,
    state: Mutex<Option<ReportState>>,
}

struct ReportState {
    revision: u64,
    trial: Option<RecoveryPermit>,
}

impl ReportState {
    fn release_trial(&mut self) {
        if let Some(permit) = &mut self.trial {
            permit.release_admission();
        }
    }
}

#[derive(Clone, Copy)]
struct FailurePolicy {
    recovery_interval: Duration,
    operation_health: bool,
}

impl FailurePolicy {
    fn from_request(request: &Mutex<AttemptState>) -> Self {
        let request = request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            recovery_interval: request.recovery_interval,
            operation_health: request.operation_health,
        }
    }
}

struct OriginatingRequest<'a, Connector: EndpointConnector> {
    catalog: &'a Arc<Catalog<Connector>>,
    state: &'a Mutex<AttemptState>,
}

impl<Connector: EndpointConnector> Clone for OriginatingRequest<'_, Connector> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Connector: EndpointConnector> Copy for OriginatingRequest<'_, Connector> {}

impl<Connector: EndpointConnector> OutcomeReporter<Connector> {
    pub(super) fn new(
        client: RoutedClient<Connector>,
        index: usize,
        operation: OperationKind,
        cached: &CachedConnection<Connector::Connection>,
        request: Arc<Mutex<AttemptState>>,
        revision: u64,
        trial: Option<RecoveryPermit>,
    ) -> Self {
        Self {
            attempt: client.connector.start_attempt(&cached.connection),
            client,
            index,
            operation,
            generation: cached.generation,
            request,
            state: Mutex::new(Some(ReportState { revision, trial })),
        }
    }

    pub(super) fn setup_failed(&self) -> bool {
        self.attempt
            .observed_transport()
            .is_some_and(|observed| observed.origin.setup_failed())
    }

    pub(super) fn report(&self, outcome: ObservedOutcome) {
        if matches!(outcome, ObservedOutcome::Reply(AttemptOutcome::Challenge)) {
            if let Some(state) = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
            {
                state.release_trial();
            }
            return;
        }

        let Some(observed) = self.attempt.observed_transport() else {
            tracing::debug!("Ignoring routed outcome without an observed transport origin");
            return;
        };
        let timeout = match outcome {
            ObservedOutcome::ServerDeadline(deadline) => observed.origin.setup_timeout_at(deadline),
            _ => None,
        };
        if matches!(timeout, Some(SetupTimeout::Ignored))
            || (timeout.is_none()
                && matches!(outcome, ObservedOutcome::ServerDeadline(_))
                && observed.phase == crate::TransportPhase::Abandoned)
        {
            return;
        }
        let Some(mut state) = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };

        let origin = &observed.origin;
        match outcome {
            ObservedOutcome::Reply(AttemptOutcome::Challenge) => unreachable!(),
            ObservedOutcome::Reply(AttemptOutcome::Completed) => self.complete(state, origin),
            ObservedOutcome::Reply(AttemptOutcome::ServerError) => {
                if state.trial.is_some() {
                    self.fail(state.revision, origin, FailureKind::TrialError);
                    return;
                }
                let policy = {
                    let mut request = self
                        .request
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    request.rejected.push(RejectedEndpoint {
                        index: self.index,
                        generation: self.generation,
                        revision: state.revision,
                        origin: origin.clone(),
                    });
                    FailurePolicy {
                        recovery_interval: request.recovery_interval,
                        operation_health: request.operation_health,
                    }
                };
                if policy.operation_health {
                    self.fail_with_policy(
                        state.revision,
                        origin,
                        FailureKind::ProvisionalError,
                        policy,
                    );
                }
            }
            ObservedOutcome::Reply(AttemptOutcome::OperationFailure) => {
                self.fail(state.revision, origin, FailureKind::Operation);
            }
            ObservedOutcome::TransportFailure => {
                self.fail(state.revision, origin, FailureKind::Transport);
            }
            ObservedOutcome::ServerDeadline(deadline) => {
                let kind = match (observed.phase, timeout) {
                    (_, Some(SetupTimeout::Pending)) => {
                        state.release_trial();
                        self.defer_server_timeout(origin, deadline, state.revision);
                        return;
                    }
                    (_, Some(SetupTimeout::Ignored)) => return,
                    (_, Some(SetupTimeout::Transport)) => FailureKind::Transport,
                    (crate::TransportPhase::Session, Some(SetupTimeout::Operation) | None) => {
                        if observed.was_connecting_at(deadline) {
                            FailureKind::Transport
                        } else {
                            FailureKind::Server
                        }
                    }
                    (_, Some(SetupTimeout::Operation)) => FailureKind::SetupTimeout,
                    (_, None) if observed.was_connecting_at(deadline) => FailureKind::Transport,
                    (_, None) => FailureKind::SetupTimeout,
                };
                self.fail(state.revision, origin, kind);
            }
        }
    }

    fn fail(&self, revision: u64, origin: &TransportOrigin, kind: FailureKind) {
        self.fail_with_policy(revision, origin, kind, FailurePolicy::from_request(&self.request));
    }

    fn fail_with_policy(
        &self,
        revision: u64,
        origin: &TransportOrigin,
        kind: FailureKind,
        policy: FailurePolicy,
    ) {
        let slot = &self.client.catalog.endpoints[self.index];
        slot.settle_failure(
            &self.client.runtime,
            self.operation,
            FailureReport {
                generation: self.generation,
                kind,
                revision,
                fence: FailureFence::Session(origin.clone()),
                policy,
                require_published_retainer: false,
            },
            Some(OriginatingRequest {
                catalog: &self.client.catalog,
                state: &self.request,
            }),
        );
    }

    fn complete(&self, state: ReportState, origin: &TransportOrigin) {
        let slot = &self.client.catalog.endpoints[self.index];
        let (operation_health, has_rejections) = {
            let request = self
                .request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (request.operation_health, !request.rejected.is_empty())
        };
        if !slot.record_completed(self.generation, self.operation, origin, operation_health) {
            return;
        }
        self.client.complete_request(
            self.index,
            self.operation,
            self.generation,
            state.revision,
            state.trial,
            has_rejections,
            &self.request,
            origin,
        );
    }

    fn defer_server_timeout(
        &self,
        origin: &TransportOrigin,
        deadline: RequestDeadline,
        revision: u64,
    ) {
        let policy = FailurePolicy::from_request(&self.request);
        let request = Arc::downgrade(&self.request);
        let captured_catalog = Arc::downgrade(&self.client.catalog);
        let slot = Arc::downgrade(&self.client.catalog.endpoints[self.index]);
        let (operation, generation) = (self.operation, self.generation);
        origin.defer_setup_timeout(deadline, move |origin| {
            let Some(slot) = slot.upgrade() else {
                return;
            };
            let Some(runtime) = slot.runtime() else {
                return;
            };
            let originating = captured_catalog.upgrade().zip(request.upgrade());
            slot.settle_failure(
                &runtime,
                operation,
                FailureReport {
                    generation,
                    kind: FailureKind::SetupTimeout,
                    revision,
                    fence: FailureFence::Session(origin.clone()),
                    policy,
                    require_published_retainer: true,
                },
                originating
                    .as_ref()
                    .map(|(catalog, state)| OriginatingRequest { catalog, state }),
            );
        });
    }
}

struct FailureReport {
    generation: u64,
    kind: FailureKind,
    revision: u64,
    fence: FailureFence,
    policy: FailurePolicy,
    require_published_retainer: bool,
}

struct FailureEffect<Connection: ?Sized> {
    detached: Option<Arc<Connection>>,
    check_unused: bool,
    opened_circuit: Option<(OperationKind, u64, &'static str)>,
    retired_generation: Option<(u64, super::ConnectionRetirementReason)>,
}

enum FailureFence {
    Establishment,
    Cached(crate::TransportOrigin),
    Session(TransportOrigin),
}

/// How an upstream failure affects routing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    /// A session exchange reached its genuine server deadline.
    Server,
    /// A validated `ERROR` reply failed an open-circuit recovery trial.
    TrialError,
    /// A validated `ERROR` reply on a closed circuit contributes only aggregate evidence.
    ProvisionalError,
    /// Another execution failure affects only the operation's route.
    Operation,
    /// Transport setup finished in time, but the attempt expired before entering a session.
    SetupTimeout,
    /// Transport setup or an established connection failed during I/O.
    Transport,
}

struct OutcomeRoutes<'a, Connector: EndpointConnector> {
    published: Vec<(Arc<Catalog<Connector>>, usize)>,
    unpublished_origin: Option<(&'a Arc<Catalog<Connector>>, usize)>,
    originating: Option<OriginatingRequest<'a, Connector>>,
}

impl<'a, Connector: EndpointConnector> OutcomeRoutes<'a, Connector> {
    fn new(
        slot: &Arc<EndpointSlot<Connector>>,
        catalogs: &Catalogs<Connector>,
        originating: Option<OriginatingRequest<'a, Connector>>,
    ) -> Self {
        let published = catalogs.retaining(slot).collect();
        let unpublished_origin = originating
            .filter(|orig| !catalogs.is_published(orig.catalog))
            .and_then(|orig| Some((orig.catalog, orig.catalog.endpoint_index(slot)?)));
        Self {
            published,
            unpublished_origin,
            originating,
        }
    }

    fn advance(&self, affected: OperationKind, originating_op: OperationKind) -> bool {
        let mut any_advanced = false;
        for (catalog, index) in &self.published {
            if let Some((previous, next)) = catalog.route(affected).advance_if_active(*index) {
                any_advanced = true;
                if affected == originating_op {
                    if let Some(orig) = &self.originating {
                        if Arc::ptr_eq(catalog, orig.catalog) {
                            let mut request = orig
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if request.route_revision == previous {
                                request.route_revision = next;
                            }
                        }
                    }
                }
            }
        }
        if let Some((catalog, index)) = self.unpublished_origin {
            if let Some((previous, next)) = catalog.route(affected).advance_if_active(index) {
                any_advanced = true;
                if affected == originating_op {
                    if let Some(orig) = &self.originating {
                        let mut request = orig
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if request.route_revision == previous {
                            request.route_revision = next;
                        }
                    }
                }
            }
        }
        any_advanced
    }
}

impl<Connector: EndpointConnector> EndpointSlot<Connector> {
    fn settle_failure(
        self: &Arc<Self>,
        runtime: &RoutingRuntime<Connector>,
        operation: OperationKind,
        failure: FailureReport,
        originating: Option<OriginatingRequest<'_, Connector>>,
    ) {
        let fallback_catalog = originating.map(|orig| orig.catalog);
        let effect = runtime.with_catalogs(|catalogs| {
            let routes = OutcomeRoutes::new(self, catalogs, originating);
            if failure.require_published_retainer && routes.published.is_empty() {
                return None;
            }
            self.invalidate_failure(&routes, operation, failure)
        });
        self.finish_failure(fallback_catalog, effect);
    }

    fn finish_failure(
        self: &Arc<Self>,
        fallback_catalog: Option<&Arc<Catalog<Connector>>>,
        effect: Option<FailureEffect<Connector::Connection>>,
    ) {
        let Some(effect) = effect else {
            return;
        };
        if let Some((op, generation, reason)) = effect.opened_circuit {
            crate::telemetry::log_circuit_opened(
                self.endpoint.prepared().log_identity(),
                op,
                generation,
                reason,
            );
        }
        if let Some((generation, reason)) = effect.retired_generation {
            crate::telemetry::log_connection_retired(
                self.endpoint.prepared().log_identity(),
                generation,
                reason,
            );
        }
        if effect.check_unused {
            self.schedule_unused(fallback_catalog, false);
        }
        if let Some(connection) = effect.detached {
            self.lifecycle.retire_detached(connection);
        }
    }

    /// Applies one failure report to the operation circuit and the shared connection.
    ///
    /// A session timeout affects one operation and keeps the reusable connection.
    /// Unexpected transport loss detaches the connection and affects every
    /// supported operation. Reports for replaced generations change nothing.
    ///
    /// The circuit changes only if no other outcome changed it after
    /// `revision`, so a stale report cannot undo a newer recovery.
    fn invalidate_failure(
        self: &Arc<Self>,
        routes: &OutcomeRoutes<'_, Connector>,
        operation: OperationKind,
        failure: FailureReport,
    ) -> Option<FailureEffect<Connector::Connection>> {
        let FailureReport {
            generation: failed_generation,
            kind,
            revision,
            fence,
            policy,
            require_published_retainer: _,
        } = failure;
        let connector = self.lifecycle.connector();
        let mut state = self.state();
        if !self.is_current(failed_generation) {
            return None;
        }
        let apply = |state: &mut EndpointState<Connector::Connection>,
                     origin: Option<&crate::TransportOrigin>|
         -> Option<FailureEffect<Connector::Connection>> {
            match kind {
                FailureKind::Server
                | FailureKind::TrialError
                | FailureKind::ProvisionalError
                | FailureKind::Operation
                | FailureKind::SetupTimeout => {
                    if kind == FailureKind::SetupTimeout
                        && (self.lifecycle.ensure_open().is_err()
                            || state.connection.as_ref().is_none_or(|cached| {
                                cached.generation != failed_generation
                                    || connector
                                        .transport_failure_origin(&cached.connection)
                                        .is_some_and(|failed| {
                                            origin.is_some_and(|origin| failed.same_source(origin))
                                        })
                            }))
                    {
                        return None;
                    }
                    let evidence_kind = match kind {
                        FailureKind::Server => Some(super::OperationFailureKind::ServerTimeout),
                        FailureKind::TrialError | FailureKind::ProvisionalError => {
                            Some(super::OperationFailureKind::ServerError)
                        }
                        FailureKind::Operation
                        | FailureKind::SetupTimeout
                        | FailureKind::Transport => None,
                    };
                    let all_failed = evidence_kind.is_some_and(|evidence_kind| {
                        policy.operation_health
                            && state
                                .connection
                                .as_ref()
                                .is_some_and(|cached| cached.generation == failed_generation)
                            && origin.is_some_and(|origin| {
                                state.health.operation_failure(
                                    failed_generation,
                                    origin.shared_epoch(),
                                    operation,
                                    evidence_kind,
                                    OperationKind::ALL.map(|kind| self.endpoint.supports(kind)),
                                    policy.recovery_interval,
                                )
                            })
                    });
                    if all_failed {
                        let detached = self.detach_failed_generation(
                            routes,
                            operation,
                            failed_generation,
                            state,
                            super::ConnectionRetirementReason::AggregateFailure,
                        );
                        Some(FailureEffect {
                            detached,
                            check_unused: false,
                            opened_circuit: None,
                            retired_generation: Some((
                                failed_generation,
                                super::ConnectionRetirementReason::AggregateFailure,
                            )),
                        })
                    } else if kind == FailureKind::ProvisionalError {
                        None
                    } else {
                        let circuit = &self.operation(operation).circuit;
                        let mut check_unused = false;
                        let opened = circuit.open_if_unchanged(revision);
                        if opened {
                            check_unused = routes.advance(operation, operation);
                        }
                        let reason = match kind {
                            FailureKind::Server => "server_timeout",
                            FailureKind::TrialError => "trial_server_error",
                            FailureKind::Operation => "operation_failure",
                            FailureKind::SetupTimeout => "setup_timeout",
                            FailureKind::ProvisionalError | FailureKind::Transport => "transport",
                        };
                        Some(FailureEffect {
                            detached: None,
                            check_unused,
                            opened_circuit: opened.then_some((
                                operation,
                                failed_generation,
                                reason,
                            )),
                            retired_generation: None,
                        })
                    }
                }
                FailureKind::Transport => {
                    state
                        .health
                        .transport_failure(failed_generation, policy.recovery_interval);
                    let detached = self.detach_failed_generation(
                        routes,
                        operation,
                        failed_generation,
                        state,
                        super::ConnectionRetirementReason::TransportFailure,
                    );
                    let retired_generation = detached.is_some().then_some((
                        failed_generation,
                        super::ConnectionRetirementReason::TransportFailure,
                    ));
                    Some(FailureEffect {
                        detached,
                        check_unused: false,
                        opened_circuit: None,
                        retired_generation,
                    })
                }
            }
        };
        match &fence {
            FailureFence::Session(origin) => origin
                .with_current(|| apply(&mut state, Some(origin)))
                .flatten(),
            FailureFence::Establishment if state.connection.is_none() => apply(&mut state, None),
            FailureFence::Cached(origin) => origin
                .with_current(|| {
                    if state.connection.as_ref().is_some_and(|cached| {
                        cached.generation == failed_generation
                            && connector
                                .transport_failure_origin(&cached.connection)
                                .is_some_and(|recorded| recorded.same_source(origin))
                    }) {
                        apply(&mut state, None)
                    } else {
                        None
                    }
                })
                .flatten(),
            FailureFence::Establishment => None,
        }
    }

    fn detach_failed_generation(
        &self,
        routes: &OutcomeRoutes<'_, Connector>,
        operation: OperationKind,
        generation: u64,
        state: &mut EndpointState<Connector::Connection>,
        reason: super::ConnectionRetirementReason,
    ) -> Option<Arc<Connector::Connection>> {
        if let Some(cached) = state.connection.as_ref() {
            self.lifecycle.connector().close(&cached.connection);
        }
        let detached = self.detach_failed(state, generation, reason);
        for affected in OperationKind::ALL {
            if self.endpoint.supports(affected) {
                let circuit = &self.operation(affected).circuit;
                circuit.open();
                routes.advance(affected, operation);
            }
        }
        detached.map(|cached| cached.connection)
    }
}

fn with_attempt_origins<Output>(
    origin: &crate::TransportOrigin,
    rejected: &[RejectedEndpoint],
    action: impl FnOnce(&[bool]) -> Option<Output>,
) -> Option<Output> {
    if rejected.is_empty() {
        origin.with_current(|| action(&[])).flatten()
    } else {
        let origins = std::iter::once(origin.clone())
            .chain(rejected.iter().map(|entry| entry.origin.clone()))
            .collect::<Vec<_>>();
        crate::transport_observation::with_current_origins(&origins, |current| {
            if !current[0] {
                return None;
            }
            action(&current[1..])
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_established_preference<Connector: EndpointConnector>(
    catalog: &Arc<Catalog<Connector>>,
    slot: &Arc<EndpointSlot<Connector>>,
    route: &OperationRoute,
    position: usize,
    operation: OperationKind,
    generation: u64,
    revision: u64,
    request: &Mutex<AttemptState>,
    origin: &crate::TransportOrigin,
    rejected: &[RejectedEndpoint],
) -> Option<Arc<EndpointSlot<Connector>>> {
    with_attempt_origins(origin, rejected, |rejected_current| {
        let mut active = route.state();
        if !slot.is_current(generation)
            || slot.operation(operation).circuit.closed_revision() != Some(revision)
        {
            return None;
        }
        {
            let request = request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if request.route_revision != active.revision || request.rejected.len() != rejected.len()
            {
                return None;
            }
        }
        let mut current_rejection = false;
        for (entry, &is_current_origin) in rejected.iter().zip(rejected_current) {
            let rejected_slot = &catalog.endpoints[entry.index];
            if is_current_origin && rejected_slot.is_current(entry.generation) {
                current_rejection |= rejected_slot
                    .operation(operation)
                    .circuit
                    .open_if_unchanged(entry.revision);
            }
        }
        let current_active_index = route.indices[active.position];
        let current_open = catalog.endpoints[current_active_index]
            .operation(operation)
            .circuit
            .is_open();
        if active.position != position
            && (position < active.position || current_open || current_rejection)
        {
            let displaced = Arc::clone(&catalog.endpoints[current_active_index]);
            active.revision = active.revision.wrapping_add(1);
            active.position = position;
            return Some(displaced);
        }
        None
    })
}

#[allow(clippy::too_many_arguments)]
fn commit_recovered_preference<Connector: EndpointConnector>(
    captured_catalog: &Arc<Catalog<Connector>>,
    is_current_published: bool,
    slot: &Arc<EndpointSlot<Connector>>,
    targets: &[(Arc<Catalog<Connector>>, usize)],
    operation: OperationKind,
    generation: u64,
    trial: &mut Option<RecoveryPermit>,
    request: &Mutex<AttemptState>,
    origin: &crate::TransportOrigin,
    rejected: &[RejectedEndpoint],
) -> Vec<Arc<EndpointSlot<Connector>>> {
    with_attempt_origins(origin, rejected, |rejected_current| {
        if !slot.is_current(generation) {
            return None;
        }
        let permit = trial.take()?;
        let closed_revision = permit.succeed()?;
        let mut displaced: Vec<Arc<EndpointSlot<Connector>>> = Vec::new();
        for (catalog, selected_index) in targets {
            let route = catalog.route(operation);
            let Some(position) = route
                .indices
                .iter()
                .position(|&candidate| candidate == *selected_index)
            else {
                continue;
            };
            let mut active = route.state();
            if !slot.is_current(generation)
                || slot.operation(operation).circuit.closed_revision() != Some(closed_revision)
            {
                break;
            }
            let mut current_rejection = false;
            if is_current_published
                && Arc::ptr_eq(catalog, captured_catalog)
                && !rejected.is_empty()
            {
                let can_commit_request = {
                    let request = request
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    request.route_revision == active.revision
                        && request.rejected.len() == rejected.len()
                };
                if can_commit_request {
                    for (entry, &is_current_origin) in rejected.iter().zip(rejected_current) {
                        let rejected_slot = &catalog.endpoints[entry.index];
                        if is_current_origin && rejected_slot.is_current(entry.generation) {
                            current_rejection |= rejected_slot
                                .operation(operation)
                                .circuit
                                .open_if_unchanged(entry.revision);
                        }
                    }
                }
            }
            let current_active_index = route.indices[active.position];
            let current_open = catalog.endpoints[current_active_index]
                .operation(operation)
                .circuit
                .is_open();
            if active.position != position
                && (position < active.position || current_open || current_rejection)
            {
                let previous_slot = &catalog.endpoints[current_active_index];
                if !displaced
                    .iter()
                    .any(|existing| Arc::ptr_eq(existing, previous_slot))
                {
                    displaced.push(Arc::clone(previous_slot));
                }
                active.revision = active.revision.wrapping_add(1);
                active.position = position;
            }
        }
        Some(displaced)
    })
    .unwrap_or_default()
}

impl<Connector: EndpointConnector> RoutedClient<Connector> {
    pub(super) fn note_connect_failure(
        &self,
        index: usize,
        operation: OperationKind,
        failure: AcquireFailure,
        revision: u64,
        request: &Mutex<AttemptState>,
    ) {
        let slot = &self.catalog.endpoints[index];
        slot.settle_failure(
            &self.runtime,
            operation,
            FailureReport {
                generation: failure.generation,
                kind: FailureKind::Transport,
                revision,
                fence: match failure.kind {
                    AcquireFailureKind::Establishment => FailureFence::Establishment,
                    AcquireFailureKind::Cached(origin) => FailureFence::Cached(origin),
                },
                policy: FailurePolicy::from_request(request),
                require_published_retainer: false,
            },
            Some(OriginatingRequest {
                catalog: &self.catalog,
                state: request,
            }),
        );
    }

    /// Resolves recovery and updates the operation preference, then retires newly displaced endpoints.
    ///
    /// Recovery belongs to the retained endpoint, not to a catalog revision.
    /// Request-local rejections apply only when the request's catalog is the
    /// exact current published catalog and its route revision is unchanged.
    #[allow(clippy::too_many_arguments)]
    fn complete_request(
        &self,
        index: usize,
        operation: OperationKind,
        generation: u64,
        revision: u64,
        mut trial: Option<RecoveryPermit>,
        has_rejections: bool,
        request: &Mutex<AttemptState>,
        origin: &crate::TransportOrigin,
    ) {
        let slot = &self.catalog.endpoints[index];
        let was_recovery = trial.is_some();
        let (recovered, displaced) = self.runtime.with_catalogs(|catalogs| {
            let is_current_published = catalogs.is_current(&self.catalog);
            if trial.is_none() {
                if !is_current_published {
                    return (false, Vec::new());
                }
                let route = self.catalog.route(operation);
                let Some(position) = route
                    .indices
                    .iter()
                    .position(|&candidate| candidate == index)
                else {
                    return (false, Vec::new());
                };
                if !has_rejections && route.state().position == position {
                    return (false, Vec::new());
                }
                let rejected = if has_rejections {
                    request
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .rejected
                        .clone()
                } else {
                    Vec::new()
                };
                let shifted = commit_established_preference(
                    &self.catalog,
                    slot,
                    route,
                    position,
                    operation,
                    generation,
                    revision,
                    request,
                    origin,
                    &rejected,
                )
                .into_iter()
                .collect();
                return (false, shifted);
            };

            let mut targets = catalogs.retaining(slot).collect::<Vec<_>>();
            if targets.is_empty() && !catalogs.is_published(&self.catalog) {
                if let Some(unpublished_index) = self.catalog.endpoint_index(slot) {
                    targets.push((Arc::clone(&self.catalog), unpublished_index));
                }
            }
            if targets.is_empty() {
                return (false, Vec::new());
            }
            let rejected = if is_current_published && has_rejections {
                request
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rejected
                    .clone()
            } else {
                Vec::new()
            };
            let shifted = commit_recovered_preference(
                &self.catalog,
                is_current_published,
                slot,
                &targets,
                operation,
                generation,
                &mut trial,
                request,
                origin,
                &rejected,
            );
            (was_recovery && trial.is_none(), shifted)
        });
        drop(trial);
        if recovered {
            crate::telemetry::log_circuit_recovered(
                slot.endpoint.prepared().log_identity(),
                operation,
                generation,
            );
        }
        let pref_reason = if recovered {
            "recovery"
        } else {
            "failover"
        };
        for displaced_slot in &displaced {
            crate::telemetry::log_preference_changed(
                operation,
                displaced_slot.endpoint.prepared().log_identity(),
                slot.endpoint.prepared().log_identity(),
                pref_reason,
            );
        }
        for displaced_slot in displaced {
            displaced_slot.schedule_unused(Some(&self.catalog), false);
        }
    }
}
