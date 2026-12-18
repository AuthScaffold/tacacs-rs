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
    UnsentDeadline,
}

pub(super) struct OutcomeReporter<Connector: EndpointConnector> {
    client: RoutedClient<Connector>,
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

    fn slot(&self) -> &Arc<EndpointSlot<Connector>> {
        &self.client.catalog.endpoints[self.index]
    }

    pub(super) fn endpoint(&self) -> &super::Endpoint {
        &self.slot().endpoint
    }

    pub(super) fn release_binding(&self) {
        let last = self.slot().state().release();
        if last {
            self.client.retire_if_unused(self.index);
        }
    }

    pub(super) fn allow_rebind_after_setup_cancel(&self) -> bool {
        if !self.slot().can_rebind(self.generation) {
            return false;
        }
        self.request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attempted
            .retain(|&index| index != self.index);
        true
    }

    pub(super) fn claim_recovery(&mut self) -> bool {
        let Some(state) = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        else {
            return false;
        };
        let circuit = self.client.catalog.endpoints[self.index].circuit(self.operation);
        let Some(permit) = circuit.claim_recovery(state.revision) else {
            return false;
        };
        state.revision = permit.revision();
        state.trial = Some(permit);
        true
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
            if matches!(
                outcome,
                ObservedOutcome::ServerDeadline(_) | ObservedOutcome::UnsentDeadline
            ) {
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(state) = state {
                    let slot = self.slot();
                    slot.settle_failure(
                        &self.client.runtime,
                        self.operation,
                        FailureReport {
                            generation: self.generation,
                            kind: FailureKind::CapacityTimeout,
                            revision: state.revision,
                            fence: FailureFence::PreSession,
                            policy: FailurePolicy::from_request(&self.request),
                            require_published_retainer: false,
                        },
                        Some(OriginatingRequest {
                            catalog: &self.client.catalog,
                            state: &self.request,
                        }),
                    );
                }
                return;
            }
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
                // A discovery packet can lose its socket before the first
                // reply confirms single-connect on that pool member.
                if observed.phase == crate::TransportPhase::Unsent
                    && origin.raw_epoch().is_some()
                    && self.endpoint().prepared().single_connection()
                    && crate::admission::current_slot_deadline().is_some()
                {
                    // The next bind competes in the paid retry FIFO. Normal
                    // route preference and reconnect backoff still apply.
                    let mut request = self
                        .request
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if !request.rescheduled.contains(&self.index) {
                        request.rescheduled.push(self.index);
                        request.attempted.retain(|&index| index != self.index);
                    }
                }
                self.fail(state.revision, origin, FailureKind::Transport);
            }
            ObservedOutcome::UnsentDeadline => {
                self.fail(state.revision, origin, FailureKind::CapacityTimeout);
            }
            ObservedOutcome::ServerDeadline(deadline) => {
                let kind = match (observed.phase, timeout) {
                    (crate::TransportPhase::Unsent, _) => FailureKind::CapacityTimeout,
                    (crate::TransportPhase::Connected, Some(SetupTimeout::Operation) | None)
                        if origin.shared_epoch().is_some()
                            && !observed.was_connecting_at(deadline) =>
                    {
                        FailureKind::CapacityTimeout
                    }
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
        let slot = self.slot();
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
        let slot = self.slot();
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
        let slot = Arc::downgrade(self.slot());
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

type CircuitEvents = Vec<(Arc<tacacsrs_logging::EndpointLogIdentity>, OperationKind)>;

struct OpenedCircuits {
    events: CircuitEvents,
    generation: u64,
    reason: &'static str,
    cooldown: Duration,
}

struct RetiredGeneration {
    generation: u64,
    reason: super::ConnectionRetirementReason,
    cooldown: Duration,
    transport_epoch: Option<u64>,
    aggregate_evidence: Option<[Option<(super::OperationFailureKind, u64)>; 3]>,
}

struct FailureEffect<Connection: ?Sized> {
    detached: Option<Arc<Connection>>,
    check_unused: bool,
    opened_circuits: Option<OpenedCircuits>,
    retired_generation: Option<RetiredGeneration>,
}

enum FailureFence {
    Establishment,
    PreSession,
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
    /// The endpoint's budget expired before a transport was assigned.
    CapacityTimeout,
    /// A transport was assigned but session setup did not complete in time.
    SetupTimeout,
    /// Transport setup or an established connection failed during I/O.
    Transport,
}

struct OutcomeRoutes<'a, Connector: EndpointConnector> {
    published: Vec<(Arc<Catalog<Connector>>, usize)>,
    pool_catalogs: Vec<Arc<Catalog<Connector>>>,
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
        let pool_catalogs = catalogs
            .live()
            .filter(|catalog| {
                catalog
                    .endpoints
                    .iter()
                    .any(|member| member.shares_pool(slot))
            })
            .collect();
        let unpublished_origin = originating
            .filter(|orig| !catalogs.is_published(orig.catalog))
            .and_then(|orig| Some((orig.catalog, orig.catalog.endpoint_index(slot)?)));
        Self {
            published,
            pool_catalogs,
            unpublished_origin,
            originating,
        }
    }

    fn pool_supports(&self, slot: &EndpointSlot<Connector>, operation: OperationKind) -> bool {
        self.pool_catalogs
            .last()
            .or_else(|| self.unpublished_origin.map(|(catalog, _)| catalog))
            .map_or_else(
                || slot.endpoint.supports(operation),
                |catalog| {
                    catalog.endpoints.iter().any(|member| {
                        member.shares_pool(slot) && member.endpoint.supports(operation)
                    })
                },
            )
    }

    fn fail_pool(
        &self,
        slot: &EndpointSlot<Connector>,
        originating_op: OperationKind,
    ) -> CircuitEvents {
        let mut opened = Vec::new();
        let mut visited = Vec::new();
        for catalog in self
            .pool_catalogs
            .iter()
            .chain(self.unpublished_origin.map(|(catalog, _)| catalog))
        {
            for member in catalog
                .endpoints
                .iter()
                .filter(|member| member.shares_pool(slot))
            {
                if visited.iter().any(|prior| Arc::ptr_eq(prior, member)) {
                    continue;
                }
                visited.push(Arc::clone(member));
                for op in OperationKind::ALL {
                    if member.endpoint.supports(op) && member.circuit(op).open() {
                        opened.push((member.endpoint.prepared().log_identity().clone(), op));
                    }
                }
            }
            for op in OperationKind::ALL {
                let Some((before, after)) = catalog
                    .route(op)
                    .advance_past_pool(&catalog.endpoints, slot)
                else {
                    continue;
                };
                if op == originating_op {
                    if let Some(request) = self
                        .originating
                        .filter(|req| Arc::ptr_eq(req.catalog, catalog))
                    {
                        let mut state = request
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if state.route_revision == before {
                            state.route_revision = after;
                        }
                    }
                }
            }
        }
        if visited.is_empty() {
            for op in OperationKind::ALL {
                if slot.endpoint.supports(op) && slot.circuit(op).open() {
                    opened.push((slot.endpoint.prepared().log_identity().clone(), op));
                }
            }
        }
        opened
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
    pub(super) fn note_factory_failure(
        self: &Arc<Self>,
        runtime: &RoutingRuntime<Connector>,
        operation: OperationKind,
        generation: u64,
        recovery_interval: Duration,
    ) {
        self.settle_failure(
            runtime,
            operation,
            FailureReport {
                generation,
                kind: FailureKind::Transport,
                revision: self.circuit(operation).revision(),
                fence: FailureFence::Establishment,
                policy: FailurePolicy {
                    recovery_interval,
                    operation_health: false,
                },
                require_published_retainer: true,
            },
            None,
        );
    }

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
        if let Some(opened) = effect.opened_circuits {
            for (identity, op) in opened.events {
                crate::telemetry::log_circuit_opened(
                    &identity,
                    op,
                    opened.generation,
                    opened.reason,
                    opened.cooldown,
                );
            }
        }
        if let Some(retired) = effect.retired_generation {
            crate::telemetry::log_connection_retired(
                &self.pool_log_identity(),
                retired.generation,
                retired.reason,
                Some(retired.cooldown),
                retired.transport_epoch,
                retired.aggregate_evidence,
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
            if matches!(kind, FailureKind::Transport | FailureKind::Server)
                && origin.is_some_and(crate::TransportOrigin::is_isolated_member_failure)
                && state.connection.as_ref().is_some_and(|cached| {
                    cached.generation == failed_generation
                        && connector
                            .transport_failure_origin(&cached.connection)
                            .is_none()
                })
            {
                return None;
            }
            match kind {
                FailureKind::Server
                | FailureKind::TrialError
                | FailureKind::ProvisionalError
                | FailureKind::Operation
                | FailureKind::CapacityTimeout
                | FailureKind::SetupTimeout => {
                    if matches!(kind, FailureKind::SetupTimeout | FailureKind::CapacityTimeout)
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
                        | FailureKind::CapacityTimeout
                        | FailureKind::SetupTimeout
                        | FailureKind::Transport => None,
                    };
                    let aggregate_evidence = evidence_kind.and_then(|evidence_kind| {
                        if !policy.operation_health
                            || state
                                .connection
                                .as_ref()
                                .is_none_or(|cached| cached.generation != failed_generation)
                        {
                            return None;
                        }
                        let origin = origin?;
                        state.health.operation_failure(
                            failed_generation,
                            origin.shared_epoch(),
                            operation,
                            evidence_kind,
                            OperationKind::ALL.map(|kind| routes.pool_supports(self, kind)),
                            policy.recovery_interval,
                        )
                    });
                    if let Some(evidence) = aggregate_evidence {
                        let transport_epoch = origin
                            .and_then(crate::TransportOrigin::shared_epoch)
                            .or_else(|| state.health.transport_epoch());
                        let (detached, newly_opened) = self.detach_failed_generation(
                            routes,
                            operation,
                            failed_generation,
                            state,
                            super::ConnectionRetirementReason::AggregateFailure,
                        );
                        Some(FailureEffect {
                            detached,
                            check_unused: false,
                            opened_circuits: (!newly_opened.is_empty()).then_some(OpenedCircuits {
                                events: newly_opened,
                                generation: failed_generation,
                                reason: "aggregate_failure",
                                cooldown: policy.recovery_interval,
                            }),
                            retired_generation: Some(RetiredGeneration {
                                generation: failed_generation,
                                reason: super::ConnectionRetirementReason::AggregateFailure,
                                cooldown: policy.recovery_interval,
                                transport_epoch,
                                aggregate_evidence: Some(evidence),
                            }),
                        })
                    } else if kind == FailureKind::ProvisionalError {
                        None
                    } else {
                        let circuit = self.circuit(operation);
                        let mut check_unused = false;
                        let transition = circuit.open_if_unchanged(revision);
                        if transition.changed() {
                            check_unused = routes.advance(operation, operation);
                        }
                        let reason = match kind {
                            FailureKind::Server => "server_timeout",
                            FailureKind::TrialError => "trial_server_error",
                            FailureKind::Operation => "operation_failure",
                            FailureKind::CapacityTimeout => "capacity_timeout",
                            FailureKind::SetupTimeout => "setup_timeout",
                            FailureKind::ProvisionalError | FailureKind::Transport => "transport",
                        };
                        Some(FailureEffect {
                            detached: None,
                            check_unused,
                            opened_circuits: transition.should_log_open().then(|| OpenedCircuits {
                                events: vec![(
                                    self.endpoint.prepared().log_identity().clone(),
                                    operation,
                                )],
                                generation: failed_generation,
                                reason,
                                cooldown: policy.recovery_interval,
                            }),
                            retired_generation: None,
                        })
                    }
                }
                FailureKind::Transport => {
                    if origin.is_some_and(crate::TransportOrigin::is_isolated_member_failure)
                        && state.connection.as_ref().is_some_and(|cached| {
                            cached.generation == failed_generation
                                && connector
                                    .transport_failure_origin(&cached.connection)
                                    .is_none()
                        })
                    {
                        return None;
                    }
                    let transport_epoch = origin
                        .and_then(crate::TransportOrigin::shared_epoch)
                        .or_else(|| state.health.transport_epoch());
                    let reconnect_cooldown = state
                        .health
                        .transport_failure(failed_generation, policy.recovery_interval);
                    let (detached, newly_opened) = self.detach_failed_generation(
                        routes,
                        operation,
                        failed_generation,
                        state,
                        super::ConnectionRetirementReason::TransportFailure,
                    );
                    let retired_generation = detached.is_some().then_some(RetiredGeneration {
                        generation: failed_generation,
                        reason: super::ConnectionRetirementReason::TransportFailure,
                        cooldown: reconnect_cooldown,
                        transport_epoch,
                        aggregate_evidence: None,
                    });
                    Some(FailureEffect {
                        detached,
                        check_unused: false,
                        opened_circuits: (!newly_opened.is_empty()).then_some(OpenedCircuits {
                            events: newly_opened,
                            generation: failed_generation,
                            reason: "transport_failure",
                            cooldown: policy.recovery_interval,
                        }),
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
            FailureFence::PreSession => apply(&mut state, None),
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
    ) -> (Option<Arc<Connector::Connection>>, CircuitEvents) {
        // Defer `connector.close` to `finish_failure -> retire_detached` outside
        // `TransportOrigin::with_current` and `EndpointSlot::state` so custom connectors
        // that advance `TransportEpoch` on close can never re-enter the epoch mutex.
        let detached = self.detach_failed(state, generation, reason);
        let newly_opened = routes.fail_pool(self, operation);
        (detached.map(|cached| cached.connection), newly_opened)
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

struct PreferenceCommit<Connector: EndpointConnector> {
    recovered: bool,
    displaced: Vec<Arc<EndpointSlot<Connector>>>,
    opened_rejections: Vec<(Arc<EndpointSlot<Connector>>, u64)>,
}

impl<Connector: EndpointConnector> Default for PreferenceCommit<Connector> {
    fn default() -> Self {
        Self {
            recovered: false,
            displaced: Vec::new(),
            opened_rejections: Vec::new(),
        }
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
) -> PreferenceCommit<Connector> {
    with_attempt_origins(origin, rejected, |rejected_current| {
        let mut active = route.state();
        if !slot.is_current(generation)
            || slot.circuit(operation).closed_revision() != Some(revision)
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
        let mut opened_rejections = Vec::new();
        for (entry, &is_current_origin) in rejected.iter().zip(rejected_current) {
            let rejected_slot = &catalog.endpoints[entry.index];
            if is_current_origin && rejected_slot.is_current(entry.generation) {
                let transition = rejected_slot
                    .circuit(operation)
                    .open_if_unchanged(entry.revision);
                if transition.changed() {
                    current_rejection = true;
                    if transition.should_log_open() {
                        opened_rejections.push((Arc::clone(rejected_slot), entry.generation));
                    }
                }
            }
        }
        let current_active_index = route.indices[active.position];
        let current_open = catalog.endpoints[current_active_index]
            .circuit(operation)
            .is_open();
        let mut displaced = Vec::new();
        if active.position != position
            && (position < active.position || current_open || current_rejection)
        {
            displaced.push(Arc::clone(&catalog.endpoints[current_active_index]));
            active.revision = active.revision.wrapping_add(1);
            active.position = position;
        }
        Some(PreferenceCommit {
            recovered: false,
            displaced,
            opened_rejections,
        })
    })
    .unwrap_or_default()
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
) -> PreferenceCommit<Connector> {
    with_attempt_origins(origin, rejected, |rejected_current| {
        if !slot.is_current(generation) {
            return None;
        }
        let permit = trial.take()?;
        let closed_revision = permit.succeed()?;
        let mut displaced: Vec<Arc<EndpointSlot<Connector>>> = Vec::new();
        let mut opened_rejections: Vec<(Arc<EndpointSlot<Connector>>, u64)> = Vec::new();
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
                || slot.circuit(operation).closed_revision() != Some(closed_revision)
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
                            let transition = rejected_slot
                                .circuit(operation)
                                .open_if_unchanged(entry.revision);
                            if transition.changed() {
                                current_rejection = true;
                                if transition.should_log_open() {
                                    opened_rejections
                                        .push((Arc::clone(rejected_slot), entry.generation));
                                }
                            }
                        }
                    }
                }
            }
            let current_active_index = route.indices[active.position];
            let current_open = catalog.endpoints[current_active_index]
                .circuit(operation)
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
        Some(PreferenceCommit {
            recovered: true,
            displaced,
            opened_rejections,
        })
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
                    AcquireFailureKind::AdmissionRejected
                    | AcquireFailureKind::ConnectLockTimeout => return,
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
        let recovery_interval = FailurePolicy::from_request(request).recovery_interval;
        let commit = self.runtime.with_catalogs(|catalogs| {
            let is_current_published = catalogs.is_current(&self.catalog);
            if trial.is_none() {
                if !is_current_published {
                    return PreferenceCommit::default();
                }
                let route = self.catalog.route(operation);
                let Some(position) = route
                    .indices
                    .iter()
                    .position(|&candidate| candidate == index)
                else {
                    return PreferenceCommit::default();
                };
                if !has_rejections && route.state().position == position {
                    return PreferenceCommit::default();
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
                return commit_established_preference(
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
                );
            }

            let mut targets = catalogs.retaining(slot).collect::<Vec<_>>();
            if targets.is_empty() && !catalogs.is_published(&self.catalog) {
                if let Some(unpublished_index) = self.catalog.endpoint_index(slot) {
                    targets.push((Arc::clone(&self.catalog), unpublished_index));
                }
            }
            if targets.is_empty() {
                return PreferenceCommit::default();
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
            commit_recovered_preference(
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
            )
        });
        drop(trial);
        for (rejected_slot, rejected_gen) in &commit.opened_rejections {
            crate::telemetry::log_circuit_opened(
                rejected_slot.endpoint.prepared().log_identity(),
                operation,
                *rejected_gen,
                "provisional_server_error",
                recovery_interval,
            );
        }
        if commit.recovered {
            crate::telemetry::log_circuit_recovered(
                slot.endpoint.prepared().log_identity(),
                operation,
                generation,
            );
        }
        let pref_reason = if commit.recovered {
            "recovery"
        } else {
            "failover"
        };
        for displaced_slot in &commit.displaced {
            crate::telemetry::log_preference_changed(
                operation,
                displaced_slot.endpoint.prepared().log_identity(),
                slot.endpoint.prepared().log_identity(),
                pref_reason,
            );
        }
        for displaced_slot in commit.displaced {
            displaced_slot.schedule_unused(Some(&self.catalog), false);
        }
    }
}
