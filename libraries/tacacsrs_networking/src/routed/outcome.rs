//! Generation-fenced routing outcomes and preference commits.
//!
//! Failure transitions pin publication, then hold endpoint state before checking the
//! transport origin. They advance the captured routes and, for a retained endpoint,
//! any affected published route that still prefers it.
//! Preference commits pin the current catalog, lock origin trackers in address
//! order, then lock route and request state. They use atomic generation fences
//! rather than acquiring endpoint state under those locks, which would invert
//! the failure lock order.

use std::sync::{Arc, Mutex};

use crate::transport_observation::SetupTimeout;
use crate::{RequestDeadline, TransportOrigin};

use super::{EndpointAttempt, EndpointConnector, OperationKind, RoutedClient};
use super::catalog::Catalog;
use super::circuit::{RecoveryPermit, ReleasedRecoveryPermit};
use super::endpoint::{AcquireFailure, AcquireFailureKind, CachedConnection, EndpointState};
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
    recovery: RecoveryState,
}

enum RecoveryState {
    None,
    Active(RecoveryPermit),
    Released(ReleasedRecoveryPermit),
}

impl ReportState {
    fn release_trial(&mut self) {
        self.recovery = match std::mem::replace(&mut self.recovery, RecoveryState::None) {
            RecoveryState::Active(permit) => {
                permit.release().map_or(RecoveryState::None, |released| {
                    self.revision = released.revision();
                    RecoveryState::Released(released)
                })
            }
            existing => existing,
        };
    }

    fn fail_trial(&self, origin: &TransportOrigin) {
        let _ = origin.with_current(|| match &self.recovery {
            RecoveryState::None => {}
            RecoveryState::Active(permit) => permit.fail(),
            RecoveryState::Released(permit) => permit.fail(),
        });
    }
}

impl<Connector: EndpointConnector> OutcomeReporter<Connector> {
    pub(super) fn new(
        client: RoutedClient<Connector>,
        index: usize,
        operation: OperationKind,
        cached: &CachedConnection<Connector::Connection>,
        request: Arc<Mutex<AttemptState>>,
        revision: u64,
        recovery: Option<RecoveryPermit>,
    ) -> Self {
        Self {
            attempt: client.connector.start_attempt(&cached.connection),
            client,
            index,
            operation,
            generation: cached.generation,
            request,
            state: Mutex::new(Some(ReportState {
                revision,
                recovery: recovery.map_or(RecoveryState::None, RecoveryState::Active),
            })),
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
            log::debug!("Ignoring a routed outcome without an observed transport origin");
            return;
        };
        let timeout = match outcome {
            ObservedOutcome::ServerDeadline(deadline) => observed.origin.setup_timeout_at(deadline),
            _ => None,
        };
        if matches!(timeout, Some(SetupTimeout::Ignored)) {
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
                state.fail_trial(origin);
                self.request
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rejected
                    .push(RejectedEndpoint {
                        index: self.index,
                        generation: self.generation,
                        revision: state.revision,
                        origin: origin.clone(),
                    });
                self.client.note_operation_error(
                    self.index,
                    self.operation,
                    self.generation,
                    &self.request,
                    origin,
                );
            }
            ObservedOutcome::Reply(AttemptOutcome::OperationFailure) => {
                self.fail(&state, origin, FailureKind::Operation);
            }
            ObservedOutcome::TransportFailure => self.fail(&state, origin, FailureKind::Transport),
            ObservedOutcome::ServerDeadline(deadline) => {
                let kind = match timeout {
                    Some(SetupTimeout::Pending) => {
                        state.release_trial();
                        self.defer_server_timeout(origin, deadline, state.revision);
                        return;
                    }
                    Some(SetupTimeout::Ignored) => return,
                    Some(SetupTimeout::Transport) => FailureKind::Transport,
                    None if observed.was_connecting_at(deadline) => FailureKind::Transport,
                    Some(SetupTimeout::Operation) | None => FailureKind::Server,
                };
                self.fail(&state, origin, kind);
            }
        }
    }

    fn fail(&self, state: &ReportState, origin: &TransportOrigin, kind: FailureKind) {
        self.client.apply_failure(
            self.index,
            self.operation,
            FailureReport {
                generation: self.generation,
                kind,
                revision: state.revision,
                fence: FailureFence::Session(origin.clone()),
            },
            &self.request,
        );
        state.fail_trial(origin);
    }

    fn complete(&self, state: ReportState, origin: &TransportOrigin) {
        let slot = &self.client.catalog.endpoints[self.index];
        let circuit = &slot.operation(self.operation).circuit;
        let operation_health = self
            .request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .operation_health;
        if !slot.record_completed(self.generation, self.operation, origin, operation_health) {
            return;
        }
        self.client.complete_request(
            self.index,
            self.operation,
            self.generation,
            &self.request,
            origin,
            || match &state.recovery {
                RecoveryState::None => (!circuit.is_open() && circuit.revision() == state.revision)
                    .then_some(CompletedCircuit::Established),
                RecoveryState::Active(permit) => {
                    permit.succeed().then_some(CompletedCircuit::Recovered)
                }
                RecoveryState::Released(permit) => {
                    permit.succeed().then_some(CompletedCircuit::Recovered)
                }
            },
        );
    }

    fn defer_server_timeout(
        &self,
        origin: &TransportOrigin,
        deadline: RequestDeadline,
        revision: u64,
    ) {
        let request = Arc::downgrade(&self.request);
        let snapshot = {
            let request = self
                .request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Mutex::new(AttemptState {
                route_revision: request.route_revision,
                attempted: Vec::new(),
                rejected: Vec::new(),
                recovery_interval: request.recovery_interval,
                operation_health: request.operation_health,
            })
        };
        let target = self.client.downgrade_endpoint(self.index);
        let captured_catalog = Arc::downgrade(&self.client.catalog);
        let (operation, generation) = (self.operation, self.generation);
        origin.defer_setup_timeout(deadline, move |origin| {
            target.with_published_endpoint(|client, index| {
                let request = if captured_catalog.ptr_eq(&Arc::downgrade(&client.catalog)) {
                    request.upgrade()
                } else {
                    None
                };
                client.apply_published_failure(
                    index,
                    operation,
                    FailureReport {
                        generation,
                        kind: FailureKind::SetupTimeout,
                        revision,
                        fence: FailureFence::Session(origin.clone()),
                    },
                    request.as_deref().unwrap_or(&snapshot),
                );
            });
        });
    }
}

struct FailureReport {
    generation: u64,
    kind: FailureKind,
    revision: u64,
    fence: FailureFence,
}

struct FailureEffect<Connection: ?Sized> {
    detached: Option<Arc<Connection>>,
}

enum FailureFence {
    Establishment,
    Cached(crate::TransportOrigin),
    Session(TransportOrigin),
}

/// How an upstream failure affects routing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    /// An upstream exchange reached its genuine server deadline.
    Server,
    /// Another execution failure affects only the operation's route.
    Operation,
    /// Setup completed in time, but a deferred operation reached its deadline before it ran.
    SetupTimeout,
    /// An established connection failed during I/O.
    Transport,
}

enum CompletedCircuit {
    Established,
    Recovered,
}

struct OutcomeRoutes<'a, Connector: EndpointConnector> {
    captured: &'a Catalog<Connector>,
    index: usize,
    published: Option<(&'a Catalog<Connector>, usize)>,
}

impl<Connector: EndpointConnector> OutcomeRoutes<'_, Connector> {
    fn advance(
        &self,
        affected: OperationKind,
        originating: OperationKind,
        request: &Mutex<AttemptState>,
    ) {
        if let Some((previous, next)) = self.captured.route(affected).advance_if_active(self.index)
        {
            if affected == originating {
                let mut request = request
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if request.route_revision == previous {
                    request.route_revision = next;
                }
            }
        }
        if let Some((catalog, index)) = self.published {
            catalog.route(affected).advance_if_active(index);
        }
    }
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
        self.apply_failure(
            index,
            operation,
            FailureReport {
                generation: failure.generation,
                kind: FailureKind::Transport,
                revision,
                fence: match failure.kind {
                    AcquireFailureKind::Establishment => FailureFence::Establishment,
                    AcquireFailureKind::Cached(origin) => FailureFence::Cached(origin),
                },
            },
            request,
        );
    }

    fn with_outcome_routes<Output>(
        &self,
        index: usize,
        apply: impl FnOnce(OutcomeRoutes<'_, Connector>) -> Output,
    ) -> Output {
        self.runtime.with_published_catalog(|published| {
            let published = published
                .as_ref()
                .filter(|catalog| !Arc::ptr_eq(catalog, &self.catalog));
            let published = published.and_then(|catalog| {
                let slot = &self.catalog.endpoints[index];
                catalog
                    .endpoints
                    .iter()
                    .position(|current| Arc::ptr_eq(current, slot))
                    .map(|index| (catalog.as_ref(), index))
            });
            apply(OutcomeRoutes {
                captured: &self.catalog,
                index,
                published,
            })
        })
    }

    fn apply_failure(
        &self,
        index: usize,
        operation: OperationKind,
        failure: FailureReport,
        request: &Mutex<AttemptState>,
    ) {
        let detached = self.with_outcome_routes(index, |routes| {
            self.invalidate_failure(&routes, operation, failure, request)
        });
        self.finish_failure(index, detached);
    }

    fn apply_published_failure(
        &self,
        index: usize,
        operation: OperationKind,
        failure: FailureReport,
        request: &Mutex<AttemptState>,
    ) {
        // Deferred settlement already holds the publication read guard.
        let routes = OutcomeRoutes {
            captured: &self.catalog,
            index,
            published: None,
        };
        let detached = self.invalidate_failure(&routes, operation, failure, request);
        self.finish_failure(index, detached);
    }

    fn finish_failure(&self, index: usize, effect: Option<FailureEffect<Connector::Connection>>) {
        let Some(effect) = effect else {
            return;
        };
        self.retire_if_unused(index);
        if let Some(connection) = effect.detached {
            self.catalog.endpoints[index]
                .lifecycle
                .retire_detached(connection);
        }
    }

    /// Applies one failure report to the operation circuit and the shared connection.
    ///
    /// A server timeout affects one operation and keeps the reusable connection.
    /// Unexpected transport loss detaches the connection and affects every
    /// supported operation. Reports for replaced generations change nothing.
    ///
    /// The circuit changes only if no other outcome changed it after
    /// `revision`, so a stale report cannot undo a newer recovery.
    fn invalidate_failure(
        &self,
        routes: &OutcomeRoutes<'_, Connector>,
        operation: OperationKind,
        failure: FailureReport,
        request: &Mutex<AttemptState>,
    ) -> Option<FailureEffect<Connector::Connection>> {
        let FailureReport {
            generation: failed_generation,
            kind,
            revision,
            fence,
        } = failure;
        let slot = &self.catalog.endpoints[routes.index];
        let (interval, operation_health) = {
            let request = request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (request.recovery_interval, request.operation_health)
        };
        let detached = {
            let mut state = slot.state();
            if !slot.is_current(failed_generation) {
                return None;
            }
            let apply = |state: &mut EndpointState<Connector::Connection>,
                         origin: Option<&crate::TransportOrigin>| match kind
            {
                FailureKind::Server | FailureKind::Operation | FailureKind::SetupTimeout => {
                    if kind == FailureKind::SetupTimeout
                        && (slot.lifecycle.ensure_open().is_err()
                            || state.connection.as_ref().is_none_or(|cached| {
                                cached.generation != failed_generation
                                    || self
                                        .connector
                                        .transport_failure_origin(&cached.connection)
                                        .is_some_and(|failed| {
                                            origin.is_some_and(|origin| failed.same_source(origin))
                                        })
                            }))
                    {
                        return None;
                    }
                    let all_failed = kind == FailureKind::Server
                        && operation_health
                        && state.connection.is_some()
                        && origin.is_some_and(|origin| {
                            state.health.operation_failure(
                                failed_generation,
                                origin.shared_epoch(),
                                operation,
                                super::OperationFailureKind::ServerTimeout,
                                OperationKind::ALL.map(|kind| slot.endpoint.supports(kind)),
                                interval,
                            )
                        });
                    if all_failed {
                        self.detach_failed_generation(
                            routes,
                            operation,
                            failed_generation,
                            request,
                            state,
                            super::ConnectionRetirementReason::AggregateFailure,
                        )
                    } else {
                        let circuit = &slot.operation(operation).circuit;
                        let opened = if kind == FailureKind::SetupTimeout {
                            circuit.open_after_setup_if_unchanged(revision)
                        } else {
                            circuit.open_if_unchanged(revision)
                        };
                        if opened {
                            routes.advance(operation, operation, request);
                        }
                        None
                    }
                }
                FailureKind::Transport => {
                    state.health.transport_failure(failed_generation, interval);
                    self.detach_failed_generation(
                        routes,
                        operation,
                        failed_generation,
                        request,
                        state,
                        super::ConnectionRetirementReason::TransportFailure,
                    )
                }
            };
            match &fence {
                FailureFence::Session(origin) => origin
                    .with_current(|| apply(&mut state, Some(origin)))
                    .flatten(),
                FailureFence::Establishment if state.connection.is_none() => {
                    apply(&mut state, None)
                }
                FailureFence::Cached(origin) => origin
                    .with_current(|| {
                        if state.connection.as_ref().is_some_and(|cached| {
                            cached.generation == failed_generation
                                && self
                                    .connector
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
        };
        Some(FailureEffect { detached })
    }

    fn detach_failed_generation(
        &self,
        routes: &OutcomeRoutes<'_, Connector>,
        operation: OperationKind,
        generation: u64,
        request: &Mutex<AttemptState>,
        state: &mut EndpointState<Connector::Connection>,
        reason: super::ConnectionRetirementReason,
    ) -> Option<Arc<Connector::Connection>> {
        let slot = &self.catalog.endpoints[routes.index];
        if let Some(cached) = state.connection.as_ref() {
            self.connector.close(&cached.connection);
        }
        let detached = slot.detach_failed(state, generation, reason);
        for affected in OperationKind::ALL {
            if slot.endpoint.supports(affected) {
                let circuit = &slot.operation(affected).circuit;
                circuit.open_if_unchanged(circuit.revision());
                routes.advance(affected, operation, request);
            }
        }
        detached.map(|cached| cached.connection)
    }

    fn note_operation_error(
        &self,
        index: usize,
        operation: OperationKind,
        generation: u64,
        request: &Mutex<AttemptState>,
        origin: &crate::TransportOrigin,
    ) {
        let (interval, included) = {
            let request = request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (request.recovery_interval, request.operation_health)
        };
        if !included {
            return;
        }
        let slot = &self.catalog.endpoints[index];
        let detached = self.with_outcome_routes(index, |routes| {
            let mut state = slot.state();
            state
                .connection
                .as_ref()
                .filter(|cached| cached.generation == generation)?;
            origin.with_current(|| {
            if !state.health.operation_failure(
                generation,
                origin.shared_epoch(),
                operation,
                super::OperationFailureKind::ServerError,
                OperationKind::ALL.map(|kind| slot.endpoint.supports(kind)),
                interval,
            ) {
                return None;
            }
            log::warn!("Retiring the connection to {} after recent failures across all supported operations",
                slot.endpoint.prepared().address());
            self.detach_failed_generation(
                &routes,
                operation,
                generation,
                request,
                &mut state,
                super::ConnectionRetirementReason::AggregateFailure,
            )
            }).flatten()
        });
        if let Some(connection) = detached {
            slot.lifecycle.retire_detached(connection);
        }
    }

    /// Resolves recovery and updates the operation preference, then retires unused alternatives.
    ///
    /// Recovery belongs to the retained endpoint, not to a catalog revision.
    /// Request-local rejections apply only to the route the request captured.
    fn complete_request(
        &self,
        index: usize,
        operation: OperationKind,
        generation: u64,
        request: &Mutex<AttemptState>,
        origin: &crate::TransportOrigin,
        complete_circuit: impl FnOnce() -> Option<CompletedCircuit>,
    ) {
        let slot = &self.catalog.endpoints[index];
        let preference = self.catalog.with_latest_retaining(slot, |catalog| {
            let route = catalog.route(operation);
            let captured = Arc::ptr_eq(catalog, &self.catalog);
            let position = route.indices.iter().position(|candidate| {
                if captured {
                    *candidate == index
                } else {
                    Arc::ptr_eq(&catalog.endpoints[*candidate], slot)
                }
            })?;
            let rejected = if captured {
                request
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rejected
                    .clone()
            } else {
                Vec::new()
            };
            let origins = std::iter::once(origin.clone())
                .chain(rejected.iter().map(|rejected| rejected.origin.clone()))
                .collect::<Vec<_>>();
            let active_index =
                crate::transport_observation::with_current_origins(&origins, |current| {
                    if !current[0] {
                        return None;
                    }
                    let mut active = route.state();
                    if !slot.is_current(generation) {
                        return None;
                    }
                    let completion = complete_circuit()?;
                    let mut current_rejection = false;
                    let request = captured.then(|| {
                        request
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                    });
                    let can_commit_request = request.as_ref().is_some_and(|request| {
                        request.route_revision == active.revision
                            && request.rejected.len() == rejected.len()
                    });
                    if can_commit_request {
                        for (rejected, current) in rejected.iter().zip(&current[1..]) {
                            let slot = &catalog.endpoints[rejected.index];
                            if *current && slot.is_current(rejected.generation) {
                                current_rejection |= slot
                                    .operation(operation)
                                    .circuit
                                    .open_if_unchanged(rejected.revision);
                            }
                        }
                    } else if matches!(completion, CompletedCircuit::Established) {
                        return None;
                    }
                    let current_open = catalog.endpoints[route.indices[active.position]]
                        .operation(operation)
                        .circuit
                        .is_open();
                    if active.position != position
                        && (position < active.position || current_open || current_rejection)
                    {
                        active.revision = active.revision.wrapping_add(1);
                        active.position = position;
                    }
                    Some(route.indices[active.position])
                })?;
            Some((Arc::clone(catalog), active_index))
        });
        let Some((catalog, active_index)) = preference else {
            return;
        };
        for &other in catalog
            .route(operation)
            .indices
            .iter()
            .filter(|other| **other != active_index)
        {
            catalog.endpoints[other].schedule_unused(&catalog, &self.idle_timeout, false);
        }
    }
}
