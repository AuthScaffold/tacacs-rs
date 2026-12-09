//! Generation-fenced routing outcomes and preference commits.
//!
//! Failure transitions hold endpoint state before checking the transport origin.
//! Preference commits pin the current catalog, lock origin trackers in address
//! order, then lock route and request state. They use atomic generation fences
//! rather than acquiring endpoint state under those locks, which would invert
//! the failure lock order.

use std::sync::{Arc, Mutex};

use super::{EndpointConnector, OperationKind, RoutedClient};
use super::endpoint::{AcquireFailure, AcquireFailureKind, EndpointState};
use super::request::AttemptState;

pub(super) struct FailureReport {
    pub(super) generation: u64,
    pub(super) kind: FailureKind,
    pub(super) revision: u64,
    pub(super) fence: FailureFence,
}

pub(super) enum FailureFence {
    Establishment,
    Cached(crate::TransportOrigin),
    Session(Option<crate::TransportOrigin>),
}

/// How an upstream failure affects routing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FailureKind {
    /// An upstream exchange reached its genuine server deadline.
    Server,
    /// Another execution failure affects only the operation's route.
    Operation,
    /// Setup completed in time, but a deferred operation reached its deadline before it ran.
    SetupTimeout,
    /// An established connection failed during I/O.
    Transport,
}

pub(super) enum CompletedCircuit {
    Established,
    Recovered,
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
        if let Some(connection) = self.invalidate_failure(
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
        ) {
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
    pub(super) fn invalidate_failure(
        &self,
        index: usize,
        operation: OperationKind,
        failure: FailureReport,
        request: &Mutex<AttemptState>,
    ) -> Option<Arc<Connector::Connection>> {
        let FailureReport {
            generation: failed_generation,
            kind,
            revision,
            fence,
        } = failure;
        let slot = &self.catalog.endpoints[index];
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
                            index,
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
                            self.advance_request_route(index, operation, request);
                        }
                        None
                    }
                }
                FailureKind::Transport => {
                    state.health.transport_failure(failed_generation, interval);
                    self.detach_failed_generation(
                        index,
                        operation,
                        failed_generation,
                        request,
                        state,
                        super::ConnectionRetirementReason::TransportFailure,
                    )
                }
            };
            match &fence {
                FailureFence::Session(Some(origin)) => origin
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
                FailureFence::Session(None) => {
                    log::debug!(
                        "Ignoring an upstream failure without an observed transport origin"
                    );
                    None
                }
                FailureFence::Establishment => None,
            }
        };
        self.retire_if_unused(index);
        detached
    }

    fn detach_failed_generation(
        &self,
        index: usize,
        operation: OperationKind,
        generation: u64,
        request: &Mutex<AttemptState>,
        state: &mut EndpointState<Connector::Connection>,
        reason: super::ConnectionRetirementReason,
    ) -> Option<Arc<Connector::Connection>> {
        let slot = &self.catalog.endpoints[index];
        if let Some(cached) = state.connection.as_ref() {
            self.connector.close(&cached.connection);
        }
        let detached = slot.detach_failed(state, generation, reason);
        for affected in OperationKind::ALL {
            if slot.endpoint.supports(affected) {
                let circuit = &slot.operation(affected).circuit;
                circuit.open_if_unchanged(circuit.revision());
                if affected == operation {
                    self.advance_request_route(index, affected, request);
                } else {
                    let _advanced = self.catalog.route(affected).advance_if_active(index);
                }
            }
        }
        detached.map(|cached| cached.connection)
    }

    pub(super) fn note_operation_error(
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
        let detached = {
            let mut state = slot.state();
            let Some(_cached) = state
                .connection
                .as_ref()
                .filter(|cached| cached.generation == generation)
            else {
                return;
            };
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
                index,
                operation,
                generation,
                request,
                &mut state,
                super::ConnectionRetirementReason::AggregateFailure,
            )
            }).flatten()
        };
        if let Some(connection) = detached {
            slot.lifecycle.retire_detached(connection);
        }
    }

    fn advance_request_route(
        &self,
        index: usize,
        operation: OperationKind,
        request: &Mutex<AttemptState>,
    ) {
        if let Some((previous, next)) = self.catalog.route(operation).advance_if_active(index) {
            let mut request = request
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if request.route_revision == previous {
                request.route_revision = next;
            }
        }
    }

    /// Resolves recovery and updates the operation preference, then retires unused alternatives.
    ///
    /// Recovery belongs to the retained endpoint, not to a catalog revision.
    /// Request-local rejections apply only to the route the request captured.
    pub(super) fn complete_request(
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
