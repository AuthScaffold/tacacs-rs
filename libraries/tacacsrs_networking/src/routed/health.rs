//! Connection-generation failure evidence and endpoint-wide reconnect backoff.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use super::OperationKind;
use super::diagnostics::{
    CompletedResultSnapshot, OperationFailureKind, OperationFailureSnapshot, ReconnectBlockReason,
    ReconnectSnapshot,
};

/// Independent operation evidence prevents one request type from retiring a transport.
const MIN_AGGREGATE_OPERATIONS: usize = 2;

#[derive(Default)]
struct State {
    generation: u64,
    transport_epoch: Option<u64>,
    failures: [Option<FailureEvidence>; 3],
    completed: Option<(Instant, OperationKind)>,
    refresh_required: bool,
    next_refresh: Option<Instant>,
    reconnect_after: Option<Instant>,
}

#[derive(Clone, Copy)]
struct FailureEvidence {
    at: Instant,
    kind: OperationFailureKind,
}

pub(super) struct HealthSnapshot {
    pub(super) reconnect: ReconnectSnapshot,
    pub(super) failures: [Option<OperationFailureSnapshot>; 3],
    pub(super) completed: Option<CompletedResultSnapshot>,
}

impl State {
    fn connect_ready(&self, now: Instant) -> bool {
        self.reconnect_after.is_none_or(|deadline| now >= deadline)
            && (!self.refresh_required || self.next_refresh.is_none_or(|deadline| now >= deadline))
    }
}

#[derive(Default)]
pub(super) struct EndpointHealth {
    state: Mutex<State>,
}

impl EndpointHealth {
    pub(super) fn snapshot(
        &self,
        now: Instant,
        interval: Duration,
        epoch: Option<u64>,
    ) -> HealthSnapshot {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let backoff = state
            .reconnect_after
            .map(|at| at.saturating_duration_since(now))
            .unwrap_or_default();
        let refresh = state
            .next_refresh
            .map(|at| at.saturating_duration_since(now));
        let cooldown = if state.refresh_required {
            refresh.unwrap_or_default()
        } else {
            Duration::ZERO
        };
        let remaining = backoff.max(cooldown);
        let same_transport = epoch.is_none() || epoch == state.transport_epoch;
        HealthSnapshot {
            reconnect: ReconnectSnapshot {
                allowed: remaining.is_zero(),
                blocked_by: if remaining.is_zero() {
                    None
                } else if backoff >= cooldown {
                    Some(ReconnectBlockReason::ConnectionBackoff)
                } else {
                    Some(ReconnectBlockReason::RefreshCooldown)
                },
                eligible_in: Some(remaining),
                refresh_required: state.refresh_required,
                replacement_eligible_in: refresh,
            },
            failures: state.failures.map(|failure| {
                failure
                    .filter(|failure| {
                        same_transport && now.saturating_duration_since(failure.at) <= interval
                    })
                    .map(|failure| {
                        let age = now.saturating_duration_since(failure.at);
                        OperationFailureSnapshot {
                            kind: failure.kind,
                            age,
                            expires_in: interval.saturating_sub(age),
                        }
                    })
            }),
            completed: state
                .completed
                .filter(|_| same_transport)
                .map(|(at, operation)| CompletedResultSnapshot {
                    operation,
                    age: now.saturating_duration_since(at),
                }),
        }
    }

    pub(super) fn can_connect(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .connect_ready(Instant::now())
    }

    pub(super) fn begin_connect(&self, generation: u64, interval: Duration) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if !state.connect_ready(now) {
            return false;
        }
        if state.refresh_required {
            state.next_refresh = Some(now + interval);
            state.refresh_required = false;
        }
        state.generation = generation;
        state.transport_epoch = None;
        state.failures.fill(None);
        state.completed = None;
        state.reconnect_after = None;
        true
    }

    pub(super) fn transport_failure(&self, generation: u64, interval: Duration) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == generation {
            state.reconnect_after = Some(Instant::now() + interval);
        }
    }

    pub(super) fn operation_failure(
        &self,
        generation: u64,
        epoch: Option<u64>,
        operation: OperationKind,
        kind: OperationFailureKind,
        supported: [bool; 3],
        interval: Duration,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != generation || epoch.is_none() || state.refresh_required {
            return false;
        }
        if state.transport_epoch != epoch {
            state.transport_epoch = epoch;
            state.failures.fill(None);
            state.completed = None;
        }
        let now = Instant::now();
        state.failures[operation.index()] = Some(FailureEvidence { at: now, kind });
        let all_failed = supported.into_iter().filter(|eligible| *eligible).count()
            >= MIN_AGGREGATE_OPERATIONS
            && supported.into_iter().enumerate().all(|(index, eligible)| {
                !eligible
                    || state.failures[index]
                        .is_some_and(|failure| now.duration_since(failure.at) <= interval)
            });
        if all_failed {
            state.refresh_required = true;
        }
        all_failed
    }

    pub(super) fn completed(&self, generation: u64, epoch: Option<u64>, operation: OperationKind) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == generation {
            state.transport_epoch = epoch;
            state.failures.fill(None);
            state.completed = Some((Instant::now(), operation));
        }
    }
}
