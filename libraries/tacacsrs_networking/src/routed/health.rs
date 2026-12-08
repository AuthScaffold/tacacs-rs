//! Connection-generation failure evidence and endpoint-wide reconnect backoff.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use super::OperationKind;

/// Independent operation evidence prevents one request type from retiring a transport.
const MIN_AGGREGATE_OPERATIONS: usize = 2;

#[derive(Default)]
struct State {
    generation: u64,
    transport_epoch: Option<u64>,
    failures: [Option<Instant>; 3],
    refresh_required: bool,
    next_refresh: Option<Instant>,
    reconnect_after: Option<Instant>,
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
        supported: [bool; 3],
        interval: Duration,
    ) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation != generation || epoch.is_none() {
            return false;
        }
        if state.transport_epoch != epoch {
            state.transport_epoch = epoch;
            state.failures.fill(None);
        }
        let now = Instant::now();
        state.failures[operation.index()] = Some(now);
        let all_failed = supported.into_iter().filter(|eligible| *eligible).count()
            >= MIN_AGGREGATE_OPERATIONS
            && supported.into_iter().enumerate().all(|(index, eligible)| {
                !eligible
                    || state.failures[index].is_some_and(|at| now.duration_since(at) <= interval)
            });
        if all_failed {
            state.refresh_required = true;
            state.failures.fill(None);
        }
        all_failed
    }

    pub(super) fn completed(&self, generation: u64, epoch: Option<u64>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.generation == generation {
            state.transport_epoch = epoch;
            state.failures.fill(None);
        }
    }
}
