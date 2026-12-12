//! Connection-generation failure evidence and endpoint-wide reconnect backoff.

use std::time::Duration;

use tokio::time::Instant;

use super::OperationKind;
use super::diagnostics::{
    CompletedResultSnapshot, OperationFailureKind, OperationFailureSnapshot, ReconnectBlockReason,
    ReconnectSnapshot,
};

/// Independent operation evidence prevents one request type from retiring a transport.
const MIN_AGGREGATE_OPERATIONS: usize = 2;

/// Initial backoff after an unproductive connection failure or rapid flap.
const BASE_CONNECT_BACKOFF: Duration = Duration::from_millis(250);

/// Minimum connection age with completed exchanges required to clear flap history.
const MIN_STABLE_CONNECTION_AGE: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct EndpointHealth {
    generation: u64,
    connected_at: Option<Instant>,
    transport_epoch: Option<u64>,
    failures: [Option<FailureEvidence>; 3],
    completed: Option<(Instant, OperationKind)>,
    consecutive_connect_failures: u64,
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

impl EndpointHealth {
    fn connect_ready(&self, now: Instant) -> bool {
        self.reconnect_after.is_none_or(|deadline| now >= deadline)
            && (!self.refresh_required || self.next_refresh.is_none_or(|deadline| now >= deadline))
    }
}

impl EndpointHealth {
    pub(super) fn snapshot(
        &self,
        now: Instant,
        interval: Duration,
        epoch: Option<u64>,
    ) -> HealthSnapshot {
        let state = self;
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
                consecutive_connect_failures: state.consecutive_connect_failures,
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
        self.connect_ready(Instant::now())
    }

    pub(super) fn begin_connect(&mut self, generation: u64, interval: Duration) -> bool {
        let state = self;
        let now = Instant::now();
        if !state.connect_ready(now) {
            return false;
        }
        if state.refresh_required {
            state.next_refresh = Some(now + interval);
            state.refresh_required = false;
        }
        state.generation = generation;
        state.connected_at = Some(now);
        state.transport_epoch = None;
        state.failures.fill(None);
        state.completed = None;
        state.reconnect_after = None;
        true
    }

    /// Records a transport or establishment failure and returns the applied backoff cooldown.
    ///
    /// When a previously productive connection drops (`completed.is_some()` with
    /// no active flap streak, or after surviving `MIN_STABLE_CONNECTION_AGE`), one
    /// immediate replacement attempt is permitted (`Duration::ZERO`) while operation
    /// circuits still prefer any healthy backup server. If the cold connection or
    /// replacement fails without completing an exchange (or flaps again within
    /// `MIN_STABLE_CONNECTION_AGE`), exponential backoff (`250ms..=interval`) applies.
    pub(super) fn transport_failure(&mut self, generation: u64, interval: Duration) -> Duration {
        let state = self;
        if state.generation != generation {
            return Duration::ZERO;
        }
        let now = Instant::now();
        if interval.is_zero() {
            state.reconnect_after = None;
            return Duration::ZERO;
        }
        let lived_stably = state
            .connected_at
            .is_some_and(|at| now.saturating_duration_since(at) >= MIN_STABLE_CONNECTION_AGE);
        let was_productive =
            state.completed.is_some() && (state.consecutive_connect_failures == 0 || lived_stably);

        if was_productive {
            state.consecutive_connect_failures = 1;
            state.reconnect_after = None;
            Duration::ZERO
        } else {
            state.consecutive_connect_failures =
                state.consecutive_connect_failures.saturating_add(1);
            #[allow(clippy::cast_possible_truncation)]
            let shift = state.consecutive_connect_failures.saturating_sub(1).min(16) as u32;
            let multiplier = 1_u64 << shift;
            let raw_ms = u64::try_from(BASE_CONNECT_BACKOFF.as_millis())
                .unwrap_or(250)
                .saturating_mul(multiplier);
            let cooldown = Duration::from_millis(raw_ms).min(interval);
            state.reconnect_after = Some(now + cooldown);
            cooldown
        }
    }

    pub(super) fn transport_epoch(&self) -> Option<u64> {
        self.transport_epoch
    }

    pub(super) fn operation_failure(
        &mut self,
        generation: u64,
        epoch: Option<u64>,
        operation: OperationKind,
        kind: OperationFailureKind,
        supported: [bool; 3],
        interval: Duration,
    ) -> Option<[Option<(OperationFailureKind, u64)>; 3]> {
        let state = self;
        if state.generation != generation || epoch.is_none() || state.refresh_required {
            return None;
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
            let mut summary = [None; 3];
            for (index, eligible) in supported.into_iter().enumerate() {
                if eligible {
                    if let Some(failure) = state.failures[index] {
                        #[allow(clippy::cast_possible_truncation)]
                        let age_ms = now
                            .saturating_duration_since(failure.at)
                            .as_millis()
                            .min(u128::from(u64::MAX)) as u64;
                        summary[index] = Some((failure.kind, age_ms));
                    }
                }
            }
            Some(summary)
        } else {
            None
        }
    }

    pub(super) fn completed(
        &mut self,
        generation: u64,
        epoch: Option<u64>,
        operation: OperationKind,
    ) {
        let state = self;
        if state.generation == generation {
            let now = Instant::now();
            state.transport_epoch = epoch;
            state.failures.fill(None);
            state.completed = Some((now, operation));
            if state
                .connected_at
                .is_some_and(|at| now.saturating_duration_since(at) >= MIN_STABLE_CONNECTION_AGE)
            {
                state.consecutive_connect_failures = 0;
            }
        }
    }
}
