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
    failed_generation: Option<(u64, Duration)>,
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

/// A shared transport can be retired only when every supported operation
/// has fresh evidence. An endpoint that supports just one operation is exempt.
fn aggregate_failures(
    failures: &[Option<FailureEvidence>; 3],
    supported: [bool; 3],
    now: Instant,
    interval: Duration,
) -> Option<[Option<(OperationFailureKind, u64)>; 3]> {
    let mut summary = [None; 3];
    let mut count = 0;
    for (index, eligible) in supported.into_iter().enumerate() {
        if !eligible {
            continue;
        }
        let failure = failures[index]?;
        let age = now.saturating_duration_since(failure.at);
        if age > interval {
            return None;
        }
        count += 1;
        summary[index] = Some((failure.kind, u64::try_from(age.as_millis()).unwrap_or(u64::MAX)));
    }
    (count >= MIN_AGGREGATE_OPERATIONS).then_some(summary)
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
        state.failed_generation = None;
        state.connected_at = None;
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
        if let Some((recorded_gen, recorded_cooldown)) = state.failed_generation {
            if recorded_gen == generation {
                return recorded_cooldown;
            }
        }
        let now = Instant::now();
        if interval.is_zero() {
            state.reconnect_after = None;
            state.failed_generation = Some((generation, Duration::ZERO));
            return Duration::ZERO;
        }
        let lived_stably = state
            .connected_at
            .is_some_and(|at| now.saturating_duration_since(at) >= MIN_STABLE_CONNECTION_AGE);
        let was_productive =
            state.completed.is_some() && (state.consecutive_connect_failures == 0 || lived_stably);

        let cooldown = if was_productive {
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
        };
        state.failed_generation = Some((generation, cooldown));
        cooldown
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
        let summary = aggregate_failures(&state.failures, supported, now, interval)?;
        state.refresh_required = true;
        Some(summary)
    }

    pub(super) fn completed(
        &mut self,
        generation: u64,
        epoch: Option<u64>,
        operation: OperationKind,
        established_at: Option<Instant>,
    ) {
        let state = self;
        if state.generation == generation {
            let now = Instant::now();
            if state.connected_at.is_none() || (epoch.is_some() && state.transport_epoch != epoch) {
                state.connected_at = Some(established_at.unwrap_or(now));
            }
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

#[cfg(test)]
mod backoff_model;

#[cfg(test)]
mod evidence_model;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_requires_all_supported_operations_through_the_exact_expiry_boundary() {
        use OperationFailureKind::{ServerError, ServerTimeout};
        let start = Instant::now();
        let interval = Duration::from_secs(2);
        let now = start + interval;
        let evidence = [
            Some(FailureEvidence {
                at: start,
                kind: ServerError,
            }),
            None,
            Some(FailureEvidence {
                at: now,
                kind: ServerTimeout,
            }),
        ];
        let pair = [true, false, true];
        assert_eq!(
            aggregate_failures(&evidence, pair, now, interval),
            Some([Some((ServerError, 2000)), None, Some((ServerTimeout, 0))])
        );
        assert!(
            aggregate_failures(&evidence, pair, now + Duration::from_nanos(1), interval).is_none()
        );
        assert!(aggregate_failures(&evidence, [true; 3], now, interval).is_none());
        assert!(aggregate_failures(&evidence, [false, false, true], now, interval).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_handshake_does_not_count_toward_one_second_stability_threshold() {
        let interval = Duration::from_secs(30);
        let mut health = EndpointHealth::default();

        // Generation 1 fails cold dial -> enters 250ms backoff (`consecutive_connect_failures == 1`).
        assert!(health.begin_connect(1, interval));
        assert_eq!(health.transport_failure(1, interval), BASE_CONNECT_BACKOFF);
        tokio::time::advance(BASE_CONNECT_BACKOFF).await;

        // Generation 2 starts connecting at t=250ms, takes 1.2s (> 1s!) to finish its TLS handshake,
        // completes one reply 50ms later, and immediately drops 10ms after that!
        assert!(health.begin_connect(2, interval));
        tokio::time::advance(Duration::from_millis(1200)).await;
        let post_handshake = Instant::now();
        tokio::time::advance(Duration::from_millis(50)).await;
        health.completed(2, Some(1), OperationKind::Authentication, Some(post_handshake));
        assert_eq!(
            health.consecutive_connect_failures, 1,
            "50ms of post-handshake life must not clear flap streak despite 1.2s handshake"
        );

        tokio::time::advance(Duration::from_millis(10)).await;
        let cooldown = health.transport_failure(2, interval);
        assert_eq!(
            cooldown,
            Duration::from_millis(500),
            "60ms post-handshake drop must escalate exponential backoff instead of zero-delay looping"
        );
        assert_eq!(health.consecutive_connect_failures, 2);

        // Once the connection genuinely lives >= 1s AFTER handshake, flap streak clears to 0!
        tokio::time::advance(cooldown).await;
        assert!(health.begin_connect(3, interval));
        let established_gen3 = Instant::now();
        tokio::time::advance(Duration::from_millis(1050)).await;
        health.completed(3, Some(2), OperationKind::Authentication, Some(established_gen3));
        assert_eq!(health.consecutive_connect_failures, 0);
    }
}
