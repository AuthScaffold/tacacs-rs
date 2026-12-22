//! Read-only snapshots of routing policy, cached generations, and recovery eligibility.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use super::{EndpointConnector, OperationKind, RoutedClient};

/// Why a new endpoint connection cannot be attempted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectBlockReason {
    /// An actual connection failure started shared backoff.
    ConnectionBackoff,
    /// An aggregate-failure replacement already used the refresh allowance.
    RefreshCooldown,
    /// This endpoint owner no longer accepts new work.
    EndpointRetired,
}

impl ReconnectBlockReason {
    /// Returns the operational diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectionBackoff => "connection-backoff",
            Self::RefreshCooldown => "refresh-cooldown",
            Self::EndpointRetired => "endpoint-retired",
        }
    }
}

/// The role of the cached client owner, distinct from physical transport state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionCacheState {
    /// No client is cached and no captured binding remains.
    Absent,
    /// At least one operation prefers a route using this pool.
    Preferred,
    /// Captured bindings prevent unused eviction.
    Bound,
    /// The unbound client has no preferred route and is retained for reuse.
    WarmIdle,
    /// A removed or detached generation still has work draining.
    Draining,
}

impl ConnectionCacheState {
    /// Returns the operational diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Preferred => "preferred",
            Self::Bound => "bound",
            Self::WarmIdle => "warm-idle",
            Self::Draining => "draining",
        }
    }
}

/// The evidence contributed by one failed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationFailureKind {
    /// A complete, validated protocol `ERROR`.
    ServerError,
    /// The upstream exchange reached its genuine server deadline.
    ServerTimeout,
}

impl OperationFailureKind {
    /// Returns the operational diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerError => "server-error",
            Self::ServerTimeout => "server-timeout",
        }
    }
}

/// Why a cached endpoint generation entered retirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRetirementReason {
    /// Every supported operation contributed fresh failure evidence.
    AggregateFailure,
    /// An unexpected transport or connection-establishment failure occurred.
    TransportFailure,
    /// Unused retention expired.
    IdleExpiry,
    /// A published catalog removed this endpoint.
    ConfigurationRemoved,
}

impl ConnectionRetirementReason {
    /// Returns the operational diagnostic name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AggregateFailure => "aggregate-failure",
            Self::TransportFailure => "transport-failure",
            Self::IdleExpiry => "idle-expiry",
            Self::ConfigurationRemoved => "configuration-removed",
        }
    }
}

/// Fresh aggregate-failure evidence, containing no request or user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationFailureSnapshot {
    pub kind: OperationFailureKind,
    pub age: Duration,
    pub expires_in: Duration,
}

/// The most recent completed non-`ERROR` result on this generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletedResultSnapshot {
    pub operation: OperationKind,
    pub age: Duration,
}

/// The most recent retirement initiation, not the physical socket close time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionRetirementSnapshot {
    pub generation: u64,
    pub reason: ConnectionRetirementReason,
    pub age: Duration,
}

/// Eligibility for a future cold connection attempt; no attempt is scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectSnapshot {
    pub allowed: bool,
    pub blocked_by: Option<ReconnectBlockReason>,
    /// Zero means eligible now; absent means the endpoint is terminally retired.
    pub eligible_in: Option<Duration>,
    pub consecutive_connect_failures: u64,
    pub refresh_required: bool,
    pub replacement_eligible_in: Option<Duration>,
}

/// The preference, circuit, and failure evidence for one operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRoutingSnapshot {
    pub operation: OperationKind,
    pub eligible: bool,
    pub preferred: bool,
    pub circuit_revision: u64,
    pub on_hold: bool,
    pub trial_in_progress: bool,
    pub recovery_eligible_in: Option<Duration>,
    pub recent_failure: Option<OperationFailureSnapshot>,
}

/// One endpoint's policy snapshot, sampled without changing routing or timers.
///
/// Generation and cache fields refer to the client owner. Physical transport
/// details remain in the transport diagnostics. Binding counts include captured
/// bindings from draining generations of the same endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRoutingSnapshot {
    pub observed_at: SystemTime,
    pub generation: Option<u64>,
    pub shared_transport_epoch: Option<u64>,
    pub cache_state: ConnectionCacheState,
    pub bindings: usize,
    pub idle_evict_in: Option<Duration>,
    pub retirement_cutoff_in: Option<Duration>,
    pub last_retirement: Option<ConnectionRetirementSnapshot>,
    pub reconnect: ReconnectSnapshot,
    pub last_completed_result: Option<CompletedResultSnapshot>,
    pub operations: [OperationRoutingSnapshot; 3],
}

#[derive(Clone, Copy)]
pub(super) struct RetirementRecord {
    pub(super) generation: u64,
    pub(super) reason: ConnectionRetirementReason,
    pub(super) at: Instant,
}

impl<Connector: EndpointConnector> RoutedClient<Connector> {
    /// Samples configured endpoints in catalog order without claiming trials or connecting.
    ///
    /// Countdown values describe eligibility and retention at observation time.
    /// Reading them never renews a timer or initiates upstream work.
    pub fn endpoint_diagnostics(
        &self,
        recovery_interval: Duration,
    ) -> impl Iterator<Item = EndpointRoutingSnapshot> + '_ {
        self.catalog
            .endpoints
            .iter()
            .enumerate()
            .map(move |(index, slot)| {
                let state = slot.state();
                let now = Instant::now();
                let observed_at = SystemTime::now();
                let bindings = state.bindings;
                let timeout = self.runtime.idle_timeout();
                let unused = state.unused_since;
                let (mut retired, mut retirement_cutoff_in) =
                    slot.lifecycle.retirement_snapshot(now);
                if let Some(at) = slot.cutoff.get() {
                    let remaining = at.saturating_duration_since(now);
                    retired |= remaining.is_zero();
                    retirement_cutoff_in =
                        Some(retirement_cutoff_in.map_or(remaining, |pool| pool.min(remaining)));
                }
                let preferred = self.catalog.is_active_anywhere(index);
                let epoch = state
                    .connection
                    .as_ref()
                    .and_then(|cached| self.connector.shared_transport_epoch(&cached.connection));
                let health = state.health.snapshot(now, recovery_interval, epoch);
                let mut reconnect = health.reconnect;
                if retired {
                    reconnect.allowed = false;
                    reconnect.blocked_by = Some(ReconnectBlockReason::EndpointRetired);
                    reconnect.eligible_in = None;
                }
                let generation = slot.generation();
                let last_retirement =
                    state
                        .last_retirement
                        .map(|record| ConnectionRetirementSnapshot {
                            generation: record.generation,
                            reason: record.reason,
                            age: now.saturating_duration_since(record.at),
                        });
                EndpointRoutingSnapshot {
                    observed_at,
                    generation: (generation != 0).then_some(generation),
                    shared_transport_epoch: epoch,
                    cache_state: if state.connection.is_none() && bindings == 0 {
                        ConnectionCacheState::Absent
                    } else if retired
                        || retirement_cutoff_in.is_some()
                        || state.connection.is_none()
                    {
                        ConnectionCacheState::Draining
                    } else if preferred {
                        ConnectionCacheState::Preferred
                    } else if bindings != 0 {
                        ConnectionCacheState::Bound
                    } else {
                        ConnectionCacheState::WarmIdle
                    },
                    bindings,
                    idle_evict_in: state
                        .connection
                        .as_ref()
                        .filter(|_| !preferred && bindings == 0)
                        .and(unused)
                        .map(|since| timeout.saturating_sub(now.saturating_duration_since(since))),
                    retirement_cutoff_in,
                    last_retirement,
                    reconnect,
                    last_completed_result: health.completed,
                    operations: OperationKind::ALL.map(|operation| {
                        let eligible = slot.endpoint.supports(operation);
                        let preferred = self.catalog.route(operation).active_index() == Some(index);
                        let circuit = slot.circuit(operation).snapshot(now, recovery_interval);
                        OperationRoutingSnapshot {
                            operation,
                            eligible,
                            preferred,
                            circuit_revision: circuit.revision,
                            on_hold: eligible && circuit.on_hold,
                            trial_in_progress: eligible && circuit.trial_in_progress,
                            recovery_eligible_in: eligible
                                .then_some(circuit.recovery_eligible_in)
                                .flatten(),
                            recent_failure: eligible
                                .then_some(health.failures[operation.index()])
                                .flatten(),
                        }
                    }),
                }
            })
    }
}
