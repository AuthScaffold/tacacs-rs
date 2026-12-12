//! RFC 7951 projections of networking-owned routing and connection-policy snapshots.

use std::time::{Duration, SystemTime};

use serde::{Serialize, Serializer};
use tacacsrs_networking::routed::{EndpointRoutingSnapshot, OperationRoutingSnapshot};

use super::{counter64, optional_counter64, timestamp};

fn binding_count<S: Serializer>(value: &usize, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

fn milliseconds<S: Serializer>(value: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => {
            let millis = value
                .as_nanos()
                .div_ceil(Duration::from_millis(1).as_nanos());
            let millis = u64::try_from(millis).map_err(serde::ser::Error::custom)?;
            counter64(&millis, serializer)
        }
        None => serializer.serialize_none(),
    }
}

fn observed_at<S: Serializer>(value: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
    timestamp(&Some(*value), serializer)
}

/// Measured operation preference, recovery admission, and fresh failure evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct RoutingStatus {
    pub operation: &'static str,
    pub eligible: bool,
    pub on_hold: bool,
    pub preferred: bool,
    #[serde(serialize_with = "counter64")]
    pub circuit_revision: u64,
    pub recovery_trial_in_progress: bool,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub recovery_eligible_in_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recent_failure: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub recent_failure_age_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub failure_evidence_expires_in_milliseconds: Option<Duration>,
}

impl From<OperationRoutingSnapshot> for RoutingStatus {
    fn from(value: OperationRoutingSnapshot) -> Self {
        Self {
            operation: value.operation.name(),
            eligible: value.eligible,
            on_hold: value.on_hold,
            preferred: value.preferred,
            circuit_revision: value.circuit_revision,
            recovery_trial_in_progress: value.trial_in_progress,
            recovery_eligible_in_milliseconds: value.recovery_eligible_in,
            recent_failure: value.recent_failure.map(|failure| failure.kind.as_str()),
            recent_failure_age_milliseconds: value.recent_failure.map(|failure| failure.age),
            failure_evidence_expires_in_milliseconds: value
                .recent_failure
                .map(|failure| failure.expires_in),
        }
    }
}

/// Read-only cache and cold reconnect policy; eligibility does not schedule an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConnectionPolicyDiagnostics {
    #[serde(serialize_with = "observed_at")]
    pub observed_at: SystemTime,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "optional_counter64")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "optional_counter64")]
    pub shared_transport_epoch: Option<u64>,
    pub cache_state: &'static str,
    #[serde(serialize_with = "binding_count")]
    pub bindings: usize,
    pub cold_reconnect_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_reconnect_blocked_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub reconnect_eligible_in_milliseconds: Option<Duration>,
    #[serde(serialize_with = "counter64")]
    pub consecutive_connect_failures: u64,
    pub refresh_required: bool,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub replacement_eligible_in_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub idle_evict_in_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub retirement_cutoff_in_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "optional_counter64")]
    pub last_retired_generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_retirement_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub last_retirement_age_milliseconds: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_completed_operation: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "milliseconds")]
    pub last_completed_result_age_milliseconds: Option<Duration>,
}

impl From<EndpointRoutingSnapshot> for ConnectionPolicyDiagnostics {
    fn from(value: EndpointRoutingSnapshot) -> Self {
        Self {
            observed_at: value.observed_at,
            generation: value.generation,
            shared_transport_epoch: value.shared_transport_epoch,
            cache_state: value.cache_state.as_str(),
            bindings: value.bindings,
            cold_reconnect_allowed: value.reconnect.allowed,
            cold_reconnect_blocked_by: value.reconnect.blocked_by.map(|reason| reason.as_str()),
            reconnect_eligible_in_milliseconds: value.reconnect.eligible_in,
            consecutive_connect_failures: value.reconnect.consecutive_connect_failures,
            refresh_required: value.reconnect.refresh_required,
            replacement_eligible_in_milliseconds: value.reconnect.replacement_eligible_in,
            idle_evict_in_milliseconds: value.idle_evict_in,
            retirement_cutoff_in_milliseconds: value.retirement_cutoff_in,
            last_retired_generation: value.last_retirement.map(|retired| retired.generation),
            last_retirement_reason: value.last_retirement.map(|retired| retired.reason.as_str()),
            last_retirement_age_milliseconds: value.last_retirement.map(|retired| retired.age),
            last_completed_operation: value
                .last_completed_result
                .map(|result| result.operation.name()),
            last_completed_result_age_milliseconds: value
                .last_completed_result
                .map(|result| result.age),
        }
    }
}

#[cfg(test)]
mod tests {
    use tacacsrs_networking::routed::{
        ConnectionCacheState, OperationFailureKind, OperationFailureSnapshot, OperationKind,
        ReconnectBlockReason, ReconnectSnapshot,
    };

    use super::*;

    fn snapshot() -> EndpointRoutingSnapshot {
        EndpointRoutingSnapshot {
            observed_at: SystemTime::UNIX_EPOCH,
            generation: Some(u64::MAX),
            shared_transport_epoch: None,
            cache_state: ConnectionCacheState::Absent,
            bindings: 0,
            idle_evict_in: None,
            retirement_cutoff_in: None,
            last_retirement: None,
            reconnect: ReconnectSnapshot {
                allowed: false,
                blocked_by: Some(ReconnectBlockReason::ConnectionBackoff),
                eligible_in: Some(Duration::from_nanos(1)),
                consecutive_connect_failures: 2,
                refresh_required: false,
                replacement_eligible_in: None,
            },
            last_completed_result: None,
            operations: OperationKind::ALL.map(|operation| OperationRoutingSnapshot {
                operation,
                eligible: true,
                preferred: false,
                circuit_revision: 7,
                on_hold: true,
                trial_in_progress: false,
                recovery_eligible_in: Some(Duration::ZERO),
                recent_failure: Some(OperationFailureSnapshot {
                    kind: OperationFailureKind::ServerError,
                    age: Duration::from_secs(2),
                    expires_in: Duration::from_micros(500),
                }),
            }),
        }
    }

    #[test]
    fn routing_json_preserves_uint64s_omits_absent_values_and_rounds_countdowns_up() {
        let snapshot = snapshot();
        let route =
            serde_json::to_value(RoutingStatus::from(snapshot.operations[0].clone())).unwrap();
        assert_eq!(route["circuit-revision"], "7");
        assert_eq!(route["recovery-eligible-in-milliseconds"], "0");
        assert_eq!(route["recent-failure"], "server-error");
        assert_eq!(route["recent-failure-age-milliseconds"], "2000");
        assert_eq!(route["failure-evidence-expires-in-milliseconds"], "1");
        let policy = serde_json::to_value(ConnectionPolicyDiagnostics::from(snapshot)).unwrap();
        assert_eq!(policy["generation"], u64::MAX.to_string());
        assert_eq!(policy["cold-reconnect-allowed"], false);
        assert_eq!(policy["cold-reconnect-blocked-by"], "connection-backoff");
        assert_eq!(policy["reconnect-eligible-in-milliseconds"], "1");
        assert!(policy.get("idle-evict-in-milliseconds").is_none());
        assert!(policy.get("shared-transport-epoch").is_none());
        assert!(policy.get("last-retirement-reason").is_none());
    }

    #[test]
    fn unsupported_duration_ranges_fail_serialization_explicitly() {
        let mut policy = ConnectionPolicyDiagnostics::from(snapshot());
        policy.reconnect_eligible_in_milliseconds = Some(Duration::MAX);
        assert!(serde_json::to_value(policy).is_err());
    }
}
