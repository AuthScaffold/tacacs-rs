//! Process-lifetime local request outcomes and admission observations.

use super::{counter64, optional_counter64, timestamp};

/// Local ingress observations owned by one manager instance across server epochs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LocalIngressStatistics {
    /// Start of this manager's counter lifetime; runtime reloads preserve it.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "timestamp")]
    pub discontinuity_time: Option<std::time::SystemTime>,
    /// Fixed client-api and tacacs-proxy AAA operation rows.
    #[serde(rename = "service-operation")]
    pub service_operations: Vec<IngressOperationStatistics>,
    /// Shared admission pools, one per AAA operation.
    pub admission: Vec<AdmissionStatistics>,
}

/// Logical operation totals for one local service and AAA operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct IngressOperationStatistics {
    /// Fixed local service label: `client-api` or `tacacs-proxy`.
    pub service: &'static str,
    /// Fixed operation label: `authentication`, `authorization`, or `accounting`.
    pub operation: &'static str,
    /// Logical requests entering this service before admission.
    #[serde(serialize_with = "counter64")]
    pub requests: u64,
    /// Requests awaiting a terminal outcome, including admission waits.
    #[serde(serialize_with = "counter64")]
    pub in_flight: u64,
    /// Successful terminal responses completed at the local service boundary.
    #[serde(serialize_with = "counter64")]
    pub successes: u64,
    /// Terminal policy denials (`FAIL`).
    #[serde(serialize_with = "counter64")]
    pub policy_denials: u64,
    /// Terminal upstream `ERROR` responses completed at the local service boundary.
    #[serde(serialize_with = "counter64")]
    pub protocol_errors: u64,
    /// Terminal `FOLLOW` or `RESTART` responses unsupported by this service.
    #[serde(serialize_with = "counter64")]
    pub unsupported_responses: u64,
    /// Local or upstream execution failures, including failed downstream writes.
    #[serde(serialize_with = "counter64")]
    pub execution_failures: u64,
    /// Cancelled or abandoned requests without another terminal outcome.
    #[serde(serialize_with = "counter64")]
    pub cancelled: u64,
    /// Locally synthesized proxy `ERROR` replies written downstream (`None` for `client-api`).
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "optional_counter64")]
    pub local_error_replies: Option<u64>,
    /// Failed downstream proxy writes (`None` for `client-api`).
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "optional_counter64")]
    pub downstream_write_failures: Option<u64>,
}

/// Current gauges and lifetime rejection counters for one shared operation admission pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AdmissionStatistics {
    /// Fixed operation label: `authentication`, `authorization`, or `accounting`.
    pub operation: &'static str,
    /// Reserved concurrency slots, including rate waits while excluding prompt idle time.
    #[serde(serialize_with = "counter64")]
    pub active: u64,
    /// Current FIFO concurrency waiters.
    #[serde(serialize_with = "counter64")]
    pub queued: u64,
    /// Requests rejected because the FIFO concurrency queue was full.
    #[serde(serialize_with = "counter64")]
    pub queue_full_rejections: u64,
    /// Admitted requests that obtained alternate capacity after a refused wire wait.
    #[serde(serialize_with = "counter64")]
    pub capacity_spillovers: u64,
    /// Requests refused a wire wait before considering alternate servers.
    #[serde(serialize_with = "counter64")]
    pub wire_wait_refusals: u64,
    /// Rate admissions predicted to exceed the remaining request budget.
    #[serde(serialize_with = "counter64")]
    pub rate_limit_rejections: u64,
    /// Admission concurrency or rate-limit waits that expired before admission.
    #[serde(serialize_with = "counter64")]
    pub wait_expiries: u64,
}
