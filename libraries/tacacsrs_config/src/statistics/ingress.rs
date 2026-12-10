//! Process-lifetime local request outcomes and admission observations.

/// Local ingress observations owned by one manager instance, independent of server epochs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct LocalIngressStatistics {
    /// Start of this manager's counter lifetime; runtime reloads do not reset it.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "super::timestamp")]
    pub discontinuity_time: Option<std::time::SystemTime>,
    /// The six fixed client-api/tacacs-proxy and AAA operation combinations.
    #[serde(rename = "service-operation")]
    pub service_operations: Vec<IngressOperationStatistics>,
    /// Shared admission pools, one per AAA operation.
    pub admission: Vec<AdmissionStatistics>,
}

/// One local service's logical operation totals, not per-server retry attempts.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct IngressOperationStatistics {
    /// Fixed local service label: `client-api` or `tacacs-proxy`.
    pub service: String,
    /// Fixed operation label: `authentication`, `authorization`, or `accounting`.
    pub operation: String,
    /// Logical requests entering this service, counted before admission.
    ///
    /// Excludes client API conversion rejection before domain entry and proxy
    /// framing or connection-policy failures before an operation/session exists.
    #[serde(serialize_with = "super::counter64")]
    pub requests: u64,
    /// Requests not yet assigned a terminal outcome, including admission waits.
    #[serde(serialize_with = "super::counter64")]
    pub in_flight: u64,
    /// Successful terminal responses returned at the local service boundary.
    #[serde(serialize_with = "super::counter64")]
    pub successes: u64,
    /// Terminal policy denials, distinct from execution failures.
    #[serde(serialize_with = "super::counter64")]
    pub policy_denials: u64,
    /// Terminal upstream `ERROR` responses.
    #[serde(serialize_with = "super::counter64")]
    pub protocol_errors: u64,
    /// Terminal `FOLLOW` or `RESTART` responses unsupported by this service.
    #[serde(serialize_with = "super::counter64")]
    pub unsupported_responses: u64,
    /// Local execution failures, including failed downstream writes.
    #[serde(serialize_with = "super::counter64")]
    pub execution_failures: u64,
    /// Cancelled or abandoned requests without another terminal outcome.
    #[serde(serialize_with = "super::counter64")]
    pub cancelled: u64,
    /// Locally synthesized proxy `ERROR` replies completely written downstream.
    #[serde(serialize_with = "super::counter64")]
    pub local_error_replies: u64,
    /// Failed downstream writes; also counted as execution failures.
    #[serde(serialize_with = "super::counter64")]
    pub downstream_write_failures: u64,
    /// Expiries of the overall captured request deadline; may overlap terminal outcomes.
    ///
    /// Earlier per-server timeouts and admission wait expiries are excluded unless
    /// the overall request deadline has also been reached.
    #[serde(serialize_with = "super::counter64")]
    pub request_deadline_expiries: u64,
    /// Typed networking route-exhausted or no-eligible-server boundary events.
    ///
    /// May overlap terminal outcomes; individual connection failures do not count.
    #[serde(serialize_with = "super::counter64")]
    pub routing_exhaustions: u64,
}

/// Lifetime observations for one shared operation admission pool.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct AdmissionStatistics {
    /// Fixed operation label: `authentication`, `authorization`, or `accounting`.
    pub operation: String,
    /// Reserved concurrency slots, including rate waits but excluding prompt idle time.
    #[serde(serialize_with = "super::counter64")]
    pub active: u64,
    /// Current FIFO concurrency waiters, excluding rate waits.
    #[serde(serialize_with = "super::counter64")]
    pub queued: u64,
    /// Largest observed FIFO queue length during this pool's lifetime.
    #[serde(serialize_with = "super::counter64")]
    pub queue_high_watermark: u64,
    /// Requests rejected because the FIFO concurrency queue was full.
    #[serde(serialize_with = "super::counter64")]
    pub queue_full_rejections: u64,
    /// Admission capacity/deadline expiry results and cancellations after the effective deadline.
    ///
    /// Includes early rate rejection when a token cannot be acquired within the
    /// remaining budget; a counted rejection need not wait until the deadline.
    /// Scoped cleanup also records expired admission reservations and rate waits.
    #[serde(serialize_with = "super::counter64")]
    pub wait_expiries: u64,
    /// Completed FIFO waiter lifetimes, including expiry and cancellation.
    #[serde(serialize_with = "super::counter64")]
    pub queue_waits: u64,
    /// Sum of completed FIFO wait durations, each floored to microseconds.
    #[serde(serialize_with = "super::counter64")]
    pub queue_wait_microseconds: u64,
    /// Longest completed FIFO wait duration, floored to microseconds.
    #[serde(serialize_with = "super::counter64")]
    pub queue_wait_max_microseconds: u64,
}
