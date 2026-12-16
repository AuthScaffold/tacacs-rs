//! Runtime routing and admission policy.

use std::num::NonZeroU32;
use std::time::Duration;

use anyhow::Context;

use crate::upstream::OperationKind;

/// Default downstream reply buffer capacity for one raw proxy connection.
pub(crate) fn default_proxy_reply_buffer() -> usize {
    usize::from(
        tacacsrs_config::tacacsrs::RuntimePolicy::default().max_proxy_sessions_per_connection,
    )
}

/// Failover behavior for one local service.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum FailoverStrategy {
    /// Return a validated `ERROR` immediately. Proven-unsent requests can be rescheduled.
    DeferredFailover,
    /// Try the next eligible server during the current request when replay is safe.
    /// Unknown outcomes stop immediately for every operation kind.
    #[default]
    OrderedSafeRetry,
}

/// A local service that sends requests through the upstream manager.
#[derive(Debug, Clone, Copy, Eq, Hash, PartialEq)]
pub enum PolicyService {
    /// The protobuf client API.
    ClientApi,
    /// The raw TACACS+ proxy.
    TacacsProxy,
}

/// Admission, queue, and work-conserving scheduling controls shared by all clients of one operation.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RequestLimits {
    max_body_length: usize,
    weight: u16,
    max_queued_requests: usize,
    max_packets_per_second: NonZeroU32,
    request_timeout: Duration,
}

impl RequestLimits {
    /// Creates validated request limits with the supplied body ceiling and scheduler weight (`1..=1024`).
    ///
    /// # Errors
    ///
    /// Returns an error if `max_body_length` is zero or exceeds the 32-bit TACACS+
    /// packet header field or platform allocation range, or if `weight` is outside `1..=1024`.
    pub fn new(max_body_length: usize, weight: u16) -> anyhow::Result<Self> {
        if max_body_length == 0 {
            anyhow::bail!("The maximum request body length must be greater than zero");
        }
        u32::try_from(max_body_length)
            .context("The maximum request body length exceeds the 32-bit TACACS+ header field")?;
        isize::try_from(max_body_length)
            .context("The maximum request body length exceeds the platform allocation limit")?;
        if !(1..=1024).contains(&weight) {
            anyhow::bail!("The operation scheduler weight must be in 1..=1024 (got {weight})");
        }
        Ok(Self {
            max_body_length,
            weight,
            max_queued_requests: tacacsrs_config::tacacsrs::Authentication::default()
                .max_queued_requests as usize,
            max_packets_per_second: NonZeroU32::new(
                tacacsrs_config::tacacsrs::Authorization::default().max_packets_per_second,
            )
            .ok_or_else(|| anyhow::anyhow!("The default packet rate must be greater than zero"))?,
            request_timeout: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::Authentication::default().request_timeout_seconds,
            )),
        })
    }

    /// Overrides the pending admission queue capacity independently of active capacity.
    ///
    /// Zero permits only immediate admission. The default is the generated YANG value.
    #[must_use]
    pub const fn with_max_queued_requests(mut self, max_queued_requests: usize) -> Self {
        self.max_queued_requests = max_queued_requests;
        self
    }

    /// Overrides the steady packet rate and one-second burst ceiling on a prepared policy.
    ///
    /// # Errors
    /// Returns an error for a zero packet rate.
    pub fn with_max_packets_per_second(
        mut self,
        max_packets_per_second: u32,
    ) -> anyhow::Result<Self> {
        self.max_packets_per_second = NonZeroU32::new(max_packets_per_second).ok_or_else(|| {
            anyhow::anyhow!("The maximum packets per second must be greater than zero")
        })?;
        Ok(self)
    }

    /// Overrides the total request budget on a prepared policy.
    ///
    /// # Errors
    /// Returns an error for a zero budget or an unsupported clock range.
    pub fn with_request_timeout(mut self, timeout: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(!timeout.is_zero(), "The request timeout must be greater than zero");
        tacacsrs_networking::RequestDeadline::after(timeout)?;
        self.request_timeout = timeout;
        Ok(self)
    }

    /// Returns the total budget captured before admission.
    #[must_use]
    pub const fn request_timeout(self) -> Duration {
        self.request_timeout
    }

    /// Returns the maximum encoded TACACS+ body length.
    #[must_use]
    pub const fn max_body_length(self) -> usize {
        self.max_body_length
    }

    /// Returns the work-conserving Smooth WRR scheduler weight (`1..=1024`).
    #[must_use]
    pub const fn weight(self) -> u16 {
        self.weight
    }

    /// Returns the maximum pending admission reservations, excluding active requests.
    #[must_use]
    pub const fn max_queued_requests(self) -> usize {
        self.max_queued_requests
    }

    /// Returns the steady upstream packet rate and one-second burst ceiling.
    #[must_use]
    pub const fn max_packets_per_second(self) -> NonZeroU32 {
        self.max_packets_per_second
    }
}

/// Operation limits shared by IPC and proxy clients.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct OperationPolicies {
    authentication: RequestLimits,
    authorization: RequestLimits,
    accounting: RequestLimits,
}

impl OperationPolicies {
    /// Creates operation-specific admission policies.
    #[must_use]
    pub const fn new(
        authentication: RequestLimits,
        authorization: RequestLimits,
        accounting: RequestLimits,
    ) -> Self {
        Self {
            authentication,
            authorization,
            accounting,
        }
    }

    /// Returns the limits for an operation.
    #[must_use]
    pub const fn get(&self, operation: OperationKind) -> RequestLimits {
        match operation {
            OperationKind::Authentication => self.authentication,
            OperationKind::Authorization => self.authorization,
            OperationKind::Accounting => self.accounting,
        }
    }
}

impl Default for OperationPolicies {
    fn default() -> Self {
        RuntimePolicy::default().operations
    }
}

/// Admission limits for one supervised configuration candidate.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RuntimeCandidateLimits {
    pub(crate) timeout: Duration,
    pub(crate) requests: u64,
    pub(crate) material_bytes: u64,
}

impl RuntimeCandidateLimits {
    fn from_yang(policy: &tacacsrs_config::tacacsrs::CandidatePreparation) -> Self {
        Self {
            timeout: Duration::from_secs(u64::from(policy.timeout_seconds)),
            requests: u64::from(policy.max_resolution_requests),
            material_bytes: u64::from(policy.max_retained_material_bytes),
        }
    }

    /// Returns the maximum time from admission to commit.
    #[must_use]
    pub const fn timeout(self) -> Duration {
        self.timeout
    }

    /// Returns the maximum number of attempted resolver slots.
    #[must_use]
    pub const fn max_resolution_requests(self) -> u64 {
        self.requests
    }

    /// Returns the maximum decoded configuration payload charge.
    #[must_use]
    pub const fn max_retained_material_bytes(self) -> u64 {
        self.material_bytes
    }
}

impl Default for RuntimeCandidateLimits {
    fn default() -> Self {
        Self::from_yang(&tacacsrs_config::tacacsrs::CandidatePreparation::default())
    }
}

/// Complete live policy for the local TACACS+ services.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RuntimePolicy {
    client_api_failover_strategy: FailoverStrategy,
    tacacs_proxy_failover_strategy: FailoverStrategy,
    connect_preflight: tacacsrs_networking::ConnectPreflight,
    operations: OperationPolicies,
    authentication_prompt_idle_timeout: Duration,
    max_upstream_packets_per_second: NonZeroU32,
    max_packet_body_length: NonZeroU32,
    max_proxy_sessions_per_connection: usize,
    proxy_frame_read_timeout: Duration,
    failover_recovery_interval: Duration,
    upstream_connection_idle_timeout: Duration,
    shutdown_timeout: Duration,
    source_stale_timeout: Duration,
    credential_stale_timeout: Duration,
    credential_refresh_interval: Duration,
    candidate_limits: RuntimeCandidateLimits,
}

impl RuntimePolicy {
    fn from_validated_yang(policy: &tacacsrs_config::tacacsrs::RuntimePolicy) -> Self {
        let authentication = policy.authentication.clone().unwrap_or_default();
        let authorization = policy.authorization.clone().unwrap_or_default();
        let accounting = policy.accounting.clone().unwrap_or_default();
        Self {
            client_api_failover_strategy: strategy_from_yang(policy.client_api_failover_strategy),
            candidate_limits: RuntimeCandidateLimits::from_yang(
                &policy.candidate_preparation.clone().unwrap_or_default(),
            ),
            tacacs_proxy_failover_strategy: strategy_from_yang(
                policy.tacacs_proxy_failover_strategy,
            ),
            connect_preflight: preflight_from_yang(policy.connect_preflight),
            operations: OperationPolicies::new(
                RequestLimits {
                    max_body_length: authentication.max_body_length as usize,
                    weight: authentication.weight,
                    max_queued_requests: authentication.max_queued_requests as usize,
                    max_packets_per_second: NonZeroU32::new(authentication.max_packets_per_second)
                        .unwrap_or(NonZeroU32::MIN),
                    request_timeout: Duration::from_secs(u64::from(
                        authentication.request_timeout_seconds,
                    )),
                },
                RequestLimits {
                    max_body_length: authorization.max_body_length as usize,
                    weight: authorization.weight,
                    max_queued_requests: authorization.max_queued_requests as usize,
                    max_packets_per_second: NonZeroU32::new(authorization.max_packets_per_second)
                        .unwrap_or(NonZeroU32::MIN),
                    request_timeout: Duration::from_secs(u64::from(
                        authorization.request_timeout_seconds,
                    )),
                },
                RequestLimits {
                    max_body_length: accounting.max_body_length as usize,
                    weight: accounting.weight,
                    max_queued_requests: accounting.max_queued_requests as usize,
                    max_packets_per_second: NonZeroU32::new(accounting.max_packets_per_second)
                        .unwrap_or(NonZeroU32::MIN),
                    request_timeout: Duration::from_secs(u64::from(
                        accounting.request_timeout_seconds,
                    )),
                },
            ),
            authentication_prompt_idle_timeout: Duration::from_secs(u64::from(
                authentication.prompt_idle_timeout_seconds,
            )),
            max_upstream_packets_per_second: NonZeroU32::new(
                policy.max_upstream_packets_per_second,
            )
            .unwrap_or(NonZeroU32::MIN),
            max_packet_body_length: NonZeroU32::new(policy.max_packet_body_length)
                .unwrap_or(NonZeroU32::MIN),
            max_proxy_sessions_per_connection: usize::from(
                policy.max_proxy_sessions_per_connection,
            ),
            proxy_frame_read_timeout: Duration::from_secs(u64::from(
                policy.proxy_frame_read_timeout_seconds,
            )),
            failover_recovery_interval: Duration::from_secs(u64::from(
                policy.failover_recovery_interval_seconds,
            )),
            upstream_connection_idle_timeout: Duration::from_secs(u64::from(
                policy.upstream_connection_idle_timeout_seconds,
            )),
            shutdown_timeout: Duration::from_secs(u64::from(policy.shutdown_timeout_seconds)),
            source_stale_timeout: Duration::from_secs(u64::from(
                policy.source_stale_timeout_seconds,
            )),
            credential_stale_timeout: Duration::from_secs(u64::from(
                policy.credential_stale_timeout_seconds,
            )),
            credential_refresh_interval: Duration::from_secs(u64::from(
                policy.credential_refresh_interval_seconds,
            )),
        }
    }

    /// Creates a validated runtime policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the recovery interval is zero.
    pub fn new(
        client_api_failover_strategy: FailoverStrategy,
        tacacs_proxy_failover_strategy: FailoverStrategy,
        operations: OperationPolicies,
        failover_recovery_interval: Duration,
    ) -> anyhow::Result<Self> {
        if failover_recovery_interval.is_zero() {
            anyhow::bail!("The failover recovery interval must be greater than zero");
        }
        let defaults = tacacsrs_config::tacacsrs::RuntimePolicy::default();
        let max_operation_body = OperationKind::ALL
            .into_iter()
            .map(|operation| u32::try_from(operations.get(operation).max_body_length))
            .collect::<Result<Vec<_>, _>>()
            .context("An operation body limit exceeds the 32-bit TACACS+ header field")?
            .into_iter()
            .max()
            .unwrap_or(defaults.max_packet_body_length);
        let max_packet_body_length =
            NonZeroU32::new(defaults.max_packet_body_length.max(max_operation_body)).ok_or_else(
                || anyhow::anyhow!("The default packet body limit must be greater than zero"),
            )?;
        Ok(Self {
            client_api_failover_strategy,
            candidate_limits: RuntimeCandidateLimits::default(),
            tacacs_proxy_failover_strategy,
            connect_preflight: preflight_from_yang(defaults.connect_preflight),
            operations,
            authentication_prompt_idle_timeout: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::Authentication::default().prompt_idle_timeout_seconds,
            )),
            max_upstream_packets_per_second: NonZeroU32::new(
                defaults.max_upstream_packets_per_second,
            )
            .ok_or_else(|| {
                anyhow::anyhow!("The default upstream packet rate must be greater than zero")
            })?,
            max_packet_body_length,
            max_proxy_sessions_per_connection: usize::from(
                defaults.max_proxy_sessions_per_connection,
            ),
            proxy_frame_read_timeout: Duration::from_secs(u64::from(
                defaults.proxy_frame_read_timeout_seconds,
            )),
            failover_recovery_interval,
            upstream_connection_idle_timeout: Duration::from_secs(u64::from(
                defaults.upstream_connection_idle_timeout_seconds,
            )),
            shutdown_timeout: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::RuntimePolicy::default().shutdown_timeout_seconds,
            )),
            source_stale_timeout: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::RuntimePolicy::default().source_stale_timeout_seconds,
            )),
            credential_stale_timeout: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::RuntimePolicy::default()
                    .credential_stale_timeout_seconds,
            )),
            credential_refresh_interval: Duration::from_secs(u64::from(
                tacacsrs_config::tacacsrs::RuntimePolicy::default()
                    .credential_refresh_interval_seconds,
            )),
        })
    }

    /// Returns the failover strategy for a local service.
    #[must_use]
    pub const fn failover_strategy(&self, service: PolicyService) -> FailoverStrategy {
        match service {
            PolicyService::ClientApi => self.client_api_failover_strategy,
            PolicyService::TacacsProxy => self.tacacs_proxy_failover_strategy,
        }
    }

    /// Applies the service's server-error policy to the route's dispatch limit.
    pub(crate) fn failover_plan(
        &self,
        service: PolicyService,
        attempt_limit: usize,
    ) -> tacacsrs_networking::retry::FailoverPlan {
        let plan = tacacsrs_networking::retry::FailoverPlan::new(attempt_limit.max(1));
        match self.failover_strategy(service) {
            FailoverStrategy::DeferredFailover => plan.defer_server_errors(),
            FailoverStrategy::OrderedSafeRetry => plan,
        }
    }

    /// Returns the shared admission limits for an operation.
    #[must_use]
    pub const fn limits(&self, operation: OperationKind) -> RequestLimits {
        self.operations.get(operation)
    }

    /// Projects the three per-operation scheduler weights into a validated [`tacacsrs_networking::OperationWeights`].
    #[must_use]
    pub fn operation_weights(&self) -> tacacsrs_networking::OperationWeights {
        tacacsrs_networking::OperationWeights::new(
            self.limits(OperationKind::Authentication).weight(),
            self.limits(OperationKind::Authorization).weight(),
            self.limits(OperationKind::Accounting).weight(),
        )
        .unwrap_or_default()
    }

    /// Overrides the aggregate upstream packet rate and one-second burst ceiling.
    ///
    /// # Errors
    /// Returns an error for a zero packet rate.
    pub fn with_max_upstream_packets_per_second(
        mut self,
        max_upstream_packets_per_second: u32,
    ) -> anyhow::Result<Self> {
        self.max_upstream_packets_per_second = NonZeroU32::new(max_upstream_packets_per_second)
            .ok_or_else(|| {
                anyhow::anyhow!("The maximum upstream packets per second must be greater than zero")
            })?;
        Ok(self)
    }

    /// Returns the aggregate upstream packet rate and one-second burst ceiling.
    #[must_use]
    pub const fn max_upstream_packets_per_second(&self) -> NonZeroU32 {
        self.max_upstream_packets_per_second
    }

    /// Overrides the maximum TACACS+ packet body length accepted by frame readers.
    ///
    /// # Errors
    /// Returns an error if `max_packet_body_length` is zero, exceeds the platform
    /// allocation limit, or is smaller than an operation's `max_body_length`.
    pub fn with_max_packet_body_length(
        mut self,
        max_packet_body_length: u32,
    ) -> anyhow::Result<Self> {
        let limit = NonZeroU32::new(max_packet_body_length).ok_or_else(|| {
            anyhow::anyhow!("The maximum packet body length must be greater than zero")
        })?;
        isize::try_from(limit.get())
            .context("The maximum packet body length exceeds the platform allocation limit")?;
        let limit_usize = limit.get() as usize;
        for operation in OperationKind::ALL {
            let body = self.operations.get(operation).max_body_length();
            anyhow::ensure!(
                body <= limit_usize,
                "The {} maximum body length ({body}) must not exceed the maximum packet body length ({max_packet_body_length})",
                operation.name()
            );
        }
        self.max_packet_body_length = limit;
        Ok(self)
    }

    /// Returns the maximum TACACS+ packet body length accepted by frame readers.
    #[must_use]
    pub const fn max_packet_body_length(&self) -> NonZeroU32 {
        self.max_packet_body_length
    }

    /// Overrides the maximum concurrent active sessions on one single-connect proxy connection.
    ///
    /// # Errors
    /// Returns an error if `max_sessions` is zero or exceeds `u16::MAX`.
    pub fn with_max_proxy_sessions_per_connection(
        mut self,
        max_sessions: usize,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            max_sessions > 0,
            "The maximum proxy sessions per connection must be greater than zero"
        );
        u16::try_from(max_sessions)
            .context("The maximum proxy sessions per connection exceeds u16::MAX")?;
        self.max_proxy_sessions_per_connection = max_sessions;
        Ok(self)
    }

    /// Returns the maximum concurrent active sessions on one single-connect proxy connection.
    #[must_use]
    pub const fn max_proxy_sessions_per_connection(&self) -> usize {
        self.max_proxy_sessions_per_connection
    }

    /// Overrides the frame and idle read timeout for downstream TACACS+ proxy connections.
    ///
    /// # Errors
    /// Returns an error for a zero timeout or an unsupported clock range.
    pub fn with_proxy_frame_read_timeout(mut self, timeout: Duration) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !timeout.is_zero(),
            "The proxy frame read timeout must be greater than zero"
        );
        tacacsrs_networking::RequestDeadline::after(timeout)?;
        self.proxy_frame_read_timeout = timeout;
        Ok(self)
    }

    /// Returns the frame and idle read timeout for downstream TACACS+ proxy connections.
    #[must_use]
    pub const fn proxy_frame_read_timeout(&self) -> Duration {
        self.proxy_frame_read_timeout
    }

    /// Overrides the idle wait budget for one downstream authentication `CONTINUE` packet.
    ///
    /// # Errors
    /// Returns an error for a zero timeout or an unsupported clock range.
    pub fn with_authentication_prompt_idle_timeout(
        mut self,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !timeout.is_zero(),
            "The authentication prompt idle timeout must be greater than zero"
        );
        tacacsrs_networking::RequestDeadline::after(timeout)?;
        self.authentication_prompt_idle_timeout = timeout;
        Ok(self)
    }

    /// Returns the idle wait budget for one downstream authentication `CONTINUE` packet.
    #[must_use]
    pub const fn authentication_prompt_idle_timeout(&self) -> Duration {
        self.authentication_prompt_idle_timeout
    }

    /// Returns the interval before a failed route receives one recovery trial.
    #[must_use]
    pub const fn failover_recovery_interval(&self) -> Duration {
        self.failover_recovery_interval
    }

    /// Returns how long an unbound, non-preferred upstream connection stays cached.
    #[must_use]
    pub const fn upstream_connection_idle_timeout(&self) -> Duration {
        self.upstream_connection_idle_timeout
    }

    /// Returns the graceful teardown budget captured when shutdown starts.
    #[must_use]
    pub const fn shutdown_timeout(&self) -> Duration {
        self.shutdown_timeout
    }

    /// Returns the grace interval captured when applied source configuration becomes stale.
    #[must_use]
    pub const fn source_stale_timeout(&self) -> Duration {
        self.source_stale_timeout
    }

    /// Returns the grace interval captured when referenced credentials become stale.
    #[must_use]
    pub const fn credential_stale_timeout(&self) -> Duration {
        self.credential_stale_timeout
    }

    /// Returns the maximum scheduled delay between provider refresh attempts.
    #[must_use]
    pub const fn credential_refresh_interval(&self) -> Duration {
        self.credential_refresh_interval
    }

    /// Overrides the connection preflight policy for accounting-capable upstreams.
    #[must_use]
    pub const fn with_connect_preflight(
        mut self,
        connect_preflight: tacacsrs_networking::ConnectPreflight,
    ) -> Self {
        self.connect_preflight = connect_preflight;
        self
    }

    /// Returns the connection preflight policy for accounting-capable upstreams.
    #[must_use]
    pub const fn connect_preflight(&self) -> tacacsrs_networking::ConnectPreflight {
        self.connect_preflight
    }

    /// Returns admission limits derived from the canonical candidate policy.
    #[must_use]
    pub const fn candidate_limits(&self) -> RuntimeCandidateLimits {
        self.candidate_limits
    }
}

impl Default for RuntimePolicy {
    fn default() -> Self {
        Self::from_validated_yang(&tacacsrs_config::tacacsrs::RuntimePolicy::default())
    }
}

impl TryFrom<&tacacsrs_config::tacacsrs::RuntimePolicy> for RuntimePolicy {
    type Error = anyhow::Error;

    fn try_from(policy: &tacacsrs_config::tacacsrs::RuntimePolicy) -> Result<Self, Self::Error> {
        tacacsrs_config::policy::validate_runtime_policy(policy)?;
        Ok(Self::from_validated_yang(policy))
    }
}

const fn strategy_from_yang(
    strategy: tacacsrs_config::tacacsrs::FailoverStrategy,
) -> FailoverStrategy {
    match strategy {
        tacacsrs_config::tacacsrs::FailoverStrategy::DeferredFailover => {
            FailoverStrategy::DeferredFailover
        }
        tacacsrs_config::tacacsrs::FailoverStrategy::OrderedSafeRetry => {
            FailoverStrategy::OrderedSafeRetry
        }
    }
}

const fn preflight_from_yang(
    preflight: tacacsrs_config::tacacsrs::ConnectPreflight,
) -> tacacsrs_networking::ConnectPreflight {
    match preflight {
        tacacsrs_config::tacacsrs::ConnectPreflight::Disabled => {
            tacacsrs_networking::ConnectPreflight::Disabled
        }
        tacacsrs_config::tacacsrs::ConnectPreflight::AccountingWatchdog => {
            tacacsrs_networking::ConnectPreflight::AccountingWatchdog
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_uses_safe_limits_and_ordered_retry() {
        let policy = RuntimePolicy::default();

        assert_eq!(
            policy.failover_strategy(PolicyService::ClientApi),
            FailoverStrategy::OrderedSafeRetry
        );
        assert_eq!(
            policy
                .limits(OperationKind::Authentication)
                .max_body_length(),
            4 * 1024
        );
        assert_eq!(
            policy
                .limits(OperationKind::Authorization)
                .max_body_length(),
            16 * 1024
        );
        assert_eq!(policy.limits(OperationKind::Accounting).weight(), 1);
        assert_eq!(policy.limits(OperationKind::Authentication).weight(), 4);
        assert_eq!(policy.limits(OperationKind::Authorization).weight(), 2);
        assert_eq!(
            policy
                .limits(OperationKind::Authentication)
                .max_packets_per_second()
                .get(),
            128
        );
        assert_eq!(
            policy
                .limits(OperationKind::Authorization)
                .max_packets_per_second()
                .get(),
            256
        );
        assert_eq!(
            policy
                .limits(OperationKind::Accounting)
                .max_packets_per_second()
                .get(),
            512
        );
        assert_eq!(policy.max_upstream_packets_per_second().get(), 512);
        assert_eq!(policy.max_packet_body_length().get(), 65536);
        assert_eq!(policy.max_proxy_sessions_per_connection(), 64);
        assert_eq!(policy.proxy_frame_read_timeout(), Duration::from_secs(15));
        assert_eq!(policy.authentication_prompt_idle_timeout(), Duration::from_secs(120));
    }

    #[test]
    fn request_limits_reject_zero_and_excessive_values() {
        assert!(RequestLimits::new(0, 1).is_err());
        assert!(RequestLimits::new(1, 0).is_err());
        assert!(RequestLimits::new(131_072, 1).is_ok());
        #[cfg(target_pointer_width = "64")]
        assert!(RequestLimits::new(usize::try_from(u32::MAX).unwrap() + 1, 1).is_err());
        assert!(RequestLimits::new(1, 1)
            .unwrap()
            .with_max_packets_per_second(0)
            .is_err());
        assert!(RequestLimits::new(1, 1)
            .unwrap()
            .with_request_timeout(Duration::ZERO)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_max_upstream_packets_per_second(0)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_max_packet_body_length(0)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_max_packet_body_length(8192)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_max_proxy_sessions_per_connection(0)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_proxy_frame_read_timeout(Duration::ZERO)
            .is_err());
        assert!(RuntimePolicy::default()
            .with_authentication_prompt_idle_timeout(Duration::ZERO)
            .is_err());
    }

    #[test]
    fn runtime_policy_rejects_zero_recovery_interval() {
        assert!(RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::default(),
            Duration::ZERO,
        )
        .is_err());
    }

    #[test]
    fn canonical_policy_preparation_preserves_source_and_generated_defaults() {
        let source = tacacsrs_config::policy::parse_runtime_policy(
            br#"{
            "tacacsrs:runtime-policy": {
                "client-api-failover-strategy": "ordered-safe-retry",
                "connect-preflight": "accounting-watchdog",
                "authentication": {"max-queued-requests":0},
                "authorization": {"max-body-length":8192,"weight":16,"request-timeout-seconds":12},
                "accounting": {"max-queued-requests":128}
            }
        }"#,
        )
        .unwrap();
        let original = source.clone();
        let prepared = RuntimePolicy::try_from(&source).unwrap();
        assert_eq!(source, original);
        for (operation, weight, queued) in [
            (OperationKind::Authentication, 4, 0),
            (OperationKind::Authorization, 16, 256),
            (OperationKind::Accounting, 1, 128),
        ] {
            assert_eq!(prepared.limits(operation).weight(), weight);
            assert_eq!(prepared.limits(operation).max_queued_requests(), queued);
        }
        assert_eq!(
            prepared.connect_preflight(),
            tacacsrs_networking::ConnectPreflight::AccountingWatchdog
        );
        assert_eq!(
            RuntimePolicy::default().connect_preflight(),
            tacacsrs_networking::ConnectPreflight::Disabled
        );
        assert_eq!(
            prepared
                .limits(OperationKind::Authorization)
                .request_timeout(),
            Duration::from_secs(12)
        );
        assert_eq!(
            prepared
                .limits(OperationKind::Authentication)
                .request_timeout(),
            Duration::from_secs(30)
        );
        assert_eq!(
            prepared.failover_strategy(PolicyService::ClientApi),
            FailoverStrategy::OrderedSafeRetry
        );
        assert_eq!(
            prepared.failover_strategy(PolicyService::TacacsProxy),
            FailoverStrategy::OrderedSafeRetry
        );
        assert_eq!(prepared.failover_recovery_interval(), Duration::from_secs(30));
        assert_eq!(
            prepared
                .limits(OperationKind::Authentication)
                .max_body_length(),
            4096
        );
        assert_eq!(
            prepared.limits(OperationKind::Authorization),
            RequestLimits::new(8192, 16)
                .unwrap()
                .with_request_timeout(Duration::from_secs(12))
                .unwrap()
        );
        assert_eq!(prepared.limits(OperationKind::Accounting).max_body_length(), 16384);
        let mut invalid = source;
        invalid.failover_recovery_interval_seconds = 0;
        assert!(RuntimePolicy::try_from(&invalid).is_err());
    }
}
