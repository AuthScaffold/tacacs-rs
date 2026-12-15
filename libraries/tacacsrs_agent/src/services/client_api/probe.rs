//! An in-process accounting client that publishes watchdog health.

use std::future::Future;

use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationService,
    TacacsAuthenticationType,
};
use tacacsrs_protocol::failure::{FailureCategory, FailurePhase};
use tacacsrs_protocol::failure::ServiceError;
use tacacsrs_protocol::operations::AccountingOperationResponse;

use crate::RuntimeHealthPublisher;

use super::ClientApiHandle;

/// Result of one upstream WATCHDOG probe.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum UpstreamProbeOutcome {
    /// A server returned a WATCHDOG accounting reply with any status.
    ///
    /// An error status still proves the connection, the transport security,
    /// and the shared secret, so it counts as a success.
    Succeeded,
    /// No eligible server returned a WATCHDOG accounting reply.
    Failed,
    /// Admission pressure, cancellation, or a server-set change prevented a result.
    /// The probe did not change runtime health.
    Inconclusive,
}

/// Cloneable handle that proves the upstream path with RFC 8907 WATCHDOG records.
///
/// Each probe uses client API accounting server selection and connection reuse.
/// The first valid reply ends the probe. The probe publishes its result to runtime health.
/// A failed probe adds
/// [`DegradationReason::UpstreamWatchdogFailed`](crate::DegradationReason::UpstreamWatchdogFailed)
/// and withdraws readiness. A successful probe removes this reason.
///
/// Each tick submits one accounting operation. Admission, deadlines, routing,
/// and retry before any reply use the client API policy. A result applies
/// only to the server set that was active when the probe started.
#[derive(Clone)]
pub struct UpstreamProbe {
    client: ClientApiHandle,
    health: RuntimeHealthPublisher,
}

impl UpstreamProbe {
    pub(crate) fn new(client: ClientApiHandle, health: RuntimeHealthPublisher) -> Self {
        Self { client, health }
    }

    /// Withdraws readiness until a probe has a result for the current server set.
    ///
    /// Call this method once before the runtime starts, when a host runs
    /// probes on a schedule. Without a later probe, readiness stays withdrawn.
    pub fn arm(&self) {
        self.health.arm_upstream_watchdog();
    }

    /// Sends one WATCHDOG record and publishes the result to runtime health.
    ///
    /// No eligible accounting server produces a failed probe.
    pub async fn probe(&self) -> UpstreamProbeOutcome {
        run_probe(self.client.probe_accounting(watchdog_request()), &self.health).await
    }
}

async fn run_probe(
    request: impl Future<Output = Result<AccountingOperationResponse, ServiceError>>,
    health: &RuntimeHealthPublisher,
) -> UpstreamProbeOutcome {
    // Read the epoch first. A later server-set change then discards this result.
    let initial = health.snapshot();
    let epoch = initial.upstream_watchdog_epoch();
    let was_failed = initial
        .degradation_reasons()
        .contains(&crate::DegradationReason::UpstreamWatchdogFailed);
    let mut recovered_server = None;
    let outcome = match request.await {
        Ok(response) => {
            // A strict server can reject a WATCHDOG record without a START
            // record. Its reply still proves the whole upstream path.
            tracing::debug!(
                event = "watchdog.probe.succeeded",
                server.addr = %response.server,
                status = ?response.status,
                "Upstream watchdog probe received reply"
            );
            if was_failed {
                recovered_server = Some((response.server, response.status));
            }
            UpstreamProbeOutcome::Succeeded
        }
        Err(error)
            if error.facts.category() == FailureCategory::Cancelled
                || (error.facts.phase() == FailurePhase::Admission
                    && matches!(
                        error.facts.category(),
                        FailureCategory::Overloaded | FailureCategory::Deadline
                    )) =>
        {
            tracing::debug!(
                event = "watchdog.probe.inconclusive",
                error = %error,
                "Upstream watchdog probe stopped before reaching a server"
            );
            return UpstreamProbeOutcome::Inconclusive;
        }
        Err(error) => {
            tracing::warn!(
                event = "watchdog.probe.failed",
                code = "WATCHDOG_PROBE_FAILED",
                server.addr = error.server.as_deref(),
                config_gen = error.runtime_generation,
                error = %error,
                "Upstream accounting WATCHDOG probe failed"
            );
            UpstreamProbeOutcome::Failed
        }
    };
    if health.set_upstream_watchdog_failed(epoch, outcome == UpstreamProbeOutcome::Failed) {
        if let Some((server, status)) = recovered_server {
            tracing::info!(
                event = "watchdog.probe.recovered",
                code = "WATCHDOG_PROBE_RECOVERED",
                server.addr = %server,
                status = ?status,
                "Upstream accounting WATCHDOG probe recovered; readiness restored"
            );
        }
        outcome
    } else {
        tracing::debug!("Upstream watchdog probe result belongs to a superseded server set");
        UpstreamProbeOutcome::Inconclusive
    }
}

fn watchdog_request() -> AccountingRequest {
    AccountingRequest {
        flags: TacacsAccountingFlags::WATCHDOG,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNotSet,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::MIN,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
        user: "tacacsrs-agent".to_owned(),
        port: "tacacsrs-agent".to_owned(),
        rem_address: "127.0.0.1".to_owned(),
        args: vec![
            "task_id=tacacsrs-agent-watchdog".to_owned(),
            "service=tacacsrs-agent".to_owned(),
            "watchdog=true".to_owned(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tacacsrs_config::{TacacsPlusServerBuilder, TacacsPlusServerType};

    use super::*;
    use crate::config::{
        FailoverStrategy, OperationPolicies, PolicyService, PreparedProxyPolicy, RequestLimits,
        RuntimePolicy,
    };
    use crate::services::client_api::UpstreamBridge;
    use crate::test_support::{FakeConnection, FakeConnector};
    use crate::upstream::{OperationKind, OperationRouter};
    use crate::upstream::manager::{ServiceConnector, UpstreamManager};
    use crate::{DegradationReason, EnabledServices, ListenerState, RuntimeService};

    struct Fixture {
        manager: Arc<UpstreamManager<ServiceConnector>>,
        bridge: UpstreamBridge<ServiceConnector>,
        connector: Arc<FakeConnector>,
        health: RuntimeHealthPublisher,
    }

    impl Fixture {
        fn new(names: &[&str], strategy: FailoverStrategy) -> Self {
            let connector = Arc::new(FakeConnector::new(
                names
                    .iter()
                    .map(|name| {
                        let address = format!("{name}:49");
                        (
                            address.clone(),
                            Arc::new(FakeConnection {
                                address,
                                usable: AtomicBool::new(true),
                                fail_next_request: AtomicBool::new(false),
                            }),
                        )
                    })
                    .collect::<HashMap<_, _>>(),
            ));
            let health = RuntimeHealthPublisher::new(EnabledServices::CLIENT_API);
            let limits = RequestLimits::new(1024, 1).unwrap();
            let policy = RuntimePolicy::new(
                strategy,
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap();
            let manager = Arc::new(
                UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                    names
                        .iter()
                        .map(|name| {
                            Arc::new(
                                TacacsPlusServerBuilder::new(
                                    *name,
                                    TacacsPlusServerType::all(),
                                    *name,
                                    49,
                                )
                                .build(),
                            )
                        })
                        .collect(),
                    PreparedProxyPolicy::unobfuscated(),
                    policy,
                    connector.clone(),
                    health.clone(),
                    Default::default(),
                )
                .unwrap(),
            );
            health.set_applied_configuration(true);
            health.set_eligible_server_count(names.len());
            health.set_listener(RuntimeService::ClientApi, ListenerState::Bound);
            health.arm_upstream_watchdog();
            Self {
                bridge: UpstreamBridge::new(manager.clone()),
                manager,
                connector,
                health,
            }
        }

        async fn probe(&self) -> UpstreamProbeOutcome {
            run_probe(self.bridge.probe_accounting(watchdog_request()), &self.health).await
        }
    }

    #[tokio::test]
    async fn unknown_delivery_stops_each_tick_and_the_next_tick_can_fail_over() {
        for strategy in [
            FailoverStrategy::DeferredFailover,
            FailoverStrategy::OrderedSafeRetry,
        ] {
            let fixture = Fixture::new(&["primary", "backup"], strategy);
            fixture.connector.connections["primary:49"]
                .fail_next_request
                .store(true, Ordering::Relaxed);
            assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Failed);
            assert_eq!(fixture.connector.connect_attempts_for("backup:49").await, 0);
            assert!(!fixture.health.snapshot().is_readiness_serving());
            assert!(fixture.health.snapshot().is_listening());
            assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Succeeded);
            assert!(fixture.health.snapshot().is_readiness_serving());
        }
    }

    #[tokio::test]
    async fn first_valid_error_reply_proves_reachability_under_either_strategy() {
        for strategy in [
            FailoverStrategy::DeferredFailover,
            FailoverStrategy::OrderedSafeRetry,
        ] {
            let fixture = Fixture::new(&["accounting-error", "backup"], strategy);
            fixture.connector.connections["backup:49"]
                .usable
                .store(false, Ordering::Relaxed);
            assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Succeeded);
            assert_eq!(fixture.connector.connect_attempts_for("backup:49").await, 0);
            assert!(fixture.health.snapshot().is_readiness_serving());
        }
    }

    #[tokio::test]
    async fn missing_accounting_upstream_fails_instead_of_skipping() {
        let fixture = Fixture::new(&[], FailoverStrategy::default());
        assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Failed);
        assert!(fixture
            .health
            .snapshot()
            .degradation_reasons()
            .contains(&DegradationReason::UpstreamWatchdogFailed));
    }

    #[tokio::test(start_paused = true)]
    async fn valid_probe_replies_leave_due_accounting_recovery_unchanged() {
        for primary in ["accounting-error", "primary"] {
            let fixture = Fixture::new(&[primary, "backup"], FailoverStrategy::OrderedSafeRetry);
            let router = OperationRouter::new(fixture.manager.clone(), PolicyService::ClientApi);
            let initial = router
                .capture_request(OperationKind::Accounting)
                .bind()
                .await
                .unwrap();
            initial.note_operation_failure().await;
            drop(initial);
            tokio::time::advance(Duration::from_secs(30)).await;

            assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Succeeded);

            let statistics = fixture.manager.statistics();
            let server = statistics
                .servers
                .iter()
                .find(|server| server.name == primary)
                .unwrap();
            let accounting = server
                .diagnostics
                .as_ref()
                .unwrap()
                .routing
                .iter()
                .find(|route| route.operation == "accounting")
                .unwrap();
            assert!(accounting.on_hold);
            assert!(!accounting.preferred);
            assert!(!accounting.recovery_trial_in_progress);
            assert_eq!(accounting.recovery_eligible_in_milliseconds, Some(Duration::ZERO));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn admission_pressure_is_inconclusive_without_upstream_io() {
        let fixture = Fixture::new(&["primary"], FailoverStrategy::default());
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap()
            .with_max_queued_requests(0);
        fixture.manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let routing = OperationRouter::new(fixture.manager.clone(), PolicyService::ClientApi)
            .capture_request(OperationKind::Accounting);
        let _occupied = routing
            .admit_continuation_at(1, routing.deadline())
            .await
            .unwrap();
        assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Inconclusive);
        assert_eq!(fixture.connector.connect_attempts_for("primary:49").await, 0);
        assert!(fixture
            .health
            .snapshot()
            .degradation_reasons()
            .contains(&DegradationReason::UpstreamWatchdogPending));
    }

    #[tokio::test]
    async fn old_probe_cannot_publish_health_for_a_replacement() {
        let fixture = Fixture::new(&["primary"], FailoverStrategy::default());
        let request = async {
            let response = fixture.bridge.probe_accounting(watchdog_request()).await;
            fixture
                .manager
                .reload_shared_servers(Vec::new())
                .await
                .unwrap();
            response
        };
        assert_eq!(run_probe(request, &fixture.health).await, UpstreamProbeOutcome::Inconclusive);
        assert!(fixture
            .health
            .snapshot()
            .degradation_reasons()
            .contains(&DegradationReason::UpstreamWatchdogPending));
    }

    #[tokio::test]
    async fn watchdog_failure_then_recovery_emits_structured_transition_events() {
        let capture = tacacsrs_logging::MemoryJsonCapture::new();
        let subscriber = tacacsrs_logging::build_subscriber(
            "tacacsrs-agentd",
            Some("sonic"),
            "info",
            tacacsrs_logging::DeviceMetadataSlot::default(),
            capture.clone(),
        )
        .unwrap();
        let _guard = tracing::subscriber::set_default(subscriber);

        let fixture = Fixture::new(&["primary", "backup"], FailoverStrategy::DeferredFailover);
        fixture.connector.connections["primary:49"]
            .fail_next_request
            .store(true, Ordering::Relaxed);
        assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Failed);
        assert_eq!(fixture.probe().await, UpstreamProbeOutcome::Succeeded);

        let records = capture.records();
        let failed = records
            .iter()
            .find(|r| r["event"] == "watchdog.probe.failed")
            .expect("watchdog failure must emit WARN");
        assert_eq!(failed["level"], "WARN");
        assert_eq!(failed["code"], "WATCHDOG_PROBE_FAILED");

        let recovered = records
            .iter()
            .find(|r| r["event"] == "watchdog.probe.recovered")
            .expect("watchdog recovery must emit INFO transition");
        assert_eq!(recovered["level"], "INFO");
        assert_eq!(recovered["code"], "WATCHDOG_PROBE_RECOVERED");
        assert_eq!(recovered["server"]["addr"], "backup:49");
    }
}
