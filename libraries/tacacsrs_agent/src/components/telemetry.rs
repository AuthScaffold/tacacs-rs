//! Periodic and shutdown flushing of lock-free failure rollup tables.

use std::sync::Arc;
use std::time::Duration;

use dill::component;
use tokio::time::MissedTickBehavior;

use crate::DiagnosticsHandle;
use crate::upstream::telemetry::DEFAULT_FAILURE_ROLLUP_WINDOW_SECS;
use tacacsrs_composition::ServiceCollection;
use tacacsrs_lifecycle::{HostedService, ShutdownSignal};

/// Registers the background failure-rollup flush service in `services`.
pub(crate) fn add_operational_telemetry(
    services: &mut ServiceCollection,
) -> &mut ServiceCollection {
    services.add_hosted_service::<OperationalTelemetryFlush>()
}

#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct OperationalTelemetryFlush {
    diagnostics: Arc<DiagnosticsHandle>,
}

impl OperationalTelemetryFlush {
    const NAME: &'static str = "Operational failure rollup flush";
}

#[async_trait::async_trait]
impl HostedService for OperationalTelemetryFlush {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        let mut ticks =
            tokio::time::interval(Duration::from_secs(DEFAULT_FAILURE_ROLLUP_WINDOW_SECS));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume the immediate initial tick so the first flush runs after one window.
        ticks.tick().await;
        loop {
            tokio::select! {
                biased;
                () = shutdown.requested() => {
                    // Final flush runs in `AgentRuntime::run_until_with_shutdown` after
                    // listeners and in-flight requests finish draining and before `on_shutdown`.
                    return Ok(());
                }
                _ = ticks.tick() => {
                    self.diagnostics
                        .flush_failure_rollups(DEFAULT_FAILURE_ROLLUP_WINDOW_SECS);
                }
            }
        }
    }
}
