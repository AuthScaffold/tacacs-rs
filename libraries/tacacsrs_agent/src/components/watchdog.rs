//! Optional upstream watchdog that probes the TACACS+ servers on a schedule.

use std::sync::Arc;
use std::time::Duration;

use anyhow::ensure;
use dill::component;
use tokio::time::MissedTickBehavior;

use crate::{RuntimeHealth, UpstreamProbe, UpstreamProbeOutcome};
use tacacsrs_composition::ServiceCollection;
use tacacsrs_lifecycle::{HostedService, ShutdownSignal};

/// Validated probe schedule for the optional upstream accounting watchdog.
///
/// The watchdog sends one RFC 8907 accounting `WATCHDOG` record after each new
/// server set and then once in each interval. Readiness stays withdrawn until
/// the first probe result for each server set, and a failed probe withdraws
/// readiness until a later probe succeeds.
#[derive(Clone, Copy, Debug)]
pub struct UpstreamWatchdogOptions {
    interval: Duration,
}

impl UpstreamWatchdogOptions {
    /// Validates `interval` and returns the watchdog options.
    ///
    /// # Errors
    /// Returns an error when `interval` is zero or exceeds the platform clock
    /// range.
    pub fn new(interval: Duration) -> anyhow::Result<Self> {
        ensure!(!interval.is_zero(), "The upstream watchdog interval must be more than zero");
        ensure!(
            std::time::Instant::now().checked_add(interval).is_some(),
            "The upstream watchdog interval exceeds the clock range"
        );
        Ok(Self { interval })
    }

    /// Returns the validated probe interval.
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }
}

/// Registers the upstream accounting watchdog in `services`.
///
/// [`HostApplicationBuilder`](crate::host::HostApplicationBuilder) arms the
/// runtime probe before listeners bind whenever [`UpstreamWatchdogOptions`] is
/// registered.
pub fn add_upstream_watchdog(
    services: &mut ServiceCollection,
    options: UpstreamWatchdogOptions,
) -> &mut ServiceCollection {
    services
        .add_instance(options)
        .add_hosted_service::<UpstreamWatchdog>()
}

/// Maximum wait before a new probe after an inconclusive result.
///
/// An inconclusive probe leaves the readiness state unchanged. A short retry
/// keeps a pending server set from staying not ready for a full interval.
const INCONCLUSIVE_RETRY: Duration = Duration::from_secs(1);

/// Runs the upstream probes in sequence until shutdown.
#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
struct UpstreamWatchdog {
    options: Arc<UpstreamWatchdogOptions>,
    probe: Arc<UpstreamProbe>,
    health: Arc<RuntimeHealth>,
}

impl UpstreamWatchdog {
    const NAME: &'static str = "Upstream watchdog";
}

#[async_trait::async_trait]
impl HostedService for UpstreamWatchdog {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        let interval = self.options.interval();
        let mut health = self.health.subscribe();
        let mut probed_epoch = None;
        let mut ticks = tokio::time::interval(interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = shutdown.requested() => return Ok(()),
                _ = ticks.tick() => {}
                changed = health.changed() => {
                    if changed.is_err() {
                        // The runtime closed its health. Wait for shutdown.
                        shutdown.requested().await;
                        return Ok(());
                    }
                    let epoch = health.borrow_and_update().upstream_watchdog_epoch();
                    if Some(epoch) == probed_epoch {
                        continue;
                    }
                }
            }
            probed_epoch = Some(self.health.snapshot().upstream_watchdog_epoch());
            let outcome = tokio::select! {
                biased;
                () = shutdown.requested() => return Ok(()),
                outcome = self.probe.probe() => outcome,
            };
            if outcome == UpstreamProbeOutcome::Inconclusive {
                ticks.reset_after(interval.min(INCONCLUSIVE_RETRY));
            } else {
                ticks.reset();
            }
        }
    }
}
