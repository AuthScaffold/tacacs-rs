//! Optional atomic loopback-row registration, separate from read-only discovery.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use dill::component;
use tokio::time::Instant;

use tacacsrs_lifecycle::{
    async_trait, BoxError, HealthCheck, HealthCheckContext, HealthCheckResult, HealthRegistry,
    HostedService, ShutdownSignal, POLL_INTERVAL,
};

use tacacsrs_config::tacacsrs::LocalServices;

use crate::environment::{Environment, LoopbackSettings, SourceSettings};

const KEY: &str = "TACPLUS_SERVER|127.0.0.1";

/// Health check group that must be healthy before [`LoopbackRegistrar`] writes
/// the loopback server row.
pub const REGISTRATION_READINESS_GROUP: &str = "kubesonic-registration-readiness";

/// The latest outcome of the loopback registrar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RegistrationState {
    /// The registrar has not completed a ConfigDB operation.
    Starting = 0,
    /// The loopback row is absent, and the registrar waits for readiness.
    WaitingForReadiness = 1,
    /// The loopback row is present.
    Registered = 2,
    /// The latest ConfigDB operation of the registrar failed.
    Unavailable = 3,
    /// Another writer owns a loopback row with a different port or priority.
    ///
    /// The registrar does not change this row. SONiC can send traffic to an
    /// endpoint other than the local proxy.
    Conflict = 4,
}

/// Shares the latest [`RegistrationState`] with health checks.
///
/// The registrar writes the state after each ConfigDB operation. A reader gets
/// the state without I/O.
#[derive(Debug, Default)]
pub struct RegistrationStatus(AtomicU8);

impl RegistrationStatus {
    /// Returns the latest state.
    #[must_use]
    pub fn state(&self) -> RegistrationState {
        match self.0.load(Ordering::Acquire) {
            1 => RegistrationState::WaitingForReadiness,
            2 => RegistrationState::Registered,
            3 => RegistrationState::Unavailable,
            4 => RegistrationState::Conflict,
            _ => RegistrationState::Starting,
        }
    }

    fn set(&self, state: RegistrationState) {
        self.0.store(state as u8, Ordering::Release);
    }

    /// Returns the secret-free health result of the latest state.
    ///
    /// A registered row is healthy. A registrar that starts or waits for
    /// readiness is degraded. A ConfigDB failure or a conflicting row is
    /// unhealthy.
    #[must_use]
    pub fn health(&self) -> HealthCheckResult {
        match self.state() {
            RegistrationState::Starting => HealthCheckResult::degraded()
                .with_description("The registrar has not completed a ConfigDB operation."),
            RegistrationState::WaitingForReadiness => HealthCheckResult::degraded()
                .with_description("The registrar waits for readiness before it adds the row."),
            RegistrationState::Registered => {
                HealthCheckResult::healthy().with_description("The loopback row is present.")
            }
            RegistrationState::Unavailable => HealthCheckResult::unhealthy()
                .with_description("The latest ConfigDB operation of the registrar failed."),
            RegistrationState::Conflict => HealthCheckResult::unhealthy()
                .with_description("A loopback row with a different port or priority exists."),
        }
    }
}

#[async_trait]
impl HealthCheck for RegistrationStatus {
    async fn check(&self, _: &HealthCheckContext) -> Result<HealthCheckResult, BoxError> {
        Ok(self.health())
    }
}

/// Validated inputs for the optional loopback registrar.
#[derive(Clone, Debug)]
pub struct RegistrarSettings {
    /// ConfigDB connection settings.
    pub source: SourceSettings,
    /// Priority of the registered row.
    pub priority: u16,
    /// Port of the local TACACS+ proxy.
    pub port: u16,
    /// Delay between two repair attempts with unchanged readiness.
    pub retry_interval: Duration,
}

/// Returns registrar settings when registration is enabled.
///
/// # Errors
/// Returns an error when registration is enabled with an invalid priority or
/// without an enabled TCP proxy on `127.0.0.1` with a nonzero port.
pub fn registration_settings(input: &Environment) -> anyhow::Result<Option<RegistrarSettings>> {
    if !input.loopback.enabled {
        return Ok(None);
    }
    Ok(Some(RegistrarSettings {
        source: input.source.clone(),
        priority: input.loopback.priority,
        port: registration_port(&input.loopback, &input.local_services)?,
        retry_interval: input.loopback.retry_interval,
    }))
}

/// Validates enabled registration inputs and returns the proxy port.
pub(crate) fn registration_port(
    loopback: &LoopbackSettings,
    services: &LocalServices,
) -> anyhow::Result<u16> {
    anyhow::ensure!(
        (1..=64).contains(&loopback.priority),
        "TACACSD_LOOPBACK_PRIORITY must be in 1..=64"
    );
    let endpoint = services
        .tacacs_proxy_endpoint
        .as_deref()
        .and_then(|value| value.parse::<SocketAddr>().ok())
        .filter(|endpoint| {
            services.tacacs_proxy_enabled
                && endpoint.ip() == Ipv4Addr::LOCALHOST
                && endpoint.port() != 0
        })
        .context(
            "Loopback registration requires an enabled TCP proxy on 127.0.0.1 with a nonzero port",
        )?;
    Ok(endpoint.port())
}

/// Hosted service that owns the optional loopback row.
///
/// Construction is inert. The service removes a stale row once, then creates
/// the row after [`REGISTRATION_READINESS_GROUP`] becomes healthy. At shutdown,
/// it removes only the row that it created and writes each outcome to
/// [`RegistrationStatus`].
#[component]
#[dill::scope(dill::Singleton)]
#[dill::interface(dyn HostedService)]
pub struct LoopbackRegistrar {
    settings: Arc<RegistrarSettings>,
    health: Arc<HealthRegistry>,
    status: Arc<RegistrationStatus>,
}

impl LoopbackRegistrar {
    /// Diagnostic name of the registrar.
    pub const NAME: &'static str = "Loopback registration";
}

#[async_trait]
impl HostedService for LoopbackRegistrar {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    async fn run(self: Arc<Self>, shutdown: ShutdownSignal) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.health.has_group(REGISTRATION_READINESS_GROUP),
            "Health group {REGISTRATION_READINESS_GROUP} requires at least one check"
        );
        let settings = &self.settings;
        let mut row =
            LoopbackRegistration::new(settings.source.clone(), settings.priority, settings.port);
        let mut initialized = false;
        let mut previous: Option<bool> = None;
        let mut last_attempt: Option<Instant> = None;
        loop {
            let assessment = tokio::select! {
                biased;
                () = shutdown.requested() => break,
                assessment = self.health.assess_group(REGISTRATION_READINESS_GROUP) => assessment,
            };
            let ready = assessment.is_healthy();
            if previous != Some(ready) {
                if !ready {
                    tracing::info!(
                        event = "kubesonic.loopback.waiting_for_readiness",
                        failed_members = %assessment.failed.join(", "),
                        "Loopback registration waiting for readiness members"
                    );
                }
                previous = Some(ready);
                last_attempt = None;
            }
            let due = last_attempt.is_none_or(|at| at.elapsed() >= settings.retry_interval);
            if due && !shutdown.is_requested() {
                last_attempt = Some(Instant::now());
                let operation = async {
                    if !initialized {
                        row.remove_stale().await?;
                        initialized = true;
                    }
                    if shutdown.is_requested() {
                        return Ok(None);
                    }
                    row.reconcile(ready).await.map(Some)
                };
                match operation.await {
                    Ok(Some(state)) => {
                        if state == RegistrationState::Conflict
                            && self.status.state() != RegistrationState::Conflict
                        {
                            tracing::warn!(
                                event = "kubesonic.loopback.conflict",
                                "Loopback ConfigDB row has a different port or priority; preserving external row"
                            );
                        }
                        self.status.set(state);
                    }
                    Ok(None) => {}
                    Err(_) => {
                        self.status.set(RegistrationState::Unavailable);
                        tracing::warn!(
                            event = "kubesonic.loopback.unavailable",
                            code = tacacsrs_logging::FaultCode::DatastoreUnavailable.as_str(),
                            "Loopback registration unavailable; scheduling retry"
                        );
                    }
                }
            }
            tokio::select! {
                biased;
                () = shutdown.requested() => break,
                () = tokio::time::sleep(POLL_INTERVAL.min(settings.retry_interval)) => {}
            }
        }
        row.cleanup()
            .await
            .context("Failed to clean up the owned loopback row")
    }
}

/// Owns only a loopback row that this instance successfully created.
pub struct LoopbackRegistration {
    source: SourceSettings,
    priority: u16,
    port: u16,
    owned: bool,
    uncertain: bool,
}

impl LoopbackRegistration {
    /// Creates a writer for an enabled, validated loopback proxy.
    #[must_use]
    pub fn new(source: SourceSettings, priority: u16, port: u16) -> Self {
        Self {
            source,
            priority,
            port,
            owned: false,
            uncertain: false,
        }
    }

    async fn command<T: redis::FromRedisValue>(&self, command: &redis::Cmd) -> anyhow::Result<T> {
        let mut connection = self.source.connect().await?;
        tokio::time::timeout(self.source.command_timeout, command.query_async(&mut connection))
            .await
            .context("Loopback registration command timed out")?
            .context("Loopback registration command failed")
    }

    /// Removes the startup row under the explicitly enabled legacy policy.
    ///
    /// # Errors
    /// Returns an error when ConfigDB cannot complete the deletion.
    pub async fn remove_stale(&self) -> anyhow::Result<()> {
        let removed: u64 = self.command(redis::cmd("DEL").arg(KEY)).await?;
        if removed > 0 {
            tracing::warn!(
                event = "kubesonic.loopback.stale_removed",
                "Removed startup loopback row under enabled registration policy"
            );
        }
        Ok(())
    }

    /// Registers or repairs a missing row only after local readiness.
    ///
    /// Returns [`RegistrationState::Registered`] when a row with the desired
    /// port and priority is present after the operation. Returns
    /// [`RegistrationState::Conflict`] when a row is present with a different
    /// Redis type, port, or priority. Returns
    /// [`RegistrationState::WaitingForReadiness`] when the row is absent.
    ///
    /// # Errors
    /// Returns an error when ConfigDB cannot complete the comparison.
    pub async fn reconcile(&mut self, ready: bool) -> anyhow::Result<RegistrationState> {
        if let Some(state) = self.compare().await? {
            anyhow::ensure!(!self.uncertain, "A previous loopback registration outcome is unknown");
            return Ok(state);
        }
        self.owned = false;
        if ready {
            self.uncertain = true;
            self.owned = self
                .command(
                    redis::cmd("EVAL")
                        .arg(REGISTER)
                        .arg(1)
                        .arg(KEY)
                        .arg(self.port)
                        .arg(self.priority),
                )
                .await?;
            self.uncertain = false;
            if self.owned {
                tracing::info!(
                    event = "kubesonic.loopback.registered",
                    port = self.port,
                    priority = self.priority,
                    "Registered ready loopback proxy in ConfigDB"
                );
                return Ok(RegistrationState::Registered);
            }
            tracing::warn!(
                event = "kubesonic.loopback.external_present",
                "Another writer created the loopback row; preserving external row"
            );
            if let Some(state) = self.compare().await? {
                return Ok(state);
            }
        }
        Ok(RegistrationState::WaitingForReadiness)
    }

    /// Compares a present row with the desired port and priority.
    ///
    /// The comparison uses read commands only, so a paused ConfigDB writer
    /// cannot block it.
    async fn compare(&self) -> anyhow::Result<Option<RegistrationState>> {
        let kind: String = self.command(redis::cmd("TYPE").arg(KEY)).await?;
        match kind.as_str() {
            "none" => return Ok(None),
            "hash" => {}
            _ => return Ok(Some(RegistrationState::Conflict)),
        }
        let fields: Vec<Option<String>> = self
            .command(redis::cmd("HMGET").arg(KEY).arg("tcp_port").arg("priority"))
            .await?;
        let desired = [Some(self.port.to_string()), Some(self.priority.to_string())];
        Ok(Some(if fields == desired {
            RegistrationState::Registered
        } else {
            RegistrationState::Conflict
        }))
    }


    /// Removes an owned row only while its complete contents remain unchanged.
    ///
    /// The row has no owner field, because SONiC defines the fields of a
    /// `TACPLUS_SERVER` row. Ownership therefore depends on the row contents.
    /// If another writer deletes the row and creates an identical row, cleanup
    /// removes that new row.
    ///
    /// # Errors
    /// Returns an error when ConfigDB cannot complete cleanup.
    pub async fn cleanup(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.uncertain,
            "Cannot confirm ownership after an uncertain loopback registration"
        );
        if self.owned {
            let removed: bool = self
                .command(
                    redis::cmd("EVAL")
                        .arg(CLEANUP)
                        .arg(1)
                        .arg(KEY)
                        .arg(self.port)
                        .arg(self.priority),
                )
                .await?;
            if !removed {
                tracing::warn!(
                    event = "kubesonic.loopback.cleanup_skipped",
                    "Owned loopback row is absent or changed; preserving external state"
                );
            }
            self.owned = false;
        }
        Ok(())
    }
}

const REGISTER: &str = r"
if redis.call('EXISTS', KEYS[1]) ~= 0 then return 0 end
redis.call('HSET', KEYS[1], 'tcp_port', ARGV[1], 'priority', ARGV[2])
return 1
";

const CLEANUP: &str = r"
if redis.call('TYPE', KEYS[1]).ok ~= 'hash' then return 0 end
if redis.call('HLEN', KEYS[1]) ~= 2 then return 0 end
if redis.call('HGET', KEYS[1], 'tcp_port') ~= ARGV[1] then return 0 end
if redis.call('HGET', KEYS[1], 'priority') ~= ARGV[2] then return 0 end
return redis.call('DEL', KEYS[1])
";
