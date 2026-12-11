//! `HostApplicationBuilder` and `AgentHost` for dependency-injected agent applications.
//!
//! Modeled on `HostApplicationBuilder` and `Microsoft.Extensions.DependencyInjection`,
//! an application configures its bootstrap source and policy on
//! [`HostApplicationBuilder`], registers listeners, background services, and
//! health checks on [`HostApplicationBuilder::services`], builds a validated
//! [`AgentHost`] with [`HostApplicationBuilder::build`], and runs it with
//! [`AgentHost::run_until`] or [`run_until`].

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use futures_util::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use crate::components::{
    self, DatastoreSourceConfig, StatisticsFile, SystemdIntegration, SystemdMode,
    UpstreamWatchdogOptions,
};
use crate::{AgentReadinessCheck, AgentRuntime, PolicyInput};
use tacacsrs_composition::{ServiceCollection, ServiceProvider};
use tacacsrs_lifecycle::{ApplicationLifetime, ApplicationReadiness, HostedService};
use tacacsrs_networking::CertificateVerification;
use tacacsrs_provider::SourceBundle;

mod roles;
#[cfg(test)]
mod tests;

pub use roles::{ClientApiAccess, ListenerFactory, TacacsProxyAccess};

/// Configures bootstrap inputs and runtime services before building an
/// [`AgentHost`].
///
/// Callers supply one [`SourceBundle`] (directly via [`Self::with_source_bundle`],
/// asynchronously via [`Self::with_datastore_source`], or through a provider
/// registration helper on [`Self::services`]) and register optional listeners,
/// [`HostedService`] implementations, and health checks on [`Self::services`].
/// Calling [`Self::build`] resolves file-backed bootstrap configuration,
/// registers the core runtime singletons, validates the [`ServiceCollection`],
/// and constructs the listeners and hosted services without binding sockets or
/// starting background work.
pub struct HostApplicationBuilder {
    services: ServiceCollection,
    source_loader: Option<BoxFuture<'static, anyhow::Result<SourceBundle>>>,
    policy: PolicyInput,
    certificate_verification: CertificateVerification,
    systemd_mode: Option<SystemdMode>,
    statistics_loader: Option<(PathBuf, Vec<PathBuf>)>,
}

impl Default for HostApplicationBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HostApplicationBuilder {
    /// Creates a builder with an empty [`ServiceCollection`], default canonical
    /// runtime policy, and required server certificate verification.
    #[must_use]
    pub fn new() -> Self {
        Self {
            services: ServiceCollection::new(),
            source_loader: None,
            policy: PolicyInput::Canonical(tacacsrs_config::tacacsrs::RuntimePolicy::default()),
            certificate_verification: CertificateVerification::Required,
            systemd_mode: None,
            statistics_loader: None,
        }
    }

    /// Returns the [`ServiceCollection`] for registering singletons,
    /// [`HostedService`] implementations, and health checks.
    pub fn services(&mut self) -> &mut ServiceCollection {
        &mut self.services
    }

    /// Registers a prepared [`SourceBundle`].
    pub fn with_source_bundle(&mut self, source: SourceBundle) -> &mut Self {
        components::add_source_bundle(&mut self.services, source);
        self
    }

    /// Configures a [`DatastoreSourceConfig`] resolved during [`Self::build`].
    pub fn with_datastore_source(&mut self, source: DatastoreSourceConfig) -> &mut Self {
        self.with_source_loader(source.resolve())
    }

    /// Configures an asynchronous bootstrap loader returning the
    /// [`SourceBundle`] during [`Self::build`].
    pub fn with_source_loader<F>(&mut self, loader: F) -> &mut Self
    where
        F: Future<Output = anyhow::Result<SourceBundle>> + Send + 'static,
    {
        self.source_loader = Some(Box::pin(loader));
        self
    }

    /// Sets the bootstrap runtime policy input.
    pub fn with_policy(&mut self, policy: PolicyInput) -> &mut Self {
        self.policy = policy;
        self
    }

    /// Sets the upstream server certificate verification policy.
    pub fn with_certificate_verification(
        &mut self,
        verification: CertificateVerification,
    ) -> &mut Self {
        self.certificate_verification = verification;
        self
    }

    /// Configures systemd integration resolved during [`Self::build`].
    pub fn with_systemd(&mut self, mode: SystemdMode) -> &mut Self {
        self.systemd_mode = Some(mode);
        self
    }

    /// Registers the client API IPC listener.
    pub fn add_client_api(&mut self) -> &mut Self {
        components::add_client_api(&mut self.services);
        self
    }

    /// Registers the raw TACACS+ proxy listener.
    pub fn add_tacacs_proxy(&mut self) -> &mut Self {
        components::add_tacacs_proxy(&mut self.services);
        self
    }

    /// Registers automatic shutdown when an immutable source configuration is
    /// rejected.
    pub fn add_invalid_source_shutdown(&mut self) -> &mut Self {
        components::add_invalid_source_shutdown(&mut self.services);
        self
    }

    /// Registers operational statistics publication using a prepared
    /// [`StatisticsFile`].
    pub fn add_statistics(&mut self, file: StatisticsFile) -> &mut Self {
        components::add_statistics(&mut self.services, file);
        self
    }

    /// Configures operational statistics publication to `path`, canonicalizing
    /// and checking `protected_inputs` during [`Self::build`].
    pub fn add_statistics_file(
        &mut self,
        path: impl Into<PathBuf>,
        protected_inputs: Vec<PathBuf>,
    ) -> &mut Self {
        self.statistics_loader = Some((path.into(), protected_inputs));
        self
    }

    /// Validates `interval` and registers the upstream accounting watchdog.
    ///
    /// # Errors
    /// Returns the validation errors of [`UpstreamWatchdogOptions::new`].
    pub fn add_upstream_watchdog(&mut self, interval: Duration) -> anyhow::Result<&mut Self> {
        let options = UpstreamWatchdogOptions::new(interval)?;
        components::add_upstream_watchdog(&mut self.services, options);
        Ok(self)
    }

    /// Resolves bootstrap configuration, registers core runtime singletons,
    /// validates the [`ServiceCollection`], and constructs the [`AgentHost`].
    ///
    /// No listener socket binds and no background service starts during
    /// [`Self::build`].
    ///
    /// # Errors
    /// Returns an error when bootstrap configuration loading fails, no
    /// [`SourceBundle`] is registered, runtime preparation fails, dependency
    /// validation fails, or an enabled local service has no registered listener.
    pub async fn build(mut self) -> anyhow::Result<AgentHost> {
        if let Some(loader) = self.source_loader.take() {
            let bundle = loader.await?;
            components::add_source_bundle(&mut self.services, bundle);
        }
        if let Some(mode) = self.systemd_mode.take() {
            if let Some(integration) = SystemdIntegration::from_environment(mode)? {
                components::add_systemd(&mut self.services, integration);
            }
        }
        if let Some((path, protected_inputs)) = self.statistics_loader.take() {
            let protected: Vec<_> = protected_inputs.iter().map(PathBuf::as_path).collect();
            let file = StatisticsFile::prepare(&path, &protected).await?;
            components::add_statistics(&mut self.services, file);
        }
        let (runtime_policy, policy_observation) = self.policy.resolve().await?;
        let source = (*self
            .services
            .get_instance::<SourceBundle>()
            .context("Host requires a SourceBundle registration")?)
        .clone();
        let revocation = self
            .services
            .get_instance::<crate::UpstreamRevocation>()
            .map_or_else(crate::UpstreamRevocation::without_verifier, |value| (*value).clone());
        let runtime = AgentRuntime::from_resolved(
            source,
            runtime_policy,
            policy_observation,
            self.certificate_verification,
            revocation,
        )?;
        if self.services.contains::<UpstreamWatchdogOptions>() {
            runtime.service().upstream_probe().arm();
        }
        if let Some(statistics) = self.services.get_instance::<StatisticsFile>() {
            runtime.service().protect_listener_path(statistics.path())?;
        }

        let service = runtime.service();
        let lifetime = ApplicationLifetime::new();
        components::add_operational_telemetry(&mut self.services);
        self.services
            .add_instance(service.diagnostics_handle())
            .add_instance(runtime.health())
            .add_instance(ClientApiAccess {
                local_services: service.local_services(),
                handle: service.client_api_handle(),
            })
            .add_instance(TacacsProxyAccess::new(Arc::clone(service)))
            .add_instance(service.upstream_probe())
            .add_instance(runtime.local_services())
            .add_instance(runtime.runtime_policy())
            .add_instance(ApplicationReadiness::new(AgentReadinessCheck::new(runtime.health())))
            .add_instance(lifetime.clone());

        let provider = self.services.build()?;
        let listeners: Vec<_> = provider
            .get_all::<dyn ListenerFactory>()?
            .iter()
            .filter_map(|factory| factory.listener())
            .collect();
        check_listeners(&runtime, &listeners)?;
        let hosted_services = provider.hosted_services()?;
        Ok(AgentHost {
            runtime,
            services: provider,
            listeners,
            hosted_services,
            lifetime,
        })
    }
}

/// Built agent host with a validated [`ServiceProvider`], prepared runtime,
/// listeners, and hosted services.
///
/// No listener is bound and no hosted service runs until [`Self::run_until`] is
/// called.
pub struct AgentHost {
    runtime: AgentRuntime,
    services: ServiceProvider,
    listeners: Vec<Box<dyn crate::RuntimeListenerService>>,
    hosted_services: Vec<Arc<dyn HostedService>>,
    lifetime: ApplicationLifetime,
}

impl AgentHost {
    /// Returns the prepared agent runtime.
    #[must_use]
    pub fn runtime(&self) -> &AgentRuntime {
        &self.runtime
    }

    /// Returns the validated [`ServiceProvider`].
    #[must_use]
    pub fn services(&self) -> &ServiceProvider {
        &self.services
    }

    /// Returns the [`ApplicationLifetime`] injected into services.
    #[must_use]
    pub fn lifetime(&self) -> &ApplicationLifetime {
        &self.lifetime
    }

    /// Runs the agent with its listeners and hosted services until `stop`
    /// completes or a service stops [`ApplicationLifetime`].
    ///
    /// # Errors
    /// Returns the error of [`AgentRuntime::run_until`]. If the runtime stops
    /// cleanly after [`ApplicationLifetime::stop_with_error`], returns the
    /// recorded error.
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) -> anyhow::Result<()> {
        self.run_until_with_shutdown(stop, |_| async {}).await
    }

    /// Runs the agent and invokes `on_shutdown` within the captured shutdown
    /// deadline after listeners and hosted services stop.
    ///
    /// # Errors
    /// Returns the error of [`AgentRuntime::run_until_with_shutdown`], or the
    /// first error recorded on [`ApplicationLifetime::stop_with_error`].
    pub async fn run_until_with_shutdown<OnShutdown, Shutdown>(
        self,
        stop: impl Future<Output = ()> + Send,
        on_shutdown: OnShutdown,
    ) -> anyhow::Result<()>
    where
        OnShutdown: FnOnce(tokio::time::Instant) -> Shutdown + Send,
        Shutdown: Future<Output = ()> + Send,
    {
        let Self {
            runtime,
            services: _services,
            listeners,
            hosted_services,
            lifetime,
        } = self;
        let stopping = lifetime.stopping();
        let stop = async move {
            tokio::select! {
                () = stop => {}
                () = stopping.requested() => {}
            }
        };
        runtime
            .run_until_with_shutdown(stop, listeners, hosted_services, on_shutdown)
            .await?;
        lifetime.take_error().map_or(Ok(()), Err)
    }
}

fn check_listeners(
    runtime: &AgentRuntime,
    listeners: &[Box<dyn crate::RuntimeListenerService>],
) -> anyhow::Result<()> {
    let enabled = runtime.health().snapshot().enabled_services();
    for (service, label, is_enabled) in [
        (crate::RuntimeService::ClientApi, "client API", enabled.client_api()),
        (crate::RuntimeService::TacacsProxy, "TACACS+ proxy", enabled.tacacs_proxy()),
    ] {
        let count = listeners
            .iter()
            .filter(|listener| listener.service() == Some(service))
            .count();
        anyhow::ensure!(
            count <= 1,
            "Services supply {count} {label} listeners; register at most one listener for each service"
        );
        anyhow::ensure!(
            count == 1 || !is_enabled,
            "The configuration enables the {label}, and no service supplies its listener"
        );
    }
    Ok(())
}

/// Builds `builder` and runs the resulting [`AgentHost`] until `stop`
/// completes.
///
/// If `stop` completes while [`HostApplicationBuilder::build`] is still
/// running, the build future is dropped before any listener binds.
///
/// # Errors
/// Returns the error of `stop`, [`HostApplicationBuilder::build`], or the
/// agent runtime.
pub async fn run_until(
    builder: HostApplicationBuilder,
    stop: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    run_until_with_shutdown(builder, stop, |_| async {}).await
}

/// Builds `builder`, runs the [`AgentHost`] until `stop` completes, and
/// invokes `on_shutdown` within the captured shutdown deadline.
///
/// If `stop` completes during [`HostApplicationBuilder::build`], `on_shutdown`
/// is not called because runtime execution has not started.
///
/// # Errors
/// Returns the error of `stop`, [`HostApplicationBuilder::build`], or the
/// agent runtime.
pub async fn run_until_with_shutdown<OnShutdown, Shutdown>(
    builder: HostApplicationBuilder,
    stop: impl Future<Output = anyhow::Result<()>>,
    on_shutdown: OnShutdown,
) -> anyhow::Result<()>
where
    OnShutdown: FnOnce(tokio::time::Instant) -> Shutdown + Send,
    Shutdown: Future<Output = ()> + Send,
{
    let cancellation = CancellationToken::new();
    let _cancel_on_drop = cancellation.clone().drop_guard();
    let application = async {
        let host = tokio::select! {
            biased;
            () = cancellation.cancelled() => return Ok(()),
            built = builder.build() => built?,
        };
        host.run_until_with_shutdown(cancellation.cancelled(), on_shutdown)
            .await
    };
    tokio::pin!(application);
    tokio::select! {
        biased;
        signal = stop => {
            cancellation.cancel();
            signal.and(application.await)
        },
        result = &mut application => result,
    }
}
