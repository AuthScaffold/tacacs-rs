//! Registered application profiles.
//!
//! Each profile parses its CLI or environment controls before Tokio starts,
//! performing no filesystem or network I/O, and configures a
//! [`HostApplicationBuilder`] for [`tacacsrs_agent::host`].

use std::path::PathBuf;
use std::time::Duration;

use tacacsrs_agent::components::SystemdMode;
use tacacsrs_agent::{HostApplicationBuilder, PolicyInput};
use tacacsrs_config::tacacsrs::RuntimePolicy;
use tacacsrs_networking::CertificateVerification;

use crate::cli::{Cli, HostIntegrationMode};
use crate::process::ProcessOptions;
use crate::revocation;

pub(crate) struct Registration {
    pub(crate) selector: &'static str,
    pub(crate) parse: fn(Cli) -> anyhow::Result<SelectedProfile>,
}

macro_rules! source_factories {
    ($($source:ident => ($selector:literal, $configure:expr)),+ $(,)?) => {
        $(pub(crate) mod $source;)+
        pub(crate) const REGISTRATIONS: &[Registration] = &[
            $(Registration { selector: $selector, parse: $source::parse }),+
        ];
    };
}
crate::source_registry::registered_sources!(source_factories);

pub(crate) fn select(cli: Cli) -> anyhow::Result<SelectedProfile> {
    select_registered(cli, REGISTRATIONS)
}

fn select_registered(cli: Cli, registrations: &[Registration]) -> anyhow::Result<SelectedProfile> {
    let mut selected = registrations.iter().filter(|registration| {
        cli.matches.value_source(registration.selector)
            == Some(clap::parser::ValueSource::CommandLine)
    });
    let registration = selected
        .next()
        .ok_or_else(|| anyhow::anyhow!("No registered source was selected"))?;
    anyhow::ensure!(selected.next().is_none(), "Select exactly one registered source");
    (registration.parse)(cli)
}

/// Host-wide process and optional feature settings.
pub(crate) struct HostOptions {
    pub(crate) process: ProcessOptions,
    pub(crate) statistics_file: Option<PathBuf>,
    pub(crate) upstream_watchdog_interval: Option<Duration>,
    pub(crate) protected_inputs: Vec<PathBuf>,
}

/// Process options and the configured [`HostApplicationBuilder`] of one profile.
pub(crate) struct SelectedProfile {
    pub(crate) process: ProcessOptions,
    pub(crate) builder: HostApplicationBuilder,
}

impl SelectedProfile {
    /// Configures [`HostApplicationBuilder`] with the source registration and
    /// standard daemon services.
    ///
    /// # Errors
    /// Returns a source or option validation error.
    pub(crate) fn new(
        host: HostOptions,
        policy: PolicyInput,
        certificate_verification: CertificateVerification,
        configure_source: impl FnOnce(&mut HostApplicationBuilder) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let mut builder = HostApplicationBuilder::new();
        configure_source(&mut builder)?;
        builder
            .with_policy(policy)
            .with_certificate_verification(certificate_verification)
            .add_client_api()
            .add_tacacs_proxy()
            .add_invalid_source_shutdown();
        match host.process.host_integration {
            HostIntegrationMode::None => {}
            HostIntegrationMode::Auto => {
                builder.with_systemd(SystemdMode::Auto);
            }
            HostIntegrationMode::Systemd => {
                builder.with_systemd(SystemdMode::Required);
            }
        }
        revocation::add_crl_revocation(builder.services());
        if let Some(path) = host.statistics_file {
            builder.add_statistics_file(path, host.protected_inputs);
        }
        if let Some(interval) = host.upstream_watchdog_interval {
            builder.add_upstream_watchdog(interval)?;
        }
        Ok(Self {
            process: host.process,
            builder,
        })
    }

    /// Configures a CLI-driven profile using `configure_source`.
    ///
    /// # Errors
    /// Returns a source or option validation error.
    pub(crate) fn from_cli(
        cli: Cli,
        profile_name: &'static str,
        configure_source: impl FnOnce(&Cli, &mut HostApplicationBuilder) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let host = HostOptions {
            process: ProcessOptions::from_cli(&cli, profile_name),
            statistics_file: cli.statistics_file.clone(),
            upstream_watchdog_interval: cli
                .upstream_watchdog_interval_seconds
                .map(|seconds| Duration::from_secs(seconds.get())),
            protected_inputs: protected_inputs(&cli),
        };
        let policy = cli
            .runtime_policy
            .clone()
            .map_or_else(|| PolicyInput::Canonical(RuntimePolicy::default()), PolicyInput::File);
        let certificate_verification = if cli.insecure_disable_certificate_verification {
            CertificateVerification::DisabledForDevelopment
        } else {
            CertificateVerification::Required
        };
        Self::new(host, policy, certificate_verification, |builder| configure_source(&cli, builder))
    }
}

/// Returns the input files that the statistics file must not replace.
fn protected_inputs(cli: &Cli) -> Vec<PathBuf> {
    let mut protected_inputs = Vec::new();
    protected_inputs.extend(
        cli.config
            .iter()
            .chain(cli.runtime_policy.iter())
            .chain(cli.local_services.iter())
            .cloned(),
    );
    protected_inputs.extend(
        cli.client_certificate
            .iter()
            .chain(cli.client_key.iter())
            .map(PathBuf::from),
    );
    protected_inputs
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use clap::{Args, FromArgMatches, Parser};
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tokio_util::sync::CancellationToken;

    use tacacsrs_agent::components::{DatastoreSourceConfig, LocalServicesInput};
    use tacacsrs_config::source::ConfigDatastore;
    use tacacsrs_config::source::{
        ChangeNotificationMode, ConfigChange, ConfigChangeEvent, ConfigDelta, ConfigObservation,
        SourceBehavior,
    };
    use tacacsrs_config::tacacsrs::LocalServices;
    use tacacsrs_config::{
        TacacsPlus, TacacsPlusBuilder, TacacsPlusServerBuilder, TacacsPlusServerType,
    };

    use super::*;

    struct NotificationSource;

    struct NotificationSession {
        changes: mpsc::Receiver<ConfigChangeEvent>,
        worker: JoinHandle<()>,
    }

    impl Drop for NotificationSession {
        fn drop(&mut self) {
            self.worker.abort();
        }
    }

    #[async_trait]
    impl ConfigObservation for NotificationSession {
        async fn next(&mut self) -> anyhow::Result<Option<ConfigChangeEvent>> {
            Ok(self.changes.recv().await)
        }
    }

    fn snapshot() -> TacacsPlus {
        TacacsPlusBuilder::new()
            .with_server_builder(
                TacacsPlusServerBuilder::new(
                    "fixture",
                    TacacsPlusServerType::all(),
                    "127.0.0.1",
                    49,
                )
                .with_shared_secret("test-key"),
            )
            .build()
            .unwrap()
    }

    #[async_trait]
    impl ConfigDatastore for NotificationSource {
        async fn observe(&self) -> anyhow::Result<Box<dyn ConfigObservation>> {
            let (sender, changes) = mpsc::channel(2);
            let worker = tokio::spawn(async move {
                for source in [snapshot(), TacacsPlus::empty()] {
                    let config = Arc::new(source);
                    sender
                        .send(ConfigChangeEvent::Changed(ConfigChange {
                            runtime_policy: None,
                            local_services: None,
                            delta: ConfigDelta::diff(None, &config),
                            config,
                        }))
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                sender.closed().await;
            });
            Ok(Box::new(NotificationSession { changes, worker }))
        }
        fn behavior(&self) -> SourceBehavior {
            SourceBehavior::new(ChangeNotificationMode::Continuous)
        }
        async fn load(&self) -> anyhow::Result<TacacsPlus> {
            Ok(snapshot())
        }
        fn label(&self) -> &'static str {
            "registered-fixture"
        }
    }

    #[tokio::test]
    async fn added_registration_drives_background_notifications_through_shared_startup() {
        fn parse(cli: Cli) -> anyhow::Result<SelectedProfile> {
            SelectedProfile::from_cli(cli, "fixture", |_, builder| {
                builder.with_datastore_source(DatastoreSourceConfig::new(
                    Arc::new(NotificationSource),
                    LocalServicesInput::Fixed(LocalServices {
                        client_api_enabled: false,
                        tacacs_proxy_enabled: true,
                        tacacs_proxy_endpoint: Some("127.0.0.1:0".to_owned()),
                        ..LocalServices::default()
                    }),
                ));
                Ok(())
            })
        }
        let registration = Registration {
            selector: "fixture",
            parse,
        };
        let matches = crate::cli::CommonArgs::augment_args(
            clap::Command::new("fixture").arg(
                clap::Arg::new("fixture")
                    .long("fixture")
                    .action(clap::ArgAction::SetTrue),
            ),
        )
        .try_get_matches_from(["agentd", "--fixture"])
        .unwrap();
        let profile =
            select_registered(Cli::from_arg_matches(&matches).unwrap(), &[registration]).unwrap();
        let host = profile.builder.build().await.unwrap();
        let service = host.runtime().service().clone();
        let cancellation = CancellationToken::new();
        let stop = cancellation.clone();
        let monitor = tokio::spawn(async move { host.run_until(stop.cancelled()).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while service.server_count() != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            while service.server_count() != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("Registered notification must update the native catalog");
        cancellation.cancel();
        monitor.await.unwrap().unwrap();
    }

    #[test]
    fn registered_selectors_remain_exclusive_and_visible_in_help() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        let help = Cli::command().render_long_help().to_string();
        for flag in ["--server-addr", "--config", "--sonic", "--kubesonic"] {
            assert!(help.contains(flag), "Registered selector missing from help: {flag}");
        }
        for flags in [
            vec!["--sonic", "--kubesonic"],
            vec!["--config", "config.json", "--sonic"],
            vec!["--server-addr", "127.0.0.1", "--sonic"],
            vec!["--config", "config.json", "--connect-timeout-seconds", "10"],
            vec!["--config", "config.json", "--use-tls"],
            vec!["--config", "config.json", "--shared-secret", "secret"],
            vec![
                "--server-addr",
                "127.0.0.1",
                "--client-certificate",
                "client.pem",
                "--client-key",
                "client.key",
            ],
            vec![
                "--server-addr",
                "127.0.0.1",
                "--use-tls",
                "--shared-secret",
                "secret",
            ],
            vec![
                "--server-addr",
                "127.0.0.1",
                "--use-tls",
                "--psk-identity",
                "id",
                "--psk-key",
                "key",
                "--insecure-disable-certificate-verification",
            ],
            vec!["--kubesonic", "--worker-threads", "2"],
            vec!["--kubesonic", "--host-integration", "none"],
            vec!["--kubesonic", "--runtime-policy", "policy.json"],
        ] {
            assert!(Cli::try_parse_from(["agentd"].into_iter().chain(flags)).is_err());
        }
        assert!(Cli::try_parse_from(["agentd", "--kubesonic"]).is_ok());
    }

    #[tokio::test]
    async fn cancellation_drops_pending_profile_build_before_listener_binding() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Preparation(Arc<AtomicBool>);
        impl Drop for Preparation {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let directory = std::env::temp_dir().join(format!(
            "agentd-profile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("not-bound.sock");
        let cli = Cli::parse_from([
            "agentd",
            "--server-addr",
            "127.0.0.1",
            "--listen-endpoint",
            socket.to_str().unwrap(),
        ]);
        let dropped = Arc::new(AtomicBool::new(false));
        let owner = Preparation(dropped.clone());
        let (entered, started) = tokio::sync::oneshot::channel();
        let profile = SelectedProfile::from_cli(cli, "fixture", move |_, builder| {
            builder.with_source_loader(async move {
                let _owner = owner;
                entered.send(()).unwrap();
                std::future::pending().await
            });
            Ok(())
        })
        .unwrap();
        let cancellation = CancellationToken::new();
        let stop = cancellation.clone();
        let task = tokio::spawn(tacacsrs_agent::host::run_until(profile.builder, async move {
            stop.cancelled().await;
            Ok(())
        }));
        started.await.unwrap();
        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(dropped.load(Ordering::Acquire));
        assert!(!socket.exists());
        std::fs::remove_dir(directory).unwrap();
    }
}
