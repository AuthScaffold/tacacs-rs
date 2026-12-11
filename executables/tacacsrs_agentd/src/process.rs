//! Process controls normalized before logger and Tokio construction.

use std::num::NonZeroUsize;

use tacacsrs_logging::{LogWriterGuard, ProcessLogConfig, install_stderr, resolve_cli_filter};

use crate::cli::{Cli, HostIntegrationMode};

pub(crate) struct ProcessOptions {
    pub(crate) profile_name: &'static str,
    pub(crate) worker_threads: NonZeroUsize,
    pub(crate) host_integration: HostIntegrationMode,
    pub(crate) logging: Logging,
}

pub(crate) enum Logging {
    Standard { verbose: u8 },
    Explicit { filter: String },
}

impl ProcessOptions {
    pub(crate) fn from_cli(cli: &Cli, profile_name: &'static str) -> Self {
        Self {
            profile_name,
            worker_threads: cli.worker_threads,
            host_integration: cli.host_integration,
            logging: Logging::Standard {
                verbose: cli.verbose,
            },
        }
    }
}

impl Logging {
    pub(crate) fn explicit(filter: String, style: &str) -> anyhow::Result<Self> {
        tacacsrs_logging::validate_filter(&filter)?;
        if !matches!(style, "auto" | "always" | "never") {
            anyhow::bail!("The configured log style must be auto, always, or never");
        }
        Ok(Self::Explicit { filter })
    }

    /// Installs the compact JSON process logger.
    ///
    /// Keep the returned guard until shutdown. The host passes its captured
    /// shutdown deadline to the guard so queued records cannot delay exit.
    pub(crate) fn initialize(
        &self,
        profile_name: &'static str,
    ) -> anyhow::Result<Option<LogWriterGuard>> {
        match self {
            Self::Explicit { filter } => {
                let config = ProcessLogConfig::new("tacacsrs-agentd", filter.clone())
                    .with_profile(profile_name);
                install_stderr(&config).map(Some)
            }
            Self::Standard { verbose } => initialize_standard(*verbose, profile_name),
        }
    }
}

#[cfg(all(feature = "console", tokio_unstable))]
fn initialize_standard(
    _verbose: u8,
    _profile_name: &'static str,
) -> anyhow::Result<Option<LogWriterGuard>> {
    console_subscriber::init();
    Ok(None)
}

#[cfg(not(all(feature = "console", tokio_unstable)))]
fn initialize_standard(
    verbose: u8,
    profile_name: &'static str,
) -> anyhow::Result<Option<LogWriterGuard>> {
    #[cfg(feature = "console")]
    eprintln!("Tokio Console profiling is disabled. Rebuild with RUSTFLAGS=\"--cfg tokio_unstable\" to enable it.");
    let Some(filter) = resolve_cli_filter(verbose) else {
        return Ok(None);
    };
    let config = ProcessLogConfig::new("tacacsrs-agentd", filter).with_profile(profile_name);
    install_stderr(&config).map(Some)
}
