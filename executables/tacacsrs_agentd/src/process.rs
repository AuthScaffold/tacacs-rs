//! Process controls normalized before logger and Tokio construction.

use std::io::IsTerminal;
use std::num::NonZeroUsize;

use anyhow::Context;

use crate::cli::{Cli, HostIntegrationMode};
use crate::log_writer::{self, LogWriterGuard};

pub(crate) struct ProcessOptions {
    pub(crate) worker_threads: NonZeroUsize,
    pub(crate) host_integration: HostIntegrationMode,
    pub(crate) logging: Logging,
}

pub(crate) enum Logging {
    Standard {
        verbose: u8,
    },
    Explicit {
        filter: String,
        style: env_logger::WriteStyle,
    },
}

impl ProcessOptions {
    pub(crate) fn from_cli(cli: &Cli) -> Self {
        Self {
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
        env_filter::Builder::new()
            .try_parse(&filter)
            .map_err(|_| anyhow::anyhow!("The configured log filter is invalid"))?;
        let style = match style {
            "auto" => env_logger::WriteStyle::Auto,
            "always" => env_logger::WriteStyle::Always,
            "never" => env_logger::WriteStyle::Never,
            _ => anyhow::bail!("The configured log style must be auto, always, or never"),
        };
        Ok(Self::Explicit { filter, style })
    }

    /// Installs the process logger.
    ///
    /// Keep the returned guard until shutdown. The host passes its captured
    /// shutdown deadline to the guard so queued records cannot delay exit.
    pub(crate) fn initialize(&self) -> anyhow::Result<Option<LogWriterGuard>> {
        match self {
            Self::Explicit { filter, style } => {
                let mut builder = env_logger::Builder::new();
                builder.parse_filters(filter);
                install(builder, *style).map(Some)
            }
            Self::Standard { verbose } => initialize_standard(*verbose),
        }
    }
}

#[cfg(all(feature = "console", tokio_unstable))]
fn initialize_standard(_verbose: u8) -> anyhow::Result<Option<LogWriterGuard>> {
    console_subscriber::init();
    Ok(None)
}

#[cfg(not(all(feature = "console", tokio_unstable)))]
fn initialize_standard(verbose: u8) -> anyhow::Result<Option<LogWriterGuard>> {
    #[cfg(feature = "console")]
    eprintln!("Tokio Console profiling is disabled. Rebuild with RUSTFLAGS=\"--cfg tokio_unstable\" to enable it.");
    let level = match verbose {
        0 => return Ok(None),
        1 => "warn",
        2 => "info",
        3 => "debug",
        _ => "trace",
    };
    let style = match std::env::var("RUST_LOG_STYLE").as_deref() {
        Ok("always") => env_logger::WriteStyle::Always,
        Ok("never") => env_logger::WriteStyle::Never,
        _ => env_logger::WriteStyle::Auto,
    };
    let builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level));
    install(builder, style).map(Some)
}

/// Routes formatted records through the non-blocking stderr writer.
fn install(
    mut builder: env_logger::Builder,
    style: env_logger::WriteStyle,
) -> anyhow::Result<LogWriterGuard> {
    let (writer, guard) = log_writer::spawn(std::io::stderr(), log_writer::LOG_QUEUE_RECORDS)
        .context("Failed to start the log output thread")?;
    builder
        .write_style(resolve_style(style))
        .target(env_logger::Target::Pipe(Box::new(writer)))
        .try_init()
        .context("Failed to initialize logging")?;
    Ok(guard)
}

/// Resolves `auto` against stderr, because `env_logger` treats `auto` as
/// `never` for a pipe target.
fn resolve_style(style: env_logger::WriteStyle) -> env_logger::WriteStyle {
    match style {
        env_logger::WriteStyle::Auto
            if std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none() =>
        {
            env_logger::WriteStyle::Always
        }
        env_logger::WriteStyle::Auto => env_logger::WriteStyle::Never,
        explicit => explicit,
    }
}
