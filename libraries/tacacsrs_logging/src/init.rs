//! Process logger initialization, filter validation, and isolated test capture.

use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context;
use tracing_core::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::bridge::install_log_bridge;
use crate::device::{DeviceMetadataSlot, global_device_slot};
use crate::layer::CompactJsonLayer;
use crate::writer::{
    DEFAULT_LOG_QUEUE_CAPACITY, LogSink, LogWriterGuard, OverflowEnvelope, spawn_writer,
};

/// Process-level structured logging configuration.
#[derive(Debug, Clone)]
pub struct ProcessLogConfig {
    /// Executable or service name (`"tacacsrs-agentd"`, `"tacon"`, etc.).
    pub service: &'static str,
    /// Optional profile name (`"sonic"`, `"kubesonic"`, `"file"`, `"inline"`).
    pub profile: Option<&'static str>,
    /// `tracing_subscriber::EnvFilter` expression (e.g. `"info"` or `"warn,tacacsrs_networking=debug"`).
    pub filter: String,
    /// Bounded record capacity for the background writer thread.
    pub queue_capacity: usize,
}

impl ProcessLogConfig {
    /// Creates a process logging configuration with [`DEFAULT_LOG_QUEUE_CAPACITY`].
    #[must_use]
    pub fn new(service: &'static str, filter: impl Into<String>) -> Self {
        Self {
            service,
            profile: None,
            filter: filter.into(),
            queue_capacity: DEFAULT_LOG_QUEUE_CAPACITY,
        }
    }

    /// Sets the active runtime profile label included on every JSON line.
    #[must_use]
    pub const fn with_profile(mut self, profile: &'static str) -> Self {
        self.profile = Some(profile);
        self
    }
}

/// Maps `-v` count to its default filter level (`0` disables logging).
#[must_use]
pub const fn verbosity_default_filter(verbose: u8) -> Option<&'static str> {
    match verbose {
        0 => None,
        1 => Some("warn"),
        2 => Some("info"),
        3 => Some("debug"),
        _ => Some("trace"),
    }
}

/// Resolves the active filter string for CLI tools using `-v` opt-in semantics.
///
/// When `verbose == 0`, returns `None` without inspecting `RUST_LOG`. When
/// `verbose >= 1`, `RUST_LOG` overrides the `-v` default level if set and non-empty.
#[must_use]
pub fn resolve_cli_filter(verbose: u8) -> Option<String> {
    let default_level = verbosity_default_filter(verbose)?;
    match std::env::var("RUST_LOG") {
        Ok(env_filter) if !env_filter.trim().is_empty() => Some(env_filter),
        _ => Some(default_level.to_owned()),
    }
}

/// Validates an [`EnvFilter`] directive string before runtime startup.
///
/// # Errors
/// Returns an error if `filter` cannot be parsed as a valid filter directive.
pub fn validate_filter(filter: &str) -> anyhow::Result<()> {
    parse_env_filter(filter).map(|_| ())
}

fn parse_env_filter(filter: &str) -> anyhow::Result<EnvFilter> {
    EnvFilter::builder()
        .parse(filter)
        .map_err(|_| anyhow::anyhow!("The configured log filter is invalid"))
}

fn max_log_level(filter: &EnvFilter) -> log::LevelFilter {
    match filter.max_level_hint() {
        Some(tracing_core::metadata::LevelFilter::OFF) => log::LevelFilter::Off,
        Some(tracing_core::metadata::LevelFilter::ERROR) => log::LevelFilter::Error,
        Some(tracing_core::metadata::LevelFilter::WARN) => log::LevelFilter::Warn,
        Some(tracing_core::metadata::LevelFilter::INFO) => log::LevelFilter::Info,
        Some(tracing_core::metadata::LevelFilter::DEBUG) => log::LevelFilter::Debug,
        Some(tracing_core::metadata::LevelFilter::TRACE) | None => log::LevelFilter::Trace,
    }
}

/// Installs the global compact JSON logger writing to non-blocking `stderr`.
///
/// Keep the returned [`LogWriterGuard`] alive until process shutdown.
///
/// # Errors
/// Returns an error if `config.filter` is invalid, the writer thread cannot
/// start, or a global `tracing` subscriber is already installed.
pub fn install_stderr(config: &ProcessLogConfig) -> anyhow::Result<LogWriterGuard> {
    install_output(config, std::io::stderr())
}

/// Installs the global compact JSON logger writing to `output` via a non-blocking queue.
///
/// # Errors
/// Returns an error if `config.filter` is invalid, the writer thread cannot
/// start, or a global `tracing` subscriber is already installed.
pub fn install_output<W>(config: &ProcessLogConfig, output: W) -> anyhow::Result<LogWriterGuard>
where
    W: Write + Send + 'static,
{
    let env_filter = parse_env_filter(&config.filter)?;
    let log_max = max_log_level(&env_filter);
    let envelope =
        OverflowEnvelope::new(config.service, config.profile, global_device_slot().clone());
    let (writer, guard) = spawn_writer(output, config.queue_capacity, envelope.clone())
        .context("Failed to start the log output thread")?;
    let layer = CompactJsonLayer::new(writer, envelope);
    tracing_subscriber::registry()
        .with(env_filter)
        .with(layer)
        .try_init()
        .map_err(|_| anyhow::anyhow!("Failed to initialize logging"))?;
    install_log_bridge(log_max);
    Ok(guard)
}

/// Global fallback subscriber installed lazily by [`build_subscriber`] in test binaries
/// so parallel threads without a scoped `set_default` return `Interest::sometimes()`
/// (with `enabled() == false`) instead of poisoning static callsite caches with
/// `NoSubscriber`'s permanent `Interest::never()`.
struct ScopedTestFallbackSubscriber;

impl Subscriber for ScopedTestFallbackSubscriber {
    fn enabled(&self, _metadata: &tracing_core::Metadata<'_>) -> bool {
        false
    }

    fn register_callsite(
        &self,
        _metadata: &'static tracing_core::Metadata<'static>,
    ) -> tracing_core::Interest {
        tracing_core::Interest::sometimes()
    }

    fn new_span(&self, _span: &tracing_core::span::Attributes<'_>) -> tracing_core::span::Id {
        tracing_core::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing_core::span::Id, _values: &tracing_core::span::Record<'_>) {}

    fn record_follows_from(
        &self,
        _span: &tracing_core::span::Id,
        _follows: &tracing_core::span::Id,
    ) {
    }

    fn event(&self, _event: &tracing_core::Event<'_>) {}

    fn enter(&self, _span: &tracing_core::span::Id) {}

    fn exit(&self, _span: &tracing_core::span::Id) {}
}

/// Builds a standalone `tracing` subscriber writing compact JSON into `sink`.
///
/// Intended for scoped `tracing::subscriber::with_default` or `set_default`
/// assertions in unit tests.
///
/// # Errors
/// Returns an error if `filter` is invalid.
pub fn build_subscriber<W>(
    service: &'static str,
    profile: Option<&'static str>,
    filter: &str,
    device: DeviceMetadataSlot,
    sink: W,
) -> anyhow::Result<impl Subscriber + Send + Sync>
where
    W: LogSink,
{
    static FALLBACK: std::sync::Once = std::sync::Once::new();
    FALLBACK.call_once(|| {
        let _ = tracing_core::dispatcher::set_global_default(tracing_core::Dispatch::new(
            ScopedTestFallbackSubscriber,
        ));
        tracing_core::callsite::rebuild_interest_cache();
    });
    let env_filter = parse_env_filter(filter)?;
    let envelope = OverflowEnvelope::new(service, profile, device);
    Ok(tracing_subscriber::registry()
        .with(env_filter)
        .with(CompactJsonLayer::new(sink, envelope)))
}

/// In-memory buffer capturing structured JSON lines in unit and integration tests.
#[derive(Clone, Default)]
pub struct MemoryJsonCapture {
    buffer: Arc<Mutex<Vec<u8>>>,
}

impl MemoryJsonCapture {
    /// Creates an empty capture buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses every captured NDJSON line into [`serde_json::Value`] records.
    ///
    /// # Panics
    /// Panics if any captured line is not valid UTF-8 or valid JSON.
    #[must_use]
    pub fn records(&self) -> Vec<serde_json::Value> {
        let bytes = self
            .buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let text = String::from_utf8(bytes).expect("log output must be valid UTF-8");
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).expect("each log line must be valid JSON"))
            .collect()
    }
}

impl LogSink for MemoryJsonCapture {
    fn write_record(&self, buf: &[u8]) {
        self.buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
    }
}
