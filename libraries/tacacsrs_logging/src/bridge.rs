//! Minimal `log::Log` bridge forwarding residual third-party `log` records into `tracing`.

use log::{Level, Metadata, Record};

struct LogBridge;

static BRIDGE: LogBridge = LogBridge;

/// Installs the global `log` -> `tracing` forwarder if no `log` logger is set yet.
///
/// Ignores `SetLoggerError` if tests or another component already installed one.
pub fn install_log_bridge(max_level: log::LevelFilter) {
    if log::set_logger(&BRIDGE).is_ok() {
        log::set_max_level(max_level);
    }
}

impl log::Log for LogBridge {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let level = match metadata.level() {
            Level::Error => tracing_core::Level::ERROR,
            Level::Warn => tracing_core::Level::WARN,
            Level::Info => tracing_core::Level::INFO,
            Level::Debug => tracing_core::Level::DEBUG,
            Level::Trace => tracing_core::Level::TRACE,
        };
        tracing::level_enabled!(level)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let target = record.target();
        let args = record.args();
        match record.level() {
            Level::Error => tracing::error!(log.target = target, "{args}"),
            Level::Warn => tracing::warn!(log.target = target, "{args}"),
            Level::Info => tracing::info!(log.target = target, "{args}"),
            Level::Debug => tracing::debug!(log.target = target, "{args}"),
            Level::Trace => tracing::trace!(log.target = target, "{args}"),
        }
    }

    fn flush(&self) {}
}
