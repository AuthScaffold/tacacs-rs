#![allow(clippy::doc_markdown)]

#[cfg(not(all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))))]
compile_error!("tacacsrs-agentd supports Linux GNU or musl only");

use anyhow::Context;
use clap::Parser;

mod cli;
mod components;
mod local_services;
mod log_writer;
mod signals;
mod source_registry;
mod profiles;
mod process;

use crate::cli::Cli;

/// Starts the central TACACS+ client service process.
///
/// The service listens on the configured local IPC endpoint. It maintains
/// persistent upstream TACACS+ connections with ordered failover. It stops in
/// an orderly manner when it receives a termination signal.
fn main() -> anyhow::Result<()> {
    let profile = profiles::select(Cli::parse())?;
    let log_output = profile.process.logging.initialize()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.process.worker_threads.get())
        .enable_all()
        .build()
        .context("Failed to build the Tokio runtime")?;

    runtime.block_on(run(profile.components, log_output))
}

async fn run(
    components: Vec<Box<dyn tacacsrs_composition::Component>>,
    log_output: Option<log_writer::LogWriterGuard>,
) -> anyhow::Result<()> {
    let signals = signals::ProcessSignals::register()?;
    tacacsrs_agent::host::run_until_with_shutdown(
        components,
        signals.wait(),
        move |deadline| async move {
            if let Some(log_output) = log_output {
                log_output.shutdown_until(deadline).await;
            }
        },
    )
    .await
}
