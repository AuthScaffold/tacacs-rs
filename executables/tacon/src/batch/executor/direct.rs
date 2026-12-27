//! Direct-mode batch orchestration.
//!
//! This module selects the direct execution mode (multiplexed or dedicated),
//! establishes the backend, and delegates request scheduling and outcome
//! formatting to the shared engine in [`super::common`].

use std::time::Duration;

use tacacsrs_config::TacacsPlusServer;

use crate::backend::Backend;
use crate::connection::DirectOptions;

use super::common::{
    announce_batch, finish_empty_load_test, finish_load_test, run_batch_load_test, run_requests,
};
use super::dedicated::{connection_failure_results, establish_dedicated_backend};
use super::multiplexed::establish_multiplexed_backend;
use super::super::types::{BatchFile, BatchResult, ProfileConfig};
use super::{profile, upstreams::Upstreams};

#[derive(Clone, Copy)]
enum ExecutionMode {
    Multiplexed,
    Dedicated,
}

impl ExecutionMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Multiplexed => "Multiplexed Connections",
            Self::Dedicated => "Dedicated Connections",
        }
    }

    async fn connect(
        self,
        server: &TacacsPlusServer,
        options: &DirectOptions,
    ) -> anyhow::Result<Backend> {
        match self {
            Self::Multiplexed => establish_multiplexed_backend(server, options).await,
            Self::Dedicated => establish_dedicated_backend(server, options).await,
        }
    }
}

/// Selects the direct execution mode.
///
/// A `--dedicated` flag forces dedicated mode. Otherwise the server's
/// single-connection setting decides between the adaptive and dedicated paths.
fn determine_execution_mode(dedicated: bool, single_connection_enabled: bool) -> ExecutionMode {
    if dedicated {
        tracing::info!(
            event = "cli.batch.mode_selected",
            mode = "dedicated",
            "Dedicated mode forced by CLI flag"
        );
        return ExecutionMode::Dedicated;
    }

    if single_connection_enabled {
        ExecutionMode::Multiplexed
    } else {
        ExecutionMode::Dedicated
    }
}

/// Runs a batch file over a direct server connection.
///
/// Unless `dedicated` is `true`, the server configuration decides whether batch
/// requests use the adaptive single-connection path or dedicated streams.
///
/// # Errors
///
/// Returns an error if the connection fails or if a load test records a failure.
pub(crate) async fn execute_batch(
    server: &TacacsPlusServer,
    dedicated: bool,
    batch: &BatchFile,
    options: &DirectOptions,
    profile: Option<ProfileConfig<'_>>,
) -> anyhow::Result<BatchResult> {
    let planned = batch.planned_requests()?;
    let mode = determine_execution_mode(dedicated, server.single_connection);
    announce_batch(batch, mode.label(), planned, profile.is_some());

    if let Some(profile) = profile {
        let levels = profile::levels(&profile, planned)?;
        let upstreams = match profile.diagnostics_endpoint {
            #[cfg(target_os = "linux")]
            Some(endpoint) => Upstreams::connect_agent(endpoint).await?,
            #[cfg(not(target_os = "linux"))]
            Some(_) => anyhow::bail!("Agent diagnostics are supported only on Linux"),
            None => Upstreams::Direct,
        };
        let backend = mode.connect(server, options).await?;
        return profile::run(&backend, batch, planned, &profile, &levels, Some(upstreams)).await;
    }
    if planned == 0 && batch.metadata.load_test.is_some() {
        return finish_empty_load_test();
    }

    if batch.requests.is_empty() {
        return Ok(BatchResult::Requests {
            results: vec![],
            peak: 0,
            duration: Duration::ZERO,
        });
    }

    if let Some(load_config) = &batch.metadata.load_test {
        let backend = mode.connect(server, options).await?;
        return finish_load_test(
            run_batch_load_test(&backend, &batch.requests, load_config, planned).await,
        );
    }

    let request_count = batch.requests.len();
    tracing::info!(
        event = "cli.batch.processing",
        request_count,
        parallel = batch.metadata.parallel,
        mode = mode.label(),
        "Processing direct batch requests"
    );

    match mode.connect(server, options).await {
        Ok(backend) => Ok(run_requests(&backend, &batch.requests, batch.metadata.parallel).await),
        Err(error) if matches!(mode, ExecutionMode::Dedicated) => Ok(BatchResult::Requests {
            results: connection_failure_results(&batch.requests, &error),
            peak: 0,
            duration: Duration::ZERO,
        }),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::{determine_execution_mode, ExecutionMode};

    #[test]
    fn dedicated_flag_forces_dedicated_mode() {
        assert!(matches!(determine_execution_mode(true, true), ExecutionMode::Dedicated));
        assert!(matches!(determine_execution_mode(true, false), ExecutionMode::Dedicated));
    }

    #[test]
    fn single_connection_selects_multiplexed_when_not_forced() {
        assert!(matches!(determine_execution_mode(false, true), ExecutionMode::Multiplexed));
        assert!(matches!(determine_execution_mode(false, false), ExecutionMode::Dedicated));
    }
}
