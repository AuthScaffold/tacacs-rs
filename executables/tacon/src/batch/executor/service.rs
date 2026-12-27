//! Service-mode (agent IPC) batch orchestration.
//!
//! This module establishes the persistent IPC backend and delegates request
//! scheduling and outcome formatting to the shared engine in [`super::common`].

use std::str::FromStr;
use std::time::Duration;

use anyhow::Context;
use tacacsrs_ipc::{DiagnosticsClient, IpcEndpoint};

use crate::backend::{connect_service, Backend};

use super::common::{
    announce_batch, finish_empty_load_test, finish_load_test, run_batch_load_test, run_requests,
};
use super::super::types::{BatchFile, BatchResult, ProfileConfig};
use super::{profile, upstreams::Upstreams};

/// Runs a batch file through the central agent over its IPC channel.
///
/// # Errors
///
/// Returns an error if the endpoint syntax is invalid, if the service cannot
/// be reached for a non-empty batch, or if a load test records a failure.
pub(crate) async fn execute_batch_via_service(
    endpoint: &str,
    batch: &BatchFile,
    profile: Option<ProfileConfig<'_>>,
) -> anyhow::Result<BatchResult> {
    let validated = IpcEndpoint::from_str(endpoint).context("Invalid service endpoint")?;
    let planned = batch.planned_requests()?;
    announce_batch(batch, "Agent IPC", planned, profile.is_some());

    if let Some(profile) = profile {
        let levels = profile::levels(&profile, planned)?;
        let backend = Backend::Service(connect_service(endpoint).await?);
        let upstreams = if let Some(endpoint) = profile.diagnostics_endpoint {
            Some(Upstreams::connect_agent(endpoint).await?)
        } else {
            match tokio::time::timeout(
                Duration::from_secs(2),
                DiagnosticsClient::connect(validated),
            )
            .await
            {
                Ok(Ok(client)) => Some(Upstreams::Agent(client)),
                Ok(Err(error)) => {
                    println!("Upstream diagnostics unavailable: {error:#}");
                    None
                }
                Err(error) => {
                    println!("Upstream diagnostics unavailable: {error}");
                    None
                }
            }
        };
        return profile::run(&backend, batch, planned, &profile, &levels, upstreams).await;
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

    let backend = Backend::Service(connect_service(endpoint).await?);

    if let Some(load_config) = &batch.metadata.load_test {
        return finish_load_test(
            run_batch_load_test(&backend, &batch.requests, load_config, planned).await,
        );
    }

    let request_count = batch.requests.len();
    tracing::info!(
        event = "cli.batch.processing",
        request_count,
        parallel = batch.metadata.parallel,
        mode = "service",
        "Processing batch requests through central service"
    );

    Ok(run_requests(&backend, &batch.requests, batch.metadata.parallel).await)
}
