//! Service-mode (agent IPC) batch orchestration.
//!
//! This module establishes the persistent IPC backend and delegates request
//! scheduling and outcome formatting to the shared engine in [`super::common`].

use std::str::FromStr;

use anyhow::Context;
use tacacsrs_ipc::IpcEndpoint;

use crate::backend::{connect_service, Backend};

use super::common::{
    announce_batch, finish_empty_load_test, finish_load_test, run_batch_load_test, run_requests,
};
use super::super::types::{BatchFile, BatchResult, LoadTestConfig};

/// Runs a batch file through the central agent over its IPC channel.
///
/// # Errors
///
/// Returns an error if the endpoint syntax is invalid, if the service cannot
/// be reached for a non-empty batch, or if a load test records a failure.
pub(crate) async fn execute_batch_via_service(
    endpoint: &str,
    batch: &BatchFile,
) -> anyhow::Result<BatchResult> {
    let _validated = IpcEndpoint::from_str(endpoint).context("Invalid service endpoint")?;
    announce_batch(batch);

    if batch
        .metadata
        .load_test
        .as_ref()
        .is_some_and(|config| batch.requests.is_empty() || config.repetitions == 0)
    {
        return finish_empty_load_test();
    }

    if batch.requests.is_empty() {
        return Ok(BatchResult::Requests(vec![]));
    }

    let backend = Backend::Service(connect_service(endpoint).await?);

    if let Some(load_config) = &batch.metadata.load_test {
        return run_service_load_test(&backend, batch, load_config).await;
    }

    let request_count = batch.requests.len();
    tracing::info!(
        event = "cli.batch.processing",
        request_count,
        parallel = batch.metadata.parallel,
        mode = "service",
        "Processing batch requests through central service"
    );

    Ok(BatchResult::Requests(
        run_requests(&backend, &batch.requests, batch.metadata.parallel).await,
    ))
}

/// Runs a load test through the central agent.
async fn run_service_load_test(
    backend: &Backend,
    batch: &BatchFile,
    load_config: &LoadTestConfig,
) -> anyhow::Result<BatchResult> {
    tracing::info!(
        event = "cli.load_test.started",
        mode = "service",
        repetitions = load_config.repetitions,
        max_parallel = load_config.max_parallel,
        "Service load testing mode enabled"
    );
    println!(
        "\n=== Load Testing Mode (Central Service) ===\nRepetitions: {}\nMax parallel: {}\nTotal requests: {}",
        load_config.repetitions,
        load_config.max_parallel,
        load_config.repetitions * batch.requests.len()
    );

    finish_load_test(run_batch_load_test(backend, &batch.requests, load_config).await)
}
