use std::future::Future;
use std::num::NonZeroUsize;
use std::time::Instant;

use futures::future::join_all;
use futures::stream::{self, StreamExt};

use tacacsrs_protocol::operations::{
    AccountingOperationResponse,
    AuthorizationAuthenticationContext as ProtocolAuthenticationContext, AuthorizationOperation,
    AuthorizationOperationResponse, OperationOutcome,
};

use crate::backend::Backend;
use crate::commands::accounting::accounting_operation;

use super::super::metrics::{InFlight, ReplyLatency, WindowProgress, per_second};
use super::super::report::print_load_test_summary;
use super::super::types::{
    AuthorizationAuthenticationContext, AuthorizationRequest, BatchFile, BatchRequest, BatchResult,
    LoadTestConfig, LoadTestResult, RequestFailure, RequestResult,
};

/// Builds an [`AuthorizationOperation`] from a batch authorization request.
pub(super) fn authorization_operation(
    request: &AuthorizationRequest,
) -> anyhow::Result<AuthorizationOperation> {
    let context = match request.authentication_context {
        AuthorizationAuthenticationContext::Ascii => ProtocolAuthenticationContext::TacacsAscii,
        AuthorizationAuthenticationContext::Pap => ProtocolAuthenticationContext::TacacsPap,
        AuthorizationAuthenticationContext::Unauthenticated => {
            ProtocolAuthenticationContext::Unauthenticated
        }
    };
    let mut builder = AuthorizationOperation::builder(
        request.user.clone(),
        u32::from(request.privilege_level),
        context,
    )
    .port(request.port.clone())
    .remote_address(request.rem_addr.clone())
    .service("shell");
    builder = match &request.cmd {
        Some(command) => builder
            .command(command)
            .command_args(request.cmd_args.clone()),
        None => builder.command(""),
    };
    builder.build()
}

/// Runs one batch request against the resolved backend and formats its outcome.
///
/// This is the single per-request dispatcher shared by direct and IPC batch
/// execution. PAP authentication requests are rejected before any backend call.
pub(super) async fn execute_batch_request(
    backend: &Backend,
    request: &BatchRequest,
) -> Result<String, RequestFailure> {
    match request {
        BatchRequest::Accounting(req) => {
            let operation = accounting_operation(
                &req.user,
                &req.port,
                &req.rem_addr,
                &req.cmd,
                Some(&req.cmd_args),
            );
            format_accounting_outcome(backend.accounting(&operation).await)
        }
        BatchRequest::Authentication(req) => {
            Err(RequestFailure::Execution(pap_batch_unsupported(&req.user)))
        }
        BatchRequest::Authorization(req) => {
            let operation = authorization_operation(req)
                .map_err(|error| execution_failure("Authorization", error))?;
            format_authorization_outcome(backend.authorization(&operation).await)
        }
    }
}

/// Logs and prints the batch description, if the file provides one.
pub(super) fn announce_batch(batch: &BatchFile, mode: &str, planned: usize, profile: bool) {
    if let Some(description) = &batch.metadata.description {
        tracing::info!(
            event = "cli.batch.announced",
            description = %description,
            "Running batch"
        );
        println!("Batch: {description:?}");
    }
    let mut mix = [0; 3];
    for request in &batch.requests {
        mix[match request {
            BatchRequest::Accounting(_) => 0,
            BatchRequest::Authorization(_) => 1,
            BatchRequest::Authentication(_) => 2,
        }] += 1;
    }
    let [accounting, authorization, authentication] = mix;
    let templates = batch.requests.len();
    println!(
        "Workload: {templates} templates ({accounting} accounting, {authorization} authorization, {authentication} authentication), {planned} requests per run | {mode}"
    );
    if !profile {
        let limit = batch.metadata.load_test.as_ref().map_or_else(
            || {
                if batch.metadata.parallel {
                    templates
                } else {
                    1
                }
            },
            |load| load.max_parallel.get(),
        );
        println!("Client concurrency: configured {limit} | effective limit {}", limit.min(planned));
        if let Some(load) = &batch.metadata.load_test {
            tracing::info!(
                event = "cli.load_test.started",
                mode,
                repetitions = load.repetitions,
                max_parallel = load.max_parallel,
                "Running load test"
            );
            println!("Load test repetitions: {}", load.repetitions);
        }
    }
}

/// Runs every request against the backend, sequentially or in parallel.
///
/// All requests use the same direct client or persistent IPC channel.
pub(super) async fn run_requests(
    backend: &Backend,
    requests: &[BatchRequest],
    parallel: bool,
) -> BatchResult {
    let in_flight = InFlight::default();
    let start = Instant::now();
    let results = if parallel {
        let futures = requests
            .iter()
            .enumerate()
            .map(|(index, request)| timed_request(backend, &in_flight, index, request));
        join_all(futures).await
    } else {
        let mut results = Vec::with_capacity(requests.len());
        for (index, request) in requests.iter().enumerate() {
            tracing::debug!(
                request_index = index + 1,
                total_requests = requests.len(),
                "Running sequential batch request"
            );
            results.push(timed_request(backend, &in_flight, index, request).await);
        }
        results
    };
    BatchResult::Requests {
        results,
        peak: in_flight.peak(),
        duration: start.elapsed(),
    }
}

async fn timed_request(
    backend: &Backend,
    in_flight: &InFlight,
    index: usize,
    request: &BatchRequest,
) -> RequestResult {
    let _active = in_flight.enter();
    let start = Instant::now();
    let result = execute_batch_request(backend, request).await;
    let latency = has_reply(&result).then(|| start.elapsed());
    RequestResult {
        index,
        request_type: request.type_name(),
        result,
        latency,
    }
}

fn has_reply<T>(result: &Result<T, RequestFailure>) -> bool {
    !matches!(result, Err(RequestFailure::Execution(_)))
}

/// Runs a load test against the backend with controlled concurrency.
///
/// The test repeats every request `repetitions` times and reuses one backend.
/// After the first failure, pending requests do not start. In-flight requests
/// finish, and every completed outcome counts toward the result.
pub(super) async fn run_batch_load_test(
    backend: &Backend,
    requests: &[BatchRequest],
    config: &LoadTestConfig,
    planned: usize,
) -> LoadTestResult {
    run_backend_window(backend, requests, config.repetitions, planned, config.max_parallel, None)
        .await
}

pub(super) async fn run_backend_window(
    backend: &Backend,
    requests: &[BatchRequest],
    repetitions: usize,
    planned: usize,
    max_parallel: NonZeroUsize,
    profile: Option<&WindowProgress>,
) -> LoadTestResult {
    run_window(
        planned,
        load_test_iterations(requests, repetitions),
        max_parallel,
        profile,
        move |rep, idx, request| async move {
            execute_load_request(backend, request)
                .await
                .map_err(|error| {
                    error.with_context(format!(
                        "Request failed at rep {}, request {} ({})",
                        rep + 1,
                        idx + 1,
                        request.type_name(),
                    ))
                })
        },
    )
    .await
}

/// Prints the load test summary and maps the result to the batch return value.
///
/// # Errors
///
/// Returns an error when the load test recorded a failure.
pub(super) fn finish_load_test(result: LoadTestResult) -> anyhow::Result<BatchResult> {
    print_load_test_summary(&result);

    if result.is_success() {
        Ok(BatchResult::Reported)
    } else {
        anyhow::bail!(
            "Load test failed: {}",
            result.first_failure.as_deref().unwrap_or("unknown failure")
        )
    }
}

pub(super) fn finish_empty_load_test() -> anyhow::Result<BatchResult> {
    finish_load_test(LoadTestResult::default())
}

pub(super) fn pap_batch_unsupported(user: &str) -> String {
    format!(
        "PAP authentication is not supported in batch files. Use the authentication command with a prompt or --password-stdin (user: {user})"
    )
}

fn execution_failure(operation: &str, error: impl std::fmt::Display) -> RequestFailure {
    RequestFailure::Execution(format!("{operation} failed: {error:#}"))
}

async fn execute_load_request(
    backend: &Backend,
    request: &BatchRequest,
) -> Result<(), RequestFailure> {
    match request {
        BatchRequest::Accounting(req) => {
            let operation = accounting_operation(
                &req.user,
                &req.port,
                &req.rem_addr,
                &req.cmd,
                Some(&req.cmd_args),
            );
            let response = backend
                .accounting(&operation)
                .await
                .map_err(|error| execution_failure("Accounting", error))?;
            classify_response_lazy(response.status.into(), || {
                format!("Accounting response: {response:?}")
            })
        }
        BatchRequest::Authentication(req) => {
            Err(RequestFailure::Execution(pap_batch_unsupported(&req.user)))
        }
        BatchRequest::Authorization(req) => {
            let operation = authorization_operation(req)
                .map_err(|error| execution_failure("Authorization", error))?;
            let response = backend
                .authorization(&operation)
                .await
                .map_err(|error| execution_failure("Authorization", error))?;
            classify_response_lazy(response.status.into(), || {
                format!("Authorization response: {response:?}")
            })
        }
    }
}

fn format_accounting_outcome(
    result: Result<AccountingOperationResponse, impl std::fmt::Display>,
) -> Result<String, RequestFailure> {
    let response = result.map_err(|error| execution_failure("Accounting", error))?;
    let message = format!("Accounting response: {response:?}");
    classify_response(response.status.into(), message)
}

fn format_authorization_outcome(
    result: Result<AuthorizationOperationResponse, impl std::fmt::Display>,
) -> Result<String, RequestFailure> {
    let response = result.map_err(|error| execution_failure("Authorization", error))?;
    let message = format!("Authorization response: {response:?}");
    classify_response(response.status.into(), message)
}

fn classify_response(outcome: OperationOutcome, message: String) -> Result<String, RequestFailure> {
    classify_response_lazy(outcome, || message.clone()).map(|()| message)
}

fn classify_response_lazy(
    outcome: OperationOutcome,
    message: impl FnOnce() -> String,
) -> Result<(), RequestFailure> {
    match outcome {
        OperationOutcome::Success => Ok(()),
        OperationOutcome::PolicyDenial => Err(RequestFailure::Denied(message())),
        OperationOutcome::ProtocolError => Err(RequestFailure::Execution(message())),
        OperationOutcome::Unsupported => Err(RequestFailure::Execution(format!(
            "referral (FOLLOW) is unsupported; {}",
            message()
        ))),
    }
}

pub(super) fn load_test_iterations(
    requests: &[BatchRequest],
    repetitions: usize,
) -> impl Iterator<Item = (usize, usize, &BatchRequest)> {
    (0..repetitions).flat_map(move |rep| {
        requests
            .iter()
            .enumerate()
            .map(move |(idx, req)| (rep, idx, req))
    })
}

/// Runs load test iterations with controlled concurrency.
///
/// Drains in-flight requests before reading the completion count. The scheduler
/// retains no per-request results. Cancellation drops in-flight request futures.
async fn run_window<'a, I, F, Fut>(
    total_requests: usize,
    iterations: I,
    max_parallel: NonZeroUsize,
    profile: Option<&WindowProgress>,
    send_request: F,
) -> LoadTestResult
where
    I: Iterator<Item = (usize, usize, &'a BatchRequest)> + Send,
    F: Fn(usize, usize, &'a BatchRequest) -> Fut + Send + Sync,
    Fut: Future<Output = Result<(), RequestFailure>> + Send,
{
    let local = WindowProgress::default();
    let tracker = profile.unwrap_or(&local);
    let keep_running = profile.is_some();
    let start_time = tracker.start();
    let mut latency = ReplyLatency::default();
    let mut first_failure = None;
    {
        let mut iterations = iterations;
        let work = stream::iter(std::iter::from_fn(|| {
            if keep_running || !tracker.has_failed() {
                iterations.next()
            } else {
                None
            }
        }))
        .map(|(rep, idx, request)| {
            let send_request = &send_request;
            async move {
                if !keep_running && tracker.has_failed() {
                    return None;
                }
                let _active = tracker.in_flight.enter();
                let start = Instant::now();
                let result = send_request(rep, idx, request).await;
                Some((start.elapsed(), result))
            }
        })
        .buffer_unordered(max_parallel.get());
        futures::pin_mut!(work);

        while let Some(sample) = work.next().await {
            let Some((elapsed, outcome)) = sample else {
                continue;
            };
            if has_reply(&outcome) {
                latency.record(elapsed);
            }
            tracker.record(&outcome);
            if first_failure.is_none() {
                first_failure = outcome
                    .err()
                    .filter(|error| !keep_running || matches!(error, RequestFailure::Execution(_)))
                    .map(|error| error.to_string());
            }
            if keep_running {
                tokio::task::consume_budget().await;
            }
        }
    }

    let duration = start_time.elapsed();
    let (successful_requests, denied_requests, execution_errors) = tracker.counts();
    LoadTestResult {
        total_requests,
        successful_requests,
        failed_requests: denied_requests + execution_errors,
        denied_requests,
        execution_errors,
        duration,
        first_failure,
        requests_per_second: per_second(successful_requests, duration),
        peak: tracker.in_flight.peak(),
        latency,
    }
}

#[cfg(all(test, target_os = "linux"))]
async fn run_load_test<'a, I, F, Fut>(
    total_requests: usize,
    iterations: I,
    max_parallel: NonZeroUsize,
    send_request: F,
) -> LoadTestResult
where
    I: Iterator<Item = (usize, usize, &'a BatchRequest)> + Send,
    F: Fn(usize, usize, &'a BatchRequest) -> Fut + Send + Sync,
    Fut: Future<Output = Result<(), RequestFailure>> + Send,
{
    run_window(total_requests, iterations, max_parallel, None, send_request).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use tacacsrs_ipc::proto;
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::authentication::reply::AuthenticationReply;
    use tacacsrs_protocol::authorization::reply::AuthorizationReply;
    use tacacsrs_protocol::enumerations::{
        TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
        TacacsAuthorizationStatus,
    };
    use tacacsrs_protocol::failure::{
        DeliveryState, FailureCategory, FailureFacts, FailurePhase, ServiceError,
    };
    use tacacsrs_protocol::operations::{
        AccountingOperationResponse, AuthorizationOperationResponse,
        PapAuthenticationOperationResponse,
    };

    use super::*;

    #[test]
    fn direct_and_ipc_accounting_results_conform() -> anyhow::Result<()> {
        for status in [
            TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            TacacsAccountingStatus::TacPlusAcctStatusError,
            TacacsAccountingStatus::TacPlusAcctStatusFollow,
        ] {
            let direct = AccountingOperationResponse::from_reply(
                "primary",
                AccountingReply {
                    status,
                    server_msg: "status message".to_owned(),
                    data: "data".to_owned(),
                },
            );
            let remote = AccountingOperationResponse::try_from(proto::AccountingResponse::from(
                direct.clone(),
            ))?;
            assert_eq!(direct, remote);
            let outcome = format_accounting_outcome(Ok::<_, ServiceError>(direct));
            match status {
                TacacsAccountingStatus::TacPlusAcctStatusSuccess => assert!(outcome.is_ok()),
                TacacsAccountingStatus::TacPlusAcctStatusError => {
                    assert!(matches!(outcome, Err(RequestFailure::Execution(_))));
                }
                TacacsAccountingStatus::TacPlusAcctStatusFollow => {
                    assert!(matches!(outcome, Err(RequestFailure::Execution(_))));
                    assert!(outcome
                        .as_ref()
                        .unwrap_err()
                        .to_string()
                        .contains("unsupported"));
                }
            }
            assert_eq!(outcome, format_accounting_outcome(Ok::<_, ServiceError>(remote)),);
        }
        Ok(())
    }

    #[test]
    fn direct_and_ipc_authorization_results_conform() -> anyhow::Result<()> {
        for status in [
            TacacsAuthorizationStatus::TacPlusPassAdd,
            TacacsAuthorizationStatus::TacPlusPassRepl,
            TacacsAuthorizationStatus::TacPlusFail,
            TacacsAuthorizationStatus::TacPlusError,
            TacacsAuthorizationStatus::TacPlusFollow,
        ] {
            let direct = AuthorizationOperationResponse::from_reply(
                "primary",
                AuthorizationReply {
                    status,
                    server_msg: "status message".to_owned(),
                    data: "data".to_owned(),
                    args: vec!["cmd=show".to_owned(), "protocol*ssh".to_owned()],
                },
            )?;
            let remote = AuthorizationOperationResponse::try_from(
                proto::AuthorizationResponse::from(direct.clone()),
            )?;
            assert_eq!(direct, remote);
            let outcome = format_authorization_outcome(Ok::<_, ServiceError>(direct));
            match status {
                TacacsAuthorizationStatus::TacPlusPassAdd
                | TacacsAuthorizationStatus::TacPlusPassRepl => assert!(outcome.is_ok()),
                TacacsAuthorizationStatus::TacPlusFail => {
                    assert!(matches!(outcome, Err(RequestFailure::Denied(_))));
                }
                TacacsAuthorizationStatus::TacPlusError => {
                    assert!(matches!(outcome, Err(RequestFailure::Execution(_))));
                }
                TacacsAuthorizationStatus::TacPlusFollow => {
                    assert!(matches!(outcome, Err(RequestFailure::Execution(_))));
                    assert!(outcome
                        .as_ref()
                        .unwrap_err()
                        .to_string()
                        .contains("unsupported"));
                }
            }
            assert_eq!(outcome, format_authorization_outcome(Ok::<_, ServiceError>(remote)),);
        }
        Ok(())
    }

    #[test]
    fn structured_failures_survive_ipc_until_batch_rendering() -> anyhow::Result<()> {
        for (category, phase, delivery) in [
            (FailureCategory::InvalidRequest, FailurePhase::Validation, DeliveryState::NotSent),
            (FailureCategory::Unavailable, FailurePhase::Routing, DeliveryState::NotSent),
            (FailureCategory::Transport, FailurePhase::Upstream, DeliveryState::OutcomeUnknown),
        ] {
            let direct =
                ServiceError::new("operation failed", FailureFacts::new(category, phase, delivery))
                    .with_server("primary")
                    .with_runtime_generation(7);
            let remote = ServiceError::try_from(proto::ServiceError::from(direct.clone()))?;
            assert_eq!(direct, remote);
            assert_eq!(
                format_accounting_outcome(Err(direct)),
                format_accounting_outcome(Err(remote)),
            );
        }
        Ok(())
    }

    #[test]
    fn direct_and_ipc_pap_results_conform() -> anyhow::Result<()> {
        for status in [
            TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            TacacsAuthenticationStatus::TacPlusAuthenStatusFail,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError,
        ] {
            let direct = PapAuthenticationOperationResponse::from_reply(
                "primary",
                AuthenticationReply {
                    status,
                    flags: TacacsAuthenticationReplyFlags::empty(),
                    server_msg: "status message".to_owned(),
                    data: vec![0, 255],
                },
            )?;
            let remote = PapAuthenticationOperationResponse::try_from(
                proto::PapAuthenticationResponse::from(direct.clone()),
            )?;
            assert_eq!(direct, remote);
        }
        Ok(())
    }

    #[test]
    fn batch_pap_rejection_never_contains_a_password() {
        assert_eq!(pap_batch_unsupported("alice"),
            "PAP authentication is not supported in batch files. Use the authentication command with a prompt or --password-stdin (user: alice)");
    }
}

#[cfg(test)]
mod load_test_tests {
    use std::future::pending;
    use std::num::NonZeroUsize;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{Barrier, Notify, Semaphore};
    use tokio::time::timeout;

    use crate::batch::types::{AccountingRequest, BatchRequest, RequestFailure};

    use super::{execution_failure, load_test_iterations, run_load_test};

    fn accounting_request(cmd: &str) -> BatchRequest {
        BatchRequest::Accounting(AccountingRequest {
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_addr: "192.0.2.1".to_owned(),
            cmd: cmd.to_owned(),
            cmd_args: Vec::new(),
        })
    }

    #[test]
    fn load_test_iterations_expand_requests_by_repetition() {
        let requests = vec![accounting_request("a"), accounting_request("b")];
        let expanded: Vec<_> = load_test_iterations(&requests, 3)
            .map(|(rep, idx, _)| (rep, idx))
            .collect();
        assert_eq!(expanded, vec![(0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1)]);
    }

    #[test]
    fn batch_failure_rendering_preserves_the_cause() {
        let error =
            anyhow::anyhow!("connection refused").context("Failed to send accounting request");
        let message = execution_failure("Accounting", error).to_string();
        assert!(message.contains("Failed to send accounting request"));
        assert!(message.contains("connection refused"));
    }

    #[tokio::test]
    async fn load_test_reports_success_when_all_requests_pass() {
        let requests = vec![accounting_request("a"), accounting_request("b")];
        let result = run_load_test(
            requests.len() * 2,
            load_test_iterations(&requests, 2),
            NonZeroUsize::new(4).unwrap(),
            |_, _, _| async { Ok::<(), RequestFailure>(()) },
        )
        .await;
        assert!(result.is_success());
        assert_eq!(result.successful_requests, 4);
        assert_eq!(result.failed_requests, 0);
        assert_eq!(result.total_requests, 4);
    }

    #[tokio::test]
    async fn load_test_stops_after_first_failure() {
        let requests = vec![accounting_request("a")];
        let started = AtomicUsize::new(0);
        let result =
            run_load_test(5, load_test_iterations(&requests, 5), NonZeroUsize::MIN, |rep, _, _| {
                let started = &started;
                async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    if rep == 2 {
                        Err(RequestFailure::Execution(format!("boom at rep {}", rep + 1)))
                    } else {
                        Ok(())
                    }
                }
            })
            .await;
        assert!(!result.is_success());
        assert_eq!(result.total_requests, 5);
        assert_eq!(result.successful_requests, 2);
        assert_eq!(result.failed_requests, 1);
        assert_eq!(result.first_failure.as_deref(), Some("execution error: boom at rep 3"));
        assert_eq!(started.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn load_test_does_not_dispatch_buffered_work_after_an_immediate_error() {
        let requests = vec![accounting_request("a")];
        let result = run_load_test(
            10,
            load_test_iterations(&requests, 10),
            NonZeroUsize::new(4).unwrap(),
            |rep, _, _| async move {
                assert_eq!(rep, 0, "queued requests must not start after failure");
                Err(RequestFailure::Execution("immediate error".to_owned()))
            },
        )
        .await;
        assert_eq!(result.execution_errors, 1);
        assert_eq!(result.peak, 1);
    }

    #[tokio::test]
    async fn load_test_with_zero_requests_never_sends() {
        for (requests, repetitions) in [(Vec::new(), 3), (vec![accounting_request("a")], 0)] {
            let result = timeout(
                Duration::from_secs(5),
                run_load_test(
                    0,
                    load_test_iterations(&requests, repetitions),
                    NonZeroUsize::MIN,
                    |_, _, _| async {
                        panic!("A zero-request load test must not send a request");
                    },
                ),
            )
            .await
            .expect("The zero-request load test must finish");

            assert!(result.is_success());
            assert_eq!(result.total_requests, 0);
            assert_eq!(result.successful_requests, 0);
            assert_eq!(result.failed_requests, 0);
            assert_eq!(result.requests_per_second, 0.0);
        }
    }

    #[tokio::test]
    async fn load_test_bounds_concurrency_and_completes_every_request() {
        let requests = vec![accounting_request("a")];
        let started = AtomicUsize::new(0);
        let entered = Barrier::new(4);
        let release = Semaphore::new(0);
        let run = run_load_test(
            6,
            load_test_iterations(&requests, 6),
            NonZeroUsize::new(3).unwrap(),
            |_, _, _| async {
                started.fetch_add(1, Ordering::Relaxed);
                entered.wait().await;
                release.acquire().await.unwrap().forget();
                Ok(())
            },
        );
        let control = async {
            for expected in [3, 6] {
                entered.wait().await;
                assert_eq!(started.load(Ordering::Relaxed), expected);
                release.add_permits(3);
            }
        };
        let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(run, control) })
            .await
            .expect("Both waves of load requests must finish");

        assert!(result.is_success());
        assert_eq!(result.total_requests, 6);
        assert_eq!(result.successful_requests, 6);
        assert_eq!(result.failed_requests, 0);
        assert_eq!(result.peak, 3);
    }

    #[tokio::test]
    async fn load_test_counts_all_concurrent_failure_categories_and_keeps_the_first_message() {
        let requests = vec![accounting_request("a")];
        let started = AtomicUsize::new(0);
        let finished = AtomicUsize::new(0);
        let entered = Barrier::new(4);
        let first_failure = Notify::new();
        let later_failures = Semaphore::new(0);
        let run = run_load_test(
            9,
            load_test_iterations(&requests, 9),
            NonZeroUsize::new(3).unwrap(),
            |rep, _, _| {
                let started = &started;
                let finished = &finished;
                let entered = &entered;
                let first_failure = &first_failure;
                let later_failures = &later_failures;
                async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    entered.wait().await;
                    if rep == 2 {
                        first_failure.notify_one();
                    } else {
                        later_failures.acquire().await.unwrap().forget();
                    }
                    finished.fetch_add(1, Ordering::Relaxed);
                    let message = format!("boom at rep {}", rep + 1);
                    Err(if rep == 2 {
                        RequestFailure::Denied(message)
                    } else {
                        RequestFailure::Execution(message)
                    })
                }
            },
        );
        let control = async {
            entered.wait().await;
            first_failure.notified().await;
            later_failures.add_permits(2);
        };
        let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(run, control) })
            .await
            .expect("All in-flight failures must finish");

        assert!(!result.is_success());
        assert_eq!(result.total_requests, 9);
        assert_eq!(result.successful_requests, 0);
        assert_eq!(result.failed_requests, 3);
        assert_eq!(result.denied_requests, 1);
        assert_eq!(result.execution_errors, 2);
        assert_eq!(result.first_failure.as_deref(), Some("denied: boom at rep 3"));
        assert_eq!(started.load(Ordering::Relaxed), 3);
        assert_eq!(finished.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn load_test_counts_in_flight_successes_after_a_failure() {
        let requests = vec![accounting_request("a")];
        let started = AtomicUsize::new(0);
        let entered = Barrier::new(4);
        let first_failure = Notify::new();
        let later_successes = Semaphore::new(0);
        let run = run_load_test(
            9,
            load_test_iterations(&requests, 9),
            NonZeroUsize::new(3).unwrap(),
            |rep, _, _| {
                let started = &started;
                let entered = &entered;
                let first_failure = &first_failure;
                let later_successes = &later_successes;
                async move {
                    started.fetch_add(1, Ordering::Relaxed);
                    entered.wait().await;
                    if rep == 1 {
                        first_failure.notify_one();
                        Err(RequestFailure::Execution("boom".to_owned()))
                    } else {
                        later_successes.acquire().await.unwrap().forget();
                        Ok(())
                    }
                }
            },
        );
        let control = async {
            entered.wait().await;
            first_failure.notified().await;
            later_successes.add_permits(2);
        };
        let (result, ()) = timeout(Duration::from_secs(5), async { tokio::join!(run, control) })
            .await
            .expect("Successful in-flight requests must finish after a failure");

        assert!(!result.is_success());
        assert_eq!(result.total_requests, 9);
        assert_eq!(result.successful_requests, 2);
        assert_eq!(result.failed_requests, 1);
        assert_eq!(result.denied_requests, 0);
        assert_eq!(result.execution_errors, 1);
        assert_eq!(result.first_failure.as_deref(), Some("execution error: boom"));
        assert_eq!(started.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn load_test_cancellation_drops_in_flight_requests() {
        let requests = vec![accounting_request("a")];
        let started = AtomicUsize::new(0);
        let entered = Barrier::new(4);
        let in_flight = Arc::new(());
        let mut run = Box::pin(run_load_test(
            9,
            load_test_iterations(&requests, 9),
            NonZeroUsize::new(3).unwrap(),
            |_, _, _| {
                let in_flight = Arc::clone(&in_flight);
                let started = &started;
                let entered = &entered;
                async move {
                    let _in_flight = in_flight;
                    started.fetch_add(1, Ordering::Relaxed);
                    entered.wait().await;
                    pending::<Result<(), RequestFailure>>().await
                }
            },
        ));

        timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut run => panic!("Pending load requests must not finish: {result:?}"),
                _ = entered.wait() => {}
            }
        })
        .await
        .expect("All in-flight requests must start before cancellation");
        assert_eq!(started.load(Ordering::Relaxed), 3);
        assert_eq!(Arc::strong_count(&in_flight), 4);

        drop(run);

        assert_eq!(Arc::strong_count(&in_flight), 1);
        assert_eq!(started.load(Ordering::Relaxed), 3);
    }
}
