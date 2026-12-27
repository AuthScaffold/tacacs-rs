use std::time::Duration;

use super::metrics::{ReplyLatency, per_second, print_outcomes};
use super::types::{LoadTestResult, RequestFailure, RequestResult};

pub(super) fn print_load_test_summary(result: &LoadTestResult) {
    println!("\n=== Load Test Results ===");
    println!("Total requests planned: {}", result.total_requests);
    println!("Successful requests:    {}", result.successful_requests);
    println!("Failed requests:        {}", result.failed_requests);
    println!("Denied requests:        {}", result.denied_requests);
    println!("Execution errors:       {}", result.execution_errors);
    println!("Duration:               {:.2?}", result.duration);
    print_window_metrics(result);

    if let Some(failure) = &result.first_failure {
        println!("\nStatus: FAILED\n\nFirst failure: {failure}");
    } else {
        println!("\nStatus: SUCCESS - All requests completed successfully");
    }
}

pub(super) fn print_window_metrics(result: &LoadTestResult) {
    let replies = result.successful_requests + result.denied_requests;
    println!("Peak client in flight:  {}", result.peak);
    println!(
        "Throughput:             {:.2} replies/s | {:.2} passes/s",
        per_second(replies, result.duration),
        result.requests_per_second,
    );
    print_outcomes(result.successful_requests, result.denied_requests, result.execution_errors);
    result.latency.print();
}

pub(crate) fn print_results_summary(results: &[RequestResult], peak: usize, duration: Duration) {
    println!("\n=== Batch Run Summary ===");

    let successful = results.iter().filter(|r| r.result.is_ok()).count();
    let failed = results.len() - successful;
    let denied = results
        .iter()
        .filter(|result| matches!(result.result, Err(RequestFailure::Denied(_))))
        .count();
    let errors = failed - denied;

    let mut latency = ReplyLatency::default();
    for result in results {
        let (status, message) = match &result.result {
            Ok(message) => ("✓", message.clone()),
            Err(error) => ("✗", error.to_string()),
        };
        println!("  [{status}] Request {} ({}): {message}", result.index + 1, result.request_type);
        if let Some(elapsed) = result.latency {
            latency.record(elapsed);
        }
    }

    println!("\nTotal: {successful} succeeded, {failed} failed ({denied} denied, {errors} errors)");
    println!("Peak client in flight:  {peak}");
    println!("Throughput:             {:.2} replies/s", per_second(successful + denied, duration));
    print_outcomes(successful, denied, errors);
    latency.print();
}
