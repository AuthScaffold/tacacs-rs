//! Progress display utilities for batch runs
//!
//! This module shows progress during batch runs and load tests.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

use super::types::{LoadTestResult, RequestFailure, RequestResult};

/// Configuration for progress display
#[derive(Clone, Copy)]
pub(super) struct ProgressConfig {
    /// Total number of requests expected
    pub total_requests: usize,
    /// Update interval for the progress bar
    pub update_interval: Duration,
    /// Width of the progress bar in characters
    pub bar_width: usize,
}

impl Default for ProgressConfig {
    fn default() -> Self {
        Self {
            total_requests: 0,
            update_interval: Duration::from_millis(100),
            bar_width: 40,
        }
    }
}

/// Handles for tracking and stopping progress display
pub(super) struct ProgressTracker {
    /// Counter for completed requests
    pub completed: Arc<AtomicUsize>,
    /// Flag that shows if the run failed
    pub failed: Arc<AtomicBool>,
    denied: AtomicUsize,
    execution_errors: AtomicUsize,
    /// Storage for the first failure message
    pub first_failure: Arc<tokio::sync::Mutex<Option<String>>>,
    /// Handle to the progress display task
    handle: Option<JoinHandle<()>>,
}

#[allow(dead_code)] // Methods provide a clean API for future use and testing
impl ProgressTracker {
    /// Creates a new progress tracker and spawns the progress display task
    pub(super) fn new(config: ProgressConfig) -> Self {
        let completed = Arc::new(AtomicUsize::new(0));
        let failed = Arc::new(AtomicBool::new(false));
        let first_failure = Arc::new(tokio::sync::Mutex::new(None));

        let progress_completed = Arc::clone(&completed);
        let progress_failed = Arc::clone(&failed);
        let total_requests = config.total_requests;
        let bar_width = config.bar_width;
        let update_interval = config.update_interval;
        let start_time = Instant::now();

        let handle = tokio::spawn(async move {
            loop {
                let count = progress_completed.load(Ordering::Relaxed);
                let elapsed = start_time.elapsed();
                let elapsed_secs = elapsed.as_secs_f64();
                #[allow(clippy::cast_precision_loss)]
                let throughput = if elapsed_secs > 0.0 {
                    count as f64 / elapsed_secs
                } else {
                    0.0
                };

                #[allow(clippy::cast_precision_loss)]
                let progress = if total_requests > 0 {
                    count as f64 / total_requests as f64
                } else {
                    0.0
                };
                #[allow(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    clippy::cast_precision_loss
                )]
                let filled = (progress * bar_width as f64) as usize;
                let empty = bar_width - filled;

                // Build the progress bar.
                let bar: String = std::iter::repeat_n('█', filled)
                    .chain(std::iter::repeat_n('░', empty))
                    .collect();

                // Print the progress line. The carriage return overwrites the current line.
                print!(
                    "\r  [{bar}] {count:>7}/{total_requests:<7} | {throughput:>8.1} req/s | {elapsed_secs:>6.1}s "
                );
                let _ = std::io::stdout().flush();

                // Stop after all requests finish or a request fails.
                if count >= total_requests || progress_failed.load(Ordering::Relaxed) {
                    break;
                }

                tokio::time::sleep(update_interval).await;
            }
            println!(); // Print the final newline.
        });

        Self {
            completed,
            failed,
            denied: AtomicUsize::new(0),
            execution_errors: AtomicUsize::new(0),
            first_failure,
            handle: Some(handle),
        }
    }

    /// Creates a tracker without spawning a progress display task
    /// Use this tracker for silent runs or tests.
    pub(super) fn silent() -> Self {
        Self {
            completed: Arc::new(AtomicUsize::new(0)),
            failed: Arc::new(AtomicBool::new(false)),
            denied: AtomicUsize::new(0),
            execution_errors: AtomicUsize::new(0),
            first_failure: Arc::new(tokio::sync::Mutex::new(None)),
            handle: None,
        }
    }

    /// Records a successful request completion
    pub(super) fn record_success(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts every failure by category and keeps only the first message.
    pub(super) async fn record_failure(&self, error: RequestFailure) {
        match &error {
            RequestFailure::Denied(_) => {
                self.denied.fetch_add(1, Ordering::Relaxed);
            }
            RequestFailure::Execution(_) => {
                self.execution_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        if !self.failed.swap(true, Ordering::Relaxed) {
            let mut failure = self.first_failure.lock().await;
            *failure = Some(error.to_string());
        }
    }

    pub(super) fn failure_counts(&self) -> (usize, usize) {
        (self.denied.load(Ordering::Relaxed), self.execution_errors.load(Ordering::Relaxed))
    }

    /// Returns true if the tracker recorded a failure.
    pub(super) fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    /// Waits for the progress display task to complete
    pub(super) async fn finish(mut self) -> Option<String> {
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        self.first_failure.lock().await.clone()
    }

    /// Gets the count of completed requests
    pub(super) fn completed_count(&self) -> usize {
        self.completed.load(Ordering::Relaxed)
    }
}

/// Prints a summary of load test results
pub(super) fn print_load_test_summary(result: &LoadTestResult) {
    println!("\n=== Load Test Results ===");
    println!("Total requests planned: {}", result.total_requests);
    println!("Successful requests:    {}", result.successful_requests);
    println!("Failed requests:        {}", result.failed_requests);
    println!("Denied requests:        {}", result.denied_requests);
    println!("Execution errors:       {}", result.execution_errors);
    println!("Duration:               {:.2?}", result.duration);
    println!("Throughput:             {:.2} requests/second", result.requests_per_second);

    if let Some(failure) = &result.first_failure {
        println!("\nStatus: FAILED");
        println!("\nFirst failure: {failure}");
    } else {
        println!("\nStatus: SUCCESS - All requests completed successfully");
    }
}

/// Prints a summary of the batch run.
pub(crate) fn print_results_summary(results: &[RequestResult]) {
    println!("\n=== Batch Run Summary ===");

    let successful = results.iter().filter(|r| r.result.is_ok()).count();
    let failed = results.len() - successful;
    let denied = results
        .iter()
        .filter(|result| matches!(result.result, Err(RequestFailure::Denied(_))))
        .count();
    let errors = failed - denied;

    for result in results {
        let status = if result.result.is_ok() {
            "✓"
        } else {
            "✗"
        };
        let message = match &result.result {
            Ok(msg) => msg.clone(),
            Err(error) => error.to_string(),
        };
        println!("  [{status}] Request {} ({}): {message}", result.index + 1, result.request_type);
    }

    println!("\nTotal: {successful} succeeded, {failed} failed ({denied} denied, {errors} errors)");
}
