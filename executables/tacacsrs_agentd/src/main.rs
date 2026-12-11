#![allow(clippy::doc_markdown)]

#[cfg(not(all(target_os = "linux", any(target_env = "gnu", target_env = "musl"))))]
compile_error!("tacacsrs-agentd supports Linux GNU or musl only");

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tokio::time::Instant;

mod cli;
mod local_services;
mod process;
mod profiles;
mod revocation;
mod signals;
mod source_registry;

use crate::cli::Cli;

const FALLBACK_LOG_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Starts the central TACACS+ client service process.
///
/// The service listens on the configured local IPC endpoint. It maintains
/// persistent upstream TACACS+ connections with ordered failover. It stops in
/// an orderly manner when it receives a termination signal.
fn main() -> anyhow::Result<()> {
    let profile = profiles::select(Cli::parse())?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(profile.process.worker_threads.get())
        .enable_all()
        .build()
        .context("Failed to build the Tokio runtime")?;
    let log_output = Arc::new(Mutex::new(
        profile
            .process
            .logging
            .initialize(profile.process.profile_name)?,
    ));

    let result = runtime.block_on(run(profile.builder, Arc::clone(&log_output)));
    runtime.block_on(shutdown_log_output_if_needed(
        &log_output,
        Instant::now() + FALLBACK_LOG_SHUTDOWN_TIMEOUT,
    ));
    result
}

fn shutdown_log_output_if_needed(
    log_output: &Mutex<Option<tacacsrs_logging::LogWriterGuard>>,
    deadline: Instant,
) -> impl Future<Output = ()> + use<> {
    let log_output = log_output
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    async move {
        if let Some(mut guard) = log_output {
            guard.stop_accepting();
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            let mut callback: Box<dyn FnOnce() + Send> = Box::new(move || {
                let _ = ack_tx.send(());
            });
            loop {
                match guard.try_enqueue_shutdown(callback) {
                    Ok(true) => break,
                    Ok(false) => return,
                    Err(returned) => {
                        callback = returned;
                        if Instant::now() >= deadline {
                            return;
                        }
                        tokio::select! {
                            biased;
                            () = tokio::time::sleep_until(deadline) => return,
                            () = tokio::time::sleep(Duration::from_millis(1)) => {}
                        }
                    }
                }
            }
            let _ = tokio::time::timeout_at(deadline, ack_rx).await;
        }
    }
}

async fn run(
    builder: tacacsrs_agent::HostApplicationBuilder,
    log_output: Arc<Mutex<Option<tacacsrs_logging::LogWriterGuard>>>,
) -> anyhow::Result<()> {
    let signals = signals::ProcessSignals::register()?;
    tacacsrs_agent::host::run_until_with_shutdown(builder, signals.wait(), move |deadline| {
        shutdown_log_output_if_needed(&log_output, deadline)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_overflow_envelope() -> tacacsrs_logging::OverflowEnvelope {
        tacacsrs_logging::OverflowEnvelope::new(
            "tacacsrs-agentd",
            Some("test"),
            tacacsrs_logging::DeviceMetadataSlot::default(),
        )
    }

    #[tokio::test]
    async fn fallback_drains_logs_when_host_shutdown_callback_did_not_run() {
        let capture = Capture::default();
        let (mut writer, guard) = tacacsrs_logging::spawn_writer(
            capture.clone(),
            tacacsrs_logging::DEFAULT_LOG_QUEUE_CAPACITY,
            test_overflow_envelope(),
        )
        .unwrap();
        writer.write_all(b"bootstrap failed\n").unwrap();
        let log_output = Mutex::new(Some(guard));

        shutdown_log_output_if_needed(&log_output, Instant::now() + FALLBACK_LOG_SHUTDOWN_TIMEOUT)
            .await;

        assert_eq!(
            String::from_utf8(capture.0.lock().unwrap().clone()).unwrap(),
            "bootstrap failed\n"
        );
        assert!(log_output.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn expired_host_shutdown_claims_log_guard_even_without_polling() {
        let (_, guard) = tacacsrs_logging::spawn_writer(
            io::sink(),
            tacacsrs_logging::DEFAULT_LOG_QUEUE_CAPACITY,
            test_overflow_envelope(),
        )
        .unwrap();
        let log_output = Mutex::new(Some(guard));

        drop(shutdown_log_output_if_needed(&log_output, Instant::now()));

        assert!(log_output.lock().unwrap().is_none(), "the fallback must not drain again");
    }
}
