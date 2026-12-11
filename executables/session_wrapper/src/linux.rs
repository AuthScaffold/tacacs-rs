//! Linux implementation of the `session-wrapper` binary.
//!
//! This module glues together CLI parsing, the process lifecycle code, the
//! allowlist, and the async TACACS+-backed seccomp notification supervisor.
//!
//! # Module layout
//!
//! | Module             | Responsibility                                        |
//! |--------------------|-------------------------------------------------------|
//! | [`cli`]            | CLI argument parsing (clap).                          |
//! | [`process`]        | Fork/exec lifecycle, seccomp fd hand-off.             |
//! | [`seccomp`]        | BPF filter construction.                              |
//! | [`allowlist`]      | Fast-path allow set (O(1) path lookup).               |
//! | [`process_reader`] | Read exec args from `/proc/[pid]/mem` via `pread`.   |
//! | [`supervisor`]     | Async notification loop, IPC authorization.           |
//!
//! # Fork safety and the tokio runtime
//!
//! Linux `fork(2)` is not safe to call while a multi-threaded runtime is running.
//! Only the calling thread survives in the child process. The locks that other
//! threads held remain permanently acquired. This module creates the tokio runtime
//! **after** `spawn_session` returns. At that point, the fork already happened,
//! and the child process already called `exec`. The child never sees the runtime.
#![allow(unsafe_code)]

#[path = "cli.rs"]
mod cli;
mod allowlist;
mod process;
mod process_reader;
mod seccomp;
mod deny;
mod supervisor;

use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use tacacsrs_ipc::IpcEndpoint;
use tacacsrs_logging::{LogWriterGuard, ProcessLogConfig, install_stderr, resolve_cli_filter};

use allowlist::Allowlist;
use cli::Cli;
use supervisor::{SupervisorConfig, run_supervisor};

/// Initializes the compact JSON logger after `fork(2)` completes.
fn init_logger(verbose: u8) -> Option<LogWriterGuard> {
    let filter = resolve_cli_filter(verbose)?;
    install_stderr(&ProcessLogConfig::new("session-wrapper", filter)).ok()
}

/// Runs the Linux `session-wrapper` entrypoint and converts errors to process exit status.
pub(crate) fn run() -> ExitCode {
    match try_run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            ExitCode::FAILURE
        }
    }
}

/// Parses CLI arguments and starts the session orchestration flow.
fn try_run() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let service_endpoint = IpcEndpoint::from_str(&cli.service_endpoint).with_context(|| {
        format!("Invalid service endpoint for session-wrapper: {}", cli.service_endpoint)
    })?;

    orchestrate_session(&cli, &service_endpoint)?;

    Ok(())
}

/// Wires together allowlist loading, child process creation, and supervision.
///
/// # Execution order
///
/// 1. Load (or default) the exec allowlist.
/// 2. Fork the child via `spawn_session` — no tokio runtime or background
///    threads (`log-writer`) must exist here.
/// 3. Initialize the non-blocking logger and build the tokio runtime **after** the fork.
/// 4. Run the async supervisor inside `block_on`, then flush queued logs.
///
/// The logger thread and runtime are created after the fork so that the child
/// process never inherits extra threads, locks, or I/O driver state.
fn orchestrate_session(cli: &Cli, service_endpoint: &IpcEndpoint) -> anyhow::Result<()> {
    // Build the allowlist before forking.  Reading a file is safe here and
    // avoids doing I/O in the supervisor's async context.
    let allowlist = Arc::new(match &cli.allowlist {
        Some(path) => Allowlist::load(path)
            .with_context(|| format!("failed to load allowlist from {}", path.display()))?,
        None => Allowlist::default_only(),
    });

    // Fork the session child while the process is strictly single-threaded.
    let session = process::spawn_session(process::ChildProcessConfig {
        command: cli.command.clone(),
        user: cli.user.clone(),
        uid: cli.user_uid,
        gid: cli.user_gid,
    })
    .context("failed to spawn session process")?;

    let log_guard = init_logger(cli.verbose);

    tracing::info!(
        event = "session_wrapper.started",
        endpoint = ?service_endpoint,
        child_pid = session.child_pid(),
        "Started session-wrapper supervisor"
    );
    tracing::debug!(
        child_pid = session.child_pid(),
        pgid = session.child_process_group_id(),
        sid = session.child_session_id(),
        notif_fd = session.notification_fd(),
        ctrl_fd = session.control_socket_fd(),
        "Spawned supervised session child process"
    );

    let config = Arc::new(SupervisorConfig {
        user: cli.user.clone(),
        port: cli.port.clone(),
        rem_addr: cli.rem_addr.clone(),
        fail_policy: cli.fail_policy,
        service_endpoint: service_endpoint.clone(),
        authorization_timeout: Duration::from_millis(cli.authorization_timeout_ms),
        privilege_level: u32::from(cli.privilege_level),
    });

    // Build the tokio runtime AFTER the fork.  Two worker threads are enough
    // because the main async work is: (a) the dispatch loop and (b) concurrent
    // per-notification handler tasks.  The blocking notification receiver runs
    // in a dedicated OS thread (not in the tokio thread pool).
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("failed to create tokio runtime for supervisor")?;

    let result = rt
        .block_on(run_supervisor(&session, allowlist, config))
        .context("session supervisor failed");

    if let Some(guard) = log_guard {
        guard.shutdown_timeout(Duration::from_secs(1));
    }
    result
}
