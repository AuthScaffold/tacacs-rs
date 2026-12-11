//! Seccomp user-notification supervisor — async cooperative task design.
//!
//! # Why go async?
//!
//! The original design used a blocking poll loop with `block_on` for IPC calls.
//! While simple, it serialized notification handling: one exec had to complete
//! its TACACS+ round-trip before the next notification was even received. In a
//! busy shell session with many concurrent descendants (pipelines, background
//! jobs, nested scripts), this introduces unnecessary head-of-line blocking.
//!
//! The async design uses Tokio's cooperative scheduler to handle notifications
//! concurrently:
//!
//! - A dedicated OS thread runs the blocking `ScmpNotifReq::receive` loop and
//!   feeds notifications into a Tokio `mpsc` channel.  This decouples reception
//!   (inherently blocking, indefinite wait) from processing.
//! - Each notification spawns its own `tokio::task`.  While one task awaits a
//!   TACACS+ IPC response, other tasks can handle unrelated execs from sibling
//!   processes concurrently.
//! - Child reaping is driven by SIGCHLD plus a safety polling interval — no
//!   busy-wait, no fixed timeout penalty for each loop iteration.
//! - The control socket watcher runs in `spawn_blocking` (a short-lived
//!   blocking call) instead of the poll loop. This removes one manual fd from
//!   the poll array.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────────────┐
//! │  OS thread  (std::thread::spawn — long-lived blocker)               │
//! │                                                                       │
//! │  loop { ScmpNotifReq::receive(fd) }                                  │
//! │            │                                                          │
//! │            └──── mpsc::Sender<ScmpNotifReq> ───────────────────────► │
//! └──────────────────────────────────────────────────────────────────────┘
//!                                                                │
//!                                                       channel  │
//!                                                                ▼
//! ┌──────────────────────────────────────────────────────────────────────┐
//! │  Tokio runtime  (multi-thread, 2 worker threads)                     │
//! │                                                                       │
//! │  dispatch_loop (main async task)                                     │
//! │  ┌───────────────────────────────────────────────────────────────┐   │
//! │  │  tokio::select! {                                             │   │
//! │  │    req = notif_rx.recv()  ──► tokio::spawn(handle_one(...))  │   │
//! │  │    _ = sigchld.recv()     ──► reap_available_children()      │   │
//! │  │    _ = reap_interval.tick() ► reap_available_children()      │   │
//! │  │    Some(_) = tasks.join_next() ──► (task completed)          │   │
//! │  │    result = &mut ctrl_rx  ──► propagate child setup error    │   │
//! │  │  }                                                            │   │
//! │  └───────────────────────────────────────────────────────────────┘   │
//! │                │                                                      │
//! │         spawn  │ per notification                                     │
//! │                ▼                                                      │
//! │  ┌─────────────────────────────────────────────────────────────┐     │
//! │  │  handle_one_notification  (concurrent Tokio tasks)          │     │
//! │  │                                                             │     │
//! │  │  read_exec_args()          ← /proc/[pid]/mem  (fast pread) │     │
//! │  │  allowlist.is_allowed()    ← HashSet O(1)                  │     │
//! │  │  client.send_authorization().await  ← async gRPC IPC       │     │
//! │  │  send_response()           ← kernel ioctl  (fast)          │     │
//! │  └─────────────────────────────────────────────────────────────┘     │
//! └──────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Concurrency safety of the notification fd
//!
//! The seccomp notification fd supports concurrent use from multiple threads:
//! `seccomp_notify_respond` uses the notification ID to route responses in the
//! kernel, so two tasks responding to different notifications simultaneously is
//! safe. `seccomp_notify_receive` is only called from the single OS
//! receiver thread, so no locking is needed there.
//!
//! # Descendant coverage
//!
//! The seccomp filter is inherited across `fork`/`clone` and preserved across
//! `exec`.  Every process in the supervised tree — nested shells, subshells,
//! background jobs, shell scripts — sends notifications through the same fd.
//! The supervisor does not need to track which PID sent a notification. It
//! authorizes each exec on its own merits using the PID embedded in the request.
//!
//! # Fail policy
//!
//! | Policy             | Behavior on IPC failure           |
//! |--------------------|-----------------------------------|
//! | [`FailPolicy::Closed`] | Deny the exec with `EPERM`    |
//! | [`FailPolicy::Open`]   | Allow the exec (continue)     |

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use libseccomp::{ScmpFd, ScmpNotifReq, ScmpNotifResp, ScmpNotifRespFlags, notify_id_valid};
use tacacsrs_ipc::{IpcEndpoint, ServiceClient};
use tacacsrs_protocol::operations::{AuthorizationOperation, AuthorizationOperationResponse};
#[cfg(test)]
use tacacsrs_protocol::operations::{AuthorizationArg, AuthorizationResponseStatus};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{Mutex, mpsc};
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time;

use super::allowlist::Allowlist;
use super::cli::FailPolicy;
use super::deny::{
    authorization_denied_message, command_display, fail_closed_unavailable_message, non_empty,
    write_process_stderr,
};
use super::process::{
    ChildSetupStatus, SessionProcess, read_child_setup_status_fd, reap_available_children,
};
use super::process_reader::{read_exec_args, verify_exec_path_unchanged};

/// How often the dispatch loop polls for reaped children in addition to SIGCHLD.
///
/// This safety interval catches any SIGCHLD signals that were coalesced or
/// delivered while the process was not yet awaiting the signal.
const CHILD_REAP_INTERVAL: Duration = Duration::from_millis(250);

type SharedIpcClient = Arc<Mutex<Option<Arc<ServiceClient>>>>;

// ── low-level wrappers ───────────────────────────────────────────────────────

/// Blocks until the next seccomp user notification arrives on `notif_fd`.
///
/// This is a thin wrapper around [`ScmpNotifReq::receive`] that converts the
/// libseccomp error type to [`anyhow::Error`]. It retries automatically on
/// `EINTR` (handled inside libseccomp-rs).
///
/// Returns the received notification request, which contains the PID of the
/// process that triggered the filter and the syscall arguments.
///
/// # When does this return an error?
///
/// When the notification fd is closed — which happens when all processes that
/// hold a copy of the seccomp filter exit. The supervisor loop treats
/// this as the session-termination signal.
pub(crate) fn recv_notification(notif_fd: ScmpFd) -> Result<ScmpNotifReq> {
    ScmpNotifReq::receive(notif_fd).context("failed to receive seccomp notification")
}

/// Sends a response to the kernel for a pending seccomp user notification.
///
/// The `resp.id` field must match the `id` from the corresponding
/// [`ScmpNotifReq`] or the kernel will return `ENOENT` (the notification is no
/// longer valid). Callers must call [`check_notification_valid`] before they
/// send a response. This handles the TOCTOU window.
pub(crate) fn send_response(notif_fd: ScmpFd, resp: ScmpNotifResp) -> Result<()> {
    resp.respond(notif_fd)
        .context("failed to send seccomp notification response")
}

/// Checks whether a seccomp user notification is still valid.
///
/// # Why this matters (TOCTOU)
///
/// Between receipt and response, these events can occur:
///
/// - A signal kills the target process.
/// - A signal cancels the syscall (`EINTR`).
/// - `ptrace` replaces the target process.
///
/// Sending a response to an invalid notification returns `ENOENT`. Calling
/// this function between expensive operations, for example IPC round-trips,
/// lets the supervisor detect the race early and skip the response.
///
/// This does **not** eliminate the TOCTOU window — there is always a small
/// gap between the validity query and the subsequent operation. It is a best-effort
/// mitigation, sufficient for an interactive shell use case.
///
/// # Errors
///
/// Returns an error if the notification is no longer valid (the target process
/// exited or the syscall was canceled).
pub(crate) fn check_notification_valid(notif_fd: ScmpFd, id: u64) -> Result<()> {
    notify_id_valid(notif_fd, id).context("seccomp notification is no longer valid")
}

// ── configuration ─────────────────────────────────────────────────────────────

/// Configuration passed from the CLI into the supervisor.
///
/// Collects all operator-controlled CLI flags so the supervisor does not need
/// to parse arguments itself. Wrapped in `Arc` so it can be cheaply shared
/// across concurrent notification-handler tasks.
#[derive(Debug)]
pub(crate) struct SupervisorConfig {
    /// TACACS+ username for the wrapped session.
    pub(crate) user: String,
    /// Optional port context for TACACS+ authorization requests, for example `"ssh"`.
    pub(crate) port: Option<String>,
    /// Optional remote address for TACACS+ authorization requests.
    pub(crate) rem_addr: Option<String>,
    /// What to do when the TACACS+ agent cannot be reached.
    pub(crate) fail_policy: FailPolicy,
    /// IPC endpoint of the local TACACS+ agent.
    pub(crate) service_endpoint: IpcEndpoint,
    /// Maximum time to wait for one authorization IPC reply before applying fail policy.
    pub(crate) authorization_timeout: Duration,
    /// Current TACACS+ privilege level for this wrapped user.
    pub(crate) privilege_level: u32,
}

// ── authorization primitives ─────────────────────────────────────────────────

/// Outcome of an authorization decision for one exec notification.
#[derive(Debug)]
enum AuthDecision {
    /// Allow the exec to proceed (`SECCOMP_USER_NOTIF_FLAG_CONTINUE`).
    Allow,
    /// Deny the exec. The process receives `EPERM`.
    Deny(DenyDecision),
}

/// Rich context for deny decisions.
#[derive(Debug)]
struct DenyDecision {
    source: DenySource,
    reason: String,
    server: Option<String>,
    server_message: Option<String>,
    fail_policy: Option<FailPolicy>,
}

/// Source of a deny decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DenySource {
    AuthorizationDenied,
    ServiceUnavailableFailClosed,
}

/// Connects to the TACACS+ agent and returns a usable client.
///
/// Returns `None` if the connection fails. The caller then applies the fail policy.
async fn connect_ipc_client(endpoint: &IpcEndpoint) -> Option<ServiceClient> {
    match ServiceClient::connect(endpoint.clone()).await {
        Ok(client) => {
            tracing::debug!(endpoint = ?endpoint, "Connected to TACACS+ agent");
            Some(client)
        }
        Err(err) => {
            tracing::warn!(
                event = "session_wrapper.ipc.connect_failed",
                endpoint = ?endpoint,
                error = %format_args!("{err:#}"),
                "Failed to connect to TACACS+ agent"
            );
            None
        }
    }
}

/// Returns a cached IPC client. If none is available, the function reconnects on demand.
async fn get_or_connect_ipc_client(
    client: &SharedIpcClient,
    endpoint: &IpcEndpoint,
) -> Option<Arc<ServiceClient>> {
    {
        let cached = client.lock().await;
        if let Some(existing) = cached.as_ref() {
            return Some(existing.clone());
        }
    }

    let connected = Arc::new(connect_ipc_client(endpoint).await?);
    let mut cached = client.lock().await;
    if let Some(existing) = cached.as_ref() {
        Some(existing.clone())
    } else {
        *cached = Some(connected.clone());
        drop(cached);
        Some(connected)
    }
}

/// Drops the cached IPC client so the next notification attempts a fresh connection.
async fn clear_cached_ipc_client(client: &SharedIpcClient) {
    let mut cached = client.lock().await;
    if cached.take().is_some() {
        tracing::debug!("Cleared cached TACACS+ agent IPC client after authorization failure");
    }
}

/// Sends an authorization request and maps the reply to an allow/deny decision.
///
/// # Mapping authorization status → allow/deny
///
/// | Status      | Decision |
/// |-------------|----------|
/// | `PassAdd`   | Allow if no mandatory response args must be applied |
/// | `PassRepl`  | Allow if no mandatory replacement args must be applied |
/// | `Fail`      | Deny     |
/// | `Error`     | Deny     |
/// | `Follow`    | Deny     |
///
/// Returns `None` if the IPC call fails so the caller can apply the fail policy.
async fn ipc_authorize(
    client: &ServiceClient,
    config: &SupervisorConfig,
    exec_path: &str,
    exec_args: &[String],
) -> Option<AuthDecision> {
    let builder = AuthorizationOperation::builder(
        config.user.clone(),
        config.privilege_level,
        tacacsrs_protocol::operations::AuthorizationAuthenticationContext::TacacsAscii,
    )
    .port(config.port.clone().unwrap_or_default())
    .remote_address(config.rem_addr.clone().unwrap_or_default())
    .service("shell")
    .command(exec_path.to_owned())
    .command_args(exec_args.iter().cloned());
    let operation = match builder.build() {
        Ok(operation) => operation,
        Err(err) => {
            tracing::warn!(
                event = "session_wrapper.ipc.request_invalid",
                exec_path,
                error = %format_args!("{err:#}"),
                "Failed to build IPC authorization request"
            );
            return None;
        }
    };

    match time::timeout(config.authorization_timeout, client.send_authorization(operation)).await {
        Err(_) => {
            tracing::warn!(
                event = "session_wrapper.ipc.timeout",
                exec_path,
                "IPC authorization call timed out"
            );
            None
        }
        Ok(Err(err)) => {
            tracing::warn!(
                event = "session_wrapper.ipc.failed",
                exec_path,
                error = %format_args!("{err:#}"),
                "IPC authorization call failed"
            );
            None
        }
        Ok(Ok(response)) => {
            tracing::debug!(
                exec_path,
                status = ?response.status,
                server = %response.server,
                "Received IPC authorization reply"
            );
            Some(map_authorization_response(&response, exec_path))
        }
    }
}

/// Maps an authorization response into the local seccomp decision.
///
/// Seccomp user notification can either continue the original frozen `execve`
/// or deny it. It cannot inject additional argv values or replace the submitted
/// argv. RFC 8907 lets clients ignore optional response args, but mandatory
/// response args must be applied or authorization fails.
fn map_authorization_response(
    response: &AuthorizationOperationResponse,
    exec_path: &str,
) -> AuthDecision {
    let server = non_empty(Some(response.server.as_str())).map(str::to_owned);
    let server_message = non_empty(Some(response.server_message.as_str())).map(str::to_owned);

    match response.status.unchanged_execution(&response.args) {
        tacacsrs_protocol::operations::UnchangedExecutionDecision::Allow => AuthDecision::Allow,
        decision => {
            let mandatory_names: Vec<_> = response
                .args
                .iter()
                .filter(|argument| argument.mandatory)
                .map(|argument| argument.name.as_str())
                .collect();
            let mut reason = format!(
                "TACACS+ agent denied {exec_path:?}: status={:?}, decision={decision:?}, mandatory arguments={mandatory_names:?}",
                response.status,
            );
            if let Some(message) = server_message.as_deref() {
                let _ = write!(reason, ", server_message={message:?}");
            }

            AuthDecision::Deny(DenyDecision {
                source: DenySource::AuthorizationDenied,
                reason,
                server,
                server_message,
                fail_policy: None,
            })
        }
    }
}

/// Maps a fail policy to an [`AuthDecision`] for when IPC is unavailable.
fn fail_policy_decision(policy: FailPolicy, exec_path: &str) -> AuthDecision {
    match policy {
        FailPolicy::Open => {
            tracing::warn!(
                event = "session_wrapper.policy.fail_open",
                exec_path,
                "IPC unavailable; fail-open policy allowing execution"
            );
            AuthDecision::Allow
        }
        FailPolicy::Closed => {
            let reason = format!("IPC unavailable, fail-closed: denying {exec_path:?}");
            tracing::warn!(
                event = "session_wrapper.policy.fail_closed",
                exec_path,
                "IPC unavailable; fail-closed policy denying execution"
            );
            AuthDecision::Deny(DenyDecision {
                source: DenySource::ServiceUnavailableFailClosed,
                reason,
                server: None,
                server_message: None,
                fail_policy: Some(FailPolicy::Closed),
            })
        }
    }
}

// ── per-notification handler ─────────────────────────────────────────────────

/// Authorizes one exec notification and sends the kernel response.
///
/// This function runs as an independent Tokio task so that concurrent execs
/// from different descendant processes are authorized in parallel — one task's
/// TACACS+ round-trip does not block another task from starting.
///
/// # Steps
///
/// 1. Read the executable path and argv from the target process's memory.
/// 2. Search the allowlist. If the path matches, respond immediately with CONTINUE.
/// 3. Send a TACACS+ authorization request (`await`) and interpret the response.
/// 4. Send the kernel the allow or deny response.
///
/// # Notification invalidity
///
/// If the notification becomes invalid (target process killed) at any step,
/// this function returns `Ok(())` after logging. The kernel already cleaned up
/// the frozen syscall, so the function sends no response.
async fn handle_one_notification(
    notif_fd: ScmpFd,
    req: ScmpNotifReq,
    allowlist: Arc<Allowlist>,
    config: Arc<SupervisorConfig>,
    client: SharedIpcClient,
) -> Result<()> {
    let pid = req.pid;

    // Step 1: Read exec path and argv from /proc/[pid]/mem.
    //
    // `read_exec_args` uses pread(2) on /proc/[pid]/mem.  Each individual
    // pread is bounded (max 4096 bytes, max 256 argv entries) and typically
    // completes in microseconds — fast enough to run synchronously in an async
    // task without spawn_blocking.
    let exec_info = match read_exec_args(notif_fd, pid, &req) {
        Ok(info) => info,
        Err(err) => {
            if check_notification_valid(notif_fd, req.id).is_err() {
                tracing::debug!(
                    notif_id = req.id,
                    pid,
                    "Seccomp notification expired before memory read"
                );
                return Ok(());
            }
            tracing::warn!(
                event = "session_wrapper.proc.read_failed",
                pid,
                error = %format_args!("{err:#}"),
                "Failed to read exec arguments from target process memory"
            );
            let decision = fail_policy_decision(config.fail_policy, "<unreadable>");
            return apply_decision(
                DecisionContext {
                    notif_fd,
                    req: &req,
                    pid,
                    filename_addr: None,
                    exec_path: "<unreadable>",
                    exec_args: &[],
                    config: &config,
                },
                &decision,
            );
        }
    };

    let (exec_path, exec_args, filename_addr) = exec_info;
    tracing::debug!(pid, exec_path = %exec_path, "Intercepted process exec");

    // Step 2: Fast-path allowlist lookup (O(1) HashSet lookup).
    if allowlist.is_allowed(&exec_path) {
        tracing::debug!(exec_path = %exec_path, "Allowlist hit; allowing without IPC");

        // TOCTOU re-read: Make sure that a racing thread did not swap the path
        // between the initial read and this response.
        if let Err(err) = verify_exec_path_unchanged(pid, filename_addr, &exec_path) {
            tracing::warn!(
                event = "session_wrapper.seccomp.toctou_denied",
                pid,
                exec_path = %exec_path,
                error = %format_args!("{err:#}"),
                "Denied exec after TOCTOU path change"
            );
            eprintln!("session-wrapper: exec denied (TOCTOU): {exec_path}");
            let resp = ScmpNotifResp::new_error(req.id, -libc::EPERM, ScmpNotifRespFlags::empty());
            if let Err(err) = send_response(notif_fd, resp) {
                log_or_propagate_send_error(err, notif_fd, req.id)?;
            }
            return Ok(());
        }

        let resp = ScmpNotifResp::new_continue(req.id, ScmpNotifRespFlags::empty());
        if let Err(err) = send_response(notif_fd, resp) {
            log_or_propagate_send_error(err, notif_fd, req.id)?;
        }
        return Ok(());
    }

    // Step 3: IPC authorization (async — this is where concurrency pays off).
    let decision =
        if let Some(c) = get_or_connect_ipc_client(&client, &config.service_endpoint).await {
            // Skip argv[0] — it is conventionally a copy of the executable
            // name and redundant with exec_path.
            let args_without_argv0 = exec_args.get(1..).unwrap_or(&[]);
            if let Some(decision) =
                ipc_authorize(c.as_ref(), &config, &exec_path, args_without_argv0).await
            {
                decision
            } else {
                clear_cached_ipc_client(&client).await;
                fail_policy_decision(config.fail_policy, &exec_path)
            }
        } else {
            fail_policy_decision(config.fail_policy, &exec_path)
        };

    // Step 4: Respond to the kernel.
    apply_decision(
        DecisionContext {
            notif_fd,
            req: &req,
            pid,
            filename_addr: Some(filename_addr),
            exec_path: &exec_path,
            exec_args: &exec_args,
            config: &config,
        },
        &decision,
    )
}

fn verify_exec_path_if_available(
    pid: u32,
    filename_addr: Option<u64>,
    exec_path: &str,
) -> Result<()> {
    if let Some(filename_addr) = filename_addr {
        verify_exec_path_unchanged(pid, filename_addr, exec_path)
    } else {
        tracing::warn!(
            event = "session_wrapper.seccomp.toctou_unverified",
            pid,
            exec_path,
            "Allowing exec without TOCTOU verification because filename address is unknown"
        );
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct DecisionContext<'a> {
    notif_fd: ScmpFd,
    req: &'a ScmpNotifReq,
    pid: u32,
    filename_addr: Option<u64>,
    exec_path: &'a str,
    exec_args: &'a [String],
    config: &'a SupervisorConfig,
}

/// Sends the allow or deny kernel response for a seccomp notification.
///
/// When the decision is `Allow`, the function performs a TOCTOU re-read of the exec path
/// from `/proc/[pid]/mem` immediately before sending `CONTINUE`. If the path
/// changed since the original read, a racing thread swapped it. The supervisor
/// denies the exec with `EPERM`.
/// If the exec path was not readable and fail-open chose `Allow`, the filename
/// address is unknown and verification is skipped.
///
/// If sending fails because the notification expired, the function logs the
/// race and returns `Ok(())`. The target process exited during the IPC call, so
/// no process remains to deny or allow.
fn apply_decision(context: DecisionContext<'_>, decision: &AuthDecision) -> Result<()> {
    match decision {
        AuthDecision::Allow => {
            // TOCTOU re-read: Make sure that a racing thread did not swap the
            // path between the initial read and this response. This is the
            // critical mitigation — it shrinks the TOCTOU window from the full
            // IPC round-trip to just pread + ioctl.
            if let Err(err) =
                verify_exec_path_if_available(context.pid, context.filename_addr, context.exec_path)
            {
                tracing::warn!(
                    event = "session_wrapper.seccomp.toctou_denied",
                    pid = context.pid,
                    exec_path = context.exec_path,
                    error = %format_args!("{err:#}"),
                    "Denied exec after TOCTOU path change"
                );
                eprintln!("session-wrapper: exec denied (TOCTOU): {}", context.exec_path);
                let resp = ScmpNotifResp::new_error(
                    context.req.id,
                    -libc::EPERM,
                    ScmpNotifRespFlags::empty(),
                );
                if let Err(err) = send_response(context.notif_fd, resp) {
                    log_or_propagate_send_error(err, context.notif_fd, context.req.id)?;
                }
                return Ok(());
            }

            tracing::debug!(
                exec_path = context.exec_path,
                pid = context.req.pid,
                "Allowing authorized exec"
            );
            let resp = ScmpNotifResp::new_continue(context.req.id, ScmpNotifRespFlags::empty());
            // `SECCOMP_USER_NOTIF_FLAG_CONTINUE` tells the kernel to proceed with
            // the original execve as if no filter existed — the only correct
            // "allow" response for a user-notification filter.
            if let Err(err) = send_response(context.notif_fd, resp) {
                log_or_propagate_send_error(err, context.notif_fd, context.req.id)?;
            }
        }
        AuthDecision::Deny(ref deny) => {
            tracing::warn!(
                event = "session_wrapper.exec.denied",
                exec_path = context.exec_path,
                server = deny.server.as_deref(),
                fail_policy = ?deny.fail_policy,
                reason = %deny.reason,
                "Denied process execution"
            );

            let command = command_display(context.exec_path, context.exec_args);
            let stderr_message = match deny.source {
                DenySource::AuthorizationDenied => authorization_denied_message(
                    &command,
                    &context.config.user,
                    deny.server.as_deref().unwrap_or("<unknown>"),
                    deny.server_message.as_deref(),
                ),
                DenySource::ServiceUnavailableFailClosed => {
                    fail_closed_unavailable_message(&command)
                }
            };

            if let Err(err) = write_process_stderr(context.req.pid, &stderr_message) {
                tracing::warn!(
                    event = "session_wrapper.stderr.write_failed",
                    pid = context.req.pid,
                    error = %format_args!("{err:#}"),
                    "Failed to write denial message to target process stderr"
                );
            }

            // `-libc::EPERM` is the negative errno returned to the blocked execve.
            let resp =
                ScmpNotifResp::new_error(context.req.id, -libc::EPERM, ScmpNotifRespFlags::empty());
            if let Err(err) = send_response(context.notif_fd, resp) {
                log_or_propagate_send_error(err, context.notif_fd, context.req.id)?;
            }
        }
    }
    Ok(())
}

/// Handles a `send_response` error by re-checking notification validity.
///
/// When the target process exits between the IPC call and the `respond()` call,
/// the kernel discards the notification and returns `ENOENT`. This is an
/// expected race. The supervisor does not propagate it as an error.
fn log_or_propagate_send_error(err: anyhow::Error, notif_fd: ScmpFd, id: u64) -> Result<()> {
    if check_notification_valid(notif_fd, id).is_err() {
        tracing::debug!(
            notif_id = id,
            error = %format_args!("{err:#}"),
            "Seccomp notification expired before response"
        );
        Ok(())
    } else {
        Err(err)
    }
}

// ── notification receiver thread ─────────────────────────────────────────────

/// Runs the blocking `ScmpNotifReq::receive` loop in a dedicated OS thread.
///
/// # Why a dedicated OS thread?
///
/// `ScmpNotifReq::receive` is a blocking syscall that can wait indefinitely
/// for the next notification. Tokio tasks must not block their worker threads
/// for long periods. `spawn_blocking` is intended only for short-lived blocking
/// work. A dedicated `std::thread` is the right tool for a long-running
/// blocking loop that feeds a channel.
///
/// When the notification fd is closed (all supervised processes exited), the
/// receive call returns an error, and this function exits. This drops the sender.
/// The `mpsc::Receiver` on the tokio side sees the channel close and knows
/// no more notifications will arrive.
// The sender must be owned (not borrowed) so it is dropped when this function
// exits. This tells the channel receiver that no more notifications will arrive.
// Clippy flags this as "needless pass by value" because `blocking_send` takes
// `&self`, but ownership here is intentional for the drop signal.
#[allow(clippy::needless_pass_by_value)]
fn notification_receiver(notif_fd: ScmpFd, tx: mpsc::Sender<ScmpNotifReq>) {
    loop {
        match recv_notification(notif_fd) {
            Ok(req) => {
                if tx.blocking_send(req).is_err() {
                    // Channel closed: supervisor is shutting down.
                    break;
                }
            }
            Err(err) => {
                tracing::debug!(
                    error = %format_args!("{err:#}"),
                    "Seccomp notification receiver exiting"
                );
                break;
            }
        }
    }
}

// ── control socket watcher ───────────────────────────────────────────────────

/// Reads child setup status frames from the control socket until it closes.
///
/// Runs in `tokio::task::spawn_blocking` so it does not occupy a Tokio worker
/// thread while blocking.  The control socket closes when the child reaches
/// `execv` (success path) or when the child sends an error frame (failure path).
///
/// Returns `Ok(())` on the success path (`ControlClosed`), or an error if the
/// child reported a setup failure.
fn watch_control_socket(control_fd: ScmpFd) -> Result<()> {
    // The control socket protocol is single-shot after the ready signal:
    // the child either closes the socket (exec boundary = success) or sends
    // an error frame (setup failure). No multi-message loop is needed.
    match read_child_setup_status_fd(control_fd).context("failed to read child setup status")? {
        ChildSetupStatus::ControlClosed => {
            tracing::debug!("Child setup control socket closed at exec boundary");
            Ok(())
        }
        ChildSetupStatus::Failed(message) => {
            bail!("child setup failed after supervisor ready: {message}")
        }
    }
}

// ── child reaping ─────────────────────────────────────────────────────────────

/// Reaps all currently exited children and returns whether any remain.
///
/// Logs each reaped PID at debug level. Uses `waitpid(-1, WNOHANG)` internally
/// so this function is non-blocking and safe to call from an async context.
fn reap_children() -> Result<bool> {
    let status = reap_available_children()?;
    for reaped in &status.reaped {
        tracing::debug!(pid = reaped.pid, status = reaped.status, "Reaped child process");
    }
    Ok(status.has_children)
}

// ── public supervisor entry point ────────────────────────────────────────────

/// Runs the seccomp notification supervisor for the lifetime of a session.
///
/// # Overview
///
/// 1. Creates a cached TACACS+ agent IPC client. A connection error is not fatal.
///    Later notifications reconnect on demand, and fail policy applies while unavailable.
/// 2. Signals the child that the supervisor is ready to answer notifications.
/// 3. Spawns a dedicated OS thread to run the blocking receive loop.
/// 4. Registers a SIGCHLD handler for child reaping.
/// 5. Starts the control socket watcher in `spawn_blocking`.
/// 6. Runs the async dispatch loop until all supervised processes exit.
///
/// # Arguments
///
/// * `session`   – Parent-side supervision handles (PID, fds, control socket).
/// * `allowlist` – Paths that bypass IPC and are always allowed.
/// * `config`    – Session context (user, port, fail policy) and IPC endpoint.
pub(crate) async fn run_supervisor(
    session: &SessionProcess,
    allowlist: Arc<Allowlist>,
    config: Arc<SupervisorConfig>,
) -> Result<()> {
    tracing::info!(
        event = "session_wrapper.supervisor.starting",
        child_pid = session.child_pid(),
        fail_policy = ?config.fail_policy,
        "Starting seccomp session supervisor"
    );

    // Connect to the TACACS+ agent. Failure is non-fatal: the shared cache
    // reconnects on demand, and fail policy applies while IPC is unavailable.
    let client = Arc::new(Mutex::new(
        connect_ipc_client(&config.service_endpoint)
            .await
            .map(Arc::new),
    ));

    // Register the SIGCHLD handler before releasing the child. This order catches
    // a child that exits immediately after release.
    let sigchld = signal(SignalKind::child()).context("failed to register SIGCHLD handler")?;

    // Signal the child that the supervisor is ready to answer notifications.
    // The child waits for this byte after it installs the seccomp filter.
    // Without this signal, the child's first execve blocks forever because no
    // supervisor can respond.
    session
        .signal_supervisor_ready()
        .context("failed to release child after supervisor setup")?;

    // Channel from the dedicated receiver thread to the dispatch loop.
    // Buffer capacity of 64 lets the receiver outpace the dispatcher during
    // a brief burst without blocking the receiver thread.
    let (notif_tx, notif_rx) = mpsc::channel::<ScmpNotifReq>(64);

    let notif_fd = session.notification_fd();

    // Spawn the blocking notification receive loop in a dedicated OS thread.
    // `std::thread::spawn` is appropriate here because this is a long-lived
    // blocking loop, not a short-lived blocking operation. Use spawn_blocking
    // only for short-lived blocking operations.
    std::thread::Builder::new()
        .name("notif-receiver".to_owned())
        .spawn(move || notification_receiver(notif_fd, notif_tx))
        .context("failed to spawn notification receiver thread")?;

    // Control socket watcher: runs in spawn_blocking because read(2) on the
    // control socket is briefly blocking (waits for the child to exec or fail).
    let control_fd = session.control_socket_fd();
    let ctrl_handle = spawn_blocking(move || watch_control_socket(control_fd));

    dispatch_loop(notif_fd, notif_rx, allowlist, config, client, sigchld, ctrl_handle).await
}

// ── dispatch loop ─────────────────────────────────────────────────────────────

/// Drives the async dispatch loop until the supervised process tree exits.
///
/// The loop runs four concurrent logical streams via `tokio::select!`:
///
/// 1. **Notifications** — received from the OS-thread channel. Each notification
///    spawns a handler task.
/// 2. **SIGCHLD** — triggers a `waitpid(WNOHANG)` reap pass.
/// 3. **Reap interval** — a 250 ms safety net for coalesced or missed SIGCHLDs.
/// 4. **Control socket** — propagates a child setup failure as an error.
///
/// The loop exits when:
/// - `waitpid` reports no remaining children (`ECHILD`).
/// - All spawned handler tasks complete.
///
/// The notification receiver can still be blocked on the listener fd at that
/// point because the parent owns the fd until the supervisor returns. Once no
/// children or subreaped descendants remain, no future exec notifications can
/// arrive, so child reaping is the authoritative shutdown signal.
///
/// Extracted from [`run_supervisor`] to keep function sizes within clippy
/// limits while keeping the full control flow visible in one place.
async fn dispatch_loop(
    notif_fd: ScmpFd,
    mut notif_rx: mpsc::Receiver<ScmpNotifReq>,
    allowlist: Arc<Allowlist>,
    config: Arc<SupervisorConfig>,
    client: SharedIpcClient,
    mut sigchld: tokio::signal::unix::Signal,
    mut ctrl_handle: tokio::task::JoinHandle<Result<()>>,
) -> Result<()> {
    let mut handler_tasks: JoinSet<()> = JoinSet::new();
    let mut notifications_open = true;
    let mut has_children = true;
    let mut ctrl_done = false;

    // Safety-net reap interval: catches any SIGCHLD that was coalesced or
    // delivered before the signal handler was registered.
    let mut reap_interval = time::interval(CHILD_REAP_INTERVAL);
    reap_interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // ── Incoming notification ───────────────────────────────────────
            req = notif_rx.recv(), if notifications_open => {
                if let Some(req) = req {
                    let pid = req.pid;
                    let al = allowlist.clone();
                    let cfg = config.clone();
                    let cl = client.clone();
                    handler_tasks.spawn(async move {
                        if let Err(e) =
                            handle_one_notification(notif_fd, req, al, cfg, cl).await
                        {
                            tracing::warn!(
                                event = "session_wrapper.handler.failed",
                                pid,
                                error = %format_args!("{e:#}"),
                                "Seccomp notification handler failed"
                            );
                        }
                    });
                } else {
                    // Receiver thread exited: notification fd is closed.
                    // All processes holding the filter exited.
                    notifications_open = false;
                    tracing::debug!("Notification receiver channel closed");
                }
            }

            // ── SIGCHLD: a child or descendant exited ───────────────────────
            _ = sigchld.recv() => {
                has_children = reap_children()
                    .context("failed to reap children on SIGCHLD")?;
            }

            // ── Periodic safety reap ────────────────────────────────────────
            _ = reap_interval.tick() => {
                has_children = reap_children()
                    .context("failed to reap children in periodic reap")?;
            }

            // ── Handler task completed ──────────────────────────────────────
            Some(result) = handler_tasks.join_next() => {
                if let Err(e) = result {
                    tracing::warn!(
                        event = "session_wrapper.handler.panicked",
                        error = %e,
                        "Seccomp notification handler task panicked"
                    );
                }
            }

            // ── Control socket: child setup status ──────────────────────────
            res = &mut ctrl_handle, if !ctrl_done => {
                ctrl_done = true;
                match res {
                    Ok(Ok(())) => {} // ControlClosed: the child ran `exec` on the command.
                    Ok(Err(e)) => return Err(e),
                    Err(e) => bail!("control socket watcher task panicked: {e}"),
                }
            }
        }

        // Exit after all child processes exit and are reaped, and all in-flight
        // notification handlers finish. The receiver thread can still be blocked
        // on the listener fd owned by `SessionProcess`. Returning here lets that
        // owner close the fd.
        if !has_children && handler_tasks.is_empty() {
            break;
        }
    }

    tracing::info!(
        event = "session_wrapper.supervisor.stopped",
        "Supervisor exiting after all supervised processes exited"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod conformance {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../libraries/tacacsrs_protocol/test_support/authorization.rs"
        ));
    }

    fn authorization_response(
        status: AuthorizationResponseStatus,
        args: Vec<AuthorizationArg>,
    ) -> AuthorizationOperationResponse {
        AuthorizationOperationResponse {
            server: "test-server".to_owned(),
            status,
            server_message: String::new(),
            args,
            data: String::new(),
        }
    }

    #[test]
    fn shared_unchanged_execution_conformance() {
        for (name, response, allowed) in conformance::unchanged_execution_cases() {
            let decision = map_authorization_response(&response, "/bin/echo");
            assert_eq!(matches!(decision, AuthDecision::Allow), allowed, "{name}");
            if let AuthDecision::Deny(deny) = decision {
                assert_eq!(deny.source, DenySource::AuthorizationDenied, "{name}");
                assert_eq!(deny.fail_policy, None, "{name}");
            }
        }
    }

    #[test]
    fn pass_add_with_mandatory_response_arg_is_denied() {
        let response = authorization_response(
            AuthorizationResponseStatus::PassAdd,
            vec![AuthorizationArg::mandatory("priv-lvl", "15")],
        );

        let decision = map_authorization_response(&response, "/bin/echo");

        match decision {
            AuthDecision::Deny(deny) => assert!(deny.reason.contains("priv-lvl")),
            AuthDecision::Allow => panic!("mandatory PASS_ADD response arg was allowed"),
        }
    }

    #[test]
    fn pass_repl_with_mandatory_replacement_arg_is_denied() {
        let response = authorization_response(
            AuthorizationResponseStatus::PassRepl,
            vec![AuthorizationArg::mandatory("cmd", "/bin/date")],
        );

        let decision = map_authorization_response(&response, "/bin/echo");

        match decision {
            AuthDecision::Deny(deny) => assert!(deny.reason.contains("cmd")),
            AuthDecision::Allow => panic!("mandatory PASS_REPL replacement arg was allowed"),
        }
    }

    #[test]
    fn authorization_fail_status_is_denied_without_fail_policy() {
        let mut response = authorization_response(AuthorizationResponseStatus::Fail, Vec::new());
        response.server_message = "no authorization rule matched request".to_owned();

        let decision = map_authorization_response(&response, "/usr/bin/htop");

        match decision {
            AuthDecision::Deny(deny) => {
                assert_eq!(deny.source, DenySource::AuthorizationDenied);
                assert_eq!(deny.fail_policy, None);
                assert_eq!(
                    deny.server_message.as_deref(),
                    Some("no authorization rule matched request")
                );
            }
            AuthDecision::Allow => panic!("authorization Fail status was allowed"),
        }
    }

    #[test]
    fn authorization_error_status_is_denied_without_fail_policy() {
        let mut response = authorization_response(AuthorizationResponseStatus::Error, Vec::new());
        response.server_message = "authorization policy evaluation failed".to_owned();

        let decision = map_authorization_response(&response, "/usr/bin/htop");

        match decision {
            AuthDecision::Deny(deny) => {
                assert_eq!(deny.source, DenySource::AuthorizationDenied);
                assert_eq!(deny.fail_policy, None);
                assert_eq!(
                    deny.server_message.as_deref(),
                    Some("authorization policy evaluation failed")
                );
            }
            AuthDecision::Allow => panic!("authorization Error status was allowed"),
        }
    }

    #[test]
    fn unknown_filename_address_skips_exec_path_verification() {
        verify_exec_path_if_available(1234, None, "<unreadable>")
            .expect("the unknown filename address caused a TOCTOU verification error");
    }
}
