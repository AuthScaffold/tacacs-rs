//! Load and fault-injection tests for the raw TACACS+ proxy of `tacacsrs-agentd`.
//!
//! Each test starts the real daemon binary in `tacacs-proxy` mode. The daemon
//! connects to a scripted plain-TCP upstream server. Many concurrent
//! `TacacsClient` instances then send mixed authentication, authorization, and
//! accounting traffic through the proxy. The upstream server can reply with
//! errors, delay replies, hang, close connections, or send truncated packets.
//!
//! The tests check that every reply arrives at the session that sent the
//! request, that no request waits longer than its configured deadline, that
//! admission limits hold, and that the daemon recovers and releases resources
//! after each fault.

#[path = "proxy_traffic/coverage.rs"]
mod coverage;

#[path = "proxy_traffic/proving.rs"]
mod proving;

#[path = "proxy_traffic/transport.rs"]
mod transport;

use tacacsrs_testkit::upstream;

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::task::JoinSet;

use tacacsrs_config::prepare::{PrepareOptions, prepare_endpoint, validate_materialized_servers};
use tacacsrs_config::{TacacsPlusServerBuilder, TacacsPlusServerType, ValidationOptions};
use tacacsrs_networking::TacacsClient;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationStatus, TacacsAuthorizationStatus,
};
use tacacsrs_protocol::operations::{
    AccountingOperation, AuthorizationAuthenticationContext, AuthorizationOperation,
    PapAuthenticationOperation,
};
use tacacsrs_protocol::privilege::PrivilegeLevel;
use tacacsrs_secrets::SecretBytes;

use upstream::{Fault, Kind, Plan, SingleConnect, Upstream};

const DOWNSTREAM_KEY: &str = "downstream-proxy-key";

const USER_PREFIX: &str = "u/";

// Slow ARMhf QEMU runners share this budget for daemon startup and heavy RSA-4096 mTLS bursts.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

// No single request may take longer than this, under any fault.
const OPERATION_LIMIT: Duration = Duration::from_secs(30);

const SHUTDOWN_LIMIT: Duration = Duration::from_secs(10);

struct ProcessDirectory(PathBuf);

impl ProcessDirectory {
    fn new() -> Self {
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        loop {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "tacacsrs-proxy-traffic-{}-{timestamp}-{sequence}",
                std::process::id()
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("could not create process test directory: {error}"),
            }
        }
    }
}

impl Drop for ProcessDirectory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Daemon options that the scenarios change.
struct Options {
    /// Disables upstream single-connect with `--dedicated`.
    dedicated_upstream: bool,
    /// Per-attempt upstream round-trip timeout, in seconds.
    connect_timeout_seconds: u64,
    /// Content of the `tacacsrs:runtime-policy` object.
    policy: serde_json::Value,
    /// Servers after the preferred server, in failover order.
    backup_servers: Vec<SocketAddr>,
    /// YANG JSON server configuration for `--config`. It replaces the
    /// `--server-addr`, `--shared-secret`, and `--dedicated` options.
    config: Option<serde_json::Value>,
    /// Value of `--service-mode`. `both` also serves the IPC client API at
    /// [`Daemon::socket`].
    service_mode: &'static str,
    upstream_watchdog_interval_seconds: Option<u64>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            dedicated_upstream: false,
            connect_timeout_seconds: 5,
            policy: serde_json::json!({}),
            backup_servers: Vec::new(),
            config: None,
            service_mode: "tacacs-proxy",
            upstream_watchdog_interval_seconds: None,
        }
    }
}

const LISTENER_LOG_TARGET: &str = "tacacsrs_agent::services::tacacs_proxy::listener::tcp";
const PUBLICATION_LOG_TARGET: &str = "tacacsrs_agent::upstream::manager::publication";

struct Daemon {
    child: Child,
    port: u16,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_reader: Option<tokio::task::JoinHandle<()>>,
    directory: ProcessDirectory,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let log = self.log();
            let tail: Vec<&str> = log.lines().rev().take(60).collect();
            eprintln!("--- daemon stderr (last 60 lines) ---");
            for line in tail.iter().rev() {
                eprintln!("{line}");
            }
        }
    }
}

impl Daemon {
    async fn start(upstream: SocketAddr, options: Options) -> Self {
        let directory = ProcessDirectory::new();
        let policy = directory.0.join("policy.json");
        let document = serde_json::json!({ "tacacsrs:runtime-policy": options.policy });
        std::fs::write(&policy, document.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agentd"));
        command
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // Set `PROXY_TRAFFIC_LOG=debug` to see more daemon output on failure.
            // The tests read the bound proxy port and the first server set
            // publication from these info messages.
            .env(
                "RUST_LOG",
                format!(
                    "{},{LISTENER_LOG_TARGET}=info,{PUBLICATION_LOG_TARGET}=info",
                    std::env::var("PROXY_TRAFFIC_LOG").unwrap_or_else(|_| "warn".to_owned())
                ),
            )
            .arg("-v")
            .args(["--service-mode", options.service_mode])
            // Port 0 lets the kernel select a free port without a race.
            .args(["--proxy-endpoint", "127.0.0.1:0"])
            .args(["--proxy-shared-secret", DOWNSTREAM_KEY])
            .args(["--host-integration", "none"])
            .arg("--listen-endpoint")
            .arg(directory.0.join("agent.sock"))
            .arg("--runtime-policy")
            .arg(&policy);
        if let Some(interval) = options.upstream_watchdog_interval_seconds {
            command.args([
                "--upstream-watchdog-interval-seconds",
                &interval.to_string(),
            ]);
        }
        if let Some(config) = &options.config {
            let path = directory.0.join("config.json");
            std::fs::write(&path, config.to_string()).unwrap();
            command.arg("--config").arg(path);
        } else {
            command
                .args(["--server-addr", &upstream.to_string()])
                .args(["--shared-secret", upstream::upstream_key()])
                .args([
                    "--connect-timeout-seconds",
                    &options.connect_timeout_seconds.to_string(),
                ]);
            for backup in &options.backup_servers {
                command.args(["--server-addr", &backup.to_string()]);
            }
            if options.dedicated_upstream {
                command.arg("--dedicated");
            }
        }
        let mut child = command.spawn().unwrap();

        // A full stderr pipe would block the daemon while it logs faults.
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let mut pipe = child.stderr.take().unwrap();
        let sink = Arc::clone(&stderr);
        let stderr_reader = tokio::spawn(async move {
            let mut buffer = [0_u8; 8192];
            while let Ok(read) = pipe.read(&mut buffer).await {
                if read == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        });

        let mut daemon = Self {
            child,
            port: 0,
            stderr,
            stderr_reader: Some(stderr_reader),
            directory,
        };
        daemon.wait_ready(options.service_mode == "both").await;
        daemon
    }

    async fn wait_ready(&mut self, wait_for_ipc: bool) {
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("daemon exited during startup ({status}): {}", self.log());
            }
            // The listener can accept clients before the configuration source
            // publishes the first server set. Requests in that window get a
            // local ERROR, so the tests wait for both.
            let published = self.log().lines().any(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .ok()
                    .is_some_and(|rec| rec["event"] == "config.publication.applied")
            });
            if let Some(address) = self.bound_address().filter(|_| published) {
                let ipc_ready =
                    !wait_for_ipc || tokio::net::UnixStream::connect(self.socket()).await.is_ok();
                if ipc_ready {
                    self.port = address.port();
                    TcpStream::connect(address).await.unwrap();
                    return;
                }
            }
            assert!(
                started.elapsed() < STARTUP_TIMEOUT,
                "proxy listener did not start: {}",
                self.log()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Returns the proxy address from the first structured listener event in the log.
    fn bound_address(&self) -> Option<SocketAddr> {
        self.log().lines().find_map(|line| {
            let rec: serde_json::Value = serde_json::from_str(line).ok()?;
            (rec["event"] == "listener.tacacs_proxy.started")
                .then(|| rec["local_addr"].as_str()?.parse().ok())
                .flatten()
        })
    }

    /// Returns the path of the IPC client API socket.
    fn socket(&self) -> PathBuf {
        self.directory.0.join("agent.sock")
    }

    /// Replaces the `--config` file atomically, as an operator tool would.
    fn rewrite_config(&self, config: &serde_json::Value) {
        let staged = self.directory.0.join("config.json.new");
        std::fs::write(&staged, config.to_string()).unwrap();
        std::fs::rename(staged, self.directory.0.join("config.json")).unwrap();
    }

    /// Replaces the `--runtime-policy` file atomically, as an operator tool would.
    fn rewrite_policy(&self, policy: &serde_json::Value) {
        let staged = self.directory.0.join("policy.json.new");
        let document = serde_json::json!({ "tacacsrs:runtime-policy": policy });
        std::fs::write(&staged, document.to_string()).unwrap();
        std::fs::rename(staged, self.directory.0.join("policy.json")).unwrap();
    }

    fn log(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    fn fd_count(&self) -> usize {
        let process = self.child.id().unwrap();
        std::fs::read_dir(format!("/proc/{process}/fd"))
            .unwrap()
            .count()
    }

    fn assert_running(&mut self) {
        if let Some(status) = self.child.try_wait().unwrap() {
            panic!("daemon exited unexpectedly ({status}): {}", self.log());
        }
    }

    /// Sends `SIGTERM` and returns the time that the daemon took to exit.
    async fn stop(mut self) -> Duration {
        self.assert_running();
        let started = Instant::now();
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().unwrap().to_string())
            .status()
            .await
            .unwrap();
        assert!(status.success());
        let exit = tokio::time::timeout(SHUTDOWN_LIMIT, self.child.wait())
            .await
            .unwrap_or_else(|_| panic!("daemon did not stop: {}", self.log()))
            .unwrap();
        // The daemon can print its final error after the last log line.
        if let Some(reader) = self.stderr_reader.take() {
            let _ = tokio::time::timeout(Duration::from_secs(1), reader).await;
        }
        assert!(exit.success(), "daemon exited with {exit}: {}", self.log());
        started.elapsed()
    }

    /// Waits until the file-descriptor count is at most `limit`.
    async fn wait_fds_at_most(&self, limit: usize) {
        let started = Instant::now();
        loop {
            let count = self.fd_count();
            if count <= limit {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "daemon keeps {count} file descriptors open, expected at most {limit}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Returns a port that no process listens on at the time of the call.
fn unused_port() -> u16 {
    StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn proxy_client(port: u16, single_connect: bool) -> anyhow::Result<TacacsClient> {
    let server =
        TacacsPlusServerBuilder::new("proxy", TacacsPlusServerType::all(), "127.0.0.1", port)
            .with_shared_secret(DOWNSTREAM_KEY)
            .with_single_connection(single_connect)
            .with_timeout(10)
            .build();
    validate_materialized_servers([&server], &ValidationOptions::default())?;
    let endpoint = prepare_endpoint(&server, PrepareOptions::default())?;
    TacacsClient::connect_prepared(endpoint).await
}

/// Normalized status of one reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Success,
    Error,
    Fail,
}

/// Result of one downstream request.
#[derive(Debug)]
enum Outcome {
    Reply { status: Status, server_msg: String },
    Transport(String),
}

async fn run_operation(client: &TacacsClient, kind: Kind, user: &str) -> anyhow::Result<Outcome> {
    run_operation_inner(TrafficTarget::Direct(client), kind, user).await
}

async fn run_routed_operation(
    attempt: &tacacsrs_networking::routed::NativeAttempt,
    kind: Kind,
    user: &str,
    deadline: tacacsrs_networking::RequestDeadline,
) -> anyhow::Result<Outcome> {
    run_operation_inner(TrafficTarget::Routed(attempt, deadline), kind, user).await
}

#[derive(Clone, Copy)]
enum TrafficTarget<'a> {
    Direct(&'a TacacsClient),
    Routed(&'a tacacsrs_networking::routed::NativeAttempt, tacacsrs_networking::RequestDeadline),
}

async fn execute_traffic_exchange<Exchange: tacacsrs_protocol::exchange::FixedExchange>(
    target: TrafficTarget<'_>,
    exchange: &Exchange,
) -> anyhow::Result<Exchange::Reply> {
    match target {
        TrafficTarget::Routed(attempt, deadline) => attempt
            .execute_classified_until(exchange, deadline)
            .await
            .map_err(tacacsrs_networking::FixedExchangeError::into_error),
        TrafficTarget::Direct(client) => client.execute(exchange).await,
    }
}

async fn run_operation_inner(
    target: TrafficTarget<'_>,
    kind: Kind,
    user: &str,
) -> anyhow::Result<Outcome> {
    let port = "pts/1".to_owned();
    let remote_address = "192.0.2.1".to_owned();
    let result = match kind {
        Kind::Authentication => {
            let operation = PapAuthenticationOperation {
                user: user.to_owned(),
                password: SecretBytes::new(upstream::good_password().to_vec()),
                port,
                remote_address,
                privilege_level: PrivilegeLevel::MAX,
            };
            execute_traffic_exchange(target, &operation.exchange()?)
                .await
                .map(|reply| {
                    let status = match reply.status {
                        TacacsAuthenticationStatus::TacPlusAuthenStatusPass => Status::Success,
                        TacacsAuthenticationStatus::TacPlusAuthenStatusError => Status::Error,
                        _ => Status::Fail,
                    };
                    (status, reply.server_msg)
                })
        }
        Kind::Authorization => {
            let operation = AuthorizationOperation::builder(
                user,
                15,
                AuthorizationAuthenticationContext::TacacsPap,
            )
            .port(&port)
            .remote_address(&remote_address)
            .service("shell")
            .command("show")
            .build()?;
            execute_traffic_exchange(target, &operation.exchange()?)
                .await
                .map(|reply| {
                    let status = match reply.status {
                        TacacsAuthorizationStatus::TacPlusPassAdd
                        | TacacsAuthorizationStatus::TacPlusPassRepl => Status::Success,
                        TacacsAuthorizationStatus::TacPlusError => Status::Error,
                        _ => Status::Fail,
                    };
                    (status, reply.server_msg)
                })
        }
        Kind::Accounting => {
            let operation = AccountingOperation {
                user: user.to_owned(),
                port,
                remote_address,
                command: "show".to_owned(),
                command_arguments: vec!["version".to_owned()],
            };
            execute_traffic_exchange(target, &operation.exchange()?)
                .await
                .map(|reply| {
                    let status = match reply.status {
                        TacacsAccountingStatus::TacPlusAcctStatusSuccess => Status::Success,
                        TacacsAccountingStatus::TacPlusAcctStatusError => Status::Error,
                        _ => Status::Fail,
                    };
                    (status, reply.server_msg)
                })
        }
    };
    Ok(match result {
        Ok((status, server_msg)) => Outcome::Reply { status, server_msg },
        Err(error) => Outcome::Transport(format!("{error:#}")),
    })
}

/// Aggregated results of a traffic run, kept per operation.
#[derive(Debug, Default)]
struct Tally {
    success: [u64; 3],
    /// Upstream `ERROR` replies, identified by the echoed request user.
    error: [u64; 3],
    /// `ERROR` replies that the daemon generated itself.
    local_error: [u64; 3],
    fail: [u64; 3],
    transport: [u64; 3],
    /// Replies whose echoed user differs from the request user.
    misrouted: u64,
    /// Requests that did not complete within `OPERATION_LIMIT`.
    hung: u64,
    /// Clients that could not connect to the proxy.
    connect_failures: u64,
    max_latency: [Duration; 3],
    sample_transport_error: Option<String>,
}

impl Tally {
    fn total(values: [u64; 3]) -> u64 {
        values.iter().sum()
    }

    fn successes(&self) -> u64 {
        Self::total(self.success)
    }

    fn errors(&self) -> u64 {
        Self::total(self.error)
    }

    fn local_errors(&self) -> u64 {
        Self::total(self.local_error)
    }

    fn transport_errors(&self) -> u64 {
        Self::total(self.transport)
    }

    fn completed(&self) -> u64 {
        self.successes()
            + self.errors()
            + self.local_errors()
            + Self::total(self.fail)
            + self.transport_errors()
    }

    fn merge(&mut self, other: Self) {
        for index in 0..3 {
            self.success[index] += other.success[index];
            self.error[index] += other.error[index];
            self.local_error[index] += other.local_error[index];
            self.fail[index] += other.fail[index];
            self.transport[index] += other.transport[index];
            self.max_latency[index] = self.max_latency[index].max(other.max_latency[index]);
        }
        self.misrouted += other.misrouted;
        self.hung += other.hung;
        self.connect_failures += other.connect_failures;
        if self.sample_transport_error.is_none() {
            self.sample_transport_error = other.sample_transport_error;
        }
    }

    fn record(&mut self, kind: Kind, user: &str, latency: Duration, outcome: Option<Outcome>) {
        let index = kind as usize;
        self.max_latency[index] = self.max_latency[index].max(latency);
        match outcome {
            None => self.hung += 1,
            Some(Outcome::Transport(error)) => {
                self.transport[index] += 1;
                self.sample_transport_error.get_or_insert(error);
            }
            Some(Outcome::Reply { status, server_msg }) => {
                if server_msg != user {
                    // The fixture echoes a user name with the `USER_PREFIX`.
                    // A daemon-generated ERROR carries a diagnostic instead.
                    if status == Status::Error && !server_msg.starts_with(USER_PREFIX) {
                        self.local_error[index] += 1;
                    } else {
                        self.misrouted += 1;
                    }
                    return;
                }
                match status {
                    Status::Success => self.success[index] += 1,
                    Status::Error => self.error[index] += 1,
                    Status::Fail => self.fail[index] += 1,
                }
            }
        }
    }

    /// Asserts the invariants that every scenario requires.
    fn assert_sound(&self, expected: u64) {
        assert_eq!(self.misrouted, 0, "replies reached the wrong session: {self:#?}");
        assert_eq!(self.hung, 0, "requests exceeded {OPERATION_LIMIT:?}: {self:#?}");
        assert_eq!(self.connect_failures, 0, "clients could not connect: {self:#?}");
        assert_eq!(self.completed(), expected, "requests are missing: {self:#?}");
        assert_eq!(Self::total(self.fail), 0, "unexpected FAIL replies: {self:#?}");
    }

    fn assert_all_succeeded(&self, expected: u64) {
        self.assert_sound(expected);
        assert_eq!(self.successes(), expected, "not every request succeeded: {self:#?}");
    }
}

/// Traffic shape of one run.
#[derive(Clone, Copy)]
struct Traffic {
    clients: usize,
    operations_per_client: usize,
    /// Concurrent requests per client. Values above one need single-connect
    /// downstream clients for multiplexing, but dedicated clients also accept them.
    concurrency: usize,
    single_connect: bool,
    /// Selects the operation of request `index`.
    kinds: fn(usize) -> Kind,
    /// Uses two-step ASCII logins for authentication requests instead of PAP.
    ascii_authentication: bool,
}

impl Traffic {
    const fn total(&self) -> u64 {
        (self.clients * self.operations_per_client) as u64
    }
}

fn mixed(index: usize) -> Kind {
    Kind::ALL[index % 3]
}

async fn run_traffic(port: u16, traffic: Traffic, label: &str) -> Tally {
    let mut clients = JoinSet::new();
    for client_index in 0..traffic.clients {
        let label = label.to_owned();
        clients.spawn(async move {
            let mut tally = Tally::default();
            let client = match proxy_client(port, traffic.single_connect).await {
                Ok(client) => Arc::new(client),
                Err(_) => {
                    tally.connect_failures += 1;
                    return tally;
                }
            };
            let next = Arc::new(AtomicUsize::new(0));
            let mut workers = JoinSet::new();
            for _ in 0..traffic.concurrency {
                let client = Arc::clone(&client);
                let next = Arc::clone(&next);
                let label = label.clone();
                workers.spawn(async move {
                    let mut tally = Tally::default();
                    loop {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        if index >= traffic.operations_per_client {
                            return tally;
                        }
                        let kind = (traffic.kinds)(index);
                        let user = format!("{USER_PREFIX}{label}/c{client_index}/o{index}");
                        let started = Instant::now();
                        let operation = async {
                            if traffic.ascii_authentication && kind == Kind::Authentication {
                                coverage::ascii_login(&client, &user, upstream::good_password())
                                    .await
                            } else {
                                run_operation(&client, kind, &user).await.unwrap()
                            }
                        };
                        let outcome = tokio::time::timeout(OPERATION_LIMIT, operation).await.ok();
                        tally.record(kind, &user, started.elapsed(), outcome);
                    }
                });
            }
            while let Some(result) = workers.join_next().await {
                tally.merge(result.unwrap());
            }
            client.stop_accepting_new_sessions().await;
            tally
        });
    }
    let mut tally = Tally::default();
    while let Some(result) = clients.join_next().await {
        tally.merge(result.unwrap());
    }
    tally
}

const fn heavy(single_connect: bool) -> Traffic {
    Traffic {
        clients: 16,
        operations_per_client: 30,
        concurrency: 4,
        single_connect,
        kinds: mixed,
        ascii_authentication: false,
    }
}

const fn recovery(single_connect: bool) -> Traffic {
    Traffic {
        clients: 4,
        operations_per_client: 6,
        concurrency: 2,
        single_connect,
        kinds: mixed,
        ascii_authentication: false,
    }
}

async fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < OPERATION_LIMIT, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn healthy_case(mode: SingleConnect, dedicated_upstream: bool, single_connect: bool) {
    let upstream = Upstream::start(mode).await;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            dedicated_upstream,
            ..Options::default()
        },
    )
    .await;
    let reuse_upstream = mode == SingleConnect::Accept && !dedicated_upstream;
    let traffic = heavy(single_connect);
    let tally = run_traffic(daemon.port, traffic, "healthy").await;
    tally.assert_all_succeeded(traffic.total());
    assert_eq!(upstream.received_total(), traffic.total());
    if reuse_upstream {
        let accepted = upstream.connections_accepted();
        assert!(
            (1..=4).contains(&accepted),
            "upstream single-connect pool must reuse 1..=4 connections across {} requests (got {accepted})",
            traffic.total()
        );
    } else {
        assert!(
            upstream.connections_accepted() >= traffic.total(),
            "each upstream session needs its own connection without single-connect"
        );
    }
    wait_until("upstream connections to drain", || {
        reuse_upstream || upstream.open_connections() == 0
    })
    .await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_traffic_single_connect_upstream_and_multiplexed_clients() {
    healthy_case(SingleConnect::Accept, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_traffic_single_connect_upstream_and_dedicated_clients() {
    healthy_case(SingleConnect::Accept, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_traffic_upstream_that_declines_single_connect() {
    healthy_case(SingleConnect::Decline, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_traffic_dedicated_upstream_connections() {
    healthy_case(SingleConnect::Accept, true, true).await;
}


// One upstream fault opens the circuit of its operation for
// `failover-recovery-interval-seconds` (30 seconds by default). The agent
// still uses a server with an open circuit when no other server is available.
// The fault scenarios use a short interval so that they also exercise the
// recovery trial. The regression tests at the end use the default interval.
const RECOVERY_INTERVAL_SECONDS: u64 = 1;

// Recovery must complete within this time after the upstream becomes healthy.
const RECOVERY_LIMIT: Duration = Duration::from_secs(10);

/// Adds the short recovery interval to a runtime policy.
fn fast_recovery(mut policy: serde_json::Value) -> serde_json::Value {
    policy["failover-recovery-interval-seconds"] = RECOVERY_INTERVAL_SECONDS.into();
    policy["upstream-connection-idle-timeout-seconds"] = 1.into();
    policy
}

/// Sends one request on a new dedicated downstream connection.
async fn single_request(port: u16, kind: Kind, user: &str) -> Outcome {
    let client = proxy_client(port, false).await.unwrap();
    let outcome = tokio::time::timeout(OPERATION_LIMIT, run_operation(&client, kind, user))
        .await
        .expect("a single request exceeded the operation limit")
        .unwrap();
    client.stop_accepting_new_sessions().await;
    outcome
}

const fn succeeded(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Reply {
            status: Status::Success,
            ..
        }
    )
}

/// Waits until each operation succeeds again and returns the time it took.
async fn await_recovery(port: u16) -> Duration {
    let started = Instant::now();
    for kind in Kind::ALL {
        let mut attempt = 0;
        loop {
            let user = format!("{USER_PREFIX}probe/{kind:?}/{attempt}");
            let outcome = single_request(port, kind, &user).await;
            if succeeded(&outcome) {
                break;
            }
            assert!(
                started.elapsed() < RECOVERY_LIMIT,
                "{kind:?} did not recover within {RECOVERY_LIMIT:?}: {outcome:?}"
            );
            attempt += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    started.elapsed()
}

/// Waits for recovery, then checks that normal traffic succeeds again.
async fn assert_recovers(port: u16, single_connect: bool) {
    await_recovery(port).await;
    let traffic = recovery(single_connect);
    run_traffic(port, traffic, "recovered")
        .await
        .assert_all_succeeded(traffic.total());
}

/// Injects `fault` into the first request of `kind` only.
fn once(kind: Kind, fault: Fault) -> Plan {
    let fired = Arc::new(AtomicBool::new(false));
    Arc::new(move |request| {
        if request.kind == kind && !fired.swap(true, Ordering::SeqCst) {
            fault
        } else {
            Fault::None
        }
    })
}

fn intermittent_errors() -> Plan {
    Arc::new(|request| {
        let failing = match request.kind {
            Kind::Authentication => request.index % 11 == 2,
            Kind::Authorization => request.index % 7 == 3,
            Kind::Accounting => request.index % 5 == 1,
        };
        if failing {
            Fault::Error
        } else {
            Fault::None
        }
    })
}

async fn intermittent_error_case(mode: SingleConnect, single_connect: bool) {
    let upstream = Upstream::start(mode).await;
    let mut daemon = Daemon::start(
        upstream.address(),
        Options {
            policy: fast_recovery(serde_json::json!({})),
            ..Options::default()
        },
    )
    .await;
    upstream.set_plan(intermittent_errors());
    let traffic = heavy(single_connect);
    let tally = run_traffic(daemon.port, traffic, "errors").await;
    tally.assert_sound(traffic.total());
    // With one server there is no failover, so each ERROR reaches its client.
    assert!(upstream.injected(Fault::Error) > 0);
    assert_eq!(tally.errors(), upstream.injected(Fault::Error), "{tally:#?}");
    for kind in Kind::ALL {
        assert!(
            tally.max_latency[kind as usize] < Duration::from_secs(2),
            "a {kind:?} request was slow although the upstream replied at once: {tally:#?}"
        );
    }
    daemon.assert_running();

    upstream.set_plan(upstream::healthy());
    assert_recovers(daemon.port, single_connect).await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intermittent_error_replies_reach_the_right_sessions_with_single_connect() {
    intermittent_error_case(SingleConnect::Accept, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intermittent_error_replies_reach_the_right_sessions_without_single_connect() {
    intermittent_error_case(SingleConnect::Decline, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_upstream_below_the_deadline_is_concurrent_and_correct() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(upstream.address(), Options::default()).await;
    upstream.set_plan(Arc::new(|request| {
        let jitter = (request.index * 37) % 150;
        Fault::Delay(Duration::from_millis(100 + jitter))
    }));
    let traffic = heavy(true);
    let started = Instant::now();
    let tally = run_traffic(daemon.port, traffic, "slow").await;
    let elapsed = started.elapsed();
    tally.assert_all_succeeded(traffic.total());
    // The serial sum is at least 48 seconds. Concurrency must hide most of it.
    let serial = Duration::from_millis(100) * u32::try_from(traffic.total()).unwrap();
    assert!(
        elapsed < serial / 4,
        "slow upstream replies were serialized: {elapsed:?} for a serial floor of {serial:?}"
    );
    assert!(upstream.max_in_flight(Kind::Authorization) > 4);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_authorization_does_not_delay_other_operations() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            connect_timeout_seconds: 120,
            policy: serde_json::json!({
                "authorization": { "request-timeout-seconds": 120 },
            }),
            ..Options::default()
        },
    )
    .await;
    let client = Arc::new(proxy_client(daemon.port, true).await.unwrap());
    let warmup = run_operation(&client, Kind::Authentication, "u/warmup")
        .await
        .unwrap();
    assert!(succeeded(&warmup), "{warmup:?}");

    upstream.set_plan(hang_authorization());
    let authorization_client = Arc::clone(&client);
    let authorization = tokio::spawn(async move {
        run_operation(&authorization_client, Kind::Authorization, "u/hung").await
    });
    wait_until("hung authorization to reach upstream", || {
        upstream.received(Kind::Authorization) == 1
    })
    .await;

    for kind in [Kind::Authentication, Kind::Accounting] {
        let user = format!("u/isolated/{kind:?}");
        let outcome = tokio::time::timeout(OPERATION_LIMIT, run_operation(&client, kind, &user))
            .await
            .expect("unrelated operation timed out")
            .unwrap();
        assert!(succeeded(&outcome), "{kind:?}: {outcome:?}");
        assert!(matches!(outcome, Outcome::Reply { server_msg, .. } if server_msg == user));
        assert!(!authorization.is_finished(), "authorization did not remain pending");
    }
    assert_eq!(upstream.connections_accepted(), 1);
    authorization.abort();
    client.stop_accepting_new_sessions().await;
    daemon.stop().await;
}

fn hang_authorization() -> Plan {
    Arc::new(|request| match request.kind {
        Kind::Authorization => Fault::Hang,
        Kind::Authentication | Kind::Accounting => Fault::Delay(Duration::from_millis(20)),
    })
}

fn deadline_policy(authorization_seconds: u64) -> serde_json::Value {
    fast_recovery(serde_json::json!({
        "authorization": { "request-timeout-seconds": authorization_seconds },
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hanging_authorization_is_bounded_and_isolated_on_dedicated_clients() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            policy: deadline_policy(1),
            ..Options::default()
        },
    )
    .await;
    upstream.set_plan(hang_authorization());
    let traffic = Traffic {
        clients: 12,
        operations_per_client: 9,
        concurrency: 1,
        single_connect: false,
        kinds: mixed,
        ascii_authentication: false,
    };
    let tally = run_traffic(daemon.port, traffic, "hang").await;
    tally.assert_sound(traffic.total());
    let authorization = Kind::Authorization as usize;
    let per_kind = traffic.total() / 3;
    assert_eq!(tally.success[Kind::Authentication as usize], per_kind, "{tally:#?}");
    assert_eq!(tally.success[Kind::Accounting as usize], per_kind, "{tally:#?}");
    assert_eq!(tally.success[authorization], 0, "{tally:#?}");
    // The 1-second deadline must end each hung request well before the
    // 5-second attempt timeout and the 10-second client timeout.
    assert!(
        tally.max_latency[authorization] < Duration::from_secs(4),
        "the authorization deadline did not bound hung requests: {tally:#?}"
    );

    upstream.set_plan(upstream::healthy());
    assert_recovers(daemon.port, false).await;
    daemon.stop().await;
}

async fn broken_upstream_case(fault: Fault, mode: SingleConnect) {
    let upstream = Upstream::start(mode).await;
    broken_upstream_run(&upstream, fault, None).await;
}

/// Injects `fault` into every fourth request and checks bounds and recovery.
///
/// `config` replaces the plain-TCP command-line server options. Servers in
/// `config` must use a 1-second timeout.
async fn broken_upstream_run(upstream: &Upstream, fault: Fault, config: Option<serde_json::Value>) {
    let request_timeout_seconds = if config.is_some() {
        4
    } else {
        2
    };
    let mut daemon = Daemon::start(
        upstream.address(),
        Options {
            connect_timeout_seconds: 1,
            policy: fast_recovery(serde_json::json!({
                "authentication": { "request-timeout-seconds": request_timeout_seconds },
                "authorization": { "request-timeout-seconds": request_timeout_seconds },
                "accounting": { "request-timeout-seconds": request_timeout_seconds },
            })),
            config,
            ..Options::default()
        },
    )
    .await;
    let warm = recovery(false);
    run_traffic(daemon.port, warm, "warm")
        .await
        .assert_all_succeeded(warm.total());
    let baseline_fds = daemon.fd_count();
    let baseline_connections = upstream.open_connections();

    upstream.set_plan(Arc::new(move |request| {
        if request.index % 4 == 1 {
            fault
        } else {
            Fault::None
        }
    }));
    let traffic = Traffic {
        clients: 12,
        operations_per_client: 12,
        concurrency: 1,
        single_connect: false,
        kinds: mixed,
        ascii_authentication: false,
    };
    let tally = run_traffic(daemon.port, traffic, "broken").await;
    tally.assert_sound(traffic.total());
    assert!(upstream.injected(fault) > 0);
    for kind in Kind::ALL {
        assert!(
            tally.max_latency[kind as usize] < Duration::from_secs(request_timeout_seconds + 3),
            "a {kind:?} request was not bounded by its deadline: {tally:#?}"
        );
    }
    daemon.assert_running();

    upstream.set_plan(upstream::healthy());
    assert_recovers(daemon.port, false).await;
    // A burst can leave three extra pooled sockets. The pruner checks every
    // five seconds and retires sockets after 15 idle seconds. Keep the same
    // descriptor bound, but let an expanded pool reach its first eligible pass.
    if upstream.mode() == SingleConnect::Accept && fault != Fault::Hang {
        wait_until("idle upstream scale-in", || {
            upstream.open_connections() <= baseline_connections + 2
                || daemon.fd_count() <= baseline_fds + 2
        })
        .await;
    }
    daemon.wait_fds_at_most(baseline_fds + 2).await;
    if fault == Fault::Hang && upstream.mode() == SingleConnect::Accept {
        // The server still holds the hung sessions. The shared connection pool stays usable.
        assert!((1..=4).contains(&upstream.open_connections()));
    } else {
        wait_until("upstream fixture handlers to finish", || upstream.in_flight() == 0).await;
    }
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_connection_close_is_bounded_and_recovers_with_single_connect() {
    broken_upstream_case(Fault::Close, SingleConnect::Accept).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_connection_close_is_bounded_and_recovers_without_single_connect() {
    broken_upstream_case(Fault::Close, SingleConnect::Decline).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_upstream_reply_is_bounded_and_recovers_with_single_connect() {
    broken_upstream_case(Fault::PartialHeader, SingleConnect::Accept).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_upstream_reply_is_bounded_and_recovers_without_single_connect() {
    broken_upstream_case(Fault::PartialHeader, SingleConnect::Decline).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_limit_bounds_upstream_concurrency_and_sheds_excess_load() {
    const WIRE_LIMIT: usize = 5;
    const QUEUE_LIMIT: usize = 2;
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let upstream_addr = upstream.address();
    let limits = serde_json::json!({
        "max-queued-requests": QUEUE_LIMIT
    });
    let daemon = Daemon::start(
        upstream_addr,
        Options {
            config: Some(serde_json::json!({
                "ietf-system-tacacs-plus:tacacs-plus": {
                    "server": [{
                        "name": "primary",
                        "server-type": "authentication authorization accounting",
                        "address": upstream_addr.ip().to_string(),
                        "port": upstream_addr.port(),
                        "shared-secret": upstream::upstream_key(),
                        "single-connection": true,
                        "tacacsrs:max-connections": 1,
                        "tacacsrs:max-in-flight-per-connection": WIRE_LIMIT,
                        "tacacsrs:congestion-control": "fixed",
                        "timeout": 5
                    }]
                }
            })),
            policy: serde_json::json!({
                "authentication": limits,
                "authorization": limits,
                "accounting": limits,
            }),
            ..Options::default()
        },
    )
    .await;
    upstream.set_plan(Arc::new(|_| Fault::Delay(Duration::from_millis(50))));

    // Low concurrency within wire + queue headroom must all succeed.
    let within = Traffic {
        clients: 2,
        operations_per_client: 30,
        concurrency: 2,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: false,
    };
    run_traffic(daemon.port, within, "within")
        .await
        .assert_all_succeeded(within.total());

    // Above wire + queue capacity, the daemon bounds wire concurrency and sheds excess with local ERROR replies.
    let over = Traffic {
        clients: 8,
        operations_per_client: 12,
        concurrency: 4,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: false,
    };
    let tally = run_traffic(daemon.port, over, "over").await;
    tally.assert_sound(over.total());
    for kind in Kind::ALL {
        let peak = upstream.max_in_flight(kind);
        assert!(peak <= WIRE_LIMIT, "{kind:?} reached {peak} concurrent upstream requests");
    }
    assert_eq!(tally.transport_errors(), 0, "overload must not break connections: {tally:#?}");
    assert!(tally.local_errors() > 0, "the overload did not reach the limit: {tally:#?}");
    assert_eq!(tally.successes() + tally.local_errors(), over.total(), "{tally:#?}");

    // Load shedding must not disable the server.
    run_traffic(daemon.port, within, "after")
        .await
        .assert_all_succeeded(within.total());
    daemon.stop().await;
}

/// Starts 48 slow requests on 16 clients, then drops every client.
async fn abandon_slow_requests(daemon: &Daemon, upstream: &Upstream) {
    upstream.set_plan(Arc::new(|request| {
        if request.user.contains("abandoned/") {
            Fault::Delay(Duration::from_secs(3))
        } else {
            Fault::None
        }
    }));
    let warm =
        single_request(daemon.port, Kind::Accounting, &format!("{USER_PREFIX}negotiate/upstream"))
            .await;
    assert!(succeeded(&warm), "upstream single-connect negotiation failed: {warm:?}");
    let mut abandoned = JoinSet::new();
    for client_index in 0..16 {
        let port = daemon.port;
        abandoned.spawn(async move {
            let single_connect = client_index % 2 == 0;
            let client = Arc::new(proxy_client(port, single_connect).await.unwrap());
            if single_connect {
                let negotiated = run_operation(
                    &client,
                    Kind::Accounting,
                    &format!("{USER_PREFIX}negotiate/c{client_index}"),
                )
                .await
                .unwrap();
                assert!(
                    succeeded(&negotiated),
                    "single-connect negotiation failed: {negotiated:?}"
                );
            }
            let mut requests = JoinSet::new();
            for index in 0..3 {
                let client = Arc::clone(&client);
                requests.spawn(async move {
                    let user = format!("{USER_PREFIX}abandoned/c{client_index}/o{index}");
                    run_operation(&client, mixed(index), &user).await
                });
            }
            // Aborting this task drops the client and every pending request.
            let _requests = requests;
            std::future::pending::<()>().await;
        });
    }
    wait_until("abandoned requests to reach the upstream", || upstream.in_flight() >= 48).await;
    abandoned.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_downstream_clients_release_daemon_resources() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            policy: fast_recovery(serde_json::json!({})),
            ..Options::default()
        },
    )
    .await;
    let warm = recovery(true);
    run_traffic(daemon.port, warm, "warm")
        .await
        .assert_all_succeeded(warm.total());
    let baseline_fds = daemon.fd_count();

    abandon_slow_requests(&daemon, &upstream).await;
    wait_until("upstream fixture handlers to finish", || upstream.in_flight() == 0).await;
    daemon.wait_fds_at_most(baseline_fds + 2).await;

    upstream.set_plan(upstream::healthy());
    assert_recovers(daemon.port, true).await;
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_during_slow_traffic_stops_promptly_without_hung_clients() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(upstream.address(), Options::default()).await;
    upstream.set_plan(Arc::new(|request| {
        Fault::Delay(Duration::from_millis(200 + (request.index % 5) * 100))
    }));
    let port = daemon.port;
    let traffic = tokio::spawn(run_traffic(
        port,
        Traffic {
            clients: 8,
            operations_per_client: 200,
            concurrency: 4,
            single_connect: true,
            kinds: mixed,
            ascii_authentication: false,
        },
        "shutdown",
    ));
    wait_until("traffic to reach the upstream", || upstream.received_total() > 50).await;
    let stopped_after = daemon.stop().await;
    let tally = tokio::time::timeout(Duration::from_secs(30), traffic)
        .await
        .expect("clients must finish after the daemon stops")
        .unwrap();
    assert_eq!(tally.misrouted, 0, "{tally:#?}");
    assert_eq!(tally.hung, 0, "clients hung after shutdown: {tally:#?}");
    assert!(tally.successes() > 0, "{tally:#?}");
    assert!(stopped_after < SHUTDOWN_LIMIT);
}

// The regression tests below cover problems that the scenarios above found.
// They cover reusable connections and bounded reconnect backoff.

/// Checks that one fault leaves the only server reusable or recoverable after backoff.
async fn assert_single_fault_is_contained(fault: Fault, kind: Kind) {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let cold_failure = fault == Fault::Close;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            connect_timeout_seconds: 1,
            policy: serde_json::json!({
                "authentication": { "request-timeout-seconds": 2 },
                "authorization": { "request-timeout-seconds": 2 },
                "accounting": { "request-timeout-seconds": 2 },
                "failover-recovery-interval-seconds": if cold_failure { 1 } else { 30 },
            }),
            ..Options::default()
        },
    )
    .await;
    upstream.set_plan(once(kind, fault));
    let first = single_request(daemon.port, kind, &format!("{USER_PREFIX}first")).await;
    assert!(!succeeded(&first), "the fault was not injected: {first:?}");
    if cold_failure {
        assert!(!succeeded(&single_request(daemon.port, kind, "during-reconnect-backoff").await));
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    let user = format!("{USER_PREFIX}second");
    let second = single_request(daemon.port, kind, &user).await;
    assert!(
        succeeded(&second),
        "one {fault:?} on {kind:?} disabled the only server: the next request got {second:?}"
    );
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_error_reply_does_not_disable_the_only_server() {
    assert_single_fault_is_contained(Fault::Error, Kind::Authorization).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_connection_close_recovers_after_shared_backoff() {
    assert_single_fault_is_contained(Fault::Close, Kind::Authentication).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_timeout_does_not_disable_the_only_server() {
    assert_single_fault_is_contained(Fault::Hang, Kind::Accounting).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_downstream_request_does_not_disable_a_healthy_server() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(upstream.address(), Options::default()).await;
    abandon_slow_requests(&daemon, &upstream).await;
    upstream.set_plan(upstream::healthy());
    for kind in Kind::ALL {
        let outcome = single_request(daemon.port, kind, &format!("{USER_PREFIX}after")).await;
        assert!(
            succeeded(&outcome),
            "client disconnects disabled {kind:?} on a healthy upstream: {outcome:?}"
        );
    }
    daemon.stop().await;
}

/// Checks that the client gets an `ERROR` reply when no server can answer.
///
/// RFC 8907 section 4.4 tells the client to treat `ERROR` as an unreachable
/// server and to try its backup servers. A closed connection without a reply
/// gives the client less information.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_server_gets_a_local_error_reply() {
    let unreachable = SocketAddr::from(([127, 0, 0, 1], unused_port()));
    let daemon = Daemon::start(
        unreachable,
        Options {
            connect_timeout_seconds: 1,
            ..Options::default()
        },
    )
    .await;
    for kind in Kind::ALL {
        for attempt in 0..2 {
            let user = format!("{USER_PREFIX}unreachable/{kind:?}/{attempt}");
            let outcome = single_request(daemon.port, kind, &user).await;
            assert!(
                matches!(
                    outcome,
                    Outcome::Reply {
                        status: Status::Error,
                        ..
                    }
                ),
                "expected a local ERROR reply for {kind:?}, got {outcome:?}"
            );
        }
    }
    daemon.stop().await;
}

/// Measures collateral damage when one multiplexed session times out.
///
/// The downstream client multiplexes authentication, authorization, and
/// accounting on one connection. Only authorization hangs upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hanging_authorization_does_not_break_other_multiplexed_sessions() {
    let upstream = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(
        upstream.address(),
        Options {
            policy: deadline_policy(1),
            ..Options::default()
        },
    )
    .await;
    upstream.set_plan(hang_authorization());
    let traffic = Traffic {
        clients: 4,
        operations_per_client: 30,
        concurrency: 6,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: false,
    };
    let tally = run_traffic(daemon.port, traffic, "collateral").await;
    tally.assert_sound(traffic.total());
    let collateral =
        tally.transport[Kind::Authentication as usize] + tally.transport[Kind::Accounting as usize];
    assert_eq!(
        collateral, 0,
        "an authorization timeout failed unrelated sessions on the same downstream connection \
         (sample: {:?}): {tally:#?}",
        tally.sample_transport_error
    );
    daemon.stop().await;
}

/// Starts a preferred and a backup upstream behind one daemon.
async fn start_failover_pair(strategy: &str) -> (Upstream, Upstream, Daemon) {
    let primary = Upstream::start(SingleConnect::Accept).await;
    let backup = Upstream::start(SingleConnect::Accept).await;
    let daemon = Daemon::start(
        primary.address(),
        Options {
            policy: serde_json::json!({ "tacacs-proxy-failover-strategy": strategy }),
            backup_servers: vec![backup.address()],
            ..Options::default()
        },
    )
    .await;
    for kind in Kind::ALL {
        let outcome = single_request(daemon.port, kind, &format!("{USER_PREFIX}warm")).await;
        assert!(succeeded(&outcome), "{kind:?} warm-up failed: {outcome:?}");
        assert_eq!(primary.received(kind), 1, "{kind:?} did not use the preferred server");
    }
    assert_eq!(backup.received_total(), 0);
    (primary, backup, daemon)
}

/// Checks that an `ERROR` affects only the operation type that received it.
///
/// RFC 8907 section 4.4 tells the client to treat an `ERROR` reply as an
/// unreachable server. The proxy sends new requests of that operation to the
/// backup. The other operation types keep the preferred server and its shared
/// connection.
async fn assert_error_isolated_to_operation(primary: &Upstream, backup: &Upstream, port: u16) {
    for kind in [Kind::Authentication, Kind::Accounting] {
        let before = primary.received(kind);
        let outcome = single_request(port, kind, &format!("{USER_PREFIX}other")).await;
        assert!(succeeded(&outcome), "{kind:?} failed after an authorization ERROR: {outcome:?}");
        assert_eq!(primary.received(kind), before + 1, "{kind:?} left the preferred server");
        assert_eq!(backup.received(kind), 0, "{kind:?} moved to the backup server");
    }
    assert_eq!(primary.open_connections(), 1, "the shared preferred connection closed");
    assert_eq!(primary.connections_accepted(), 1);

    // A second operation that fails over joins the open backup connection.
    let before = primary.received(Kind::Accounting);
    primary.set_plan(once(Kind::Accounting, Fault::Error));
    let _ = single_request(port, Kind::Accounting, &format!("{USER_PREFIX}a")).await;
    let moved = single_request(port, Kind::Accounting, &format!("{USER_PREFIX}m")).await;
    assert!(succeeded(&moved), "accounting failed after its ERROR: {moved:?}");
    assert_eq!(primary.received(Kind::Accounting), before + 1);
    assert!(backup.received(Kind::Accounting) >= 1, "accounting did not fail over");
    assert_eq!(backup.connections_accepted(), 1, "the backup opened a second connection");

    let authentication =
        single_request(port, Kind::Authentication, &format!("{USER_PREFIX}s")).await;
    assert!(succeeded(&authentication), "authentication failed: {authentication:?}");
    assert_eq!(backup.received(Kind::Authentication), 0, "authentication left the primary");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_failover_forwards_an_error_without_committing_a_preference() {
    let (primary, backup, daemon) = start_failover_pair("deferred-failover").await;
    assert_eq!(primary.open_connections(), 1, "operations did not share one connection");
    primary.set_plan(once(Kind::Authorization, Fault::Error));

    let failed = single_request(daemon.port, Kind::Authorization, &format!("{USER_PREFIX}e")).await;
    assert!(
        matches!(
            failed,
            Outcome::Reply {
                status: Status::Error,
                ..
            }
        ),
        "deferred-failover must forward the server ERROR to the client: {failed:?}"
    );
    assert_eq!(backup.received_total(), 0, "deferred-failover replayed the request");

    let next = single_request(daemon.port, Kind::Authorization, &format!("{USER_PREFIX}n")).await;
    assert!(succeeded(&next), "the next authorization failed: {next:?}");
    assert_eq!(backup.received_total(), 0, "an ERROR alone changed the preference");
    assert_eq!(primary.received(Kind::Authorization), 3);
    daemon.stop().await;
}

/// Checks that unexpected loss of a proven shared connection moves all operations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_proven_connection_moves_operations_to_one_backup_connection() {
    let (primary, backup, daemon) = start_failover_pair("deferred-failover").await;
    let accepted = primary.connections_accepted();
    primary.set_plan(once(Kind::Authorization, Fault::Close));

    let dropped =
        single_request(daemon.port, Kind::Authorization, &format!("{USER_PREFIX}c")).await;
    assert!(!succeeded(&dropped), "the dropped request reported success: {dropped:?}");

    let next = single_request(daemon.port, Kind::Authorization, &format!("{USER_PREFIX}n")).await;
    assert!(succeeded(&next), "the next authorization failed: {next:?}");
    for kind in [Kind::Authentication, Kind::Accounting] {
        assert!(succeeded(&single_request(daemon.port, kind, "after-disconnect").await));
        assert_eq!(backup.received(kind), 1);
    }
    assert_eq!(primary.connections_accepted(), accepted);
    assert_eq!(backup.received_total(), 3);
    assert_eq!(backup.connections_accepted(), 1);
    daemon.stop().await;
}

/// Checks that a preferred-server outage moves every operation onto one backup connection.
///
/// Each operation type discovers the outage separately. They must still share
/// one backup connection, so the backup does not receive three connections for
/// each proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preferred_server_outage_converges_on_one_backup_connection() {
    let (primary, backup, daemon) = start_failover_pair("ordered-safe-retry").await;
    drop(primary);

    for kind in Kind::ALL {
        let mut outcome = None;
        for attempt in 0..3 {
            let next = single_request(daemon.port, kind, &format!("{USER_PREFIX}o{attempt}")).await;
            if succeeded(&next) {
                outcome = None;
                break;
            }
            outcome = Some(next);
        }
        assert!(outcome.is_none(), "{kind:?} did not recover on the backup: {outcome:?}");
        assert!(backup.received(kind) >= 1, "{kind:?} did not use the backup");
    }
    assert_eq!(backup.connections_accepted(), 1, "operations opened separate backup connections");
    assert_eq!(backup.open_connections(), 1);
    daemon.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordered_safe_retry_replays_an_error_on_the_backup_server() {
    let (primary, backup, daemon) = start_failover_pair("ordered-safe-retry").await;
    assert_eq!(primary.open_connections(), 1, "operations did not share one connection");
    primary.set_plan(once(Kind::Authorization, Fault::Error));

    let retried =
        single_request(daemon.port, Kind::Authorization, &format!("{USER_PREFIX}r")).await;
    assert!(succeeded(&retried), "the backup server did not answer the retry: {retried:?}");
    assert_eq!(primary.injected(Fault::Error), 1);
    assert_eq!(backup.received(Kind::Authorization), 1, "the request was not replayed");

    assert_error_isolated_to_operation(&primary, &backup, daemon.port).await;
    daemon.stop().await;
}
