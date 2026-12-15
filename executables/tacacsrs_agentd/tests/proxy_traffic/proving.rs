//! On-demand multi-scenario proving suite for `tacacsrs-agentd`.
//!
//! These tests are marked `#[ignore]` so routine PR CI stays fast while engineers
//! and agents can run realistic multi-phase fault, overload, and reload proving
//! on demand without external infrastructure:
//!
//! ```bash
//! cargo test -p tacacsrs-agentd --test proxy_traffic proving:: -- --ignored --nocapture
//! ```
//!
//! Every scenario exercises the real `tacacsrs-agentd` binary across concurrent
//! IPC and raw TACACS+ proxy traffic and finishes by querying operational
//! diagnostics over IPC (`DiagnosticsClient::statistics_json`) and `/proc/<pid>/fd`
//! to prove that all `in-flight`, `active`, `queued`, `expected-replies`, and
//! `orphaned-in-flight` gauges settle back to `0` without descriptor leaks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use tacacsrs_ipc::{DiagnosticsClient, IpcEndpoint, ServiceClient};
use tacacsrs_protocol::operations::{
    AccountingOperation, AccountingResponseStatus, AuthenticationResponseStatus,
    AuthorizationAuthenticationContext, AuthorizationOperation, AuthorizationResponseStatus,
    PapAuthenticationOperation,
};
use tacacsrs_protocol::privilege::PrivilegeLevel;
use tacacsrs_secrets::SecretBytes;
use tokio::task::JoinSet;

use super::{
    Daemon, Fault, Kind, OPERATION_LIMIT, Options, SingleConnect, Traffic, USER_PREFIX, Upstream,
    await_recovery, fast_recovery, mixed, run_traffic, single_request, succeeded, upstream,
};

const fn ascii_traffic(single_connect: bool) -> Traffic {
    Traffic {
        clients: 6,
        operations_per_client: 12,
        concurrency: 2,
        single_connect,
        kinds: mixed,
        ascii_authentication: true,
    }
}

fn proving_server_config(
    addresses: &[SocketAddr],
    max_connections: u16,
    max_in_flight: u16,
    timeout_secs: u64,
) -> Value {
    let servers: Vec<Value> = addresses
        .iter()
        .map(|addr| {
            serde_json::json!({
                "name": format!("server-{}", addr.port()),
                "server-type": "authentication authorization accounting",
                "address": addr.ip().to_string(),
                "port": addr.port(),
                "shared-secret": upstream::upstream_key(),
                "single-connection": true,
                "timeout": timeout_secs,
                "tacacsrs:max-connections": max_connections,
                "tacacsrs:max-in-flight-per-connection": max_in_flight,
            })
        })
        .collect();
    serde_json::json!({ "ietf-system-tacacs-plus:tacacs-plus": { "server": servers } })
}

async fn fetch_operational_stats(daemon: &Daemon) -> Value {
    let client = DiagnosticsClient::connect(IpcEndpoint::Unix(daemon.socket()))
        .await
        .expect("connect DiagnosticsClient to agent.sock");
    let raw = client
        .statistics_json(None)
        .await
        .expect("query statistics_json over IPC");
    serde_json::from_str(&raw).expect("parse operational statistics JSON")
}

/// Polls IPC operational statistics until all transient gauges settle to `0` and
/// verifies open file descriptors return within `baseline_fds + max_extra_fds`.
async fn assert_daemon_settled(
    daemon: &Daemon,
    baseline_fds: usize,
    max_extra_fds: usize,
) -> Value {
    let started = Instant::now();
    loop {
        let doc = fetch_operational_stats(daemon).await;
        let root = &doc["ietf-system-tacacs-plus:tacacs-plus"];
        let ingress = &root["tacacsrs:local-ingress"];

        let mut unsettled = Vec::new();
        if let Some(ops) = ingress["service-operation"].as_array() {
            for op in ops {
                if op["in-flight"].as_str() != Some("0") {
                    unsettled.push(format!(
                        "service-operation {}/{} in-flight={}",
                        op["service"], op["operation"], op["in-flight"]
                    ));
                }
            }
        }
        if let Some(pools) = ingress["admission"].as_array() {
            for pool in pools {
                if pool["active"].as_str() != Some("0") || pool["queued"].as_str() != Some("0") {
                    unsettled.push(format!(
                        "admission {} active={} queued={}",
                        pool["operation"], pool["active"], pool["queued"]
                    ));
                }
            }
        }
        if let Some(servers) = root["server"].as_array() {
            for srv in servers {
                let diag = &srv["tacacsrs:diagnostics"];
                if diag["expected-replies"].as_str() != Some("0")
                    || diag["orphaned-in-flight"].as_str() != Some("0")
                {
                    unsettled.push(format!(
                        "server {} expected-replies={} orphaned-in-flight={}",
                        srv["name"], diag["expected-replies"], diag["orphaned-in-flight"]
                    ));
                }
            }
        }

        if unsettled.is_empty() {
            daemon.wait_fds_at_most(baseline_fds + max_extra_fds).await;
            return doc;
        }

        assert!(
            started.elapsed() < Duration::from_secs(15),
            "daemon gauges failed to settle to zero after traffic stopped: {unsettled:?}\nfull stats: {doc}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn run_ipc_burst(
    socket: std::path::PathBuf,
    clients: usize,
    ops_per_client: usize,
    tag: &str,
) -> (usize, usize) {
    let mut set = JoinSet::new();
    for c in 0..clients {
        let socket = socket.clone();
        let tag = tag.to_owned();
        set.spawn(async move {
            let client = ServiceClient::connect(IpcEndpoint::Unix(socket))
                .await
                .expect("connect ServiceClient");
            let mut ok = 0_usize;
            let mut err = 0_usize;
            for i in 0..ops_per_client {
                let user = format!("{USER_PREFIX}prove/{tag}/c{c}/i{i}");
                let port = format!("tty{c}");
                let remote_address = "192.0.2.10".to_owned();
                let res = tokio::time::timeout(OPERATION_LIMIT, async {
                    match mixed(i) {
                        Kind::Authentication => client
                            .authenticate_pap(PapAuthenticationOperation {
                                user,
                                password: SecretBytes::new(upstream::good_password().to_vec()),
                                port,
                                remote_address,
                                privilege_level: PrivilegeLevel::MAX,
                            })
                            .await
                            .map(|r| assert_eq!(r.status, AuthenticationResponseStatus::Pass)),
                        Kind::Authorization => {
                            let req = AuthorizationOperation::builder(
                                &user,
                                15,
                                AuthorizationAuthenticationContext::TacacsPap,
                            )
                            .port(&port)
                            .remote_address(&remote_address)
                            .service("shell")
                            .command("show")
                            .build()
                            .unwrap();
                            client
                                .send_authorization(req)
                                .await
                                .map(|r| assert_eq!(r.status, AuthorizationResponseStatus::PassAdd))
                        }
                        Kind::Accounting => client
                            .send_accounting(AccountingOperation {
                                user,
                                port,
                                remote_address,
                                command: "show".to_owned(),
                                command_arguments: vec!["version".to_owned()],
                            })
                            .await
                            .map(|r| assert_eq!(r.status, AccountingResponseStatus::Success)),
                    }
                })
                .await
                .expect("IPC proving operation timed out");

                if res.is_ok() {
                    ok += 1;
                } else {
                    err += 1;
                }
            }
            (ok, err)
        });
    }
    let mut total_ok = 0;
    let mut total_err = 0;
    while let Some(res) = set.join_next().await {
        let (ok, err) = res.unwrap();
        total_ok += ok;
        total_err += err;
    }
    (total_ok, total_err)
}

/// Scenario 1: Concurrent IPC + raw proxy overload waves with live `max-queued-requests = 0`
/// toggling and upstream latency spikes, verifying strict shed-without-poisoning and zero leaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "on-demand proving scenario; run with --ignored"]
async fn proving_zero_queue_overload_shedding_and_mixed_ipc_proxy_conservation() {
    let primary = Upstream::start(SingleConnect::Accept).await;
    let backup = Upstream::start(SingleConnect::Accept).await;
    let zero_queue_policy = fast_recovery(serde_json::json!({
        "authentication": { "weight": 4, "max-queued-requests": 0, "request-timeout-seconds": 5 },
        "authorization": { "weight": 2, "max-queued-requests": 0, "request-timeout-seconds": 5 },
        "accounting": { "weight": 1, "max-queued-requests": 0, "request-timeout-seconds": 5 },
        "client-api-failover-strategy": "ordered-safe-retry",
        "tacacs-proxy-failover-strategy": "ordered-safe-retry",
    }));

    let mut daemon = Daemon::start(
        primary.address(),
        Options {
            service_mode: "both",
            policy: zero_queue_policy,
            config: Some(proving_server_config(&[primary.address(), backup.address()], 1, 6, 5)),
            ..Options::default()
        },
    )
    .await;
    let baseline_fds = daemon.fd_count();

    // Both peers record the same unique synthetic request IDs. This wave
    // uses PAP, so each accepted operation should produce exactly one packet.
    let received = Arc::new(std::sync::Mutex::new(Vec::new()));
    for (peer, fault) in [
        (&primary, Fault::Delay(Duration::from_millis(50))),
        (&backup, Fault::None),
    ] {
        let received = received.clone();
        peer.set_plan(Arc::new(move |request| {
            received.lock().unwrap().push(request.user.clone());
            fault
        }));
    }
    let proxy_burst = Traffic {
        clients: 12,
        operations_per_client: 20,
        concurrency: 3,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: false,
    };
    let (tally, (ipc_ok, ipc_shed)) = tokio::join!(
        run_traffic(daemon.port, proxy_burst, "shed-wave"),
        run_ipc_burst(daemon.socket(), 10, 20, "shed-ipc"),
    );
    tally.assert_sound(proxy_burst.total());
    assert!(
        ipc_ok > 0 && ipc_shed > 0,
        "expected partial shed under max-queued-requests=0: ok={ipc_ok}, shed={ipc_shed}"
    );
    let spilled = backup.received_total();
    assert!(primary.received_total() > 0 && spilled > 0, "both endpoints must carry load");
    assert_eq!(tally.transport_errors(), 0);
    let mut ids = std::mem::take(&mut *received.lock().unwrap());
    assert_eq!(ids.len() as u64, tally.successes() + ipc_ok as u64);
    ids.sort_unstable();
    assert!(ids.windows(2).all(|pair| pair[0] != pair[1]), "a request was replayed");
    let stats = fetch_operational_stats(&daemon).await;
    let admission =
        &stats["ietf-system-tacacs-plus:tacacs-plus"]["tacacsrs:local-ingress"]["admission"];
    let reported: u64 = admission
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|op| op["capacity-spillovers"].as_str())
        .map(|value| value.parse::<u64>().unwrap())
        .sum();
    assert_eq!(reported, spilled, "successful overflow dispatches must be observable");

    // Live-reload policy to restore queue headroom (`max-queued-requests = 128`) and clear delay:
    // 100% of mixed IPC + proxy traffic must now succeed!
    primary.set_plan(upstream::healthy());
    backup.set_plan(upstream::healthy());
    let before = primary.received_total();
    for kind in Kind::ALL {
        assert!(succeeded(
            &single_request(daemon.port, kind, &format!("{USER_PREFIX}after/{kind:?}")).await
        ));
    }
    assert_eq!(primary.received_total(), before + 3, "spillover changed primary preference");
    assert_eq!(backup.received_total(), spilled);
    let buffered_policy = fast_recovery(serde_json::json!({
        "authentication": { "weight": 4, "max-queued-requests": 128, "request-timeout-seconds": 10 },
        "authorization": { "weight": 2, "max-queued-requests": 128, "request-timeout-seconds": 10 },
        "accounting": { "weight": 1, "max-queued-requests": 128, "request-timeout-seconds": 10 },
    }));
    daemon.rewrite_policy(&buffered_policy);
    tokio::time::sleep(Duration::from_millis(150)).await;

    let (clean_tally, (clean_ipc_ok, clean_ipc_err)) = tokio::join!(
        run_traffic(daemon.port, ascii_traffic(true), "buffered-proxy"),
        run_ipc_burst(daemon.socket(), 8, 25, "buffered-ipc"),
    );
    clean_tally.assert_all_succeeded(ascii_traffic(true).total());
    assert_eq!((clean_ipc_ok, clean_ipc_err), (200, 0));

    daemon.assert_running();
    assert_daemon_settled(&daemon, baseline_fds, 6).await;
    daemon.stop().await;
}

/// Scenario 2: >1s delayed orphan waves (`Fault::Delay(1400ms)` with `1s` server timeout)
/// followed by graceful socket rotation and full traffic recovery with zero leaked gauges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "on-demand proving scenario; run with --ignored"]
async fn proving_delayed_orphan_waves_and_graceful_socket_rotation_settle_cleanly() {
    let primary = Upstream::start(SingleConnect::Accept).await;
    let mut daemon = Daemon::start(
        primary.address(),
        Options {
            service_mode: "both",
            policy: fast_recovery(serde_json::json!({
                "authentication": { "request-timeout-seconds": 4 },
                "authorization": { "request-timeout-seconds": 4 },
                "accounting": { "request-timeout-seconds": 4 },
            })),
            config: Some(proving_server_config(&[primary.address()], 2, 16, 1)),
            ..Options::default()
        },
    )
    .await;
    let baseline_fds = daemon.fd_count();

    // Warm connection pool.
    assert!(succeeded(&single_request(daemon.port, Kind::Accounting, "u/warm").await));

    // Wave 1: Upstream delays replies by 1400ms (> 1s timeout and > 1s orphan rotation threshold),
    // saturating sockets with delayed orphans that eventually return late replies.
    primary.set_plan(Arc::new(|_| Fault::Delay(Duration::from_millis(1400))));
    let orphan_wave = Traffic {
        clients: 8,
        operations_per_client: 6,
        concurrency: 4,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: false,
    };
    let wave1_tally = run_traffic(daemon.port, orphan_wave, "orphan-wave").await;
    wave1_tally.assert_sound(orphan_wave.total());

    // Restore healthy upstream while Wave 1's 1.4s delayed replies are still draining!
    primary.set_plan(upstream::healthy());
    await_recovery(daemon.port).await;

    let (wave2_tally, (ipc_ok, ipc_err)) = tokio::join!(
        run_traffic(daemon.port, ascii_traffic(true), "post-orphan-proxy"),
        run_ipc_burst(daemon.socket(), 6, 20, "post-orphan-ipc"),
    );
    wave2_tally.assert_all_succeeded(ascii_traffic(true).total());
    assert_eq!((ipc_ok, ipc_err), (120, 0));

    daemon.assert_running();
    assert_daemon_settled(&daemon, baseline_fds, 8).await;
    daemon.stop().await;
}

/// Scenario 3: Repeated mid-flight disconnect (`Fault::Close`), truncated frame
/// (`Fault::PartialHeader`), and `ERROR` storms across primary + backup servers,
/// proving bounded failover latency, preferred-server recovery, and zero gauge leaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "on-demand proving scenario; run with --ignored"]
async fn proving_mid_flight_disconnect_and_protocol_fault_storms_failover_and_recover() {
    let primary = Upstream::start(SingleConnect::Accept).await;
    let backup = Upstream::start(SingleConnect::Accept).await;
    let mut daemon = Daemon::start(
        primary.address(),
        Options {
            service_mode: "both",
            policy: fast_recovery(serde_json::json!({
                "authentication": { "request-timeout-seconds": 6 },
                "authorization": { "request-timeout-seconds": 6 },
                "accounting": { "request-timeout-seconds": 6 },
                "client-api-failover-strategy": "ordered-safe-retry",
                "tacacs-proxy-failover-strategy": "ordered-safe-retry",
            })),
            config: Some(proving_server_config(&[primary.address(), backup.address()], 4, 32, 2)),
            ..Options::default()
        },
    )
    .await;
    let baseline_fds = daemon.fd_count();

    for (round, fault) in [
        (1, Fault::Close),
        (2, Fault::PartialHeader),
        (3, Fault::Error),
    ] {
        primary.set_plan(Arc::new(move |req| {
            if req.index % 4 == 0 {
                fault
            } else {
                Fault::None
            }
        }));
        let storm = Traffic {
            clients: 8,
            operations_per_client: 18,
            concurrency: 2,
            single_connect: true,
            kinds: mixed,
            ascii_authentication: true,
        };
        let storm_tag = format!("storm-{round}");
        let storm_ipc_tag = format!("storm-ipc-{round}");
        let (tally, _) = tokio::join!(
            run_traffic(daemon.port, storm, &storm_tag),
            run_ipc_burst(daemon.socket(), 4, 15, &storm_ipc_tag),
        );
        tally.assert_sound(storm.total());
        for kind in Kind::ALL {
            assert!(
                tally.max_latency[kind as usize] < Duration::from_secs(8),
                "round {round} ({fault:?}) exceeded latency bound on {kind:?}: {tally:#?}"
            );
        }

        // Heal primary, wait for the 1s circuit recovery timer, and confirm full recovery.
        primary.set_plan(upstream::healthy());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        await_recovery(daemon.port).await;
    }

    assert!(backup.received_total() > 0, "backup must serve traffic during primary fault storms");
    let primary_before = primary.received_total();
    let final_wave = ascii_traffic(true);
    run_traffic(daemon.port, final_wave, "final-healed")
        .await
        .assert_all_succeeded(final_wave.total());
    assert!(primary.received_total() > primary_before, "traffic must return to healed primary");

    daemon.assert_running();
    assert_daemon_settled(&daemon, baseline_fds, 8).await;
    daemon.stop().await;
}

/// Scenario 4: Continuous mixed IPC + ASCII/PAP proxy load across 10 rapid live
/// server-catalog and runtime-policy reloads, proving zero dropped requests and
/// clean retirement of every replaced upstream connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "on-demand proving scenario; run with --ignored"]
async fn proving_rapid_multi_generation_reloads_under_continuous_mixed_load() {
    let s1 = Upstream::start(SingleConnect::Accept).await;
    let s2 = Upstream::start(SingleConnect::Accept).await;
    let base_policy = serde_json::json!({
        "authentication": { "weight": 4, "max-queued-requests": 128, "request-timeout-seconds": 8 },
        "authorization": { "weight": 2, "max-queued-requests": 128, "request-timeout-seconds": 8 },
        "accounting": { "weight": 1, "max-queued-requests": 128, "request-timeout-seconds": 8 },
        "upstream-connection-idle-timeout-seconds": 2,
        "client-api-failover-strategy": "ordered-safe-retry",
        "tacacs-proxy-failover-strategy": "ordered-safe-retry",
    });

    let mut daemon = Daemon::start(
        s1.address(),
        Options {
            service_mode: "both",
            policy: base_policy,
            config: Some(proving_server_config(&[s1.address()], 4, 32, 5)),
            ..Options::default()
        },
    )
    .await;
    let baseline_fds = daemon.fd_count();

    let stop_reloads = Arc::new(AtomicBool::new(false));
    let port = daemon.port;
    let socket = daemon.socket();

    let proxy_load = Traffic {
        clients: 8,
        operations_per_client: 45,
        concurrency: 2,
        single_connect: true,
        kinds: mixed,
        ascii_authentication: true,
    };
    let proxy_handle = tokio::spawn(run_traffic(port, proxy_load, "reload-soak"));
    let ipc_handle = tokio::spawn(run_ipc_burst(socket, 6, 45, "reload-ipc"));

    let configs = [
        vec![s2.address()],
        vec![s1.address(), s2.address()],
        vec![s2.address(), s1.address()],
        vec![s1.address()],
    ];
    let weight_sets = [(8_u64, 2_u64, 1_u64), (2, 6, 2), (4, 2, 1)];

    for step in 0..10 {
        if proxy_handle.is_finished() && ipc_handle.is_finished() {
            break;
        }
        let addrs = &configs[step % configs.len()];
        let (wa, wz, wc) = weight_sets[step % weight_sets.len()];
        daemon.rewrite_config(&proving_server_config(addrs, 4, 32, 5));
        daemon.rewrite_policy(&serde_json::json!({
            "authentication": { "weight": wa, "max-queued-requests": 128, "request-timeout-seconds": 8 },
            "authorization": { "weight": wz, "max-queued-requests": 128, "request-timeout-seconds": 8 },
            "accounting": { "weight": wc, "max-queued-requests": 128, "request-timeout-seconds": 8 },
            "upstream-connection-idle-timeout-seconds": 2,
            "client-api-failover-strategy": "ordered-safe-retry",
            "tacacs-proxy-failover-strategy": "ordered-safe-retry",
        }));
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    stop_reloads.store(true, Ordering::Release);

    let tally = proxy_handle.await.unwrap();
    let (ipc_ok, ipc_err) = ipc_handle.await.unwrap();
    tally.assert_all_succeeded(proxy_load.total());
    assert_eq!((ipc_ok, ipc_err), (270, 0), "IPC load lost requests across rapid reloads");
    assert!(s1.received_total() > 0 && s2.received_total() > 0);

    let doc = assert_daemon_settled(&daemon, baseline_fds, 10).await;
    let gen: u64 = doc["ietf-system-tacacs-plus:tacacs-plus"]["tacacsrs:runtime-generation"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(gen >= 2, "expected multiple published runtime generations, got {gen}");

    daemon.assert_running();
    daemon.stop().await;
}
