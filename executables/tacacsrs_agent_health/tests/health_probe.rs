use std::net::SocketAddr;
use std::process::Output;

use tacacsrs_ipc::health::{HealthClient, READINESS_HEALTH_SERVICE};
use tacacsrs_ipc::IpcEndpoint;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::Code;
use tonic_health::ServingStatus;

const EXIT_NOT_SERVING: i32 = 1;
const EXIT_CHECK_ERROR: i32 = 3;

#[derive(Default)]
struct DiagnosticFixture;

#[tonic::async_trait]
impl tacacsrs_ipc::proto::diagnostics_server::Diagnostics for DiagnosticFixture {
    async fn statistics(
        &self,
        request: tonic::Request<tacacsrs_ipc::proto::StatisticsRequest>,
    ) -> Result<tonic::Response<tacacsrs_ipc::proto::StatisticsReply>, tonic::Status> {
        if request.into_inner().server.as_deref() != Some("primary") {
            return Err(tonic::Status::not_found("Unknown server"));
        }
        Ok(tonic::Response::new(tacacsrs_ipc::proto::StatisticsReply {
            yang_json: serde_json::json!({"ietf-system-tacacs-plus:tacacs-plus":{
                "tacacsrs:runtime-generation":"2",
                "tacacsrs:local-ingress":{
                    "service-operation":[{
                        "service":"client-api", "operation":"accounting", "requests":"123"
                    }],
                    "admission":[]
                },
                "server":[{
                    "name":"primary","tacacsrs:counter-epoch":"4",
                    "statistics":{"connection-opens":"10","messages-sent":"29"},
                    "tacacsrs:diagnostics":{
                        "address":"192.0.2.1","port":49,"state":"connected",
                        "connection":[{
                            "connection-id":"1","tls-version":"TLSv1.3",
                            "tls-cipher":"TLS_AES_256_GCM_SHA384"
                        }]
                    }
                }]
            }})
            .to_string(),
        }))
    }
}

#[tokio::test]
async fn statistics_command_reads_text_and_json_without_changing_health_probes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (reporter, health) = tonic_health::server::health_reporter();
    reporter
        .set_service_status(READINESS_HEALTH_SERVICE, ServingStatus::NotServing)
        .await;
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(health)
            .add_service(tacacsrs_ipc::proto::diagnostics_server::DiagnosticsServer::new(
                DiagnosticFixture,
            ))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stop.cancelled_owned())
            .await
            .unwrap();
    });
    for format in ["text", "json"] {
        let output = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
            .args([
                "statistics",
                "--endpoint",
                &address.to_string(),
                "--server",
                "primary",
                "--format",
                format,
            ])
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("TLS_AES_256_GCM_SHA384"));
        if format == "json" {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
                    ["ietf-system-tacacs-plus:tacacs-plus"]["tacacsrs:local-ingress"]
                    ["service-operation"][0]["requests"],
                "123"
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
                    ["ietf-system-tacacs-plus:tacacs-plus"]["server"][0]["statistics"]
                    ["connection-opens"],
                "10"
            );
        } else {
            assert!(stdout.contains("Server: primary"));
            assert!(stdout.contains("Local ingress (manager lifetime, all servers):"));
            assert!(stdout.contains("Service operation client-api / accounting:"));
            assert!(stdout.contains("requests: 123"));
        }
    }
    assert_eq!(
        run_probe(&address.to_string(), "readiness", 2)
            .await
            .status
            .code(),
        Some(EXIT_NOT_SERVING)
    );
    let invalid = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .args(["--check", "readiness", "statistics"])
        .output()
        .await
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    cancellation.cancel();
    task.await.unwrap();
}

struct HealthDetailsFixture;

#[tonic::async_trait]
impl tacacsrs_ipc::proto::agent_health_server::AgentHealth for HealthDetailsFixture {
    async fn details(
        &self,
        _request: tonic::Request<tacacsrs_ipc::proto::HealthDetailsRequest>,
    ) -> Result<tonic::Response<tacacsrs_ipc::proto::HealthDetailsReply>, tonic::Status> {
        let mut reply = tacacsrs_ipc::proto::HealthDetailsReply {
            liveness: true,
            ..Default::default()
        };
        reply.set_lifecycle(tacacsrs_ipc::proto::RuntimeLifecycle::Serving);
        reply.push_degradation_reasons(
            tacacsrs_ipc::proto::DegradationReason::UpstreamWatchdogFailed,
        );
        Ok(tonic::Response::new(reply))
    }
}

#[tokio::test]
async fn details_command_reports_the_reasons_behind_the_probes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(tacacsrs_ipc::proto::agent_health_server::AgentHealthServer::new(
                HealthDetailsFixture,
            ))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stop.cancelled_owned())
            .await
            .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .args(["details", "--endpoint", &address, "--format", "json"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["lifecycle"], "serving");
    assert_eq!(value["readiness"], false);
    assert_eq!(value["degradation-reasons"][0], "upstream-watchdog-failed");
    let invalid = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .args(["--check", "readiness", "details"])
        .output()
        .await
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    cancellation.cancel();
    task.await.unwrap();
}

struct SlowDetailsFixture;

#[tonic::async_trait]
impl tacacsrs_ipc::proto::agent_health_server::AgentHealth for SlowDetailsFixture {
    async fn details(
        &self,
        _request: tonic::Request<tacacsrs_ipc::proto::HealthDetailsRequest>,
    ) -> Result<tonic::Response<tacacsrs_ipc::proto::HealthDetailsReply>, tonic::Status> {
        tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
        Ok(tonic::Response::new(tacacsrs_ipc::proto::HealthDetailsReply {
            liveness: true,
            ..Default::default()
        }))
    }
}

#[tokio::test]
async fn details_default_timeout_outlasts_a_two_second_component_check() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let cancellation = CancellationToken::new();
    let stop = cancellation.clone();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(tacacsrs_ipc::proto::agent_health_server::AgentHealthServer::new(
                SlowDetailsFixture,
            ))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), stop.cancelled_owned())
            .await
            .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .args(["details", "--endpoint", &address, "--format", "json"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    cancellation.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn informational_flags_succeed_without_contacting_the_agent() {
    for flag in ["--help", "--version"] {
        let output = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
            .arg(flag)
            .output()
            .await
            .expect("probe must run");
        assert!(output.status.success(), "{flag} returned {:?}", output.status.code());
        assert!(!output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
}

#[tokio::test]
async fn invalid_flags_remain_invocation_errors() {
    let output = Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .arg("--invalid-option")
        .output()
        .await
        .expect("probe must run");
    assert_eq!(output.status.code(), Some(2));
}

async fn run_probe(endpoint: &str, check: &str, timeout_seconds: u64) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tacacsrs-agent-health"))
        .args([
            "--endpoint",
            endpoint,
            "--check",
            check,
            "--timeout-seconds",
            &timeout_seconds.to_string(),
        ])
        .output()
        .await
        .expect("probe must run")
}

async fn start_tcp_health(
    status: ServingStatus,
) -> (SocketAddr, CancellationToken, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("health listener must bind");
    let address = listener.local_addr().expect("listener address");
    let incoming = TcpListenerStream::new(listener);
    let (reporter, service) = tonic_health::server::health_reporter();
    reporter
        .set_service_status(READINESS_HEALTH_SERVICE, status)
        .await;
    let cancellation = CancellationToken::new();
    let child = cancellation.clone();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, child.cancelled_owned())
            .await
            .expect("health server must run");
    });
    (address, cancellation, task)
}

#[tokio::test]
async fn tcp_probe_exit_codes_are_stable() {
    let (address, cancellation, task) = start_tcp_health(ServingStatus::Serving).await;
    let endpoint = address.to_string();

    let serving = run_probe(&endpoint, "readiness", 2).await;
    assert!(serving.status.success());

    cancellation.cancel();
    task.await.expect("server task must join");
    let unavailable = run_probe(&endpoint, "readiness", 2).await;
    assert_eq!(unavailable.status.code(), Some(EXIT_CHECK_ERROR));
    let diagnostic = String::from_utf8_lossy(&unavailable.stderr);
    for forbidden in [
        "redis://",
        "192.0.2.10",
        "credential-reference",
        "test-secret",
    ] {
        assert!(!diagnostic.contains(forbidden), "probe output exposed {forbidden}");
    }
}

#[tokio::test]
async fn not_serving_and_unknown_service_are_distinct_standard_results() {
    let (address, cancellation, task) = start_tcp_health(ServingStatus::NotServing).await;
    let endpoint = IpcEndpoint::Tcp(address);

    let not_serving = run_probe(&address.to_string(), "readiness", 2).await;
    assert_eq!(not_serving.status.code(), Some(EXIT_NOT_SERVING));

    let mut client = HealthClient::connect(&endpoint)
        .await
        .expect("health client must connect");
    let error = client
        .check("tacacsrs.agent.health.v1.Unknown")
        .await
        .expect_err("unknown service must fail");
    assert_eq!(error.code(), Code::NotFound);

    cancellation.cancel();
    task.await.expect("server task must join");
}

#[tokio::test]
async fn timeout_returns_check_error() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("silent listener must bind");
    let endpoint = listener.local_addr().expect("listener address").to_string();
    let connection = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.expect("probe must connect");
        std::future::pending::<()>().await;
    });

    let output = run_probe(&endpoint, "liveness", 1).await;

    connection.abort();
    assert_eq!(output.status.code(), Some(EXIT_CHECK_ERROR));
    assert!(String::from_utf8_lossy(&output.stderr).contains("timed out"));
}

#[tokio::test]
async fn unix_socket_probe_reports_serving() {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use tokio::net::UnixListener;
    use tokio_stream::wrappers::UnixListenerStream;

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock must be valid")
        .as_nanos();
    let path = PathBuf::from(format!("/tmp/tacacsrs-health-probe-{unique}.sock"));
    let listener = UnixListener::bind(&path).expect("health socket must bind");
    let incoming = UnixListenerStream::new(listener);
    let (reporter, service) = tonic_health::server::health_reporter();
    reporter
        .set_service_status(READINESS_HEALTH_SERVICE, ServingStatus::Serving)
        .await;
    let cancellation = CancellationToken::new();
    let child = cancellation.clone();
    let task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, child.cancelled_owned())
            .await
            .expect("health server must run");
    });

    let output = run_probe(path.to_str().expect("UTF-8 path"), "readiness", 2).await;

    cancellation.cancel();
    task.await.expect("server task must join");
    tokio::fs::remove_file(path)
        .await
        .expect("remove health socket");
    assert!(output.status.success());
}
