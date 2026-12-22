use std::path::Path;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::constants::TACACS_HEADER_LENGTH;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthorizationStatus, TacacsFlags, TacacsType,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::Packet;

#[derive(Clone, Copy, Debug)]
enum Reply {
    Accounting(TacacsAccountingStatus),
    Authorization(TacacsAuthorizationStatus),
}

impl Reply {
    fn body(self, kind: TacacsType) -> Vec<u8> {
        match self {
            Self::Accounting(status) => {
                assert_eq!(kind, TacacsType::TacPlusAccounting);
                AccountingReply {
                    status,
                    server_msg: "fixture reply".to_owned(),
                    data: String::new(),
                }
                .to_bytes()
                .unwrap()
            }
            Self::Authorization(status) => {
                assert_eq!(kind, TacacsType::TacPlusAuthorisation);
                AuthorizationReply {
                    status,
                    server_msg: "fixture reply".to_owned(),
                    data: String::new(),
                    args: Vec::new(),
                }
                .to_bytes()
                .unwrap()
            }
        }
    }

    fn request(self) -> Value {
        let mut request = json!({
            "type": "accounting",
            "user": "alice",
            "port": "tty0",
            "rem_addr": "192.0.2.1",
            "cmd": "show"
        });
        if matches!(self, Self::Authorization(_)) {
            request["type"] = json!("authorization");
            request["authentication_context"] = json!("pap");
        }
        request
    }
}

fn directory() -> tempfile::TempDir {
    tempfile::Builder::new().prefix("batch-").tempdir().unwrap()
}

async fn run_cli(directory: &Path, args: &[String], batch: &Value) -> Output {
    let path = directory.join("batch.json");
    std::fs::write(&path, batch.to_string()).unwrap();
    tokio::time::timeout(
        Duration::from_secs(15),
        Command::new(env!("CARGO_BIN_EXE_tacon"))
            .kill_on_drop(true)
            .args(args)
            .arg("batch")
            .arg(path)
            .output(),
    )
    .await
    .expect("the batch CLI must finish")
    .unwrap()
}

async fn run_direct(batch: &Value, reply: Reply, dedicated: bool) -> (Output, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&requests);
    let peer = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            loop {
                let mut bytes = [0; TACACS_HEADER_LENGTH];
                if stream.read_exact(&mut bytes).await.is_err() {
                    break;
                }
                let mut header = Header::from_bytes(&bytes).unwrap();
                let mut request = vec![0; usize::try_from(header.length).unwrap()];
                stream.read_exact(&mut request).await.unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                let body = reply.body(header.tacacs_type);
                header.seq_no += 1;
                header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                    | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
                header.length = u32::try_from(body.len()).unwrap();
                stream
                    .write_all(&Packet::new(header, body).unwrap().to_bytes())
                    .await
                    .unwrap();
            }
        }
    });
    let directory = directory();
    let mut args = vec![
        "--server-addr".to_owned(),
        address.to_string(),
        "--validation-relaxation".to_owned(),
        "allow-plain-tcp-without-shared-secret".to_owned(),
    ];
    if dedicated {
        args.push("--dedicated".to_owned());
    }
    let output = run_cli(directory.path(), &args, batch).await;
    peer.abort();
    let error = peer.await.unwrap_err();
    assert!(error.is_cancelled(), "the fixture must not panic: {error}");
    (output, requests.load(Ordering::Relaxed))
}

fn assert_outcome(output: &Output, success: bool, denied: bool, load: bool) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(i32::from(!success)),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    if load {
        assert!(stdout.contains("=== Load Test Results ==="), "{stdout}");
        assert!(!stdout.contains("=== Batch Run Summary ==="), "{stdout}");
        assert!(stdout.contains("Total requests planned: 3"), "{stdout}");
        assert!(
            stdout.contains(if success {
                "Successful requests:    3"
            } else {
                "Failed requests:        1"
            }),
            "{stdout}"
        );
        assert!(
            stdout.contains(if denied {
                "Denied requests:        1"
            } else {
                "Denied requests:        0"
            }),
            "{stdout}"
        );
        assert!(
            stdout.contains(if !success && !denied {
                "Execution errors:       1"
            } else {
                "Execution errors:       0"
            }),
            "{stdout}"
        );
        assert!(
            stdout.contains(if success {
                "Status: SUCCESS"
            } else {
                "Status: FAILED"
            }),
            "{stdout}"
        );
    } else {
        let counts = if success {
            "Total: 1 succeeded, 0 failed (0 denied, 0 errors)"
        } else if denied {
            "Total: 0 succeeded, 1 failed (1 denied, 0 errors)"
        } else {
            "Total: 0 succeeded, 1 failed (0 denied, 1 errors)"
        };
        assert!(stdout.contains(counts), "{stdout}");
    }
    if !success {
        assert!(
            stdout.contains(if denied {
                "denied:"
            } else {
                "execution error:"
            }),
            "{stdout}"
        );
    }
}

#[tokio::test]
async fn direct_cli_classifies_accounting_and_authorization_in_regular_and_load_batches() {
    for (reply, success, denied) in cases() {
        for dedicated in [false, true] {
            for mode in 0..3 {
                let load = mode == 2;
                let batch = batch(reply, mode);
                let (output, requests) = run_direct(&batch, reply, dedicated).await;
                assert_outcome(&output, success, denied, load);
                assert_eq!(
                    requests,
                    if success && load {
                        3
                    } else {
                        1
                    },
                    "{reply:?}"
                );
                if matches!(
                    reply,
                    Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusFollow)
                        | Reply::Authorization(TacacsAuthorizationStatus::TacPlusFollow)
                ) {
                    assert!(String::from_utf8_lossy(&output.stdout).contains("unsupported"));
                }
            }
        }
    }
}

fn cases() -> Vec<(Reply, bool, bool)> {
    vec![
        (Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusSuccess), true, false),
        (Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusError), false, false),
        (Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusFollow), false, false),
        (Reply::Authorization(TacacsAuthorizationStatus::TacPlusPassAdd), true, false),
        (Reply::Authorization(TacacsAuthorizationStatus::TacPlusPassRepl), true, false),
        (Reply::Authorization(TacacsAuthorizationStatus::TacPlusFail), false, true),
        (Reply::Authorization(TacacsAuthorizationStatus::TacPlusError), false, false),
        (Reply::Authorization(TacacsAuthorizationStatus::TacPlusFollow), false, false),
    ]
}

fn batch(reply: Reply, mode: usize) -> Value {
    let mut batch = json!({"requests": [reply.request()], "metadata": {"parallel": mode == 1}});
    if mode == 2 {
        batch["metadata"]["load_test"] = json!({"repetitions": 3, "max_parallel": 1});
    }
    batch
}

#[tokio::test]
async fn unsupported_authentication_and_invalid_authorization_are_execution_errors() {
    for request in invalid_requests() {
        for load in [false, true] {
            let batch = invalid_batch(&request, load);
            let (output, requests) = run_direct(
                &batch,
                Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                true,
            )
            .await;
            assert_outcome(&output, false, false, load);
            assert_eq!(requests, 0, "invalid and unsupported requests must not reach the peer");
        }
    }
}

fn invalid_requests() -> [Value; 2] {
    [
        json!({"type": "authentication", "user": "alice", "port": "tty0", "rem_addr": "local"}),
        json!({
            "type": "authorization", "user": "alice", "port": "tty0", "rem_addr": "local",
            "authentication_context": "pap", "privilege_level": 16
        }),
    ]
}

fn invalid_batch(request: &Value, load: bool) -> Value {
    let mut batch = json!({"requests": [request]});
    if load {
        batch["metadata"] = json!({"load_test": {"repetitions": 3, "max_parallel": 1}});
    }
    batch
}

#[tokio::test]
async fn empty_batches_print_the_matching_summary_without_connecting() {
    let directory = directory();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let missing_socket = directory.path().join("missing.sock");
    let reply = Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let mut backends = vec![vec![
        "--server-addr".to_owned(),
        address.clone(),
        "--validation-relaxation".to_owned(),
        "allow-plain-tcp-without-shared-secret".to_owned(),
    ]];
    if cfg!(target_os = "linux") {
        backends.push(vec!["--service-endpoint".to_owned(), address]);
        backends.push(vec![
            "--service-endpoint".to_owned(),
            missing_socket.to_string_lossy().into_owned(),
        ]);
    }
    for (batch, is_load) in [
        (json!({"requests": []}), false),
        (json!({"metadata": {"load_test": {"repetitions": 3}}, "requests": []}), true),
        (
            json!({"metadata": {"load_test": {"repetitions": 0}}, "requests": [reply.request()]}),
            true,
        ),
    ] {
        for args in &backends {
            let output = run_cli(directory.path(), args, &batch).await;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{output:?}");
            if is_load {
                assert!(stdout.contains("Total requests planned: 0"), "{stdout}");
                assert!(stdout.contains("Status: SUCCESS"), "{stdout}");
                assert!(!stdout.contains("Batch Run Summary"), "{stdout}");
            } else {
                assert!(stdout.contains("=== Batch Run Summary ==="), "{stdout}");
                assert!(
                    stdout.contains("Total: 0 succeeded, 0 failed (0 denied, 0 errors)"),
                    "{stdout}"
                );
                assert!(!stdout.contains("=== Load Test Results ==="), "{stdout}");
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(20), listener.accept())
                    .await
                    .is_err(),
                "an empty batch must not connect"
            );
        }
    }
}

#[cfg(target_os = "linux")]
mod ipc {
    use std::future::Future;
    use std::pin::Pin;

    use tokio::sync::{oneshot, watch};

    use tacacsrs_ipc::server::{serve_unix, Handler, HealthStatus, ListenerOptions};
    use tacacsrs_protocol::failure::ServiceError;
    use tacacsrs_protocol::operations::{
        AccountingOperation, AccountingOperationResponse, AuthorizationOperation,
        AuthorizationOperationResponse, PapAuthenticationOperation,
        PapAuthenticationOperationResponse,
    };

    use super::*;

    struct Fixture {
        reply: Reply,
        requests: AtomicUsize,
    }

    type HandlerResult<'a, Response> =
        Pin<Box<dyn Future<Output = Result<Response, ServiceError>> + Send + 'a>>;

    impl Handler for Fixture {
        fn authenticate_pap<'life0, 'async_trait>(
            &'life0 self,
            _request: PapAuthenticationOperation,
        ) -> HandlerResult<'async_trait, PapAuthenticationOperationResponse>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { panic!("batch authentication must not reach IPC") })
        }

        fn accounting<'life0, 'async_trait>(
            &'life0 self,
            _request: AccountingOperation,
        ) -> HandlerResult<'async_trait, AccountingOperationResponse>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.fetch_add(1, Ordering::Relaxed);
                Ok(AccountingOperationResponse::from_reply(
                    "fixture",
                    AccountingReply::from_bytes(&self.reply.body(TacacsType::TacPlusAccounting))
                        .unwrap(),
                ))
            })
        }

        fn authorization<'life0, 'async_trait>(
            &'life0 self,
            _request: AuthorizationOperation,
        ) -> HandlerResult<'async_trait, AuthorizationOperationResponse>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.requests.fetch_add(1, Ordering::Relaxed);
                Ok(AuthorizationOperationResponse::from_reply(
                    "fixture",
                    AuthorizationReply::from_bytes(
                        &self.reply.body(TacacsType::TacPlusAuthorisation),
                    )
                    .unwrap(),
                )
                .unwrap())
            })
        }
    }

    async fn run_ipc(batch: &Value, reply: Reply) -> (Output, usize) {
        let directory = directory();
        let path = directory.path().join("ipc.sock");
        let handler = Arc::new(Fixture {
            reply,
            requests: AtomicUsize::new(0),
        });
        let fixture = Arc::clone(&handler);
        let endpoint = path.to_string_lossy().into_owned();
        let (_health, readiness) = watch::channel(HealthStatus::default());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let (bound, bound_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            serve_unix(
                &path,
                ListenerOptions {
                    socket_mode: 0o600,
                    max_connections: 4,
                    max_client_api_streams: 4,
                    connection_idle_timeout: Duration::from_secs(30),
                },
                fixture,
                readiness,
                shutdown_rx,
                move || bound.send(()).unwrap(),
            )
            .await
            .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(5), bound_rx)
            .await
            .expect("the IPC fixture must bind")
            .unwrap();
        let output =
            run_cli(directory.path(), &["--service-endpoint".to_owned(), endpoint], batch).await;
        shutdown.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the IPC fixture must stop")
            .unwrap();
        (output, handler.requests.load(Ordering::Relaxed))
    }

    #[tokio::test]
    async fn ipc_cli_uses_the_same_outcome_and_exit_classification_as_direct() {
        for (reply, success, denied) in cases() {
            for mode in 0..3 {
                let load = mode == 2;
                let (output, requests) = run_ipc(&batch(reply, mode), reply).await;
                assert_outcome(&output, success, denied, load);
                assert_eq!(
                    requests,
                    if success && load {
                        3
                    } else {
                        1
                    },
                    "{reply:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ipc_rejects_batch_authentication_and_invalid_authorization_before_sending() {
        for request in invalid_requests() {
            for load in [false, true] {
                let (output, requests) = run_ipc(
                    &invalid_batch(&request, load),
                    Reply::Accounting(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                )
                .await;
                assert_outcome(&output, false, false, load);
                assert_eq!(requests, 0);
            }
        }
    }
}
