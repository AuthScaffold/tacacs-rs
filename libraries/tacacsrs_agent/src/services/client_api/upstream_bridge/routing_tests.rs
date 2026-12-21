use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use tacacsrs_protocol::operations::{
    AccountingOperation, AccountingResponseStatus, AuthenticationResponseStatus,
    PapAuthenticationOperation,
};
use tacacsrs_config::TacacsPlusServer;
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
    TacacsAuthorizationStatus,
};
use tacacsrs_secrets::SecretBytes;
use tokio::sync::{Mutex, Notify};

use super::UpstreamBridge;
use crate::config::{FailoverStrategy, OperationPolicies, PreparedProxyPolicy, RuntimePolicy};
use crate::runtime::{REQUIRED_SERVER_TYPES, RuntimeHealthPublisher};
use crate::upstream::manager::UpstreamManager;
use crate::upstream::{OperationKind, UpstreamAttempt, UpstreamConnection, UpstreamRequestError};
use crate::EnabledServices;

struct ScriptedConnection {
    address: String,
    fail_authentication: AtomicBool,
    fail_accounting: AtomicBool,
    unsent_accounting: bool,
    fail_accounting_protocol: AtomicBool,
    fail_accounting_protocol_transport: AtomicBool,
    fail_authorization: AtomicBool,
    enforce_deadline_internally: bool,
    authentication_status: TacacsAuthenticationStatus,
    accounting_status: TacacsAccountingStatus,
    authorization_args: Vec<String>,
    authorization_status: TacacsAuthorizationStatus,
    accounting_barrier: Option<(Arc<Notify>, Arc<Notify>)>,
    accounting_delay: Duration,
    accounting_started: Notify,
    bodies: Mutex<Vec<Vec<u8>>>,
}

#[tokio::test]
async fn last_validated_error_survives_a_prior_connection_failure() {
    let backup = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        ..ScriptedConnection::successful("backup:49")
    });
    let connector = Arc::new(OperationConnector::new(HashMap::from([(
        ("backup:49".to_owned(), OperationKind::Accounting),
        backup,
    )])));
    let bridge = bridge_with_policy(connector.clone(), RuntimePolicy::default());
    let response = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    assert_eq!(response.status, AccountingResponseStatus::Error);
    assert_eq!(response.server, "backup:49");
    assert_eq!(
        connector
            .attempts("primary:49", OperationKind::Accounting)
            .await,
        1
    );
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        1
    );
}

impl ScriptedConnection {
    fn successful(address: &str) -> Self {
        Self {
            address: address.to_owned(),
            fail_authentication: AtomicBool::new(false),
            fail_accounting: AtomicBool::new(false),
            unsent_accounting: false,
            fail_accounting_protocol: AtomicBool::new(false),
            fail_accounting_protocol_transport: AtomicBool::new(false),
            fail_authorization: AtomicBool::new(false),
            enforce_deadline_internally: false,
            authentication_status: TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            accounting_status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            authorization_args: Vec::new(),
            authorization_status: TacacsAuthorizationStatus::TacPlusPassAdd,
            accounting_barrier: None,
            accounting_delay: Duration::ZERO,
            accounting_started: Notify::new(),
            bodies: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl UpstreamConnection for ScriptedConnection {
    fn start_attempt(self: Arc<Self>) -> Arc<dyn crate::upstream::UpstreamAttempt> {
        self
    }

    fn shared_transport_epoch(&self) -> Option<u64> {
        Some(0)
    }

    fn transport_failure_origin(&self) -> Option<tacacsrs_networking::TransportOrigin> {
        None
    }

    async fn stop_accepting_new_sessions(&self) {}

    fn close(&self) {}

    async fn close_and_join(
        &self,
        _deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

impl tacacsrs_networking::routed::EndpointAttempt for ScriptedConnection {
    fn observed_transport(&self) -> Option<tacacsrs_networking::ObservedTransport> {
        Some(tacacsrs_networking::ObservedTransport {
            origin: tacacsrs_networking::TransportOrigin::fixed(Some(0)),
            phase: tacacsrs_networking::TransportPhase::Session,
        })
    }
}

#[async_trait]
impl crate::upstream::UpstreamAttempt for ScriptedConnection {
    fn server_address(&self) -> &str {
        &self.address
    }

    async fn open_conversation(
        &self,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> anyhow::Result<tacacsrs_networking::ClientConversation> {
        anyhow::bail!("raw conversations are not used in client API routing tests")
    }

    async fn send_accounting(
        &self,
        exchange: &AccountingExchange,
        deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AccountingReply, UpstreamRequestError> {
        if self.unsent_accounting {
            return Err(UpstreamRequestError::not_sent(anyhow::anyhow!("writer closed")));
        }
        self.bodies
            .lock()
            .await
            .push(exchange.request_body().as_bytes().to_vec());
        self.accounting_started.notify_one();
        let wait = async {
            if !self.accounting_delay.is_zero() {
                tokio::time::sleep(self.accounting_delay).await;
            }
            if let Some((entered, release)) = &self.accounting_barrier {
                entered.notify_one();
                release.notified().await;
            }
        };
        if self.enforce_deadline_internally {
            deadline.deadline().run(wait).await.map_err(|elapsed| {
                UpstreamRequestError::outcome_unknown(
                    anyhow::Error::new(elapsed).context("exchange deadline elapsed"),
                )
            })?;
        } else {
            wait.await;
        }
        if self.fail_accounting.swap(false, Ordering::AcqRel) {
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "injected accounting transport failure"
            )));
        }
        if self.fail_accounting_protocol.swap(false, Ordering::AcqRel) {
            return Err(UpstreamRequestError::invalid_reply(anyhow::anyhow!(
                "injected accounting reply validation failure"
            )));
        }
        if self
            .fail_accounting_protocol_transport
            .swap(false, Ordering::AcqRel)
        {
            return Err(UpstreamRequestError::protocol_transport_error(anyhow::anyhow!(
                "injected malformed accounting reply header"
            )));
        }
        Ok(AccountingReply {
            status: self.accounting_status,
            server_msg: String::new(),
            data: String::new(),
        })
    }

    async fn authenticate_pap(
        &self,
        exchange: &PapAuthenticationExchange,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AuthenticationReply, UpstreamRequestError> {
        self.bodies
            .lock()
            .await
            .push(exchange.request_body().as_bytes().to_vec());
        if self.fail_authentication.swap(false, Ordering::AcqRel) {
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "injected authentication transport failure"
            )));
        }
        Ok(AuthenticationReply {
            status: self.authentication_status,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: String::new(),
            data: Vec::new(),
        })
    }

    async fn send_authorization(
        &self,
        exchange: &AuthorizationExchange,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AuthorizationReply, UpstreamRequestError> {
        self.bodies
            .lock()
            .await
            .push(exchange.request_body().as_bytes().to_vec());
        if self.fail_authorization.swap(false, Ordering::AcqRel) {
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "injected authorization transport failure"
            )));
        }
        Ok(AuthorizationReply {
            status: self.authorization_status,
            server_msg: String::new(),
            args: self.authorization_args.clone(),
            data: String::new(),
        })
    }
}

struct OperationConnector {
    connections: HashMap<(String, OperationKind), Arc<ScriptedConnection>>,
    attempts: Mutex<HashMap<(String, OperationKind), usize>>,
    connect_delay: Duration,
}

impl OperationConnector {
    fn new(connections: HashMap<(String, OperationKind), Arc<ScriptedConnection>>) -> Self {
        Self {
            connections,
            attempts: Mutex::new(HashMap::new()),
            connect_delay: Duration::ZERO,
        }
    }

    fn with_connect_delay(mut self, delay: Duration) -> Self {
        self.connect_delay = delay;
        self
    }

    async fn attempts(&self, address: &str, operation: OperationKind) -> usize {
        *self
            .attempts
            .lock()
            .await
            .get(&(address.to_owned(), operation))
            .unwrap_or(&0)
    }
}

#[async_trait]
impl tacacsrs_networking::routed::EndpointConnector for OperationConnector {
    type Connection = dyn UpstreamConnection;
    type Attempt = dyn crate::upstream::UpstreamAttempt;

    fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
        Arc::clone(connection).start_attempt()
    }
    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        connection.shared_transport_epoch()
    }
    fn transport_failure_origin(
        &self,
        connection: &Self::Connection,
    ) -> Option<tacacsrs_networking::TransportOrigin> {
        connection.transport_failure_origin()
    }

    async fn retire(&self, connection: &Self::Connection) {
        connection.stop_accepting_new_sessions().await;
    }
    fn close(&self, connection: &Self::Connection) {
        connection.close();
    }
    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        connection.close_and_join(deadline).await
    }

    async fn connect(
        &self,
        endpoint: tacacsrs_networking::PreparedEndpoint,
        operation: OperationKind,
    ) -> anyhow::Result<Arc<dyn UpstreamConnection>> {
        if !self.connect_delay.is_zero() {
            tokio::time::sleep(self.connect_delay).await;
        }
        let address = endpoint.address().to_string();
        *self
            .attempts
            .lock()
            .await
            .entry((address.clone(), operation))
            .or_default() += 1;
        self.connections
            .get(&(address.clone(), operation))
            .cloned()
            .map(|connection| connection as Arc<dyn UpstreamConnection>)
            .ok_or_else(|| anyhow::anyhow!("no {operation:?} connection for {address}"))
    }
}

fn server(address: &str) -> Arc<TacacsPlusServer> {
    Arc::new(TacacsPlusServer {
        name: address.to_owned(),
        server_type: REQUIRED_SERVER_TYPES,
        address: address.to_owned(),
        port: 49,
        shared_secret: None,
        timeout: 5,
        single_connection: false,
        max_connections: 4,
        max_in_flight_per_connection: 56,
        connection_selection: tacacsrs_config::tacacsrs::ConnectionSelectionMode::LatencyPreferred,
        congestion_control: tacacsrs_config::tacacsrs::CongestionControlMode::ActiveProbing,
        domain_name: None,
        sni_enabled: None,
        client_identity: None,
        server_authentication: None,
        source_ip: None,
        source_interface: None,
        vrf_instance: None,
        egress_interface: None,
        binding_policy: tacacsrs_config::tacacsrs::BindingPolicy::BestEffort,
    })
}

fn policy(strategy: FailoverStrategy) -> RuntimePolicy {
    RuntimePolicy::new(
        strategy,
        FailoverStrategy::default(),
        OperationPolicies::default(),
        Duration::from_secs(30),
    )
    .expect("test policy")
}

fn bridge(
    connector: Arc<OperationConnector>,
    strategy: FailoverStrategy,
) -> UpstreamBridge<crate::upstream::manager::ServiceConnector> {
    bridge_with_policy(connector, policy(strategy))
}

fn bridge_with_policy(
    connector: Arc<OperationConnector>,
    runtime_policy: RuntimePolicy,
) -> UpstreamBridge<crate::upstream::manager::ServiceConnector> {
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup")],
            PreparedProxyPolicy::unobfuscated(),
            runtime_policy,
            connector,
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .expect("test endpoints must prepare"),
    );
    UpstreamBridge::new(manager)
}

fn authentication() -> PapAuthenticationOperation {
    PapAuthenticationOperation {
        user: "admin".to_owned(),
        password: SecretBytes::new(b"secret".to_vec()),
        port: "tty0".to_owned(),
        remote_address: "192.0.2.1".to_owned(),
        privilege_level: tacacsrs_protocol::privilege::PrivilegeLevel::MAX,
    }
}

fn accounting() -> AccountingOperation {
    AccountingOperation {
        user: "admin".to_owned(),
        port: "tty0".to_owned(),
        remote_address: "192.0.2.1".to_owned(),
        command: "show".to_owned(),
        command_arguments: vec!["users".to_owned()],
    }
}

#[tokio::test]
async fn ingress_records_semantic_outcomes_and_excludes_watchdog_probes() {
    use tacacsrs_protocol::accounting::request::AccountingRequest;
    use tacacsrs_protocol::enumerations::{
        TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationService,
        TacacsAuthenticationType,
    };
    use tacacsrs_protocol::privilege::PrivilegeLevel;

    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        authentication_status: TacacsAuthenticationStatus::TacPlusAuthenStatusFail,
        authorization_status: TacacsAuthorizationStatus::TacPlusFail,
        ..ScriptedConnection::successful("primary:49")
    });
    let connections = OperationKind::ALL
        .into_iter()
        .map(|operation| (("primary:49".to_owned(), operation), Arc::clone(&primary)))
        .collect();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary")],
            PreparedProxyPolicy::unobfuscated(),
            policy(FailoverStrategy::DeferredFailover),
            Arc::new(OperationConnector::new(connections)),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge = UpstreamBridge::new(Arc::clone(&manager));
    let watchdog = || AccountingRequest {
        flags: TacacsAccountingFlags::WATCHDOG,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
        priv_lvl: PrivilegeLevel::MIN,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
        user: String::new(),
        port: String::new(),
        rem_address: String::new(),
        args: vec!["service=tacacsrs-watchdog".to_owned()],
    };
    bridge.probe_accounting(watchdog()).await.unwrap();
    bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    bridge
        .execute_pap_authentication_request(authentication())
        .await
        .unwrap();
    bridge
        .execute_authorization_request(crate::test_support::build_authorization_request())
        .await
        .unwrap();
    let ingress = manager.statistics().local_ingress.unwrap();
    assert_eq!(ingress.service_operations[0].policy_denials, 1);
    assert_eq!(ingress.service_operations[1].policy_denials, 1);
    assert_eq!(ingress.service_operations[2].requests, 1);
    assert_eq!(ingress.service_operations[2].protocol_errors, 1);
    assert!(ingress
        .service_operations
        .iter()
        .all(|row| row.successes == 0 && row.execution_failures == 0 && row.in_flight == 0));

    let before = ingress.discontinuity_time;
    manager.reload_shared_servers(Vec::new()).await.unwrap();
    assert!(bridge.probe_accounting(watchdog()).await.is_err());
    assert_eq!(
        manager
            .statistics()
            .local_ingress
            .unwrap()
            .service_operations[2]
            .requests,
        1,
        "failed internal watchdog probes must leave client-api ingress counters unchanged"
    );

    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(error.facts.phase(), tacacsrs_protocol::failure::FailurePhase::Admission);
    let ingress = manager.statistics().local_ingress.unwrap();
    assert_eq!(ingress.discontinuity_time, before);
    assert_eq!(ingress.service_operations[2].requests, 2);
    assert_eq!(ingress.service_operations[2].execution_failures, 1);
    assert_eq!(ingress.service_operations[2].local_error_replies, None);
    assert_eq!(ingress.service_operations[2].in_flight, 0);
}

#[tokio::test]
async fn accounting_record_preserves_watchdog_body_and_reuses_the_client_connection() {
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::TacacsAccountingFlags;

    let primary = Arc::new(ScriptedConnection::successful("primary:49"));
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary.clone(),
        backup,
        OperationKind::Accounting,
    )));
    let bridge = bridge(connector.clone(), FailoverStrategy::default());
    bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    let mut record = accounting().to_request();
    record.flags = TacacsAccountingFlags::WATCHDOG;
    let expected = record.to_bytes().unwrap();
    bridge.probe_accounting(record).await.unwrap();
    let bodies = primary.bodies.lock().await;
    assert_eq!(bodies[1], expected);
    assert_eq!(
        connector
            .attempts("primary:49", OperationKind::Accounting)
            .await,
        1
    );
}

#[tokio::test]
async fn prepared_admission_matches_all_transmitted_bodies_at_the_exact_limit() {
    use crate::config::RequestLimits;
    let authorization = crate::test_support::build_authorization_request();
    for operation in [
        OperationKind::Accounting,
        OperationKind::Authorization,
        OperationKind::Authentication,
    ] {
        let expected = match operation {
            OperationKind::Accounting => accounting()
                .exchange()
                .unwrap()
                .request_body()
                .as_bytes()
                .to_vec(),
            OperationKind::Authorization => authorization
                .exchange()
                .unwrap()
                .request_body()
                .as_bytes()
                .to_vec(),
            OperationKind::Authentication => authentication()
                .exchange()
                .unwrap()
                .request_body()
                .as_bytes()
                .to_vec(),
        };
        for excess in [0, 1] {
            let primary = Arc::new(ScriptedConnection::successful("primary:49"));
            let connector = Arc::new(OperationConnector::new(HashMap::from([(
                ("primary:49".into(), operation),
                primary.clone(),
            )])));
            let limits = RequestLimits::new(expected.len() - excess, 1).unwrap();
            let runtime_policy = RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap();
            let bridge = bridge_with_policy(connector.clone(), runtime_policy);
            let result = match operation {
                OperationKind::Accounting => bridge
                    .execute_accounting_request(accounting())
                    .await
                    .map(|_| ()),
                OperationKind::Authorization => bridge
                    .execute_authorization_request(authorization.clone())
                    .await
                    .map(|_| ()),
                OperationKind::Authentication => bridge
                    .execute_pap_authentication_request(authentication())
                    .await
                    .map(|_| ()),
            };
            assert_eq!(result.is_ok(), excess == 0, "{operation:?}: {result:?}");
            assert_eq!(connector.attempts("primary:49", operation).await, usize::from(excess == 0));
            assert_eq!(connector.attempts("backup:49", operation).await, 0);
            let bodies = primary.bodies.lock().await;
            if excess == 0 {
                assert_eq!(*bodies, vec![expected.clone()]);
            } else {
                assert!(bodies.is_empty());
            }
        }
    }
}

#[tokio::test]
async fn malformed_inputs_do_not_wait_for_admission_or_open_connections() {
    let connector = Arc::new(OperationConnector::new(HashMap::new()));
    let limits = crate::config::RequestLimits::new(65536, 1).unwrap();
    let runtime_policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let bridge = bridge_with_policy(connector.clone(), runtime_policy);
    let captured = bridge.router.capture_request(OperationKind::Accounting);
    let _permit = captured.admit(1).await.unwrap();
    let mut accounting = accounting();
    accounting.user = "x".repeat(256);
    let mut authorization = crate::test_support::build_authorization_request();
    authorization.user = "x".repeat(256);
    let mut pap = authentication();
    pap.password = SecretBytes::new(vec![0xff; 256]);
    let results = tokio::time::timeout(Duration::from_secs(1), async {
        [
            bridge
                .execute_accounting_request(accounting)
                .await
                .map(|_| ()),
            bridge
                .execute_authorization_request(authorization)
                .await
                .map(|_| ()),
            bridge
                .execute_pap_authentication_request(pap)
                .await
                .map(|_| ()),
        ]
    })
    .await
    .unwrap();
    for result in results {
        assert_eq!(
            result.unwrap_err().facts.category(),
            tacacsrs_protocol::failure::FailureCategory::InvalidRequest
        );
    }
    assert!(connector.attempts.lock().await.is_empty());
}

#[tokio::test]
async fn preparation_cannot_renew_the_captured_deadline() {
    struct SlowPreparation;
    #[async_trait]
    impl super::routed::RoutedOperation for SlowPreparation {
        type Request = Arc<std::sync::atomic::AtomicUsize>;
        type Exchange = AccountingExchange;
        type Response = AccountingReply;
        const NAME: &'static str = "slow preparation";
        const OPERATION: OperationKind = OperationKind::Accounting;
        async fn send<Attempt: UpstreamAttempt + ?Sized>(
            attempt: &Attempt,
            exchange: &AccountingExchange,
            deadline: tacacsrs_networking::ExchangeDeadline,
        ) -> Result<AccountingReply, UpstreamRequestError> {
            attempt.send_accounting(exchange, deadline).await
        }
        fn is_server_error(_: &AccountingReply) -> bool {
            false
        }
        fn outcome(_: &AccountingReply) -> tacacsrs_protocol::operations::OperationOutcome {
            tacacsrs_protocol::operations::OperationOutcome::Success
        }
        fn prepare(count: &Self::Request) -> Result<AccountingExchange, UpstreamRequestError> {
            count.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(25));
            accounting()
                .exchange()
                .map_err(UpstreamRequestError::invalid_request)
        }
    }
    let connector = Arc::new(OperationConnector::new(HashMap::new()));
    let limits = crate::config::RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_millis(1))
        .unwrap();
    let runtime_policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let bridge = bridge_with_policy(connector.clone(), runtime_policy);
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let error = bridge
        .execute_operation::<SlowPreparation>(count.clone())
        .await
        .unwrap_err();
    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert!(connector.attempts.lock().await.is_empty());
}

fn operation_map(
    primary: Arc<ScriptedConnection>,
    backup: Arc<ScriptedConnection>,
    operation: OperationKind,
) -> HashMap<(String, OperationKind), Arc<ScriptedConnection>> {
    HashMap::from([
        (("primary:49".to_owned(), operation), primary),
        (("backup:49".to_owned(), operation), backup),
    ])
}

#[tokio::test]
async fn overload_is_retriable_without_upstream_io_and_cancellation_releases_capacity() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::OperationRouter;

    tokio::time::timeout(Duration::from_secs(3), async {
        let release = Arc::new(Notify::new());
        let primary = Arc::new(ScriptedConnection {
            accounting_barrier: Some((Arc::new(Notify::new()), Arc::clone(&release))),
            ..ScriptedConnection::successful("primary:49")
        });
        let connector = Arc::new(OperationConnector::new(HashMap::from([(
            ("primary:49".to_owned(), OperationKind::Accounting),
            primary.clone(),
        )])));
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_queued_requests(1)
            .with_max_packets_per_second(1)
            .unwrap();
        let manager = Arc::new(
            UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                vec![server("primary")],
                PreparedProxyPolicy::unobfuscated(),
                RuntimePolicy::new(
                    FailoverStrategy::default(),
                    FailoverStrategy::default(),
                    OperationPolicies::new(limits, limits, limits),
                    Duration::from_secs(30),
                )
                .unwrap(),
                connector.clone(),
                RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
                tacacsrs_config::prepare::PrepareOptions::default(),
            )
            .unwrap(),
        );
        let bridge = UpstreamBridge::new(Arc::clone(&manager));
        let proxy = OperationRouter::new(Arc::clone(&manager), PolicyService::TacacsProxy)
            .capture_request(OperationKind::Accounting);
        {
            let active = bridge.execute_accounting_request(accounting());
            tokio::pin!(active);
            tokio::select! {
                () = primary.accounting_started.notified() => {},
                result = &mut active => panic!("request completed before its barrier: {result:?}"),
            }
            let pending = async {
                let permit = proxy.admit(1).await.unwrap();
                permit.scope_wire_activation(proxy.bind()).await
            };
            tokio::pin!(pending);
            std::future::poll_fn(|context| {
                assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            let error = bridge
                .execute_accounting_request(accounting())
                .await
                .unwrap_err();
            assert_eq!(
                error.facts.retry_advice(),
                tacacsrs_protocol::failure::RetryAdvice::AfterRecovery
            );
            assert!(error.message.contains("admission queue is full"));
            let ingress = manager.statistics().local_ingress.unwrap();
            assert_eq!(ingress.admission[2].queue_full_rejections, 1);
            assert_eq!(ingress.admission[2].queued, 1);
            assert_eq!(ingress.service_operations[2].execution_failures, 1);
            assert_eq!(
                connector
                    .attempts("primary:49", OperationKind::Accounting)
                    .await,
                1
            );
        }
        release.notify_one();
        let ingress = manager.statistics().local_ingress.unwrap();
        assert_eq!(ingress.service_operations[2].cancelled, 1);
        assert_eq!(ingress.service_operations[2].in_flight, 0);
        assert_eq!(ingress.admission[2].active, 0);
        assert_eq!(ingress.admission[2].queued, 0);
        let _released_capacity = proxy.admit(1).await.unwrap();
        assert_eq!(
            connector
                .attempts("primary:49", OperationKind::Accounting)
                .await,
            1
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn request_retry_keeps_original_servers_and_policy_across_reload() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let primary = Arc::new(ScriptedConnection {
            accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
            accounting_barrier: Some((Arc::clone(&entered), Arc::clone(&release))),
            ..ScriptedConnection::successful("primary:49")
        });
        let backup = Arc::new(ScriptedConnection::successful("backup:49"));
        let mut connections = operation_map(primary, backup, OperationKind::Accounting);
        connections.insert(
            ("replacement:49".to_owned(), OperationKind::Accounting),
            Arc::new(ScriptedConnection::successful("replacement:49")),
        );
        let connector = Arc::new(OperationConnector::new(connections));
        let health = RuntimeHealthPublisher::new(EnabledServices::CLIENT_API);
        let manager = Arc::new(
            UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                vec![server("primary"), server("backup")],
                PreparedProxyPolicy::unobfuscated(),
                policy(FailoverStrategy::OrderedSafeRetry),
                connector.clone(),
                health.clone(),
                tacacsrs_config::prepare::PrepareOptions::default(),
            )
            .unwrap(),
        );
        let request = {
            let bridge = UpstreamBridge::new(Arc::clone(&manager));
            tokio::spawn(async move { bridge.execute_accounting_request(accounting()).await })
        };
        entered.notified().await;
        manager
            .reload_shared_servers(vec![server("replacement")])
            .await
            .unwrap();
        manager.reload_runtime_policy(policy(FailoverStrategy::DeferredFailover));
        release.notify_one();
        let response = request.await.unwrap().unwrap();
        assert_eq!(response.server, "backup:49");
        assert_eq!(
            connector
                .attempts("replacement:49", OperationKind::Accounting)
                .await,
            0
        );
        assert_eq!(
            health.snapshot().upstream_availability(),
            crate::runtime::UpstreamAvailability::Unknown,
            "an old request must not report availability for the replacement generation"
        );
        let ingress = manager.statistics().local_ingress.unwrap();
        assert_eq!(ingress.service_operations[2].requests, 1);
        assert_eq!(ingress.service_operations[2].successes, 1);
        assert_eq!(ingress.service_operations[2].protocol_errors, 0);
        let next = UpstreamBridge::new(manager)
            .execute_accounting_request(accounting())
            .await
            .unwrap();
        assert_eq!(next.server, "replacement:49");
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn deadline_includes_admission_and_retry_and_survives_policy_reload() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::OperationRouter;

    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        accounting_delay: Duration::from_secs(2),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection {
        accounting_delay: Duration::from_secs(4),
        ..ScriptedConnection::successful("backup:49")
    });
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary.clone(),
        backup.clone(),
        OperationKind::Accounting,
    )));
    let policy = |seconds| {
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_request_timeout(Duration::from_secs(seconds))
            .unwrap();
        RuntimePolicy::new(
            FailoverStrategy::OrderedSafeRetry,
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap()
    };
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup")],
            PreparedProxyPolicy::unobfuscated(),
            policy(5),
            connector.clone(),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let occupied = OperationRouter::new(manager.clone(), PolicyService::TacacsProxy)
        .capture_request(OperationKind::Accounting)
        .admit(1)
        .await
        .unwrap();
    let bridge = UpstreamBridge::new(manager.clone());
    let started = tokio::time::Instant::now();
    let request = bridge.execute_accounting_request(accounting());
    tokio::pin!(request);
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(request.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    manager.reload_runtime_policy(policy(30));
    drop(occupied);
    tokio::select! {
        () = primary.accounting_started.notified() => {},
        result = &mut request => panic!("primary request did not start: {result:?}"),
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::select! {
        () = backup.accounting_started.notified() => {},
        result = &mut request => panic!("backup request did not start: {result:?}"),
    }
    let error = request.await.unwrap_err();
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::OutcomeUnknown);
    assert_eq!(started.elapsed(), Duration::from_secs(5));
    assert_eq!(
        connector
            .attempts("primary:49", OperationKind::Accounting)
            .await,
        1
    );
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        1
    );
    // Both circuits are open. The next request still uses the servers as a
    // last resort, so the backup answers it.
    assert_eq!(
        bridge
            .execute_accounting_request(accounting())
            .await
            .unwrap()
            .server,
        "backup:49"
    );
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(
        bridge
            .execute_accounting_request(accounting())
            .await
            .unwrap()
            .server,
        "backup:49"
    );
}

#[tokio::test(start_paused = true)]
async fn expired_upstream_attempt_routes_the_next_request_to_backup() {
    use crate::config::RequestLimits;

    let primary = Arc::new(ScriptedConnection {
        accounting_delay: Duration::from_secs(60),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Accounting,
    )));
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(6))
        .unwrap();
    let policy = RuntimePolicy::new(
        FailoverStrategy::default(),
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup")],
            PreparedProxyPolicy::unobfuscated(),
            policy,
            connector.clone(),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge = UpstreamBridge::new(Arc::clone(&manager));
    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);
    assert_eq!(error.facts.phase(), tacacsrs_protocol::failure::FailurePhase::Upstream);
    let ingress = manager.statistics().local_ingress.unwrap();
    assert_eq!(ingress.service_operations[2].execution_failures, 1);
    assert_eq!(ingress.service_operations[2].in_flight, 0);
    assert_eq!(ingress.admission[2].active, 0);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        0
    );
    let response = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    assert_eq!(response.server, "backup:49");
}

#[tokio::test(start_paused = true)]
async fn binding_deadline_is_reported_as_deadline() {
    use crate::config::{OperationPolicies, RequestLimits};

    let primary = Arc::new(ScriptedConnection::successful("primary:49"));
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(
        OperationConnector::new(operation_map(primary, backup, OperationKind::Accounting))
            .with_connect_delay(Duration::from_secs(2)),
    );
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(1))
        .unwrap();
    let runtime_policy = RuntimePolicy::new(
        FailoverStrategy::default(),
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let bridge = bridge_with_policy(connector, runtime_policy);
    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();

    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);
    assert_eq!(error.facts.phase(), tacacsrs_protocol::failure::FailurePhase::Routing);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::NotSent);
}

#[tokio::test]
async fn ordered_retry_stops_on_unknown_authentication_outcome() {
    let mut primary = ScriptedConnection::successful("primary:49");
    primary.fail_authentication = AtomicBool::new(true);
    let primary = Arc::new(primary);
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Authentication,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let error = bridge
        .execute_pap_authentication_request(authentication())
        .await
        .expect_err("uncertain authentication must not be replayed");

    assert_eq!(error.server.as_deref(), Some("primary:49"));
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authentication)
            .await,
        0
    );
}

#[tokio::test]
async fn authentication_denial_does_not_retry() {
    let primary = Arc::new(ScriptedConnection {
        authentication_status: TacacsAuthenticationStatus::TacPlusAuthenStatusFail,
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Authentication,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let response = bridge
        .execute_pap_authentication_request(authentication())
        .await
        .expect("a denial is a valid response");

    assert_eq!(response.status, AuthenticationResponseStatus::Fail);
    assert_eq!(response.server, "primary:49");
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authentication)
            .await,
        0
    );
}

#[tokio::test]
async fn uncertain_accounting_failure_does_not_retry() {
    let mut primary = ScriptedConnection::successful("primary:49");
    primary.fail_accounting = AtomicBool::new(true);
    let primary = Arc::new(primary);
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Accounting,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .expect_err("an uncertain accounting result must not be replayed");
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::OutcomeUnknown);
    assert_eq!(error.runtime_generation, Some(0));
    assert_eq!(error.attempt.map(std::num::NonZeroU32::get), Some(1));

    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        0
    );
}

#[tokio::test]
async fn uncertain_failure_stops_before_binding_a_missing_backup() {
    let primary = Arc::new(ScriptedConnection {
        fail_authentication: AtomicBool::new(true),
        ..ScriptedConnection::successful("primary:49")
    });
    let connector = Arc::new(OperationConnector::new(HashMap::from([(
        ("primary:49".to_owned(), OperationKind::Authentication),
        primary,
    )])));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);
    let error = bridge
        .execute_pap_authentication_request(authentication())
        .await
        .unwrap_err();
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authentication)
            .await,
        0
    );
}

#[tokio::test]
async fn ordered_retry_stops_on_unknown_authorization_outcome() {
    let primary = Arc::new(ScriptedConnection {
        fail_authorization: AtomicBool::new(true),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Authorization,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);
    let request = tacacsrs_protocol::operations::AuthorizationOperation::builder(
        "admin",
        15,
        tacacsrs_protocol::operations::AuthorizationAuthenticationContext::TacacsPap,
    )
    .service("shell")
    .command("show")
    .build()
    .unwrap();
    let error = bridge
        .execute_authorization_request(request)
        .await
        .unwrap_err();
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(error.server.as_deref(), Some("primary:49"));
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authorization)
            .await,
        0
    );
}

#[tokio::test]
async fn malformed_authorization_reply_is_reported_as_protocol_failure() {
    let primary = Arc::new(ScriptedConnection {
        authorization_args: vec!["=value".to_owned()],
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Authorization,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);
    let request = tacacsrs_protocol::operations::AuthorizationOperation::builder(
        "admin",
        15,
        tacacsrs_protocol::operations::AuthorizationAuthenticationContext::TacacsPap,
    )
    .service("shell")
    .command("show")
    .build()
    .unwrap();
    let error = bridge
        .execute_authorization_request(request)
        .await
        .unwrap_err();

    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Protocol);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::OutcomeUnknown);
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authorization)
            .await,
        0
    );
}

#[tokio::test]
async fn malformed_accounting_reply_opens_the_operation_circuit_without_replay() {
    let primary = Arc::new(ScriptedConnection {
        fail_accounting_protocol: AtomicBool::new(true),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        Arc::clone(&primary),
        backup,
        OperationKind::Accounting,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Protocol);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::OutcomeUnknown);
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        0,
        "an outcome-unknown request must not be replayed"
    );

    let response = bridge
        .execute_accounting_request(accounting())
        .await
        .expect("a healthy backup can serve the next request");
    assert_eq!(response.server, "backup:49");
    assert_eq!(primary.bodies.lock().await.len(), 1);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        1
    );
}

#[tokio::test]
async fn malformed_accounting_header_fails_the_route_without_replaying() {
    let primary = Arc::new(ScriptedConnection {
        fail_accounting_protocol_transport: AtomicBool::new(true),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Accounting,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Protocol);
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::Never);
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        0
    );
    let next = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    assert_eq!(next.server, "backup:49");
}

#[tokio::test]
async fn ordered_retry_preserves_explicit_authentication_error_failover() {
    let primary = Arc::new(ScriptedConnection {
        authentication_status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Authentication,
    )));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);
    let response = bridge
        .execute_pap_authentication_request(authentication())
        .await
        .unwrap();
    assert_eq!(response.server, "backup:49");
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Authentication)
            .await,
        1
    );
}

#[tokio::test]
async fn deferred_failover_reschedules_unsent_work_but_returns_a_server_error() {
    for unsent in [true, false] {
        let primary = Arc::new(ScriptedConnection {
            unsent_accounting: unsent,
            accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
            ..ScriptedConnection::successful("primary:49")
        });
        let backup = Arc::new(ScriptedConnection::successful("backup:49"));
        let connector = Arc::new(OperationConnector::new(HashMap::from([
            (("primary:49".to_owned(), OperationKind::Accounting), primary),
            (("backup:49".to_owned(), OperationKind::Accounting), backup.clone()),
        ])));
        let bridge = bridge(connector, FailoverStrategy::DeferredFailover);
        let response = bridge
            .execute_accounting_request(accounting())
            .await
            .unwrap();
        assert_eq!(
            response.server,
            if unsent {
                "backup:49"
            } else {
                "primary:49"
            }
        );
        assert_eq!(backup.bodies.lock().await.len(), usize::from(unsent));
    }
}

#[tokio::test]
async fn unsent_accounting_bind_failure_remains_retriable() {
    let connector = Arc::new(OperationConnector::new(HashMap::new()));
    let bridge = bridge(connector, FailoverStrategy::OrderedSafeRetry);
    let error = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(error.facts.retry_advice(), tacacsrs_protocol::failure::RetryAdvice::AfterRecovery);
    assert_eq!(error.facts.delivery(), tacacsrs_protocol::failure::DeliveryState::NotSent);
}

#[tokio::test]
async fn explicit_accounting_error_survives_a_later_connection_failure() {
    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        ..ScriptedConnection::successful("primary:49")
    });
    let connector = Arc::new(OperationConnector::new(HashMap::from([(
        ("primary:49".to_owned(), OperationKind::Accounting),
        primary,
    )])));
    let bridge = bridge(Arc::clone(&connector), FailoverStrategy::OrderedSafeRetry);

    let response = bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();

    assert_eq!(response.status, AccountingResponseStatus::Error);
    assert_eq!(response.server, "primary:49");
    assert_eq!(
        connector
            .attempts("backup:49", OperationKind::Accounting)
            .await,
        1
    );
}

#[tokio::test]
async fn explicit_accounting_error_retries_the_next_server() {
    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Accounting,
    )));
    let bridge = bridge(connector, FailoverStrategy::OrderedSafeRetry);

    let response = bridge
        .execute_accounting_request(accounting())
        .await
        .expect("an explicit accounting error permits the configured retry");

    assert_eq!(response.status, AccountingResponseStatus::Success);
    assert_eq!(response.server, "backup:49");
}

#[tokio::test(start_paused = true)]
async fn ordered_retry_does_not_revisit_primary_when_recovery_interval_elapses_mid_request() {
    use crate::config::RequestLimits;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        accounting_barrier: Some((Arc::clone(&entered), Arc::clone(&release))),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        backup,
        OperationKind::Accounting,
    )));
    let limits = RequestLimits::new(1024, 4)
        .unwrap()
        .with_request_timeout(Duration::from_secs(30))
        .unwrap();
    let policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::OrderedSafeRetry,
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(1),
    )
    .unwrap();
    let bridge = bridge_with_policy(connector, policy);

    // Two concurrent requests both bind primary before its circuit opens.
    let first = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.execute_accounting_request(accounting()).await }
    });
    entered.notified().await;
    let second = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.execute_accounting_request(accounting()).await }
    });
    entered.notified().await;

    // The first request finishes on primary (opening primary's circuit at t = 0) and succeeds on backup.
    release.notify_one();
    assert_eq!(first.await.unwrap().unwrap().server, "backup:49");

    // Advance past primary's 1s recovery interval before releasing the second request's Attempt 1.
    // Attempt 2 of the second request must try backup instead of re-selecting primary via recovery.
    tokio::time::advance(Duration::from_secs(2)).await;
    release.notify_one();
    let second_response = second
        .await
        .unwrap()
        .expect("second request must fail over to backup");
    assert_eq!(second_response.server, "backup:49");
}

#[tokio::test(start_paused = true)]
async fn ordered_retry_request_deadline_expiry_does_not_open_healthy_backup_circuit() {
    use crate::config::RequestLimits;

    let primary_entered = Arc::new(Notify::new());
    let primary_release = Arc::new(Notify::new());
    let backup_entered = Arc::new(Notify::new());
    let backup_release = Arc::new(Notify::new());

    let primary = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        accounting_barrier: Some((Arc::clone(&primary_entered), Arc::clone(&primary_release))),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection {
        accounting_barrier: Some((Arc::clone(&backup_entered), Arc::clone(&backup_release))),
        ..ScriptedConnection::successful("backup:49")
    });
    let tertiary = Arc::new(ScriptedConnection::successful("tertiary:49"));
    let mut map = HashMap::new();
    map.insert(("primary:49".to_owned(), OperationKind::Accounting), primary);
    map.insert(("backup:49".to_owned(), OperationKind::Accounting), backup);
    map.insert(("tertiary:49".to_owned(), OperationKind::Accounting), tertiary);
    let connector = Arc::new(OperationConnector::new(map));

    let limits = RequestLimits::new(1024, 4)
        .unwrap()
        .with_request_timeout(Duration::from_secs(6))
        .unwrap();
    let policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::OrderedSafeRetry,
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(60),
    )
    .unwrap();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup"), server("tertiary")],
            PreparedProxyPolicy::unobfuscated(),
            policy,
            connector,
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge = UpstreamBridge::new(manager);

    let first_task = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.execute_accounting_request(accounting()).await }
    });
    primary_entered.notified().await;
    // Primary spends 4s of the 6s request budget before returning ERROR, leaving 2s (< 5s server timeout).
    tokio::time::advance(Duration::from_secs(4)).await;
    primary_release.notify_one();

    backup_entered.notified().await;
    // Backup has 5s server timeout, but caller's 6s total request budget expires after 2s.
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(first_task.await.unwrap().is_err());

    // No alternative completed execution, so the primary remains preferred.
    // The healthy backup must remain eligible after another explicit error.
    let second_task = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.execute_accounting_request(accounting()).await }
    });
    primary_entered.notified().await;
    primary_release.notify_one();
    backup_entered.notified().await;
    backup_release.notify_one();
    let second = second_task.await.unwrap().unwrap();
    assert_eq!(second.server, "backup:49");
}

#[tokio::test(start_paused = true)]
async fn expired_caller_has_separate_endpoint_telemetry() {
    let capture = tacacsrs_logging::MemoryJsonCapture::new();
    let subscriber = tacacsrs_logging::build_subscriber(
        "tacacsrs-agentd",
        None,
        "info",
        tacacsrs_logging::DeviceMetadataSlot::default(),
        capture.clone(),
    )
    .unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);
    let primary = Arc::new(ScriptedConnection {
        accounting_delay: Duration::from_secs(60),
        ..ScriptedConnection::successful("primary:49")
    });
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary,
        Arc::new(ScriptedConnection::successful("backup:49")),
        OperationKind::Accounting,
    )));
    let manager = Arc::new(UpstreamManager::new(
        vec![(*server("primary")).clone(), (*server("backup")).clone()],
        connector,
        Duration::from_secs(1),
        RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
    ));
    let limits = crate::config::RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(1))
        .unwrap();
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::OrderedSafeRetry,
            FailoverStrategy::OrderedSafeRetry,
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let bridge = UpstreamBridge::new(manager.clone());
    for _ in 0..2 {
        let error = bridge
            .execute_accounting_request(accounting())
            .await
            .unwrap_err();
        assert_eq!(error.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);
    }
    manager.flush_failure_rollups(10);
    let records = capture.records();
    let events: Vec<_> = records
        .iter()
        .filter(|r| r["code"] == "REQUEST_DEADLINE_ELAPSED")
        .collect();
    assert_eq!(events.len(), 2, "{records:?}");
    assert_eq!(events[0]["event"], "ingress.deadline.elapsed");
    assert_eq!(events[1]["event"], "ingress.deadline.summary");
    assert_eq!(events[1]["count"], 2);
    assert!(events
        .iter()
        .all(|r| r["server"].is_object() && r["failover_rescued"].is_null()));
    assert!(records.iter().all(
        |r| r["event"] != "upstream.request.failed" && r["event"] != "upstream.failure.summary"
    ));
}

#[tokio::test(start_paused = true)]
async fn local_pacing_and_retry_expiry_spare_healthy_routes() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::OperationRouter;

    // Case 1: request_timeout (3s) <= server.timeout (5s) and admission delays attempt 0 by 1s.
    // Only two seconds remain on the caller's clock when the server starts work.
    let primary = Arc::new(ScriptedConnection {
        enforce_deadline_internally: true,
        accounting_delay: Duration::from_secs(60),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup = Arc::new(ScriptedConnection::successful("backup:49"));
    let connector = Arc::new(OperationConnector::new(operation_map(
        primary.clone(),
        backup,
        OperationKind::Accounting,
    )));
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(3))
        .unwrap()
        .with_max_packets_per_second(1)
        .unwrap();
    let policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::OrderedSafeRetry,
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(60),
    )
    .unwrap();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup")],
            PreparedProxyPolicy::unobfuscated(),
            policy,
            connector,
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let occupied = OperationRouter::new(manager.clone(), PolicyService::TacacsProxy)
        .capture_request(OperationKind::Accounting)
        .admit(1)
        .await
        .unwrap();
    let bridge = UpstreamBridge::new(manager);

    let stalled = tokio::spawn({
        let bridge = bridge.clone();
        async move { bridge.execute_accounting_request(accounting()).await }
    });
    tokio::task::yield_now().await;
    // Consume 1s in admission queue before Attempt 0 binds and starts on primary.
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(occupied);
    primary.accounting_started.notified().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let err = stalled.await.unwrap().unwrap_err();
    assert_eq!(err.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);

    let next = bridge
        .router
        .capture_request(OperationKind::Accounting)
        .bind()
        .await
        .unwrap();
    assert_eq!(next.attempt().server_address(), "primary:49");

    // Case 2: On retry (attempt 1), when backup enforces attempt_deadline internally and returns
    // FixedExchangeError wrapping DeadlineElapsed while caller_deadline < server_deadline,
    // backup's circuit remains closed rather than being blamed as a transport failure.
    let primary_err = Arc::new(ScriptedConnection {
        accounting_status: TacacsAccountingStatus::TacPlusAcctStatusError,
        accounting_delay: Duration::from_secs(4),
        ..ScriptedConnection::successful("primary:49")
    });
    let backup_slow = Arc::new(ScriptedConnection {
        enforce_deadline_internally: true,
        accounting_delay: Duration::from_secs(3),
        ..ScriptedConnection::successful("backup:49")
    });
    let tertiary = Arc::new(ScriptedConnection::successful("tertiary:49"));
    let mut map = HashMap::new();
    map.insert(("primary:49".to_owned(), OperationKind::Accounting), primary_err);
    map.insert(("backup:49".to_owned(), OperationKind::Accounting), backup_slow.clone());
    map.insert(("tertiary:49".to_owned(), OperationKind::Accounting), tertiary);
    let limits6 = RequestLimits::new(1024, 4)
        .unwrap()
        .with_request_timeout(Duration::from_secs(6))
        .unwrap();
    let manager2 = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![server("primary"), server("backup"), server("tertiary")],
            PreparedProxyPolicy::unobfuscated(),
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::new(limits6, limits6, limits6),
                Duration::from_secs(60),
            )
            .unwrap(),
            Arc::new(OperationConnector::new(map)),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge2 = UpstreamBridge::new(manager2.clone());
    let retry_err = bridge2
        .execute_accounting_request(accounting())
        .await
        .unwrap_err();
    assert_eq!(retry_err.facts.category(), tacacsrs_protocol::failure::FailureCategory::Deadline);

    // Neither attempt completed execution. A fresh request starts at the primary
    // and can reach the healthy backup when its total budget covers both attempts.
    let limits10 = limits6
        .with_request_timeout(Duration::from_secs(10))
        .unwrap();
    manager2.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::OrderedSafeRetry,
            FailoverStrategy::OrderedSafeRetry,
            OperationPolicies::new(limits10, limits10, limits10),
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    let recovered = bridge2
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    assert_eq!(recovered.server, "backup:49");
}

#[tokio::test(start_paused = true)]
async fn readiness_watchdog_probe_leaves_open_circuit_recovery_and_preference_unchanged() {
    use tacacsrs_protocol::enumerations::TacacsAccountingFlags;

    for probe_status in [
        TacacsAccountingStatus::TacPlusAcctStatusSuccess,
        TacacsAccountingStatus::TacPlusAcctStatusError,
    ] {
        let primary = Arc::new(ScriptedConnection {
            fail_accounting_protocol: AtomicBool::new(true),
            accounting_status: probe_status,
            ..ScriptedConnection::successful("primary:49")
        });
        let backup = Arc::new(ScriptedConnection::successful("backup:49"));
        let connector = Arc::new(OperationConnector::new(operation_map(
            primary,
            backup,
            OperationKind::Accounting,
        )));
        let manager = Arc::new(
            UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
                vec![server("primary"), server("backup")],
                PreparedProxyPolicy::unobfuscated(),
                policy(FailoverStrategy::OrderedSafeRetry),
                connector,
                RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
                tacacsrs_config::prepare::PrepareOptions::default(),
            )
            .unwrap(),
        );
        let bridge = UpstreamBridge::new(Arc::clone(&manager));

        // Open primary's accounting circuit on the first request and verify traffic uses backup.
        assert!(bridge
            .execute_accounting_request(accounting())
            .await
            .is_err());
        assert_eq!(
            bridge
                .execute_accounting_request(accounting())
                .await
                .unwrap()
                .server,
            "backup:49"
        );

        tokio::time::advance(Duration::from_secs(30)).await;

        let mut watchdog = accounting().to_request();
        watchdog.flags = TacacsAccountingFlags::WATCHDOG;
        let probe_reply = bridge.probe_accounting(watchdog).await.unwrap();
        assert_eq!(probe_reply.server, "primary:49");

        // The probe must neither close the open circuit, restart its timer, nor restore preference.
        let stats = manager.statistics();
        let primary_routing = stats.servers[0]
            .diagnostics
            .as_ref()
            .unwrap()
            .routing
            .iter()
            .find(|entry| entry.operation == "accounting")
            .unwrap();
        let backup_routing = stats.servers[1]
            .diagnostics
            .as_ref()
            .unwrap()
            .routing
            .iter()
            .find(|entry| entry.operation == "accounting")
            .unwrap();
        assert!(primary_routing.on_hold);
        assert!(!primary_routing.recovery_trial_in_progress);
        assert_eq!(primary_routing.recovery_eligible_in_milliseconds, Some(Duration::ZERO));
        assert!(!primary_routing.preferred);
        assert!(backup_routing.preferred);

        // The next user request still claims the due recovery trial on primary:
        // Success closes the circuit and restores preference; Error restarts the timer and fails over.
        let real = bridge
            .execute_accounting_request(accounting())
            .await
            .unwrap();
        let after = manager.statistics();
        let after_primary = after.servers[0]
            .diagnostics
            .as_ref()
            .unwrap()
            .routing
            .iter()
            .find(|entry| entry.operation == "accounting")
            .unwrap();
        if probe_status == TacacsAccountingStatus::TacPlusAcctStatusSuccess {
            assert_eq!(real.server, "primary:49");
            assert!(!after_primary.on_hold);
            assert!(after_primary.preferred);
        } else {
            assert_eq!(real.server, "backup:49");
            assert!(after_primary.on_hold);
            assert_eq!(
                after_primary.recovery_eligible_in_milliseconds,
                Some(Duration::from_secs(30))
            );
            assert!(!after_primary.preferred);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_burst_with_zero_max_queued_requests_rejects_wire_contention_without_toctou_bypass(
) {
    use crate::config::RequestLimits;
    use crate::runtime::ProxyLoopGuard;
    use crate::upstream::NetworkUpstreamConnector;
    use tacacsrs_networking::{PacketReadResult, PacketReader, PacketWriteResult, PacketWriter};
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::TacacsFlags;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release_tx, release_rx) = tokio::sync::watch::channel(true);
    let received = Arc::new(tokio::sync::Notify::new());
    let server_received = Arc::clone(&received);
    let server_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rx_gate = release_rx.clone();
            let received = Arc::clone(&server_received);
            tokio::spawn(async move {
                let (mut r, mut w) = stream.into_split();
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Packet>();
                let key = Some(tacacsrs_secrets::SecretBytes::new(b"test-secret".to_vec()));
                tokio::spawn(async move {
                    let writer = PacketWriter::new(key);
                    while let Some(reply) = rx.recv().await {
                        if !matches!(
                            writer.write_packet(&mut w, reply).await,
                            PacketWriteResult::Success
                        ) {
                            break;
                        }
                    }
                });
                let reader = PacketReader::new(Some(tacacsrs_secrets::SecretBytes::new(
                    b"test-secret".to_vec(),
                )));
                let mut first = true;
                while let PacketReadResult::Success(req) = reader.read_packet(&mut r).await {
                    let sc = first;
                    first = false;
                    if !sc {
                        received.notify_one();
                    }
                    let tx = tx.clone();
                    let mut rx_gate = rx_gate.clone();
                    tokio::spawn(async move {
                        let _ = rx_gate.wait_for(|&released| released).await;
                        let body = AccountingReply {
                            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                            server_msg: String::new(),
                            data: String::new(),
                        }
                        .to_bytes()
                        .unwrap();
                        let mut header = req.header().clone();
                        header.seq_no = header.seq_no.wrapping_add(1);
                        header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                            | if sc {
                                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
                            } else {
                                TacacsFlags::empty()
                            };
                        header.length = u32::try_from(body.len()).unwrap();
                        let _ = tx.send(Packet::new(header, body).unwrap());
                    });
                }
            });
        }
    });

    let srv = tacacsrs_config::TacacsPlusServerBuilder::new(
        "primary",
        crate::runtime::REQUIRED_SERVER_TYPES,
        addr.ip().to_string(),
        addr.port(),
    )
    .with_single_connection(true)
    .with_max_connections(1)
    .with_max_in_flight_per_connection(4)
    .with_congestion_control(tacacsrs_config::tacacsrs::CongestionControlMode::Fixed)
    .with_shared_secret("test-secret")
    .build();

    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_queued_requests(0)
        .with_max_packets_per_second(5000)
        .unwrap();
    let runtime_policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![Arc::new(srv)],
            PreparedProxyPolicy::unobfuscated(),
            runtime_policy,
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge = Arc::new(UpstreamBridge::new(Arc::clone(&manager)));

    // Warm single-connect so `Supported` pool has 1 connection with 3 general wire slots (4 - 1 express).
    bridge
        .execute_accounting_request(accounting())
        .await
        .unwrap();
    release_tx.send(false).unwrap();

    // With zero waiting places, contention for the dispatch turn itself can
    // reject a request. Occupy two credits first, then race for the last one.
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let bridge = Arc::clone(&bridge);
        tasks.spawn(async move { bridge.execute_accounting_request(accounting()).await });
        tokio::time::timeout(Duration::from_secs(5), received.notified())
            .await
            .expect("the upstream did not receive the reserved request");
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(22));
    for _ in 0..22 {
        let bridge = Arc::clone(&bridge);
        let barrier = Arc::clone(&barrier);
        tasks.spawn(async move {
            barrier.wait().await;
            bridge.execute_accounting_request(accounting()).await
        });
    }

    let mut ok_count = 0_usize;
    let mut overloaded_count = 0_usize;
    while overloaded_count < 21 {
        let res = tasks
            .join_next()
            .await
            .expect("expected 21 immediate rejections");
        match res.unwrap() {
            Ok(_) => panic!("held upstream request cannot complete before release"),
            Err(error) => {
                assert_eq!(
                    error.facts.category(),
                    tacacsrs_protocol::failure::FailureCategory::Overloaded,
                    "unexpected error: {error:?}"
                );
                assert_eq!(
                    error.facts.phase(),
                    tacacsrs_protocol::failure::FailurePhase::Admission
                );
                assert_eq!(
                    error.facts.delivery(),
                    tacacsrs_protocol::failure::DeliveryState::NotSent
                );
                assert_eq!(error.server, None);
                overloaded_count += 1;
            }
        }
    }
    tokio::time::timeout(Duration::from_secs(5), received.notified())
        .await
        .expect("the upstream did not receive the winning request");
    assert_eq!(manager.statistics().local_ingress.unwrap().admission[2].queued, 0);
    assert_eq!(manager.statistics().local_ingress.unwrap().admission[2].active, 3);

    release_tx.send(true).unwrap();
    while let Some(res) = tasks.join_next().await {
        res.unwrap()
            .expect("the 3 wire-active requests must complete cleanly");
        ok_count += 1;
    }

    assert_eq!(ok_count, 3);
    assert_eq!(overloaded_count, 21);
    let stats = manager.statistics();
    let ingress = stats.local_ingress.unwrap();
    assert_eq!(ingress.admission[2].queued, 0);
    assert_eq!(ingress.admission[2].active, 0);
    assert_eq!(ingress.admission[2].queue_full_rejections, 21);
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_setup_owner_allows_configured_single_waiter_when_max_queued_requests_is_one() {
    use crate::config::RequestLimits;
    use crate::runtime::ProxyLoopGuard;
    use crate::upstream::NetworkUpstreamConnector;
    use tacacsrs_networking::{PacketReadResult, PacketReader, PacketWriteResult, PacketWriter};
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::TacacsFlags;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let reader = PacketReader::new(Some(tacacsrs_secrets::SecretBytes::new(
                    b"test-secret".to_vec(),
                )));
                let writer = PacketWriter::new(Some(tacacsrs_secrets::SecretBytes::new(
                    b"test-secret".to_vec(),
                )));
                let mut first = true;
                while let PacketReadResult::Success(req) = reader.read_packet(&mut stream).await {
                    let sc = first;
                    first = false;
                    if sc {
                        // Delay cold single-connect negotiation so Request 2 waits behind Request 1!
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    let body = AccountingReply {
                        status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                        server_msg: String::new(),
                        data: String::new(),
                    }
                    .to_bytes()
                    .unwrap();
                    let mut header = req.header().clone();
                    header.seq_no = header.seq_no.wrapping_add(1);
                    header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | if sc {
                            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
                        } else {
                            TacacsFlags::empty()
                        };
                    header.length = u32::try_from(body.len()).unwrap();
                    if !matches!(
                        writer
                            .write_packet(&mut stream, Packet::new(header, body).unwrap())
                            .await,
                        PacketWriteResult::Success
                    ) {
                        break;
                    }
                }
            });
        }
    });

    let srv = tacacsrs_config::TacacsPlusServerBuilder::new(
        "primary",
        crate::runtime::REQUIRED_SERVER_TYPES,
        addr.ip().to_string(),
        addr.port(),
    )
    .with_single_connection(true)
    .with_max_connections(1)
    .with_max_in_flight_per_connection(8)
    .with_shared_secret("test-secret")
    .build();

    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_queued_requests(1)
        .with_max_packets_per_second(5000)
        .unwrap();
    let runtime_policy = RuntimePolicy::new(
        FailoverStrategy::OrderedSafeRetry,
        FailoverStrategy::default(),
        OperationPolicies::new(limits, limits, limits),
        Duration::from_secs(30),
    )
    .unwrap();
    let manager = Arc::new(
        UpstreamManager::new_shared_with_proxy_downstream_obfuscation(
            vec![Arc::new(srv)],
            PreparedProxyPolicy::unobfuscated(),
            runtime_policy,
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
            tacacsrs_config::prepare::PrepareOptions::default(),
        )
        .unwrap(),
    );
    let bridge = Arc::new(UpstreamBridge::new(Arc::clone(&manager)));

    // Cold client: Request 1 becomes setup/negotiation owner (`active`), Request 2 waits in the
    // 1-slot queue (`max_queued_requests = 1`) and MUST succeed, while Request 3 is rejected!
    let r1 = {
        let b = Arc::clone(&bridge);
        tokio::spawn(async move { b.execute_accounting_request(accounting()).await })
    };
    tokio::time::sleep(Duration::from_millis(15)).await;
    let r2 = {
        let b = Arc::clone(&bridge);
        tokio::spawn(async move { b.execute_accounting_request(accounting()).await })
    };
    tokio::time::sleep(Duration::from_millis(15)).await;
    let r3 = bridge.execute_accounting_request(accounting()).await;

    let err3 = r3.expect_err("3rd request must be rejected when 1 is negotiating and 1 is queued");
    assert_eq!(err3.facts.category(), tacacsrs_protocol::failure::FailureCategory::Overloaded);
    r1.await
        .unwrap()
        .expect("cold-setup owner Request 1 must succeed");
    r2.await.unwrap().expect(
        "single waiter Request 2 behind cold-setup owner must succeed with max_queued_requests=1",
    );

    let ingress = manager.statistics().local_ingress.unwrap();
    assert_eq!(ingress.admission[2].queued, 0);
    assert_eq!(ingress.admission[2].active, 0);
    assert_eq!(ingress.admission[2].queue_full_rejections, 1);
    server_task.abort();
}
