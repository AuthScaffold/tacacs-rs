//! Tests for session admission, local rejection, and the release of admission capacity.

use super::*;

#[tokio::test]
async fn local_conversation_rejection_preserves_upstream_route_and_connection() {
    use tacacsrs_networking::InvalidConversationRequest;

    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let manager = Arc::new(UpstreamManager::new(
        vec![native_server(&primary), native_server(&backup)],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let provider = UpstreamConversationProvider::new(OperationRouter::new(
        manager,
        PolicyService::TacacsProxy,
    ));
    let operation = OperationKind::Authentication;
    let original = provider.capture_request(operation).bind().await.unwrap();

    for abort in [false, true] {
        let routing = provider.capture_request(operation);
        let mut conversation = provider
            .open_conversation(&routing, provider.deadline(&routing))
            .await
            .unwrap();
        let request = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            conversation.session_id().unwrap(),
            1,
            TacacsFlags::empty(),
            Vec::new(),
        );
        conversation.complete().await;
        let error = if abort {
            conversation.send_abort(request).await.unwrap_err()
        } else {
            conversation.round_trip(request).await.unwrap_err()
        };
        assert!(error.is::<InvalidConversationRequest>());
        let next = provider.capture_request(operation).bind().await.unwrap();
        assert_eq!(next.index, original.index);
        assert_eq!(next.connection_generation(), original.connection_generation());
    }
}

#[tokio::test(start_paused = true)]
async fn session_flood_is_rejected_before_task_admission_and_cancel_releases_reservations() {
    let mut provider = FakeConversationProvider::new(vec![
        FakeProxySession::new(100, vec![]).with_reply_delay(Duration::from_secs(20))
    ]);
    provider.admission = FakeAdmission::new(1, 1);
    let provider = Arc::new(provider);
    let (mut peer, stream) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider.clone(),
    ));
    for session_id in 1..=3 {
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                session_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
    }
    let reply = read_packet(&mut peer).await;
    assert_eq!(reply.header().session_id, 3);
    assert_eq!(
        AccountingReply::from_packet(&reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusError
    );
    assert!(provider.opened() <= 1);
    assert!(provider
        .admission
        .reserve(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .is_err());
    drop(peer);
    proxy.await.unwrap().unwrap();
    let _next = provider
        .admission
        .acquire(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn submillisecond_admission_timeout_sends_fixed_ascii_error() {
    let mut provider = FakeConversationProvider::new(Vec::new());
    provider.forced_admission_timeout = Some(Duration::from_micros(500));
    let statistics = Arc::clone(&provider.ingress);
    let (mut peer, stream) = tokio::io::duplex(256);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        Arc::new(provider),
    ));
    write_packet(
        &mut peer,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::empty(),
            Vec::new(),
        ),
    )
    .await;
    let reply = AuthenticationReply::from_packet(&read_packet(&mut peer).await).unwrap();
    assert_eq!(reply.status, TacacsAuthenticationStatus::TacPlusAuthenStatusError);
    assert_eq!(reply.server_msg, GENERIC_ADMISSION_ERROR);
    proxy.await.unwrap().unwrap();
    let row = &statistics.snapshot().service_operations[3];
    assert_eq!(row.requests, 1);
    assert_eq!(row.execution_failures, 1);
    assert_eq!(row.local_error_replies, Some(1));
    assert_eq!(row.protocol_errors, 0);
    assert_eq!(row.in_flight, 0);
}

#[tokio::test(start_paused = true)]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the 64-session ASCII stall, 65th login, accounting, and continuation pacing proof together."
)]
async fn stalled_ascii_prompts_release_permits_and_continuations_are_rate_limited() {
    use crate::config::RequestLimits;
    use crate::runtime::RuntimeHealthPublisher;
    use crate::test_support::{FakeConnection, FakeConnector};

    struct RoutedFakeProvider {
        router: OperationRouter<crate::upstream::manager::ServiceConnector>,
        sessions: Mutex<VecDeque<FakeProxySession>>,
    }

    #[async_trait]
    impl ProxyConversationProvider for RoutedFakeProvider {
        type Conversation = FakeProxySession;
        type Request = crate::upstream::RequestRouting<crate::upstream::manager::ServiceConnector>;
        type Reservation = tacacsrs_networking::admission::QueueTicket;
        type Permit = crate::upstream::AdmissionPermit;

        fn capture_request(&self, operation: OperationKind) -> Self::Request {
            self.router.capture_request(operation)
        }

        fn budget(&self, request: &Self::Request) -> tacacsrs_networking::ExecutionBudget {
            request.budget()
        }

        fn deadline(&self, request: &Self::Request) -> tacacsrs_networking::RequestDeadline {
            request.deadline()
        }

        fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration {
            request.prompt_idle_timeout()
        }

        fn reserve(
            &self,
            request: &Self::Request,
            body_length: usize,
        ) -> Result<Self::Reservation, AdmissionError> {
            request.reserve(body_length)
        }

        async fn open_conversation(
            &self,
            _request: &Self::Request,
            _caller_deadline: tacacsrs_networking::RequestDeadline,
        ) -> anyhow::Result<Self::Conversation> {
            self.sessions
                .lock()
                .await
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("missing scripted session"))
        }

        async fn admit(
            &self,
            request: &Self::Request,
            reservation: Self::Reservation,
            deadline: tacacsrs_networking::RequestDeadline,
        ) -> Result<Option<AdmissionPermit>, AdmissionError> {
            request
                .admit_reserved_at(reservation, deadline)
                .await
                .map(Some)
        }

        async fn admit_continuation(
            &self,
            request: &Self::Request,
            body_length: usize,
            deadline: tacacsrs_networking::RequestDeadline,
        ) -> Result<Option<AdmissionPermit>, AdmissionError> {
            request
                .admit_continuation_at(body_length, deadline)
                .await
                .map(Some)
        }

        fn failover_plan(&self, request: &Self::Request) -> FailoverPlan {
            request.failover_plan()
        }

        fn max_packet_body_length(&self) -> std::num::NonZeroU32 {
            self.router.max_packet_body_length()
        }

        fn max_sessions_per_connection(&self) -> usize {
            self.router.max_proxy_sessions_per_connection()
        }
    }

    let connection = Arc::new(FakeConnection {
        address: "server:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector =
        Arc::new(FakeConnector::new(HashMap::from([("server:49".to_owned(), connection)])));
    let mut server = tacacsrs_config::TacacsPlusServerBuilder::new(
        "server",
        tacacsrs_config::TacacsPlusServerType::all(),
        "127.0.0.1",
        49,
    )
    .with_timeout(5)
    .build();
    server.name = "server:49".to_owned();
    server.address = "server".to_owned();
    let manager = Arc::new(UpstreamManager::new(
        vec![server],
        connector as Arc<crate::upstream::UpstreamConnector>,
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(crate::EnabledServices::TACACS_PROXY),
    ));
    let initial_auth = RequestLimits::new(4096, 64)
        .unwrap()
        .with_max_packets_per_second(64)
        .unwrap();
    let acct = RequestLimits::new(16384, 64)
        .unwrap()
        .with_max_packets_per_second(256)
        .unwrap();
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(initial_auth, acct, acct),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(300)
        .unwrap(),
    );

    let mut scripted = VecDeque::new();
    for index in 0..65_u32 {
        let id = 10_000 + index;
        scripted.push_back(FakeProxySession::new(
            id,
            vec![
                test_packet(
                    TacacsType::TacPlusAuthentication,
                    id,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                ),
                test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    id,
                    4,
                    TacacsFlags::empty(),
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                ),
            ],
        ));
    }
    scripted.push_back(FakeProxySession::new(
        20_000,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            20_000,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )],
    ));

    let provider = Arc::new(RoutedFakeProvider {
        router: OperationRouter::new(Arc::clone(&manager), PolicyService::TacacsProxy),
        sessions: Mutex::new(scripted),
    });

    // Open 64 non-single-connect ASCII login connections and stall all 64 at GETPASS.
    let mut stalled_clients = Vec::with_capacity(64);
    let mut stalled_tasks = Vec::with_capacity(64);
    for session_id in 1..=64_u32 {
        let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
        stalled_tasks.push(tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        )));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                session_id,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
        );
        stalled_clients.push((session_id, client_stream));
    }

    // Advance 1s to refill the burst window while all 64 ASCII logins remain stalled.
    tokio::time::advance(Duration::from_secs(1)).await;

    // A 65th ASCII login AND an auditd accounting request both complete immediately.
    let (login65_proxy, mut login65_client) = tokio::io::duplex(2048);
    let login65_task = tokio::spawn(proxy_multiplexed_connection(
        login65_proxy,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut login65_client,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            65,
            1,
            TacacsFlags::empty(),
            b"start-65".to_vec(),
        ),
    )
    .await;
    let _prompt = read_packet(&mut login65_client).await;
    write_packet(
        &mut login65_client,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            65,
            3,
            TacacsFlags::empty(),
            b"password-65".to_vec(),
        ),
    )
    .await;
    let pass = read_packet(&mut login65_client).await;
    assert_eq!(
        AuthenticationReply::status_from_packet(&pass),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
    );
    login65_task.await.unwrap().unwrap();

    let (acct_proxy, mut acct_client) = tokio::io::duplex(2048);
    let acct_task = tokio::spawn(proxy_multiplexed_connection(
        acct_proxy,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut acct_client,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            999,
            1,
            TacacsFlags::empty(),
            b"audit-record".to_vec(),
        ),
    )
    .await;
    let acct_reply = read_packet(&mut acct_client).await;
    assert_eq!(
        AccountingReply::from_packet(&acct_reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    acct_task.await.unwrap().unwrap();

    // Tighten authentication rate to 2 pkt/s and verify CONTINUE packets are paced.
    tokio::time::advance(Duration::from_secs(1)).await;
    let throttled_auth = RequestLimits::new(4096, 64)
        .unwrap()
        .with_max_packets_per_second(2)
        .unwrap();
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(throttled_auth, acct, acct),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(300)
        .unwrap(),
    );

    let continue_start = tokio::time::Instant::now();
    let mut continue_readers = Vec::new();
    for (session_id, mut stream) in stalled_clients.drain(..4) {
        write_packet(
            &mut stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                session_id,
                3,
                TacacsFlags::empty(),
                b"password".to_vec(),
            ),
        )
        .await;
        continue_readers.push(tokio::spawn(async move {
            let reply = read_packet(&mut stream).await;
            assert_eq!(
                AuthenticationReply::status_from_packet(&reply),
                Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
            );
            continue_start.elapsed()
        }));
    }
    let mut completion_times = Vec::new();
    for reader in continue_readers {
        completion_times.push(reader.await.unwrap());
    }
    completion_times.sort();
    assert_eq!(
        completion_times,
        vec![
            Duration::ZERO,
            Duration::ZERO,
            Duration::from_millis(500),
            Duration::from_millis(1000),
        ]
    );

    drop(stalled_clients);
    for task in stalled_tasks {
        let _ = task.await;
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_conversation_cleanup_is_bounded_and_releases_admission_immediately() {
    let mut provider = FakeConversationProvider::new(vec![
        FakeProxySession::new(
            0x10,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                0x10,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        )
        .with_stalled_complete(),
        FakeProxySession::new(
            0x20,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x20,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_stalled_complete(),
    ]);
    provider.admission = FakeAdmission::new(1, 1);
    let provider = Arc::new(provider);

    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(60),
        Duration::from_secs(60),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            0x1111,
            1,
            TacacsFlags::empty(),
            b"acct".to_vec(),
        ),
    )
    .await;
    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, 0x1111);

    let permit = provider
        .admission
        .acquire(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .expect("terminal reply delivery must release admission before cleanup");
    drop(permit);

    tokio::time::advance(Duration::from_secs(30)).await;
    proxy_task.await.unwrap().unwrap();
    assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);

    let (proxy_stream2, mut client_stream2) = tokio::io::duplex(4096);
    let proxy_task2 = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream2,
        Duration::from_secs(300),
        Duration::from_secs(300),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut client_stream2,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x2222,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    let _prompt = read_packet(&mut client_stream2).await;
    tokio::time::advance(Duration::from_secs(150)).await;
    proxy_task2.await.unwrap().unwrap();
    assert_eq!(client_stream2.read(&mut [0; 1]).await.unwrap(), 0);
}
