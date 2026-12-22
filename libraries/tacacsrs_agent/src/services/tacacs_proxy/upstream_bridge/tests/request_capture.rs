//! Tests for the routing generation and deadline that a request captures when the proxy admits it.
//!
//! A captured request keeps these values across configuration reloads, retries, continuations, and
//! delayed session polls.

use super::*;

#[tokio::test(start_paused = true)]
async fn expired_request_logs_its_captured_generation() {
    let mut provider = FakeConversationProvider::new(vec![
        FakeProxySession::new(100, Vec::new()).with_stall_after_replies()
    ]);
    provider.captured_generation = 17;
    provider.current_generation = 23;
    let provider = Arc::new(provider);
    let (mut client, stream) = tokio::io::duplex(4096);
    let task = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        provider.clone(),
    ));
    write_packet(
        &mut client,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    read_packet(&mut client).await;
    task.await.unwrap().unwrap();
    assert_eq!(
        provider.rejections.lock().unwrap().last().unwrap().0,
        17,
        "captured request rejection used an unrelated generation"
    );
}

#[tokio::test(start_paused = true)]
async fn uncaptured_rejections_log_the_current_generation() {
    use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
    use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;

    for oversized in [false, true] {
        let mut provider = FakeConversationProvider::new(Vec::new());
        provider.captured_generation = 17;
        provider.current_generation = 23;
        provider.max_packet_body_length.store(32, Ordering::Release);
        let provider = Arc::new(provider);
        let (mut client, stream) = tokio::io::duplex(4096);
        let task = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            provider.clone(),
        ));
        if oversized {
            let header = Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthorisation,
                seq_no: 1,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::MAX,
            };
            client.write_all(&header.to_bytes()).await.unwrap();
            read_packet(&mut client).await;
        } else {
            let body = AuthenticationContinue {
                user_msg: String::new(),
                data: Vec::new(),
                flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
            }
            .to_bytes()
            .unwrap();
            write_packet(
                &mut client,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    3,
                    TacacsFlags::empty(),
                    body,
                ),
            )
            .await;
        }
        task.await.unwrap().unwrap();
        assert_eq!(
            provider.rejections.lock().unwrap().last().unwrap().0,
            23,
            "uncaptured frame rejection reported generation zero"
        );
    }
}

#[tokio::test]
async fn proxy_continuation_deadline_survives_reload_and_releases_capacity() {
    use tokio::io::AsyncReadExt;
    use crate::config::RequestLimits;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::EnabledServices;

    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = Arc::new(UpstreamManager::new(
            vec![native_server(&listener)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let policy = |duration| {
            let limits = RequestLimits::new(1024, 1)
                .unwrap()
                .with_request_timeout(duration)
                .unwrap();
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_authentication_prompt_idle_timeout(duration)
            .unwrap()
        };
        manager.reload_runtime_policy(policy(Duration::from_millis(500)));
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager.clone(),
            PolicyService::TacacsProxy,
        )));
        let (mut downstream, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(10),
            Duration::from_secs(10),
            None,
            provider.clone(),
        ));
        write_packet(
            &mut downstream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
        let (mut upstream, _) = listener.accept().await.unwrap();
        let request = read_packet(&mut upstream).await;
        write_authentication_reply(
            &mut upstream,
            &request,
            TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
        )
        .await;
        read_packet(&mut downstream).await;
        manager.reload_runtime_policy(policy(Duration::from_secs(10)));
        assert_eq!(
            upstream.read(&mut [0; 1]).await.unwrap(),
            0,
            "waiting for a continuation must respect the captured prompt idle timeout"
        );
        assert!(!proxy.is_finished(), "one expired session must not close the connection");
        drop(downstream);
        proxy.await.unwrap().unwrap();
        let next = provider.capture_request(OperationKind::Authentication);
        provider
            .admit(&next, provider.reserve(&next, 1).unwrap())
            .await
            .unwrap();
        assert_eq!(
            next.bind().await.unwrap().index,
            0,
            "downstream waiting must not open the upstream circuit"
        );
    })
    .await
    .expect("expired proxy conversation must release its transport and capacity");
}

#[tokio::test]
async fn feedback_rollover_start_progresses_while_old_prompt_holds_the_only_socket() {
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
    rollover_with_prompt(false).await;
    let closes = capture
        .records()
        .into_iter()
        .filter(|record| record["event"] == "upstream.connection.closed")
        .map(|record| record["code"].clone())
        .collect::<Vec<_>>();
    assert!(closes.iter().any(|code| code == "CONN_RETIRED"), "{closes:?}");
    assert!(!closes.iter().any(|code| code == "CONN_FORCE_ABORTED"), "{closes:?}");
    assert_eq!(
        capture
            .records()
            .iter()
            .filter(|record| record["event"] == "routing.connection.retired")
            .count(),
        1
    );
}

#[tokio::test]
async fn feedback_alias_accounting_cannot_pin_a_replaced_authentication_budget() {
    rollover_with_prompt(true).await;
}

async fn rollover_with_prompt(keep_accounting: bool) {
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::EnabledServices;
    use super::packet_io::DownstreamObfuscation;

    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut server = native_server(&listener);
        server.single_connection = true;
        server.max_connections = 1;
        let manager = Arc::new(UpstreamManager::new(
            vec![server.clone()],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager.clone(),
            PolicyService::TacacsProxy,
        )));
        let (mut client, downstream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            downstream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            provider.clone(),
        ));
        let auth = TacacsType::TacPlusAuthentication;
        let share = TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
        write_packet(&mut client, &test_packet_with_sequence(auth, 1, 1, share, vec![1])).await;
        let (mut old, _) = listener.accept().await.unwrap();
        let first = read_packet(&mut old).await;
        assert!(first.header().flags.contains(share));
        write_packet(
            &mut old,
            &test_packet_with_sequence(
                auth,
                first.header().session_id,
                2,
                share,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        assert_eq!(read_packet(&mut client).await.header().session_id, 1);

        let captured = provider.capture_request(OperationKind::Authentication);
        let packet = test_packet_with_sequence(auth, 3, 1, share, vec![1]);
        let ticket = provider.reserve(&captured, packet.body().len()).unwrap();
        let (_turn, receiver) = client_turn(provider.prompt_idle_timeout(&captured));
        let (sender, replies) = tokio::sync::mpsc::channel(1);
        let (writer, mut peer) = tokio::io::duplex(4096);
        let writer = tokio::spawn(run_downstream_writer(writer, None, replies));
        let delayed = run_proxy_session(
            Duration::from_secs(5),
            provider.as_ref(),
            captured,
            ticket,
            SessionPacket {
                packet,
                reply_obfuscation: DownstreamObfuscation::Unobfuscated,
                advertise_single_connect: false,
            },
            SessionChannel::new(receiver, sender),
        );

        let mut accounting = server.clone();
        accounting.name = "audit".into();
        accounting.server_type = tacacsrs_config::TacacsPlusServerType::ACCOUNTING;
        server.timeout += 1;
        server.server_type = tacacsrs_config::TacacsPlusServerType::AUTHENTICATION;
        let mut replacement = vec![server];
        if keep_accounting {
            replacement.push(accounting);
        }
        manager.reload_servers(replacement).await.unwrap();
        write_packet(&mut client, &test_packet_with_sequence(auth, 2, 1, share, vec![1])).await;
        write_packet(
            &mut client,
            &test_packet_with_sequence(auth, 1, 3, TacacsFlags::empty(), vec![0; 5]),
        )
        .await;
        let pass = TacacsAuthenticationStatus::TacPlusAuthenStatusPass;
        let check_pass = |reply: Packet, session, sequence| {
            assert_eq!(reply.header().session_id, session);
            assert_eq!(reply.header().seq_no, sequence);
            assert_eq!(AuthenticationReply::status_from_packet(&reply), Some(pass as u8));
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(delayed, async {
                let start = read_packet(&mut old).await;
                assert_eq!(start.header().seq_no, 1);
                assert_ne!(start.header().session_id, first.header().session_id);
                write_authentication_reply(&mut old, &start, pass).await;
                check_pass(read_packet(&mut peer).await, 3, 2);
            })
        })
        .await
        .expect("a captured START must reuse the socket held by the prompt");
        result.unwrap();
        writer.await.unwrap().unwrap();

        let (mut new, _) = listener.accept().await.unwrap();
        let second = read_packet(&mut new).await;
        write_authentication_reply(&mut new, &second, pass).await;
        check_pass(read_packet(&mut client).await, 2, 2);
        let continued = read_packet(&mut old).await;
        assert_eq!(continued.header().session_id, first.header().session_id);
        write_authentication_reply(&mut old, &continued, pass).await;
        check_pass(read_packet(&mut client).await, 1, 4);
        if !keep_accounting {
            assert_eq!(old.read(&mut [0; 1]).await.unwrap(), 0);
        }
        drop(client);
        proxy.await.unwrap().unwrap();
    })
    .await
    .expect("a replacement START must not wait for the old prompt to finish");
}

#[tokio::test]
async fn proxy_retry_and_continuation_keep_captured_generation() {
    use crate::config::RequestLimits;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::EnabledServices;

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replacement = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let policy = |strategy, maximum| {
            let limits = RequestLimits::new(maximum, 2).unwrap();
            RuntimePolicy::new(
                FailoverStrategy::default(),
                strategy,
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
        };
        let manager = Arc::new(UpstreamManager::new(
            vec![native_server(&primary), native_server(&backup)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        manager.reload_runtime_policy(policy(FailoverStrategy::OrderedSafeRetry, 1024));
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            Arc::clone(&manager),
            PolicyService::TacacsProxy,
        )));
        let (mut client, downstream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            downstream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            provider,
        ));
        let packet_type = TacacsType::TacPlusAuthentication;
        write_packet(
            &mut client,
            &test_packet_with_sequence(
                packet_type,
                1,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first = read_packet(&mut primary_peer).await;

        manager
            .reload_servers(vec![native_server(&replacement)])
            .await
            .unwrap();
        manager.reload_runtime_policy(policy(FailoverStrategy::DeferredFailover, 128));
        write_authentication_reply(
            &mut primary_peer,
            &first,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError,
        )
        .await;

        let (mut backup_peer, _) = backup.accept().await.unwrap();
        let retried = read_packet(&mut backup_peer).await;
        assert_eq!(retried.body(), first.body());
        write_authentication_reply(
            &mut backup_peer,
            &retried,
            TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
        )
        .await;
        let challenge = read_packet(&mut client).await;
        assert_eq!(challenge.header().session_id, 1);
        write_packet(
            &mut client,
            &test_packet_with_sequence(packet_type, 1, 3, TacacsFlags::empty(), vec![1; 512]),
        )
        .await;
        let continued = read_packet(&mut backup_peer).await;
        assert_eq!(continued.header().session_id, retried.header().session_id);
        assert_eq!(continued.body().len(), 512);
        write_authentication_reply(
            &mut backup_peer,
            &continued,
            TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
        )
        .await;
        assert_eq!(read_packet(&mut client).await.header().seq_no, 4);

        write_packet(
            &mut client,
            &test_packet_with_sequence(packet_type, 2, 1, TacacsFlags::empty(), vec![1]),
        )
        .await;
        let (mut replacement_peer, _) = replacement.accept().await.unwrap();
        let next = read_packet(&mut replacement_peer).await;
        write_authentication_reply(
            &mut replacement_peer,
            &next,
            TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
        )
        .await;
        assert_eq!(read_packet(&mut client).await.header().session_id, 2);
        drop(client);
        let _closed = proxy.await.unwrap();
    })
    .await
    .expect("proxy reload scenario must finish");
}

#[tokio::test(start_paused = true)]
async fn scheduling_delay_counts_against_the_dispatched_turn_only() {
    use std::collections::HashMap;
    use crate::EnabledServices;
    use crate::config::RequestLimits;
    use crate::runtime::RuntimeHealthPublisher;
    use crate::test_support::{FakeConnection, FakeConnector};
    use super::packet_io::DownstreamObfuscation;
    use super::session::{SessionPacket, run_proxy_session};

    struct RoutedScriptedProvider {
        router: OperationRouter<crate::upstream::manager::ServiceConnector>,
        sessions: Mutex<VecDeque<FakeProxySession>>,
    }

    #[async_trait]
    impl ProxyConversationProvider for RoutedScriptedProvider {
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
        ) -> Result<Option<AdmissionPermit>, AdmissionError> {
            request.admit_reserved(reservation).await.map(Some)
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
    server.single_connection = true;
    let manager = Arc::new(UpstreamManager::new(
        vec![server],
        connector as Arc<crate::upstream::UpstreamConnector>,
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let limits = RequestLimits::new(4096, 8)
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
        .unwrap()
        .with_authentication_prompt_idle_timeout(Duration::from_secs(10))
        .unwrap(),
    );

    let provider = Arc::new(RoutedScriptedProvider {
        router: OperationRouter::new(manager, PolicyService::TacacsProxy),
        sessions: Mutex::new(VecDeque::from([FakeProxySession::new(
            0x4444,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x4444,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_stall_after_replies()])),
    });

    // 1. If scheduling delays first poll past captured 1s deadline, session expires immediately
    // without opening any upstream conversation or delivering past deadline.
    let expired_routing = provider.capture_request(OperationKind::Authentication);
    let expired_reservation = provider.reserve(&expired_routing, 5).unwrap();
    tokio::time::advance(Duration::from_millis(1100)).await;
    let (_turn1, turn_receiver1) = client_turn(provider.prompt_idle_timeout(&expired_routing));
    let (out_tx1, mut out_rx1) = tokio::sync::mpsc::channel(4);
    let immediate = tokio::time::Instant::now();
    run_proxy_session(
        Duration::from_secs(5),
        provider.as_ref(),
        expired_routing,
        expired_reservation,
        SessionPacket {
            packet: test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
            reply_obfuscation: DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: false,
        },
        SessionChannel::new(turn_receiver1, out_tx1),
    )
    .await
    .unwrap();
    assert_eq!(immediate.elapsed(), Duration::ZERO);
    assert!(out_rx1.try_recv().is_err());
    assert_eq!(
        provider.sessions.lock().await.len(),
        1,
        "expired captured turn must not open an upstream session when polled late"
    );

    // Delay the START task without shortening the next turn.
    let delayed_routing = provider.capture_request(OperationKind::Authentication);
    let delayed_reservation = provider.reserve(&delayed_routing, 5).unwrap();
    tokio::time::advance(Duration::from_millis(600)).await;

    let (turn2, turn_receiver2) = client_turn(provider.prompt_idle_timeout(&delayed_routing));
    let (out_tx2, out_rx2) = tokio::sync::mpsc::channel(4);
    let (writer, mut peer) = tokio::io::duplex(256);
    let writer = tokio::spawn(run_downstream_writer(writer, None, out_rx2));
    let session_task = tokio::spawn({
        let provider = Arc::clone(&provider);
        async move {
            run_proxy_session(
                Duration::from_secs(5),
                provider.as_ref(),
                delayed_routing,
                delayed_reservation,
                SessionPacket {
                    packet: test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        2,
                        1,
                        TacacsFlags::empty(),
                        b"start".to_vec(),
                    ),
                    reply_obfuscation: DownstreamObfuscation::Unobfuscated,
                    advertise_single_connect: false,
                },
                SessionChannel::new(turn_receiver2, out_tx2),
            )
            .await
        }
    });

    let prompt = read_packet(&mut peer).await;
    assert_eq!(
        AuthenticationReply::status_from_packet(&prompt),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
    );
    tokio::task::yield_now().await;
    // The client may wait longer at a prompt than the duration of one turn.
    tokio::time::advance(Duration::from_secs(2)).await;
    let cont_started = tokio::time::Instant::now();
    turn2
        .deliver(SessionPacket {
            packet: test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                2,
                3,
                TacacsFlags::empty(),
                b"password".to_vec(),
            ),
            reply_obfuscation: DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: false,
        })
        .unwrap();
    // Delay the session task after the read loop has handed off CONTINUE.
    tokio::time::advance(Duration::from_millis(400)).await;
    let timeout_reply = read_packet(&mut peer).await;
    assert_eq!(
        cont_started.elapsed(),
        Duration::from_secs(1),
        "CONTINUE must expire one timeout after dispatch"
    );
    assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&timeout_reply).unwrap());
    session_task.await.unwrap().unwrap();
    writer.await.unwrap().unwrap();
}
