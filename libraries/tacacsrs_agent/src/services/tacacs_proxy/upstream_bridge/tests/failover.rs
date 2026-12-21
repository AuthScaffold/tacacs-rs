//! Tests for ordered retry, failover to another server, and the circuit state after failed attempts.

use super::*;

#[tokio::test]
async fn gemini_authentication_does_not_wait_for_its_own_pinned_prompt() {
    incompatible_authentication_pools(false).await;
}

#[tokio::test]
async fn preflight_cannot_block_a_pinned_continuation() {
    incompatible_authentication_pools(true).await;
}

async fn incompatible_authentication_pools(preflight: bool) {
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::EnabledServices;

    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary = native_server(&listener);
        primary.single_connection = true;
        primary.max_connections = 1;
        let mut alternate = primary.clone();
        alternate.name = "incompatible".into();
        alternate.timeout += 1;
        let mut connector =
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default());
        if preflight {
            primary.server_type = tacacsrs_config::TacacsPlusServerType::AUTHENTICATION;
            let policy = RuntimePolicy::default()
                .with_connect_preflight(tacacsrs_networking::ConnectPreflight::AccountingWatchdog);
            connector = connector
                .with_runtime_policy(crate::runtime::ConfigPublisher::new(Arc::new(policy)).view());
        }
        let manager = Arc::new(UpstreamManager::new(
            vec![primary, alternate],
            connector.erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager,
            PolicyService::TacacsProxy,
        )));
        let (mut client, downstream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            downstream,
            Duration::from_secs(10),
            Duration::from_secs(10),
            None,
            provider,
        ));
        let auth = TacacsType::TacPlusAuthentication;
        let share = TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
        let start = |id| test_packet_with_sequence(auth, id, 1, share, vec![1]);
        write_packet(&mut client, &start(1)).await;
        let (mut peer, _) = listener.accept().await.unwrap();
        let first = read_packet(&mut peer).await;
        let pinned = first.header().session_id;
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                auth,
                pinned,
                2,
                share,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        assert_eq!(read_packet(&mut client).await.header().session_id, 1);

        // A malformed body opens only the authentication circuit, leaving the
        // original prompt on the sole socket and the alternate unable to dial.
        write_packet(&mut client, &start(2)).await;
        let second = read_packet(&mut peer).await;
        write_packet(
            &mut peer,
            &test_packet_with_sequence(auth, second.header().session_id, 2, share, vec![1]),
        )
        .await;
        let error = read_packet(&mut client).await;
        assert_eq!(error.body()[0], TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8);

        write_packet(&mut client, &start(3)).await;
        write_packet(
            &mut client,
            &test_packet_with_sequence(auth, 1, 3, TacacsFlags::empty(), vec![0; 5]),
        )
        .await;
        let pass = TacacsAuthenticationStatus::TacPlusAuthenStatusPass;
        let mut requests = [read_packet(&mut peer).await, read_packet(&mut peer).await];
        requests.sort_by_key(|request| request.header().seq_no);
        assert_eq!(requests[0].header().seq_no, 1);
        assert_eq!(requests[1].header().session_id, pinned);
        assert_eq!(requests[1].header().seq_no, 3);
        for request in requests {
            write_authentication_reply(&mut peer, &request, pass).await;
        }
        for _ in 0..2 {
            assert_eq!(read_packet(&mut client).await.body()[0], pass as u8);
        }
        drop(client);
        proxy.await.unwrap().unwrap();
    })
    .await
    .expect("a blocked alternate must not strand the START and pinned CONTINUE");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep both native timeout scenarios and their cleanup in one test."
)]
async fn only_endpoint_expiry_routes_the_next_request_to_backup() {
    use crate::config::RequestLimits;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::EnabledServices;

    for (continuation, request_timeout) in [
        (false, Duration::from_millis(200)),
        (true, Duration::from_millis(200)),
        (false, Duration::from_secs(2)),
        (true, Duration::from_secs(2)),
    ] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut primary_server = native_server(&primary);
            primary_server.timeout = 1;
            let manager = Arc::new(UpstreamManager::new(
                vec![primary_server, native_server(&backup)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            let limits = RequestLimits::new(1024, 2)
                .unwrap()
                .with_request_timeout(request_timeout)
                .unwrap();
            manager.reload_runtime_policy(
                RuntimePolicy::new(
                    FailoverStrategy::default(),
                    FailoverStrategy::default(),
                    OperationPolicies::new(limits, limits, limits),
                    Duration::from_secs(30),
                )
                .unwrap(),
            );
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                manager,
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
            write_packet(
                &mut client,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![1],
                ),
            )
            .await;
            let (mut upstream, _) = primary.accept().await.unwrap();
            let request = read_packet(&mut upstream).await;
            if continuation {
                write_authentication_reply(
                    &mut upstream,
                    &request,
                    TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
                )
                .await;
                read_packet(&mut client).await;
                write_packet(
                    &mut client,
                    &test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        1,
                        3,
                        TacacsFlags::empty(),
                        vec![1],
                    ),
                )
                .await;
                read_packet(&mut upstream).await;
            }
            let expired = read_packet(&mut client).await;
            assert_eq!(expired.header().session_id, 1);
            assert_eq!(
                AuthenticationReply::from_packet(&expired).unwrap().status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusError,
                "an expired request must receive a local ERROR reply"
            );
            assert!(!proxy.is_finished(), "one expired session must not close the connection");
            drop(client);
            proxy.await.unwrap().unwrap();
            let unexpected_backup = backup.accept();
            tokio::pin!(unexpected_backup);
            std::future::poll_fn(|context| {
                assert!(
                    std::future::Future::poll(unexpected_backup.as_mut(), context).is_pending(),
                    "expired request must not be replayed"
                );
                std::task::Poll::Ready(())
            })
            .await;
            let (mut next_client, downstream) = tokio::io::duplex(4096);
            let next_proxy = tokio::spawn(proxy_multiplexed_connection(
                downstream,
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
                provider,
            ));
            write_packet(
                &mut next_client,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    2,
                    1,
                    TacacsFlags::empty(),
                    vec![1],
                ),
            )
            .await;
            let (mut peer, _) = tokio::select! {
                accepted = backup.accept() => {
                    assert!(request_timeout > Duration::from_secs(1), "shorter caller budget opened a healthy server circuit");
                    accepted.unwrap()
                }
                accepted = primary.accept() => {
                    assert!(request_timeout < Duration::from_secs(1), "endpoint expiry failed to shift traffic");
                    accepted.unwrap()
                }
            };
            let request = read_packet(&mut peer).await;
            write_authentication_reply(
                &mut peer,
                &request,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            )
            .await;
            assert_eq!(read_packet(&mut next_client).await.header().session_id, 2);
            drop(next_client);
            next_proxy.await.unwrap().unwrap();
        })
        .await
        .expect("proxy timeout and failover must finish");
    }
}

#[tokio::test]
async fn ordered_proxy_retry_uses_the_next_server_after_authentication_error() {
    let downstream_id = 0x1111_2222;
    let first_upstream_id = 0x3333_4444;
    let second_upstream_id = 0x5555_6666;
    let provider = Arc::new(FakeConversationProvider::ordered(vec![
        FakeProxySession::new(
            first_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                first_upstream_id,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            )],
        ),
        FakeProxySession::new(
            second_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                second_upstream_id,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            )],
        ),
    ]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        Arc::clone(&provider),
    ));

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            downstream_id,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    let reply = read_packet(&mut client_stream).await;

    assert_eq!(
        AuthenticationReply::status_from_packet(&reply),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
    );
    assert_eq!(provider.opened(), 2);
    proxy_task.await.unwrap().unwrap();
    let row = &provider.ingress.snapshot().service_operations[3];
    assert_eq!(row.requests, 1);
    assert_eq!(row.successes, 1);
    assert_eq!(row.protocol_errors, 0, "discarded attempt errors are not final outcomes");
    assert_eq!(row.in_flight, 0);
}

#[tokio::test]
async fn ordered_proxy_returns_the_last_error_when_no_alternate_can_open() {
    let upstream_id = 0x2222;
    let rejection = AuthenticationReply {
        status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
        flags: TacacsAuthenticationReplyFlags::empty(),
        server_msg: "primary error".to_owned(),
        data: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    let completed = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(FakeConversationProvider::ordered(vec![FakeProxySession::new(
        upstream_id,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            upstream_id,
            rejection.clone(),
        )],
    )
    .with_completion_counter(Arc::clone(&completed))]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x1111,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    assert_eq!(read_packet(&mut client_stream).await.body(), rejection);
    assert_eq!(provider.opened(), 2);
    assert_eq!(completed.load(Ordering::Acquire), 1);
    proxy_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn malformed_non_error_reply_is_rejected_locally_without_replay() {
    let first_upstream_id = 0x3333_4444;
    let mut truncated_pass =
        authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass);
    truncated_pass.pop();
    let mut trailing_success =
        accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    trailing_success.push(0);
    let truncated_argument = b"\x01\x01\x00\x00\x00\x00\x08role=\xc3\xa9";
    for (packet_type, body) in [
        (TacacsType::TacPlusAuthentication, truncated_pass),
        (TacacsType::TacPlusAccounting, trailing_success),
        (TacacsType::TacPlusAuthorisation, truncated_argument.to_vec()),
    ] {
        let downstream_id = 0x1111_2222;
        let rejected = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(FakeConversationProvider::ordered(vec![
            FakeProxySession::new(
                first_upstream_id,
                vec![test_packet(packet_type, first_upstream_id, body)],
            )
            .with_rejected_reply_counter(Arc::clone(&rejected)),
            FakeProxySession::new(0x5555_6666, Vec::new()),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                packet_type,
                downstream_id,
                1,
                TacacsFlags::empty(),
                b"request".to_vec(),
            ),
        )
        .await;

        let reply = read_packet(&mut client_stream).await;
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
        assert_eq!(rejected.load(Ordering::Acquire), 1);
        assert_eq!(provider.opened(), 1, "an invalid reply must not be replayed");
        proxy_task.abort();
    }
}

#[tokio::test]
async fn ordered_proxy_retry_closes_the_abandoned_upstream_session() {
    let downstream_id = 0x1111_2222;
    let first_upstream_id = 0x3333_4444;
    let second_upstream_id = 0x5555_6666;
    let completions = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(FakeConversationProvider::ordered(vec![
        FakeProxySession::new(
            first_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                first_upstream_id,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            )],
        )
        .with_completion_counter(Arc::clone(&completions)),
        FakeProxySession::new(
            second_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                second_upstream_id,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            )],
        ),
    ]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        Arc::clone(&provider),
    ));

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            downstream_id,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    let _reply = read_packet(&mut client_stream).await;

    assert_eq!(
        completions.load(Ordering::Acquire),
        1,
        "the failover executor must close the rejected upstream session"
    );
    proxy_task.abort();
}

#[tokio::test]
async fn ordered_proxy_does_not_replay_uncertain_requests() {
    let first_upstream_id = 0x3333_4444;
    let mut incomplete_reply =
        accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusError);
    incomplete_reply.pop();
    for (packet_type, replies) in [
        (TacacsType::TacPlusAuthentication, vec![]),
        (TacacsType::TacPlusAuthorisation, vec![]),
        (TacacsType::TacPlusAccounting, vec![]),
        (
            TacacsType::TacPlusAccounting,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                first_upstream_id,
                incomplete_reply,
            )],
        ),
    ] {
        let downstream_id = 0x1111_2222;
        let second_upstream_id = 0x5555_6666;
        let provider = Arc::new(FakeConversationProvider::ordered(vec![
            FakeProxySession::new(first_upstream_id, replies),
            FakeProxySession::new(second_upstream_id, Vec::new()),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                packet_type,
                downstream_id,
                1,
                TacacsFlags::empty(),
                b"record".to_vec(),
            ),
        )
        .await;

        let reply = read_packet(&mut client_stream).await;
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .unwrap()
            .expect("proxy task joins")
            .expect("non-single-connect session closes cleanly after the error reply");
        assert_eq!(provider.opened(), 1);
    }
}

#[tokio::test]
async fn ordered_proxy_rejects_invalid_requests_locally_without_opening_circuits_or_replaying() {
    use tacacsrs_protocol::accounting::request::AccountingRequest;
    use tacacsrs_protocol::authentication::start::AuthenticationStart;
    use tacacsrs_protocol::authorization::request::AuthorizationRequest;
    use tacacsrs_protocol::enumerations::{
        TacacsAccountingFlags, TacacsAuthenticationAction, TacacsAuthenticationMethod,
        TacacsAuthenticationService, TacacsAuthenticationType,
    };
    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut primary_cfg = native_server(&primary);
    primary_cfg.single_connection = true;
    let mut backup_cfg = native_server(&backup);
    backup_cfg.single_connection = true;
    let manager = Arc::new(UpstreamManager::new(
        vec![primary_cfg, backup_cfg],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::OrderedSafeRetry,
            FailoverStrategy::OrderedSafeRetry,
            OperationPolicies::default(),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        Arc::clone(&manager),
        PolicyService::TacacsProxy,
    )));

    let ascii_start = AuthenticationStart {
        action: TacacsAuthenticationAction::TacPlusAuthenLogin,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "alice".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        data: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    let pap_start = AuthenticationStart {
        action: TacacsAuthenticationAction::TacPlusAuthenLogin,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "alice".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        data: b"secret".to_vec(),
    }
    .to_bytes()
    .unwrap();
    let mut trailing_author = AuthorizationRequest {
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "alice".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        args: vec!["service=shell".to_owned()],
    }
    .to_bytes()
    .unwrap();
    trailing_author.push(0xff);
    let mut wrapped_password = vec![1, 1, 2, 1, 1, 0, 0, 0, b'u'];
    wrapped_password.extend_from_slice(&[b'x'; 256]);
    let bad_flags_acct = AccountingRequest {
        flags: TacacsAccountingFlags::START | TacacsAccountingFlags::STOP,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "alice".to_owned(),
        port: "tty0".to_owned(),
        rem_address: "192.0.2.1".to_owned(),
        args: vec!["service=shell".to_owned()],
    }
    .to_bytes()
    .unwrap();

    let invalid_packets = [
        raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            vec![0xff],
        ),
        raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerOne,
            2,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            ascii_start.clone(),
        ),
        raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            3,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            pap_start,
        ),
        raw_packet(
            TacacsType::TacPlusAuthorisation,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            4,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            trailing_author,
        ),
        raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerOne,
            5,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            wrapped_password,
        ),
        raw_packet(
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            6,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            bad_flags_acct,
        ),
        raw_packet(
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            7,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            valid_test_request_body(TacacsType::TacPlusAccounting, 1, vec![b'x'; 17_000]),
        ),
    ];

    for packet in invalid_packets {
        let expected_id = packet.header().session_id;
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(&mut client_stream, &packet).await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, expected_id);
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
        proxy.await.unwrap().unwrap();
        assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
    }

    // Neither primary nor backup received any connection or had its circuit opened.
    for listener in [&primary, &backup] {
        let accept = listener.accept();
        tokio::pin!(accept);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(accept.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }
    for op in [
        OperationKind::Authentication,
        OperationKind::Authorization,
        OperationKind::Accounting,
    ] {
        assert_eq!(provider.capture_request(op).bind().await.unwrap().index, 0);
    }

    // Also verify a malformed AuthenticationContinue on a pinned session does not break
    // the shared upstream connection or open primary's circuit.
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut client_stream,
        &raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x99,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            ascii_start,
        ),
    )
    .await;
    let (mut primary_peer, _) = primary.accept().await.unwrap();
    let first_req = read_packet(&mut primary_peer).await;
    assert_eq!(
        first_req.header().flags,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
    );
    write_packet(
        &mut primary_peer,
        &raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            first_req.header().session_id,
            2,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        ),
    )
    .await;
    let _prompt = read_packet(&mut client_stream).await;

    // Send a truncated 1-byte CONTINUE body.
    write_packet(
        &mut client_stream,
        &raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x99,
            3,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            vec![0xaa],
        ),
    )
    .await;
    let err_reply = read_packet(&mut client_stream).await;
    assert_eq!(err_reply.header().session_id, 0x99);
    assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&err_reply).unwrap());
    proxy.await.unwrap().unwrap();
    assert_eq!(
        provider
            .capture_request(OperationKind::Authentication)
            .bind()
            .await
            .unwrap()
            .index,
        0
    );
}

#[tokio::test]
async fn client_stalled_continuation_expiry_preserves_healthy_upstream_circuit() {
    use crate::config::RequestLimits;
    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tertiary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary_cfg = native_server(&primary);
        primary_cfg.timeout = 5;
        primary_cfg.single_connection = true;
        let mut backup_cfg = native_server(&backup);
        backup_cfg.timeout = 5;
        backup_cfg.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![primary_cfg, backup_cfg, native_server(&tertiary)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let limits = RequestLimits::new(1024, 4)
            .unwrap()
            .with_request_timeout(Duration::from_millis(800))
            .unwrap();
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_authentication_prompt_idle_timeout(Duration::from_secs(5))
            .unwrap(),
        );
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager,
            PolicyService::TacacsProxy,
        )));

        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first = read_packet(&mut primary_peer).await;
        // Failing primary consumes ~450 ms of the 800 ms caller budget before returning ERROR,
        // leaving ~350 ms on the caller budget when ordered-safe-retry reaches healthy backup.
        tokio::time::sleep(Duration::from_millis(450)).await;
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                first.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            ),
        )
        .await;

        let (mut backup_peer, _) = backup.accept().await.unwrap();
        let retried = read_packet(&mut backup_peer).await;
        write_packet(
            &mut backup_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                retried.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream).await;

        // The initial turn and prompt wait together exceed the request timeout.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = tokio::time::Instant::now();
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                3,
                TacacsFlags::empty(),
                b"password".to_vec(),
            ),
        )
        .await;
        let _continued = read_packet(&mut backup_peer).await;

        // The pinned server gets a full turn even after the initial retry.
        let expired = read_packet(&mut client_stream).await;
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert_eq!(expired.header().session_id, 1);
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&expired).unwrap());
        proxy.await.unwrap().unwrap();

        // A challenge is not completed execution, so the primary remains preferred.
        assert_eq!(
            provider
                .capture_request(OperationKind::Authentication)
                .bind()
                .await
                .unwrap()
                .index,
            0,
            "caller budget exhaustion must not commit an unfinished fallback"
        );
        let tertiary_accept = tertiary.accept();
        tokio::pin!(tertiary_accept);
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(tertiary_accept.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    })
    .await
    .expect("stalled continuation scenario must complete");
}

#[tokio::test]
async fn continuation_error_at_prompt_idle_boundary_preserves_healthy_upstream_circuit() {
    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary_cfg = native_server(&primary);
        primary_cfg.timeout = 5;
        primary_cfg.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![primary_cfg, native_server(&backup)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::default(),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_authentication_prompt_idle_timeout(Duration::from_millis(600))
            .unwrap(),
        );
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager,
            PolicyService::TacacsProxy,
        )));

        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x77,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first = read_packet(&mut primary_peer).await;
        // Upstream replies after 350 ms; proxy starts its 600 ms prompt timer upon delivery (~950 ms).
        tokio::time::sleep(Duration::from_millis(350)).await;
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                first.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream).await;

        // Client waits 300 ms (still 300 ms before proxy's 600 ms prompt deadline,
        // while >= 600 ms since START was sent so upstream's own 600 ms idle timer expired).
        tokio::time::sleep(Duration::from_millis(300)).await;
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x77,
                3,
                TacacsFlags::empty(),
                b"token".to_vec(),
            ),
        )
        .await;
        let continued = read_packet(&mut primary_peer).await;
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                continued.header().session_id,
                4,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            ),
        )
        .await;
        let terminal = read_packet(&mut client_stream).await;
        assert_eq!(terminal.header().session_id, 0x77);
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&terminal).unwrap());
        proxy.await.unwrap().unwrap();

        assert_eq!(
            provider
                .capture_request(OperationKind::Authentication)
                .bind()
                .await
                .unwrap()
                .index,
            0,
            "upstream idle-session ERROR at prompt boundary must not open the primary circuit"
        );
    })
    .await
    .expect("prompt idle boundary scenario must complete");
}

#[tokio::test]
async fn continuation_error_after_fallback_does_not_commit_a_preference() {
    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tertiary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary_cfg = native_server(&primary);
        primary_cfg.single_connection = true;
        let mut backup_cfg = native_server(&backup);
        backup_cfg.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![primary_cfg, backup_cfg, native_server(&tertiary)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::default(),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_authentication_prompt_idle_timeout(Duration::from_millis(600))
            .unwrap(),
        );
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            manager,
            PolicyService::TacacsProxy,
        )));

        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x88,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;

        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first = read_packet(&mut primary_peer).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                first.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            ),
        )
        .await;

        let (mut backup_peer, _) = backup.accept().await.unwrap();
        let retried = read_packet(&mut backup_peer).await;
        write_packet(
            &mut backup_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                retried.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream).await;

        tokio::time::sleep(Duration::from_millis(150)).await;
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x88,
                3,
                TacacsFlags::empty(),
                b"token".to_vec(),
            ),
        )
        .await;
        let continued = read_packet(&mut backup_peer).await;
        write_packet(
            &mut backup_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                continued.header().session_id,
                4,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
            ),
        )
        .await;
        let terminal = read_packet(&mut client_stream).await;
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&terminal).unwrap());
        proxy.await.unwrap().unwrap();

        assert_eq!(
            provider
                .capture_request(OperationKind::Authentication)
                .bind()
                .await
                .unwrap()
                .index,
            0,
            "a later ERROR must not promote an unfinished fallback or skip the primary"
        );
    })
    .await
    .expect("failover continuation timestamp scenario must complete");
}
