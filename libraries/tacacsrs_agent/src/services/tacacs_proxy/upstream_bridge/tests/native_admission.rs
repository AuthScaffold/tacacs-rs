use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;

use super::*;
use crate::config::RequestLimits;
use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
use crate::upstream::NetworkUpstreamConnector;
use crate::EnabledServices;

#[tokio::test]
async fn backup_overload_preserves_validated_error_on_both_surfaces() {
    tokio::time::timeout(Duration::from_secs(10), backup_overload())
        .await
        .unwrap();
}

async fn backup_overload() {
    use tacacsrs_protocol::operations::{AccountingOperation, AccountingResponseStatus};
    use crate::services::client_api::UpstreamBridge;

    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut second = native_server(&backup);
    second.single_connection = true;
    second.max_connections = 1;
    let manager = Arc::new(UpstreamManager::new(
        vec![native_server(&primary), second],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::BOTH),
    ));
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_queued_requests(0);
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::OrderedSafeRetry,
            FailoverStrategy::OrderedSafeRetry,
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        manager.clone(),
        PolicyService::TacacsProxy,
    )));
    let launch = |id| {
        let provider = provider.clone();
        tokio::spawn(async move {
            let (mut peer, stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(5),
                Duration::from_secs(5),
                None,
                provider,
            ));
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    id,
                    1,
                    TacacsFlags::empty(),
                    vec![1],
                ),
            )
            .await;
            let reply = read_packet(&mut peer).await;
            proxy.await.unwrap().unwrap();
            reply
        })
    };
    let rejection = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusError);
    let reject = async || {
        let (mut peer, _) = primary.accept().await.unwrap();
        let request = read_packet(&mut peer).await;
        write_packet(
            &mut peer,
            &test_packet(
                TacacsType::TacPlusAccounting,
                request.header().session_id,
                rejection.clone(),
            ),
        )
        .await;
    };
    let held = launch(1);
    reject().await;
    let (mut slow, _) = backup.accept().await.unwrap();
    let pending = read_packet(&mut slow).await;
    let proxy = launch(2);
    reject().await;
    let reply = proxy.await.unwrap();
    let bridge = UpstreamBridge::new(manager.clone());
    let (response, ()) = tokio::join!(
        bridge.execute_accounting_request(AccountingOperation {
            user: "test".into(),
            port: "tty".into(),
            remote_address: String::new(),
            command: "show".into(),
            command_arguments: Vec::new(),
        }),
        reject()
    );
    write_packet(
        &mut slow,
        &test_packet(
            TacacsType::TacPlusAccounting,
            pending.header().session_id,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        ),
    )
    .await;
    held.await.unwrap();
    let stats = manager.statistics().local_ingress.unwrap();
    assert_eq!(
        (
            reply.body() == rejection,
            response
                .as_ref()
                .is_ok_and(|r| r.status == AccountingResponseStatus::Error),
            stats.admission[2].queue_full_rejections,
            stats.admission[2].wire_wait_refusals
        ),
        (true, true, 0, 2),
        "local backup pressure replaced a validated upstream reply"
    );
}

#[tokio::test]
async fn unsent_work_spills_without_waiting_or_replaying() {
    spill_while_primary_is_busy(0).await;
}

#[tokio::test]
async fn scheduler_prefers_a_free_backup_over_parking_on_the_primary() {
    spill_while_primary_is_busy(8).await;
}

#[tokio::test]
async fn global_queue_wakes_on_either_server_and_keeps_primary_preference() {
    use tacacsrs_protocol::operations::{AccountingOperation, AccountingResponseStatus};

    use crate::services::client_api::UpstreamBridge;

    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let servers = [&primary, &backup].map(|listener| {
        let mut server = native_server(listener);
        server.single_connection = true;
        server.max_connections = 1;
        server
    });
    let manager = Arc::new(UpstreamManager::new(
        servers.into(),
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
    ));
    let bridge = UpstreamBridge::new(manager.clone());
    let launch = || {
        let bridge = bridge.clone();
        tokio::spawn(async move {
            bridge
                .execute_accounting_request(AccountingOperation {
                    user: "test".into(),
                    port: "tty".into(),
                    remote_address: String::new(),
                    command: "show".into(),
                    command_arguments: Vec::new(),
                })
                .await
                .unwrap()
        })
    };
    let reply = async |peer: &mut tokio::net::TcpStream, request: &Packet| {
        write_packet(
            peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                request.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            ),
        )
        .await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let first = launch();
        let (mut slow, _) = primary.accept().await.unwrap();
        let first_packet = read_packet(&mut slow).await;
        let second = launch();
        let (mut spare, _) = backup.accept().await.unwrap();
        let second_packet = read_packet(&mut spare).await;
        let third = launch();
        while manager.statistics().local_ingress.unwrap().admission[2].queued != 1 {
            tokio::task::yield_now().await;
        }
        reply(&mut spare, &second_packet).await;
        let third_packet = read_packet(&mut spare).await;
        reply(&mut spare, &third_packet).await;
        assert_eq!(second.await.unwrap().status, AccountingResponseStatus::Success);
        assert_eq!(third.await.unwrap().status, AccountingResponseStatus::Success);
        assert!(!first.is_finished());
        reply(&mut slow, &first_packet).await;
        first.await.unwrap();
        let fourth = launch();
        let preferred_packet = read_packet(&mut slow).await;
        reply(&mut slow, &preferred_packet).await;
        fourth.await.unwrap();
        let row = manager.statistics().local_ingress.unwrap().admission[2];
        assert_eq!((row.active, row.queued, row.capacity_spillovers), (0, 0, 2));
    })
    .await
    .expect("a free connection must wake the global queue");
}

async fn spill_while_primary_is_busy(queue_limit: usize) {
    let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut first = native_server(&primary);
    first.single_connection = true;
    first.max_connections = 1;
    let manager = Arc::new(UpstreamManager::new(
        vec![first, native_server(&backup)],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_queued_requests(queue_limit);
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::DeferredFailover,
            FailoverStrategy::DeferredFailover,
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        manager.clone(),
        PolicyService::TacacsProxy,
    )));
    let launch = |id| {
        let provider = provider.clone();
        tokio::spawn(async move {
            let (mut peer, stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(30),
                Duration::from_secs(30),
                None,
                provider,
            ));
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    id,
                    1,
                    TacacsFlags::empty(),
                    vec![1],
                ),
            )
            .await;
            let reply = read_packet(&mut peer).await;
            proxy.await.unwrap().unwrap();
            AccountingReply::from_packet(&reply).unwrap().status
        })
    };
    let first = launch(1);
    let (mut slow, _) = primary.accept().await.unwrap();
    let pending = read_packet(&mut slow).await;
    let second = launch(2);
    let (mut spare, _) = tokio::time::timeout(Duration::from_secs(2), backup.accept())
        .await
        .expect("an unsent request was rejected instead of spilling to the backup")
        .unwrap();
    let spilled = read_packet(&mut spare).await;
    let success = TacacsAccountingStatus::TacPlusAcctStatusSuccess;
    write_packet(
        &mut spare,
        &test_packet(
            TacacsType::TacPlusAccounting,
            spilled.header().session_id,
            accounting_reply_body(success),
        ),
    )
    .await;
    assert_eq!(second.await.unwrap(), success);
    assert!(!first.is_finished());
    write_packet(
        &mut slow,
        &test_packet(
            TacacsType::TacPlusAccounting,
            pending.header().session_id,
            accounting_reply_body(success),
        ),
    )
    .await;
    assert_eq!(first.await.unwrap(), success);
}

#[tokio::test]
async fn aggregate_failure_unblocks_start_ahead_of_pinned_continue() {
    tokio::time::timeout(Duration::from_secs(4), failed_generation_with_prompt())
        .await
        .expect("a parked login blocked the authentication queue beyond the drain deadline");
}

async fn failed_generation_with_prompt() {
    use tacacsrs_config::TacacsPlusServerType;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut server = native_server(&listener);
    server.server_type = TacacsPlusServerType::AUTHENTICATION | TacacsPlusServerType::ACCOUNTING;
    server.single_connection = true;
    server.max_connections = 1;
    let manager = Arc::new(UpstreamManager::new(
        vec![server],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        manager.clone(),
        PolicyService::TacacsProxy,
    )));
    let (stream, mut client) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider,
    ));
    let auth = TacacsType::TacPlusAuthentication;
    let share = TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    let start = |kind, id| test_packet_with_sequence(kind, id, 1, share, vec![1]);
    write_packet(&mut client, &start(auth, 1)).await;
    let (mut old, _) = listener.accept().await.unwrap();
    let prompt = authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass);
    let error = authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError);
    let acct_error = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusError);
    for (id, kind, body) in [
        (1, auth, prompt),
        (2, auth, error),
        (3, TacacsType::TacPlusAccounting, acct_error),
    ] {
        if id != 1 {
            write_packet(&mut client, &start(kind, id)).await;
        }
        let request = read_packet(&mut old).await;
        let reply = test_packet_with_sequence(kind, request.header().session_id, 2, share, body);
        write_packet(&mut old, &reply).await;
        assert_eq!(read_packet(&mut client).await.body(), reply.body());
    }

    let stats = manager.statistics();
    let diagnostics = stats.servers[0].diagnostics.as_ref().unwrap();
    assert_eq!(
        diagnostics
            .connection_policy
            .as_ref()
            .unwrap()
            .last_retirement_reason,
        Some("aggregate-failure")
    );
    write_packet(&mut client, &start(auth, 4)).await;
    while manager.statistics().local_ingress.unwrap().admission[0].queued == 0 {
        tokio::task::yield_now().await;
    }
    write_packet(
        &mut client,
        &test_packet_with_sequence(auth, 1, 3, TacacsFlags::empty(), vec![0; 5]),
    )
    .await;
    assert_eq!(old.read(&mut [0]).await.unwrap(), 0);
    let (mut new, _) = listener.accept().await.unwrap();
    let request = read_packet(&mut new).await;
    assert_eq!(request.header().seq_no, 1);
    let pass = TacacsAuthenticationStatus::TacPlusAuthenStatusPass;
    write_authentication_reply(&mut new, &request, pass).await;
    let mut replies = [
        read_packet(&mut client).await,
        read_packet(&mut client).await,
    ];
    replies.sort_by_key(|reply| reply.header().session_id);
    assert_eq!(replies[0].header().session_id, 1);
    assert_eq!(
        AuthenticationReply::from_packet(&replies[0])
            .unwrap()
            .status,
        TacacsAuthenticationStatus::TacPlusAuthenStatusError
    );
    assert_eq!(replies[1].header().session_id, 4);
    assert_eq!(
        AuthenticationReply::from_packet(&replies[1])
            .unwrap()
            .status,
        pass
    );
    drop(client);
    proxy.await.unwrap().unwrap();
}

#[tokio::test]
async fn live_alias_reuses_capacity_during_prompt() {
    accounting_during_prompt(false).await;
}

#[tokio::test]
async fn rename_reuses_capacity_during_prompt() {
    accounting_during_prompt(true).await;
}

async fn accounting_during_prompt(rename: bool) {
    use tacacsrs_config::TacacsPlusServerType;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut auth = native_server(&listener);
    auth.single_connection = true;
    auth.max_connections = 1;
    let mut acct = auth.clone();
    acct.name = "accounting".into();
    let servers = if rename {
        vec![auth]
    } else {
        auth.server_type = TacacsPlusServerType::AUTHENTICATION;
        acct.server_type = TacacsPlusServerType::ACCOUNTING;
        vec![auth, acct.clone()]
    };
    let manager = Arc::new(UpstreamManager::new(
        servers,
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        manager.clone(),
        PolicyService::TacacsProxy,
    )));
    let (stream, mut downstream) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider,
    ));
    write_packet(
        &mut downstream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    let (mut peer, _) = listener.accept().await.unwrap();
    let start = read_packet(&mut peer).await;
    write_packet(
        &mut peer,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            start.header().session_id,
            2,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        ),
    )
    .await;
    read_packet(&mut downstream).await;
    if rename {
        manager.reload_servers(vec![acct]).await.unwrap();
    }
    write_packet(
        &mut downstream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            2,
            1,
            TacacsFlags::empty(),
            b"record".to_vec(),
        ),
    )
    .await;
    let request = tokio::time::timeout(Duration::from_secs(2), read_packet(&mut peer))
        .await
        .expect("accounting could not use the compatible socket while a login was parked");
    assert_eq!(request.header().tacacs_type, TacacsType::TacPlusAccounting);
    write_packet(
        &mut peer,
        &test_packet(
            TacacsType::TacPlusAccounting,
            request.header().session_id,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        ),
    )
    .await;
    let reply = read_packet(&mut downstream).await;
    assert_eq!(
        AccountingReply::from_packet(&reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    assert_eq!(reply.header().session_id, 2);
    drop(downstream);
    proxy.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn late_abort_after_native_cleanup_does_not_start_a_new_request() {
    late_abort_after_cleanup(false).await;
}

#[tokio::test(start_paused = true)]
async fn oversized_late_abort_does_not_create_ingress() {
    late_abort_after_cleanup(true).await;
}

async fn late_abort_after_cleanup(oversized: bool) {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut server = native_server(&upstream);
    server.single_connection = true;
    let manager = Arc::new(UpstreamManager::new(
        vec![server],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let limits = RequestLimits::new(256, 1).unwrap();
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_packet_body_length(256)
        .unwrap()
        .with_authentication_prompt_idle_timeout(Duration::from_secs(1))
        .unwrap()
        .with_max_proxy_sessions_per_connection(1)
        .unwrap(),
    );
    let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
        manager.clone(),
        PolicyService::TacacsProxy,
    )));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider,
    ));
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    let (mut peer, _) = upstream.accept().await.unwrap();
    let start = read_packet(&mut peer).await;
    write_packet(
        &mut peer,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            start.header().session_id,
            2,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        ),
    )
    .await;
    read_packet(&mut client_stream).await;
    let peer_task = tokio::spawn(async move {
        loop {
            let request = read_packet(&mut peer).await;
            assert_eq!(request.header().tacacs_type, TacacsType::TacPlusAccounting);
            write_packet(
                &mut peer,
                &test_packet(
                    TacacsType::TacPlusAccounting,
                    request.header().session_id,
                    accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                ),
            )
            .await;
        }
    });
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..100 {
        if manager.ingress.snapshot().service_operations[3].in_flight == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(manager.ingress.snapshot().service_operations[3].in_flight, 0);

    // A successful barrier under a one-session cap proves that the old entry was removed.
    let mut removed = false;
    for id in 2..=3 {
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                id,
                1,
                TacacsFlags::empty(),
                b"barrier".to_vec(),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        if AccountingReply::from_packet(&reply).unwrap().status
            == TacacsAccountingStatus::TacPlusAcctStatusSuccess
        {
            removed = true;
            break;
        }
    }
    assert!(removed, "native cleanup did not release the connection's session slot");
    let before = manager.ingress.snapshot().service_operations[3];
    let abort = AuthenticationContinue {
        user_msg: String::new(),
        data: vec![
            b'x';
            if oversized {
                512
            } else {
                6
            }
        ],
        flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
    }
    .to_bytes()
    .unwrap();
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            3,
            TacacsFlags::empty(),
            abort,
        ),
    )
    .await;
    if oversized {
        proxy_task.await.unwrap().unwrap();
        assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);
        peer_task.abort();
        let after = manager.ingress.snapshot().service_operations[3];
        assert_eq!(
            (after.requests, after.execution_failures, after.cancelled),
            (before.requests, before.execution_failures, before.cancelled),
            "an unmatched frame-oversized ABORT created a phantom logical request"
        );
        return;
    }
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            10,
            1,
            TacacsFlags::empty(),
            b"after-abort".to_vec(),
        ),
    )
    .await;
    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, 10, "the expired ABORT received an ERROR reply");
    assert_eq!(
        manager.ingress.snapshot().service_operations[3].requests,
        1,
        "the late ABORT entered initial-request admission"
    );
    assert_eq!(
        AccountingReply::from_packet(&reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    client_stream.shutdown().await.unwrap();
    proxy_task.await.unwrap().unwrap();
    assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);
    peer_task.abort();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Continuation {
    Normal,
    Abort,
    OperationOversizeAbort,
    FrameOversizeAbort,
    FrameOversizeContinue,
}

#[tokio::test(start_paused = true)]
async fn native_abort_bypasses_rates_while_continue_remains_paced() {
    for aggregate in [false, true] {
        for continuation in [Continuation::Normal, Continuation::Abort] {
            native_continuation(continuation, aggregate, false).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn native_oversized_aborts_never_receive_error_replies() {
    for obfuscated in [false, true] {
        for continuation in [
            Continuation::OperationOversizeAbort,
            Continuation::FrameOversizeAbort,
            Continuation::FrameOversizeContinue,
        ] {
            native_continuation(continuation, false, obfuscated).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rejected_aborts_have_consistent_cancellation_accounting() {
    for continuation in [
        Continuation::OperationOversizeAbort,
        Continuation::FrameOversizeAbort,
    ] {
        assert_eq!(
            native_continuation(continuation, false, false).await,
            (1, 0, 1),
            "the size-rejection boundary changed ABORT outcome accounting"
        );
    }
}

async fn native_continuation(
    continuation: Continuation,
    aggregate: bool,
    obfuscated: bool,
) -> (u64, u64, u64) {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let manager = Arc::new(UpstreamManager::new(
        vec![native_server(&upstream)],
        NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
        Duration::from_secs(30),
        RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
    ));
    let limits = RequestLimits::new(64, 1)
        .unwrap()
        .with_max_packets_per_second(if aggregate {
            128
        } else {
            1
        })
        .unwrap()
        .with_request_timeout(Duration::from_secs(30))
        .unwrap();
    let frame_oversize = matches!(
        continuation,
        Continuation::FrameOversizeAbort | Continuation::FrameOversizeContinue
    );
    manager.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(if aggregate {
            1
        } else {
            128
        })
        .unwrap()
        .with_max_packet_body_length(if frame_oversize {
            64
        } else {
            256
        })
        .unwrap(),
    );
    let router = OperationRouter::new(manager.clone(), PolicyService::TacacsProxy);
    let provider = Arc::new(UpstreamConversationProvider::new(router.clone()));
    let key = obfuscated.then(|| SecretBytes::new(b"fixture-key".to_vec()));
    let encode = |packet: Packet| match &key {
        Some(key) => packet.to_obfuscated(key.expose_secret()),
        None => packet,
    };
    let decode = |packet: Packet| match &key {
        Some(key) => packet.to_deobfuscated(key.expose_secret()),
        None => packet,
    };
    let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        key.clone(),
        provider,
    ));
    write_packet(
        &mut client_stream,
        &encode(test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        )),
    )
    .await;
    let (mut peer, _) = upstream.accept().await.unwrap();
    let start = read_packet(&mut peer).await;
    write_authentication_reply(
        &mut peer,
        &start,
        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
    )
    .await;
    let prompt = decode(read_packet(&mut client_stream).await);
    assert_eq!(
        AuthenticationReply::from_packet(&prompt).unwrap().status,
        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass
    );

    // Charge the real limiter immediately before the next downstream turn.
    let lease = router.capture_request(OperationKind::Authentication);
    drop(lease.admit(1).await.unwrap());
    let started = tokio::time::Instant::now();
    let abort = !matches!(continuation, Continuation::Normal | Continuation::FrameOversizeContinue);
    let oversized = !matches!(continuation, Continuation::Normal | Continuation::Abort);
    let body = AuthenticationContinue {
        user_msg: String::new(),
        data: vec![
            b'x';
            if oversized {
                128
            } else {
                1
            }
        ],
        flags: if abort {
            TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT
        } else {
            TacacsAuthenticationContinueFlags::empty()
        },
    }
    .to_bytes()
    .unwrap();
    write_packet(
        &mut client_stream,
        &encode(test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            3,
            TacacsFlags::empty(),
            body,
        )),
    )
    .await;

    if !oversized {
        let forwarded = read_packet(&mut peer).await;
        let flags = AuthenticationContinue::from_packet(&forwarded)
            .unwrap()
            .flags;
        assert_eq!(
            flags.contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT),
            abort
        );
        if !abort {
            assert!(
                started.elapsed() >= Duration::from_secs(1),
                "ordinary CONTINUE bypassed rate pacing"
            );
            write_authentication_reply(
                &mut peer,
                &forwarded,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            )
            .await;
            let reply = decode(read_packet(&mut client_stream).await);
            assert_eq!(
                AuthenticationReply::from_packet(&reply).unwrap().status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass
            );
        }
    } else if !abort {
        let reply = decode(read_packet(&mut client_stream).await);
        assert_eq!(
            AuthenticationReply::from_packet(&reply).unwrap().status,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError
        );
    }
    proxy_task.await.unwrap().unwrap();
    if continuation != Continuation::Normal {
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "control or size rejection entered rate pacing"
        );
    }
    assert_eq!(
        client_stream.read(&mut [0; 1]).await.unwrap(),
        0,
        "ABORT received a downstream reply"
    );
    if oversized {
        match peer.try_read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("oversized request reached the upstream: {other:?}"),
        }
    }
    manager
        .close_and_join(
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap(),
        )
        .await
        .unwrap();
    let row = manager.ingress.snapshot().service_operations[3];
    (row.requests, row.execution_failures, row.cancelled)
}
