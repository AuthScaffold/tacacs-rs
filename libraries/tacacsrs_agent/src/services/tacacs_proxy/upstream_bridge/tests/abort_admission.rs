use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;

use super::*;
use crate::config::RequestLimits;
use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
use crate::upstream::NetworkUpstreamConnector;
use crate::EnabledServices;

#[tokio::test]
async fn review_round21_backup_overload_preserves_validated_error_on_both_surfaces() {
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
async fn review_round13_unsent_work_spills_without_waiting_or_replaying() {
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
        .with_max_queued_requests(0);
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
async fn review_round10_live_alias_reuses_capacity_during_prompt() {
    accounting_during_prompt(false).await;
}

#[tokio::test]
async fn review_round10_rename_reuses_capacity_during_prompt() {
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
    let proxy =
        tokio::spawn(proxy_multiplexed_connection(stream, Duration::from_secs(30), None, provider));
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
async fn review_round8_late_abort_after_native_cleanup_does_not_start_a_new_request() {
    late_abort_after_cleanup(false).await;
}

#[tokio::test(start_paused = true)]
async fn review_round9_oversized_late_abort_does_not_create_ingress() {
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
async fn review_round7_native_abort_bypasses_rates_while_continue_remains_paced() {
    for aggregate in [false, true] {
        for continuation in [Continuation::Normal, Continuation::Abort] {
            native_continuation(continuation, aggregate, false).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn review_round7_native_oversized_aborts_never_receive_error_replies() {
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
async fn review_round9_rejected_aborts_have_consistent_cancellation_accounting() {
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
