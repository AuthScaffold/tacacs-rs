//! Tests for framing and reply routing when one downstream connection carries several sessions.

use super::*;

#[tokio::test]
async fn multiplexed_proxy_routes_out_of_order_session_replies() {
    let first_downstream_id = 0x1111_2222;
    let second_downstream_id = 0x3333_4444;
    let first_upstream_id = 0x5555_6666;
    let second_upstream_id = 0x7777_8888;
    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let provider = Arc::new(FakeConversationProvider::new(vec![
        FakeProxySession::new(
            first_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                first_upstream_id,
                reply_body.clone(),
            )],
        )
        .with_reply_delay(Duration::from_millis(50)),
        FakeProxySession::new(
            second_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                second_upstream_id,
                reply_body,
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

    for session_id in [first_downstream_id, second_downstream_id] {
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                session_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"request".to_vec(),
            ),
        )
        .await;
    }

    let first_reply = read_packet(&mut client_stream).await;
    let second_reply = read_packet(&mut client_stream).await;
    assert_eq!(first_reply.header().session_id, second_downstream_id);
    assert_eq!(second_reply.header().session_id, first_downstream_id);
    assert!(first_reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
    assert!(second_reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));

    proxy_task.abort();
}

#[tokio::test(start_paused = true)]
async fn multiplexed_proxy_waits_past_read_timeout_for_in_flight_replies() {
    let upstream_id = 0x5555_6666;
    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        upstream_id,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            upstream_id,
            reply_body,
        )],
    )
    .with_reply_delay(Duration::from_secs(3))]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        Arc::clone(&provider),
    ));
    let request = |session_id| {
        test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            session_id,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"request".to_vec(),
        )
    };

    write_packet(&mut client_stream, &request(0x1111_2222)).await;
    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, 0x1111_2222);

    // The idle interval starts after the last session completes.
    let started = tokio::time::Instant::now();
    let result = proxy_task.await.unwrap();
    assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
    assert_eq!(started.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn multiplexed_proxy_bounds_a_partial_frame_while_sessions_are_in_flight() {
    let upstream_id = 0x5555_6666;
    let provider =
        Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(upstream_id, vec![]).with_reply_delay(Duration::from_secs(20))
        ]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(1),
        Duration::from_secs(1),
        None,
        Arc::clone(&provider),
    ));
    let request = |session_id| {
        test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            session_id,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"request".to_vec(),
        )
        .to_bytes()
    };

    client_stream
        .write_all(&request(0x1111_2222))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let started = tokio::time::Instant::now();
    client_stream
        .write_all(&request(0x3333_4444)[..6])
        .await
        .unwrap();

    let result = proxy_task.await.unwrap();
    let Err(ProxyConnectionError::Downstream(error)) = result else {
        panic!("a stalled partial frame must close the connection");
    };
    assert!(error
        .to_string()
        .contains("No downstream TACACS+ packet arrived"));
    assert!(started.elapsed() <= Duration::from_secs(1));
}

#[tokio::test]
async fn multiplexed_proxy_keeps_framing_when_a_session_ends_mid_header() {
    let first_downstream_id = 0x1111_2222;
    let second_downstream_id = 0x3333_4444;
    let first_upstream_id = 0x5555_6666;
    let second_upstream_id = 0x7777_8888;
    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let provider = Arc::new(FakeConversationProvider::new(vec![
        FakeProxySession::new(
            first_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                first_upstream_id,
                reply_body.clone(),
            )],
        )
        .with_reply_delay(Duration::from_millis(150)),
        FakeProxySession::new(
            second_upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                second_upstream_id,
                reply_body,
            )],
        ),
    ]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        Arc::clone(&provider),
    ));

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            first_downstream_id,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"first".to_vec(),
        ),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Park the downstream read mid-header, then let the first session end.
    let second_request = test_packet_with_sequence(
        TacacsType::TacPlusAccounting,
        second_downstream_id,
        1,
        TacacsFlags::empty(),
        b"second".to_vec(),
    )
    .to_bytes();
    client_stream
        .write_all(&second_request[..6])
        .await
        .expect("the partial header write must succeed");
    tokio::time::sleep(Duration::from_millis(250)).await;
    client_stream
        .write_all(&second_request[6..])
        .await
        .expect("the remaining request write must succeed");

    let first_reply = read_packet(&mut client_stream).await;
    let second_reply = read_packet(&mut client_stream).await;
    assert_eq!(first_reply.header().session_id, first_downstream_id);
    assert_eq!(second_reply.header().session_id, second_downstream_id);

    proxy_task.abort();
}

#[tokio::test]
async fn multiplexed_proxy_preserves_multi_turn_ascii_conversation() {
    let downstream_id = 0x1111_2222;
    let upstream_id = 0x3333_4444;
    let intermediate_replies = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        upstream_id,
        vec![
            test_packet(
                TacacsType::TacPlusAuthentication,
                upstream_id,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
            test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                upstream_id,
                4,
                TacacsFlags::empty(),
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata),
            ),
            test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                upstream_id,
                6,
                TacacsFlags::empty(),
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            ),
        ],
    )
    .with_intermediate_reply_counter(Arc::clone(&intermediate_replies))]));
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
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    let prompt = read_packet(&mut client_stream).await;
    assert_eq!(
        AuthenticationReply::status_from_packet(&prompt),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
    );
    assert_eq!(intermediate_replies.load(Ordering::Acquire), 1);

    write_packet(
        &mut client_stream,
        &raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            downstream_id,
            3,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![0, 3, 0, 2, 0, 0xff, 0, b'\r', 0xff, 0],
        ),
    )
    .await;
    let prompt = read_packet(&mut client_stream).await;
    assert_eq!(prompt.header().seq_no, 4);
    assert_eq!(
        AuthenticationReply::status_from_packet(&prompt),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata as u8)
    );
    assert_eq!(intermediate_replies.load(Ordering::Acquire), 2);

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            downstream_id,
            5,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"otp".to_vec(),
        ),
    )
    .await;
    let terminal = read_packet(&mut client_stream).await;
    assert_eq!(terminal.header().seq_no, 6);
    assert_eq!(
        AuthenticationReply::status_from_packet(&terminal),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
    );
    assert_eq!(provider.opened(), 1);

    proxy_task.abort();
}

#[tokio::test]
async fn split_header_and_body_frame_survives_preemption_past_server_timeout() {
    use crate::EnabledServices;
    use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;

    tokio::time::timeout(Duration::from_secs(5), async {
        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary_cfg = native_server(&primary);
        primary_cfg.timeout = 1;
        primary_cfg.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![primary_cfg],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        assert_eq!(
            manager.proxy_transport_settings().read_timeout(),
            Duration::from_secs(15),
            "default proxy frame read timeout must allow 15 s header/body preemption"
        );
        manager.reload_runtime_policy(
            RuntimePolicy::default()
                .with_proxy_frame_read_timeout(Duration::from_secs(3))
                .unwrap(),
        );
        assert_eq!(manager.proxy_transport_settings().read_timeout(), Duration::from_secs(3));

        let bridge = UpstreamBridge::new(Arc::clone(&manager));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let bridge_task = tokio::spawn(async move {
            bridge
                .handle_connection(proxy_stream, "peer".into(), Duration::from_secs(300))
                .await
        });

        let start_bytes = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x42,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        )
        .to_bytes();
        // Send 12-byte header, pause 1.2 s (> 1 s server timeout, < 3 s frame timeout), then body.
        client_stream.write_all(&start_bytes[..12]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        client_stream.write_all(&start_bytes[12..]).await.unwrap();

        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first = read_packet(&mut primary_peer).await;
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                first.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, 0x42);
        assert_eq!(
            AuthenticationReply::status_from_packet(&reply),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
        );
        bridge_task.await.unwrap().unwrap();
    })
    .await
    .expect("split header/body frame must survive scheduler preemption");
}
