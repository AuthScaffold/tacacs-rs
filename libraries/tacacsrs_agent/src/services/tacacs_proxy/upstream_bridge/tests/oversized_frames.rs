//! Tests for frames that exceed the body length limit, including their effect on sibling sessions.

use super::*;

#[tokio::test(start_paused = true)]
async fn expired_oversized_prefix_closes_without_sending_an_error() {
    let provider = Arc::new(FakeConversationProvider::new(vec![]));
    provider.max_packet_body_length.store(64, Ordering::Release);
    let (mut peer, stream) = tokio::io::duplex(256);
    let mut proxy = Box::pin(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(1),
        Duration::from_secs(10),
        None,
        provider.clone(),
    ));
    let header = test_packet_with_sequence(
        TacacsType::TacPlusAuthentication,
        1,
        3,
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        vec![0; 100],
    );
    peer.write_all(&header.header().to_bytes()).await.unwrap();
    assert!(futures_util::poll!(&mut proxy).is_pending());
    tokio::time::advance(Duration::from_secs(2)).await;
    peer.write_all(&[0, 0, 0, 95, 0]).await.unwrap();
    assert!(matches!(proxy.await, Err(ProxyConnectionError::Downstream(_))));
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(provider.opened(), 0);
}

#[tokio::test(start_paused = true)]
async fn oversized_frame_drains_pending_sibling() {
    check_sibling_drain(false).await;
}

#[tokio::test(start_paused = true)]
async fn pending_prefix_does_not_stall_sibling_writer() {
    check_sibling_drain(true).await;
}

async fn check_sibling_drain(slow_prefix: bool) {
    let session = FakeProxySession::new(
        100,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            100,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )],
    )
    .with_reply_delay(Duration::from_millis(100));
    let observed = session.received_packets_handle();
    let provider = Arc::new(FakeConversationProvider::new(vec![session]));
    provider.max_packet_body_length.store(64, Ordering::Release);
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
            1,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![1],
        ),
    )
    .await;
    while observed.lock().await.is_empty() {
        tokio::task::yield_now().await;
    }
    let mut oversized = test_packet_with_sequence(
        TacacsType::TacPlusAuthentication,
        2,
        3,
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        vec![],
    )
    .header()
    .clone();
    oversized.length = 100;
    peer.write_all(&oversized.to_bytes()).await.unwrap();
    if !slow_prefix {
        peer.write_all(&[0, 0, 0, 95, 0]).await.unwrap();
        assert_eq!(read_packet(&mut peer).await.header().session_id, 2);
    }
    let sibling = tokio::time::timeout(Duration::from_secs(1), read_packet(&mut peer))
        .await
        .expect("prefix read stopped the sibling writer");
    assert_eq!(sibling.header().session_id, 1);
    assert_eq!(
        AccountingReply::from_packet(&sibling).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    if slow_prefix {
        peer.write_all(&[0, 0, 0, 95, 1]).await.unwrap();
    }
    proxy.await.unwrap().unwrap();
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn failed_oversized_prefix_preserves_started_sibling_reply() {
    let body = AccountingReply {
        status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
        server_msg: "x".repeat(1024),
        data: String::new(),
    }
    .to_bytes()
    .unwrap();
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        100,
        vec![test_packet(TacacsType::TacPlusAccounting, 100, body)],
    )]));
    provider.max_packet_body_length.store(64, Ordering::Release);
    let (mut peer, stream) = tokio::io::duplex(32);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider.clone(),
    ));
    write_packet(
        &mut peer,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            1,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![1],
        ),
    )
    .await;
    let mut received = vec![peer.read_u8().await.unwrap()];
    let mut oversized = test_packet_with_sequence(
        TacacsType::TacPlusAuthentication,
        2,
        3,
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        vec![],
    )
    .header()
    .clone();
    oversized.length = 100;
    peer.write_all(&oversized.to_bytes()).await.unwrap();
    peer.shutdown().await.unwrap();
    peer.read_to_end(&mut received).await.unwrap();
    assert!(proxy.await.unwrap().is_err());
    let reply = Packet::from_bytes(&received).expect("the started sibling reply must finish");
    assert_eq!(reply.header().session_id, 1);
    assert_eq!(
        AccountingReply::from_packet(&reply)
            .unwrap()
            .server_msg
            .len(),
        1024
    );
    assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 1);
}

#[tokio::test]
async fn oversized_frame_returns_error_before_body_read_or_upstream_selection() {
    check_header_only_oversize(TacacsType::TacPlusAuthorisation, 1, u32::MAX).await;
}

#[tokio::test(start_paused = true)]
async fn impossible_abort_length_rejects_without_a_prefix_read() {
    for length in [131_076, u32::MAX] {
        check_header_only_oversize(TacacsType::TacPlusAuthentication, 3, length).await;
    }
}

async fn check_header_only_oversize(kind: TacacsType, sequence: u8, length: u32) {
    for obfuscated in [false, true] {
        for single_connect in [false, true] {
            let provider = Arc::new(FakeConversationProvider::ordered(Vec::new()));
            provider.max_packet_body_length.store(32, Ordering::Release);
            let key = obfuscated.then(|| SecretBytes::new(b"test key".to_vec()));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                Duration::from_secs(5),
                key.clone(),
                Arc::clone(&provider),
            ));
            let mut flags = TacacsFlags::empty();
            flags.set(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG, !obfuscated);
            flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
            let header = Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: kind,
                seq_no: sequence,
                flags,
                session_id: 17,
                length,
            };
            client_stream.write_all(&header.to_bytes()).await.unwrap();
            let reply = tacacsrs_networking::PacketReader::new(key)
                .read_packet(&mut client_stream)
                .await;
            let tacacsrs_networking::PacketReadResult::Success(reply) = reply else {
                panic!("expected an encoded local error reply, got {reply:?}");
            };
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
            assert_eq!(reply.header().session_id, header.session_id);
            assert_eq!(reply.header().seq_no, sequence + 1);
            tokio::time::timeout(Duration::from_secs(2), proxy)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(provider.opened(), 0, "oversize frames must never try an upstream");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_headers_respect_prompt_session_ownership_and_expiry() {
    for (single_connect, foreign_session, expired) in [
        (false, true, false),
        (false, false, false),
        (true, false, false),
        (true, false, true),
    ] {
        let completing = Arc::new(tokio::sync::Notify::new());
        let mut session = FakeProxySession::new(
            100,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                100,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_stalled_complete();
        session.completing = Some(Arc::clone(&completing));
        let received = session.received_packets_handle();
        let provider = Arc::new(FakeConversationProvider::ordered(vec![session]));
        provider
            .max_packet_body_length
            .store(1024, Ordering::Release);
        let (mut peer, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(180),
            Duration::from_secs(180),
            None,
            Arc::clone(&provider),
        ));
        let mut flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
        flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                flags,
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut peer).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8),
        );
        if expired {
            tokio::time::advance(Duration::from_secs(120)).await;
            completing.notified().await;
        }
        let mut header = prompt.header().clone();
        header.seq_no = 3;
        header.length = 1025;
        if foreign_session {
            header.session_id = 2;
            header
                .flags
                .insert(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG);
        }
        peer.write_all(&header.to_bytes()).await.unwrap();
        let should_reply = !foreign_session && !expired;
        if should_reply {
            peer.write_all(&[0, 0, 3, 252, 0]).await.unwrap();
            let error = read_packet(&mut peer).await;
            assert_eq!(error.header().session_id, 1);
            assert_eq!(error.header().seq_no, 4);
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&error).unwrap());
        }
        let result = tokio::time::timeout(Duration::from_secs(1), proxy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.is_ok(), should_reply);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0, "no additional reply is allowed");
        assert_eq!(provider.opened(), 1);
        assert_eq!(received.lock().await.len(), 1, "oversize packets must not reach upstream");
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_out_of_turn_headers_never_queue_an_extra_reply() {
    for single_connect in [false, true] {
        for terminal_sent in [false, true] {
            let completing = Arc::new(tokio::sync::Notify::new());
            let replies = if terminal_sent {
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    100,
                    accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                )]
            } else {
                Vec::new()
            };
            let mut session = FakeProxySession::new(100, replies)
                .with_stall_after_replies()
                .with_stalled_complete();
            session.completing = Some(Arc::clone(&completing));
            let provider = Arc::new(FakeConversationProvider::ordered(vec![session]));
            provider
                .max_packet_body_length
                .store(1024, Ordering::Release);
            let (mut peer, stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(60),
                Duration::from_secs(60),
                None,
                Arc::clone(&provider),
            ));
            let mut flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
            flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
            let request = test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                flags,
                b"acct".to_vec(),
            );
            write_packet(&mut peer, &request).await;
            if terminal_sent {
                let reply = read_packet(&mut peer).await;
                assert_eq!(
                    AccountingReply::status_from_packet(&reply),
                    Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8),
                );
                completing.notified().await;
            }
            let mut header = request.header().clone();
            header.length = 1025;
            peer.write_all(&header.to_bytes()).await.unwrap();
            let result = tokio::time::timeout(Duration::from_secs(1), proxy)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0, "no duplicate sequence-2 reply");
            assert!(provider.opened() <= 1);
        }
    }
}
