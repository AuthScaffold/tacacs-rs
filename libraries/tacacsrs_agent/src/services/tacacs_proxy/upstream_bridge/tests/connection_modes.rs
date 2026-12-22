//! Tests for dedicated and single-connect downstream connections, session ID mapping, and byte-for-byte
//! forwarding.

use super::*;

#[tokio::test(start_paused = true)]
async fn packet_sent_out_of_turn_closes_the_client_connection() {
    let provider =
        Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(100, vec![]).with_reply_delay(Duration::from_secs(20))
        ]));
    let (mut peer, stream) = tokio::io::duplex(4096);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider,
    ));
    for sequence in [1, 3] {
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                sequence,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
    }
    let result = tokio::time::timeout(Duration::from_secs(1), proxy)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
}

#[tokio::test]
async fn opaque_proxy_fields_and_empty_arguments_are_forwarded_byte_for_byte() {
    let downstream_id = 0x1111_2222;
    let upstream_id = 0x3333_4444;
    for (kind, minor, request_body, reply_body) in [
        (
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerOne,
            vec![1, 1, 2, 1, 1, 0, 0, 3, 0xff, 0, b'\r', 0xff],
            vec![1, 0, 0, 1, 0, 1, b'\r', 0xff],
        ),
        (
            TacacsType::TacPlusAuthorisation,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            vec![6, 1, 1, 1, 1, 0, 0, 3, 0, 1, 3, 0xff, b'\r', 0xff, 0, b'\n'],
            vec![1, 2, 0, 1, 0, 1, 0, 1, b'\r', 0xff, 0],
        ),
        (
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            vec![
                8, 6, 1, 1, 1, 1, 0, 0, 3, 0, 1, 3, 0xff, b'\r', 0xff, 0, b'\n',
            ],
            vec![0, 1, 0, 1, 1, b'\r', 0xff],
        ),
    ] {
        let session = FakeProxySession::new(
            upstream_id,
            vec![raw_packet(
                kind,
                minor,
                upstream_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                reply_body.clone(),
            )],
        );
        let received = Arc::clone(&session.received_packets);
        let provider = Arc::new(FakeConversationProvider::ordered(vec![
            session,
            FakeProxySession::new(0x5555_6666, Vec::new()),
        ]));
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
                kind,
                minor,
                downstream_id,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                request_body.clone(),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, downstream_id);
        assert_eq!(reply.body(), &reply_body);
        tokio::time::timeout(Duration::from_secs(2), proxy)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
        let received = received.lock().await;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].header().session_id, upstream_id);
        assert_eq!(received[0].body(), &request_body);
        assert_eq!(provider.opened(), 1);
    }
}

#[tokio::test]
async fn proxy_connection_maps_session_id_and_preserves_body() {
    let downstream_session_id = 0x1111_2222;
    let upstream_session_id = 0x3333_4444;
    let request = test_packet_with_sequence(
        TacacsType::TacPlusAccounting,
        downstream_session_id,
        1,
        TacacsFlags::empty(),
        b"request-body".to_vec(),
    );
    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let upstream_reply =
        test_packet(TacacsType::TacPlusAccounting, upstream_session_id, reply_body.clone());
    let mut fake_session = FakeProxySession::new(upstream_session_id, vec![upstream_reply]);
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

    write_packet(&mut client_stream, &request).await;

    proxy_connection_with_conversation(
        proxy_stream,
        Duration::from_secs(1),
        None,
        &mut fake_session,
    )
    .await
    .expect("the proxy connection must complete");

    let (received_len, received_session_id, received_body) = {
        let received_packets = fake_session.received_packets.lock().await;
        (
            received_packets.len(),
            received_packets[0].header().session_id,
            received_packets[0].body().to_vec(),
        )
    };
    assert_eq!(received_len, 1);
    assert_eq!(received_session_id, upstream_session_id);
    assert_eq!(received_body.as_slice(), request.body());
    assert!(fake_session.is_complete());

    let downstream_reply = read_packet(&mut client_stream).await;
    assert_eq!(downstream_reply.header().session_id, downstream_session_id);
    assert_eq!(downstream_reply.body(), &reply_body);
}

#[tokio::test]
async fn proxy_connection_rejects_second_downstream_session_id() {
    let downstream_session_id = 0x1111_2222;
    let upstream_session_id = 0x3333_4444;
    let first_request = test_packet_with_sequence(
        TacacsType::TacPlusAuthentication,
        downstream_session_id,
        1,
        TacacsFlags::empty(),
        b"first".to_vec(),
    );
    let second_request = test_packet_with_sequence(
        TacacsType::TacPlusAuthentication,
        0x5555_6666,
        1,
        TacacsFlags::empty(),
        b"second".to_vec(),
    );
    let continue_reply = test_packet(
        TacacsType::TacPlusAuthentication,
        upstream_session_id,
        authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
    );
    let mut fake_session = FakeProxySession::new(upstream_session_id, vec![continue_reply]);
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

    write_packet(&mut client_stream, &first_request).await;
    write_packet(&mut client_stream, &second_request).await;

    let result = proxy_connection_with_conversation(
        proxy_stream,
        Duration::from_secs(1),
        None,
        &mut fake_session,
    )
    .await;

    match result {
        Err(ProxyConnectionError::Downstream(error)) => {
            assert!(error.to_string().contains("used session ID"));
        }
        _ => panic!("the proxy must reject the downstream session ID"),
    }

    let (received_len, received_session_id) = {
        let received_packets = fake_session.received_packets.lock().await;
        (received_packets.len(), received_packets[0].header().session_id)
    };
    assert_eq!(received_len, 1);
    assert_eq!(received_session_id, upstream_session_id);
    assert!(fake_session.is_complete());
}

#[tokio::test(start_paused = true)]
async fn non_single_connect_connection_closes_immediately_and_rejects_second_session_id() {
    use tokio::io::AsyncReadExt;

    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        10,
        vec![test_packet(TacacsType::TacPlusAccounting, 10, reply_body)],
    )]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let started = tokio::time::Instant::now();
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        Arc::clone(&provider),
    ));

    // Client keeps its write half open after sending a non-single-connect session.
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            1,
            1,
            TacacsFlags::empty(),
            b"acct".to_vec(),
        ),
    )
    .await;
    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, 1);
    assert!(!reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
    proxy_task.await.unwrap().unwrap();
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "non-single-connect streams must close immediately without waiting for idle read timeout"
    );
    assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);

    // Sending a second session ID while an interactive non-single-connect session is open fails.
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        20,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            20,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        )],
    )]));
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
            0x1111,
            1,
            TacacsFlags::empty(),
            b"start".to_vec(),
        ),
    )
    .await;
    let _prompt = read_packet(&mut client_stream).await;
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x2222,
            1,
            TacacsFlags::empty(),
            b"second".to_vec(),
        ),
    )
    .await;
    let Err(ProxyConnectionError::Downstream(error)) = proxy_task.await.unwrap() else {
        panic!("non-single-connect stream must reject a second session ID");
    };
    assert!(error.to_string().contains("used session ID"));
}

#[tokio::test(start_paused = true)]
async fn single_connect_connection_enforces_runtime_session_and_body_limits() {
    let session_cap = 4_usize;
    let raised_cap = 6_usize;
    let large_body = vec![0x5a_u8; 65_700];
    let mut sessions: Vec<_> = (0..session_cap)
        .map(|index| {
            FakeProxySession::new(u32::try_from(index + 1000).unwrap(), Vec::new())
                .with_reply_delay(Duration::from_secs(20))
        })
        .collect();
    sessions.push(FakeProxySession::new(
        2000,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            2000,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )],
    ));
    let mut provider = FakeConversationProvider::new(sessions);
    provider.admission = FakeAdmission::new(128, 128);
    provider
        .max_sessions_per_connection
        .store(session_cap, Ordering::Release);
    let provider = Arc::new(provider);
    let (proxy_stream, mut client_stream) = tokio::io::duplex(256 * 1024);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        Arc::clone(&provider),
    ));

    for session_id in 1..=u32::try_from(session_cap).unwrap() {
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                session_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![0x42_u8; 4096],
            ),
        )
        .await;
    }
    let excess_id = u32::try_from(session_cap + 1).unwrap();
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            excess_id,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"excess".to_vec(),
        ),
    )
    .await;

    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, excess_id);
    assert!(reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
    assert_eq!(
        AccountingReply::from_packet(&reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusError
    );
    tokio::task::yield_now().await;
    assert_eq!(provider.opened(), session_cap);

    // Raising the runtime session and packet body limits takes effect on the open connection.
    provider
        .max_sessions_per_connection
        .store(raised_cap + 1, Ordering::Release);
    provider
        .max_packet_body_length
        .store(128 * 1024, Ordering::Release);
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            99,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            large_body,
        ),
    )
    .await;
    let large_reply = read_packet(&mut client_stream).await;
    assert_eq!(large_reply.header().session_id, 99);
    assert_eq!(
        AccountingReply::from_packet(&large_reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    drop(client_stream);
    proxy_task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn proxy_preserves_padded_usernames_upstream() {
    use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
    use tacacsrs_protocol::authentication::start::AuthenticationStart;
    use tacacsrs_protocol::enumerations::{
        TacacsAuthenticationAction, TacacsAuthenticationContinueFlags, TacacsAuthenticationService,
        TacacsAuthenticationType,
    };

    let padded_start = AuthenticationStart {
        action: TacacsAuthenticationAction::TacPlusAuthenLogin,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
        user: "  Alice  Smith ".to_owned(),
        port: "tty0".to_owned(),
        rem_address: String::new(),
        data: Vec::new(),
    }
    .to_bytes()
    .unwrap();
    let padded_answer = AuthenticationContinue {
        user_msg: "  Bob  Jones ".to_owned(),
        data: vec![0xff],
        flags: TacacsAuthenticationContinueFlags::empty(),
    }
    .to_bytes()
    .unwrap();
    let session = FakeProxySession::new(
        0x2222,
        vec![
            test_packet(
                TacacsType::TacPlusAuthentication,
                0x2222,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser),
            ),
            test_packet(
                TacacsType::TacPlusAuthentication,
                0x2222,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            ),
        ],
    );
    let received = session.received_packets_handle();
    let provider = Arc::new(FakeConversationProvider::new(vec![session]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        provider,
    ));

    for (seq_no, body) in [(1, &padded_start), (3, &padded_answer)] {
        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x1111,
                seq_no,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                body.clone(),
            ),
        )
        .await;
        read_packet(&mut client_stream).await;
    }
    proxy_task.await.unwrap().unwrap();

    let received = received.lock().await;
    assert_eq!(received.len(), 2);
    assert_eq!(received[0].body(), padded_start);
    assert_eq!(received[1].body(), padded_answer);
}

#[tokio::test(start_paused = true)]
async fn invalid_sequence_255_ends_only_offending_session_on_single_connect_stream() {
    let provider = Arc::new(FakeConversationProvider::new(vec![
        FakeProxySession::new(
            0x11,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                0x11,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        )
        .with_reply_delay(Duration::from_secs(2)),
        FakeProxySession::new(
            0x22,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x22,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        ),
    ]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(30),
        Duration::from_secs(30),
        None,
        Arc::clone(&provider),
    ));

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            0x1001,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"acct".to_vec(),
        ),
    )
    .await;

    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x1002,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    let prompt = read_packet(&mut client_stream).await;
    assert_eq!(prompt.header().session_id, 0x1002);
    write_packet(
        &mut client_stream,
        &raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x1002,
            u8::MAX,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![0; 8],
        ),
    )
    .await;

    write_packet(
        &mut client_stream,
        &raw_packet(
            TacacsType::TacPlusAuthorisation,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x1003,
            u8::MAX,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![0; 8],
        ),
    )
    .await;

    let acct_reply = read_packet(&mut client_stream).await;
    assert_eq!(acct_reply.header().session_id, 0x1001);
    assert_eq!(
        AccountingReply::from_packet(&acct_reply).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );

    drop(client_stream);
    proxy_task.await.unwrap().unwrap();
}
