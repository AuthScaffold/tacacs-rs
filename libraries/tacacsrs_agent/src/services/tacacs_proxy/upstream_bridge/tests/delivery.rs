//! Tests for downstream reply delivery, write failures, and delivery deadlines.

use super::*;

#[tokio::test(start_paused = true)]
async fn prompt_timeout_uses_delivery_and_arrival_times_when_the_session_is_descheduled() {
    for timely in [false, true] {
        let reply = |status| {
            test_packet(TacacsType::TacPlusAuthentication, 10, authentication_reply_body(status))
        };
        let upstream = FakeProxySession::new(
            10,
            vec![
                reply(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
                reply(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            ],
        );
        let received = upstream.received_packets_handle();
        let provider = FakeConversationProvider::new(vec![upstream]);
        let routing = provider.capture_request(OperationKind::Authentication);
        let idle = provider.prompt_idle_timeout(&routing);
        let reservation = provider.reserve(&routing, 1).unwrap();
        let (sender, receiver) = client_turn(idle);
        let (replies, mut queue) = mpsc::channel(2);
        let request = |seq| SessionPacket {
            packet: test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                seq,
                TacacsFlags::empty(),
                vec![0; 5],
            ),
            reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: false,
        };
        let mut session = Box::pin(run_proxy_session(
            Duration::from_secs(5),
            &provider,
            routing,
            reservation,
            request(1),
            SessionChannel::new(receiver, replies),
        ));
        assert!(futures_util::poll!(&mut session).is_pending());
        let (tx, rx) = mpsc::channel(1);
        tx.send(queue.recv().await.unwrap()).await.unwrap();
        drop(tx);
        run_downstream_writer(tokio::io::sink(), None, rx)
            .await
            .unwrap();
        // The writer opened the turn, but the session has not polled its receipt.
        tokio::time::advance(idle - Duration::from_secs(1)).await;
        if timely {
            sender.deliver(request(3)).unwrap();
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        if !timely {
            assert_eq!(sender.deliver(request(3)), Err(TurnError::SessionEnded));
        }
        let (result, writer) =
            tokio::join!(session, run_downstream_writer(tokio::io::sink(), None, queue));
        result.unwrap();
        writer.unwrap();
        assert_eq!(
            received.lock().await.len(),
            if timely {
                2
            } else {
                1
            }
        );
    }
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_starts_after_the_last_local_reply_finishes() {
    let mut provider = FakeConversationProvider::new(vec![]);
    provider.admission = FakeAdmission::new(1, 0);
    let _occupied = provider
        .admission
        .acquire(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    let (mut peer, stream) = tokio::io::duplex(16);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(10),
        Duration::from_secs(1),
        None,
        Arc::new(provider),
    ));
    for id in 1..=2 {
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
    }
    for id in 1..=2 {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        let reply = read_packet(&mut peer).await;
        assert_eq!(reply.header().session_id, id);
        assert_eq!(
            AccountingReply::from_packet(&reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusError
        );
    }
    let finished = tokio::time::Instant::now();
    assert!(matches!(proxy.await.unwrap(), Err(ProxyConnectionError::Downstream(_))));
    assert_eq!(finished.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn drain_does_not_offer_an_unanswerable_prompt() {
    let session = FakeProxySession::new(
        100,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            100,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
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
            TacacsType::TacPlusAuthentication,
            1,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    while observed.lock().await.is_empty() {
        tokio::task::yield_now().await;
    }
    let mut header = test_packet_with_sequence(
        TacacsType::TacPlusAccounting,
        2,
        1,
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        vec![1],
    )
    .header()
    .clone();
    header.length = 100;
    peer.write_all(&header.to_bytes()).await.unwrap();
    assert_eq!(read_packet(&mut peer).await.header().session_id, 2);
    let reply = read_packet(&mut peer).await;
    assert_eq!(reply.header().session_id, 1);
    assert_eq!(
        AuthenticationReply::from_packet(&reply).unwrap().status,
        TacacsAuthenticationStatus::TacPlusAuthenStatusError
    );
    proxy.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn partial_downstream_write_closes_at_the_request_deadline() {
    let (writer, mut peer) = tokio::io::duplex(1);
    let (sender, receiver) = mpsc::channel(1);
    let deadline = tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let packet = test_packet(TacacsType::TacPlusAccounting, 1, vec![1; 64]);
    let (reply, receipt) =
        SessionReply::new(packet.clone(), packet_io::DownstreamObfuscation::Unobfuscated, deadline)
            .track(None);
    sender.send(reply).await.unwrap();
    let result =
        tokio::time::timeout(Duration::from_secs(2), run_downstream_writer(writer, None, receiver))
            .await;
    assert!(result.is_ok(), "the writer must stop before the outer test bound");
    assert!(result.unwrap().is_err());
    assert!(receipt.wait().await.is_err());
    assert_eq!(peer.read_u8().await.unwrap(), packet.to_bytes()[0]);
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn final_reply_releases_admission_but_keeps_ingress_until_physical_delivery() {
    let mut provider = FakeConversationProvider::new(vec![FakeProxySession::new(
        10,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            10,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )],
    )]);
    provider.admission = FakeAdmission::new(1, 1);
    let routing = provider.capture_request(OperationKind::Accounting);
    let reservation = provider.reserve(&routing, 1).unwrap();
    let (_turn, turn_receiver) = client_turn(provider.prompt_idle_timeout(&routing));
    let (replies, delivered) = mpsc::channel(1);
    let session = run_proxy_session(
        Duration::from_secs(30),
        &provider,
        routing,
        reservation,
        SessionPacket {
            packet: test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::empty(),
                vec![1],
            ),
            reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: false,
        },
        SessionChannel::new(turn_receiver, replies)
            .observe(provider.start_ingress(OperationKind::Accounting)),
    );
    tokio::pin!(session);
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(delivered.len(), 1);
    assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 0);
    assert_eq!(provider.ingress.snapshot().service_operations[5].in_flight, 1);
    let deadline = tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    // Upstream admission releases as soon as the server round-trip completes, so slow
    // downstream readers cannot hoard upstream capacity while local ingress stays in-flight.
    let _next = provider.admission.acquire(deadline).await.unwrap();
    let (writer, _peer) = tokio::io::duplex(256);
    let (session_result, writer_result) =
        tokio::join!(session, run_downstream_writer(writer, None, delivered));
    session_result.unwrap();
    writer_result.unwrap();
    assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 1);
    assert_eq!(provider.ingress.snapshot().service_operations[5].in_flight, 0);
}

#[tokio::test(start_paused = true)]
async fn expired_reply_emits_no_bytes_and_keeps_the_writer_available() {
    use super::downstream_writer::ReplyDelivery;
    let (writer, mut peer) = tokio::io::duplex(256);
    let (sender, receiver) = mpsc::channel(2);
    let deadline = tacacsrs_networking::RequestDeadline::after(Duration::ZERO).unwrap();
    let (expired, receipt) = SessionReply::new(
        test_packet(TacacsType::TacPlusAccounting, 1, vec![1; 64]),
        packet_io::DownstreamObfuscation::Unobfuscated,
        deadline,
    )
    .track(None);
    sender.send(expired).await.unwrap();
    let follow_up = test_packet(TacacsType::TacPlusAccounting, 2, vec![2; 64]);
    sender
        .send(SessionReply::new(
            follow_up.clone(),
            packet_io::DownstreamObfuscation::Unobfuscated,
            tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap(),
        ))
        .await
        .unwrap();
    drop(sender);
    run_downstream_writer(writer, None, receiver).await.unwrap();
    assert_eq!(receipt.wait().await.unwrap(), ReplyDelivery::ExpiredBeforeWrite);
    assert_eq!(read_packet(&mut peer).await.to_bytes(), follow_up.to_bytes());
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn queued_prompt_expiry_sends_one_error_and_preserves_the_writer() {
    use tacacsrs_networking::{ExecutionBudget, RequestDeadline};

    let provider = FakeConversationProvider::new(vec![FakeProxySession::new(
        10,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            10,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        )],
    )]);
    let (plan, _, _) = provider.capture_request(OperationKind::Authentication);
    let budget = ExecutionBudget::new(Duration::from_secs(1), None);
    let routing = (plan, budget, budget.start_turn());
    let reservation = provider.reserve(&routing, 1).unwrap();
    let (turn, turn_receiver) = client_turn(provider.prompt_idle_timeout(&routing));
    let (replies, queue) = mpsc::channel(4);
    let request = |seq_no| SessionPacket {
        packet: test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            1,
            seq_no,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![1],
        ),
        reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
        advertise_single_connect: true,
    };
    let accounting = |id| {
        test_packet(
            TacacsType::TacPlusAccounting,
            id,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )
    };
    let queue_accounting = |id| {
        replies
            .try_send(SessionReply::new(
                accounting(id),
                packet_io::DownstreamObfuscation::Unobfuscated,
                RequestDeadline::after(Duration::from_secs(10)).unwrap(),
            ))
            .unwrap()
    };
    let (writer, mut peer) = tokio::io::duplex(1);
    queue_accounting(2);
    let session = run_proxy_session(
        Duration::from_secs(5),
        &provider,
        routing,
        reservation,
        request(1),
        SessionChannel::new(turn_receiver, replies.clone()),
    );
    tokio::pin!(session);
    // The prompt is queued, but the read loop must not accept a continuation yet.
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(turn.deliver(request(3)), Err(TurnError::OutOfTurn));
    let writer = tokio::spawn(run_downstream_writer(writer, None, queue));
    tokio::time::advance(Duration::from_secs(2)).await;
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(turn.deliver(request(3)), Err(TurnError::SessionEnded));
    queue_accounting(3);
    drop(replies);
    let (result, ()) = tokio::join!(session, async {
        assert_eq!(read_packet(&mut peer).await.to_bytes(), accounting(2).to_bytes());
        let error = read_packet(&mut peer).await;
        assert_eq!(error.header().session_id, 1);
        assert_eq!(error.header().seq_no, 2);
        assert_eq!(
            AuthenticationReply::from_packet(&error).unwrap().status,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError,
        );
        assert_eq!(read_packet(&mut peer).await.to_bytes(), accounting(3).to_bytes());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    });
    result.unwrap();
    writer.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn downstream_write_failures_record_execution_failures_including_challenges() {
    for challenge in [false, true] {
        let reply_packet = if challenge {
            let body = AuthenticationReply {
                status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                flags: TacacsAuthenticationReplyFlags::empty(),
                server_msg: "p".repeat(64),
                data: Vec::new(),
            }
            .to_bytes()
            .unwrap();
            test_packet(TacacsType::TacPlusAuthentication, 10, body)
        } else {
            let body = AccountingReply {
                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                server_msg: "o".repeat(64),
                data: String::new(),
            }
            .to_bytes()
            .unwrap();
            test_packet(TacacsType::TacPlusAccounting, 10, body)
        };
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            vec![reply_packet],
        )]));
        let (mut client, stream) = tokio::io::duplex(48);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(60),
            Duration::from_secs(60),
            None,
            Arc::clone(&provider),
        ));
        let kind = if challenge {
            TacacsType::TacPlusAuthentication
        } else {
            TacacsType::TacPlusAccounting
        };
        write_packet(
            &mut client,
            &test_packet_with_sequence(kind, 1, 1, TacacsFlags::empty(), Vec::new()),
        )
        .await;
        let _first_byte = client.read_u8().await.unwrap();
        let result = proxy.await.unwrap();
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
        let index = if challenge {
            3
        } else {
            5
        };
        let row = &provider.ingress.snapshot().service_operations[index];
        assert_eq!(row.requests, 1);
        assert_eq!(row.successes, 0);
        assert_eq!(row.cancelled, 0);
        assert_eq!(row.execution_failures, 1);
        assert_eq!(row.downstream_write_failures, Some(1));
        assert_eq!(row.in_flight, 0);
    }
}

#[tokio::test]
async fn claimed_terminal_write_completes_on_downstream_half_close() {
    let body = AccountingReply {
        status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
        server_msg: "s".repeat(96),
        data: String::new(),
    }
    .to_bytes()
    .unwrap();
    let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
        10,
        vec![test_packet(TacacsType::TacPlusAccounting, 10, body)],
    )]));
    let (mut client, stream) = tokio::io::duplex(48);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(5),
        Duration::from_secs(5),
        None,
        Arc::clone(&provider),
    ));
    write_packet(
        &mut client,
        &test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            1,
            1,
            TacacsFlags::empty(),
            Vec::new(),
        ),
    )
    .await;
    // Wait until the writer claims the reply and begins writing into the bounded duplex pipe.
    let first_byte = client.read_u8().await.unwrap();
    // Half-close the client write side so the proxy read loop sees EOF and aborts session_tasks
    // before the blocked writer finishes flushing the remaining reply bytes.
    client.shutdown().await.unwrap();
    let mut remainder = Vec::new();
    client.read_to_end(&mut remainder).await.unwrap();
    let mut full_reply = vec![first_byte];
    full_reply.extend_from_slice(&remainder);
    assert_eq!(full_reply[0], 0xc0);
    proxy.await.unwrap().unwrap();
    let row = &provider.ingress.snapshot().service_operations[5];
    assert_eq!(row.requests, 1);
    assert_eq!(row.successes, 1);
    assert_eq!(row.cancelled, 0);
    assert_eq!(row.in_flight, 0);
}

#[tokio::test(start_paused = true)]
async fn continuation_error_delivery_expiry_triggers_fallback_error_and_records_failure() {
    for admission_failure in [false, true] {
        let prompt = test_packet(
            TacacsType::TacPlusAuthentication,
            10,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        );
        let provider =
            Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(10, vec![prompt])]));
        let (turn_sender, turn_receiver) = client_turn(Duration::from_secs(120));
        let (reply_tx, mut reply_rx) = mpsc::channel(4);
        let routing = provider.capture_request(OperationKind::Authentication);
        let reservation = provider.reserve(&routing, 0).unwrap();
        let ingress = provider.start_ingress(OperationKind::Authentication);
        let session = tokio::spawn({
            let provider = Arc::clone(&provider);
            let reply_tx = reply_tx.clone();
            async move {
                run_proxy_session(
                    Duration::from_secs(5),
                    provider.as_ref(),
                    routing,
                    reservation,
                    SessionPacket {
                        packet: test_packet_with_sequence(
                            TacacsType::TacPlusAuthentication,
                            1,
                            1,
                            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                            Vec::new(),
                        ),
                        reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
                        advertise_single_connect: true,
                    },
                    SessionChannel::new(turn_receiver, reply_tx).observe(ingress),
                )
                .await
            }
        });

        // Deliver the initial GETPASS prompt through a single-packet writer run so the client
        // turn opens, then hold `reply_rx` idle while the continuation ERROR expires in queue.
        let first_reply = reply_rx.recv().await.unwrap();
        let (single_tx, single_rx) = mpsc::channel(1);
        single_tx.send(first_reply).await.unwrap();
        drop(single_tx);
        let (writer_stream, mut peer_prompt) = tokio::io::duplex(256);
        run_downstream_writer(writer_stream, None, single_rx)
            .await
            .unwrap();
        let _prompt = read_packet(&mut peer_prompt).await;

        if admission_failure {
            provider.admission.close();
        }
        let bad_or_valid_seq = if admission_failure {
            3
        } else {
            5
        };
        let continuation = raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            bad_or_valid_seq,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![0, 0, 0, 0, 0],
        );
        turn_sender
            .deliver(SessionPacket {
                packet: continuation,
                reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
                advertise_single_connect: true,
            })
            .unwrap();
        tokio::task::yield_now().await;
        // Let the 30s turn budget expire before the writer drains the queued LocalError.
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;

        let (writer_stream, mut peer_fallback) = tokio::io::duplex(256);
        let writer = tokio::spawn(run_downstream_writer(writer_stream, None, reply_rx));
        session.await.unwrap().unwrap();
        drop(reply_tx);
        writer.await.unwrap().unwrap();
        let fallback = read_packet(&mut peer_fallback).await;
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&fallback).unwrap());

        let row = &provider.ingress.snapshot().service_operations[3];
        assert_eq!(row.requests, 1);
        assert_eq!(row.execution_failures, 1);
        assert_eq!(row.local_error_replies, Some(1));
        assert_eq!(row.cancelled, 0);
        assert_eq!(row.in_flight, 0);
    }
}
