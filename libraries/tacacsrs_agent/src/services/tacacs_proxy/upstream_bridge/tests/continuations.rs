//! Tests for authentication continuations, `ABORT` packets, and prompts that end during cleanup.

use super::*;

#[tokio::test(start_paused = true)]
async fn prompt_accepts_immediate_and_delayed_continuations_in_each_obfuscation_mode() {
    for delay in [Duration::ZERO, Duration::from_secs(10)] {
        check_prompt_continuation(delay).await;
    }
}

async fn check_prompt_continuation(delay: Duration) {
    for key in [None, Some(SecretBytes::new(b"proxy test key".to_vec()))] {
        let (mut peer, stream) = tokio::io::duplex(256);
        let provider = FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            [
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            ]
            .into_iter()
            .map(|status| {
                test_packet(
                    TacacsType::TacPlusAuthentication,
                    10,
                    authentication_reply_body(status),
                )
            })
            .collect(),
        )]);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            Duration::from_secs(1),
            key.clone(),
            Arc::new(provider),
        ));
        for (seq_no, status) in [
            (1, TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            (3, TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
        ] {
            if seq_no == 3 && !delay.is_zero() {
                tokio::time::advance(delay).await;
            }
            let mut request = test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                seq_no,
                TacacsFlags::empty(),
                Vec::new(),
            );
            if let Some(key) = &key {
                request = request.to_obfuscated(key.expose_secret());
            }
            write_packet(&mut peer, &request).await;
            let mut reply = read_packet(&mut peer).await;
            assert_eq!(reply.header().seq_no, seq_no + 1);
            if let Some(key) = &key {
                assert!(!reply
                    .header()
                    .flags
                    .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
                reply = reply.to_deobfuscated(key.expose_secret());
            }
            assert_eq!(AuthenticationReply::from_packet(&reply).unwrap().status, status);
        }
        proxy.await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn authentication_continue_abort_completes_without_awaiting_reply() {
    check_abort_without_reply(false, 3).await;
}

#[tokio::test(start_paused = true)]
async fn abort_bypasses_continuation_admission_and_never_replies() {
    check_abort_without_reply(true, 3).await;
}

#[tokio::test(start_paused = true)]
async fn invalid_abort_sequence_receives_validation_error() {
    check_abort_without_reply(false, 5).await;
}

async fn check_abort_without_reply(block_continuation_admission: bool, sequence: u8) {
    use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
    use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;
    use tokio::io::AsyncReadExt;

    let completions = Arc::new(AtomicUsize::new(0));
    let session = FakeProxySession::new(
        0x2222,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            0x2222,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        )],
    )
    .with_completion_counter(Arc::clone(&completions));
    let received = session.received_packets_handle();
    let provider = Arc::new(FakeConversationProvider::new(vec![session]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
    let started = tokio::time::Instant::now();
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
            TacacsType::TacPlusAuthentication,
            0x1111,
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
    if block_continuation_admission {
        provider.admission.close();
    }

    let abort_body = AuthenticationContinue {
        user_msg: String::new(),
        data: b"cancelled".to_vec(),
        flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
    }
    .to_bytes()
    .unwrap();
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x1111,
            sequence,
            TacacsFlags::empty(),
            abort_body,
        ),
    )
    .await;

    proxy_task.await.unwrap().unwrap();
    assert_eq!(started.elapsed(), Duration::ZERO);
    if sequence != 3 {
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&reply),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8)
        );
    }
    assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);
    assert_eq!(completions.load(Ordering::Acquire), 1);
    assert_eq!(
        received.lock().await.len(),
        if sequence == 3 {
            2
        } else {
            1
        }
    );
}

#[tokio::test(start_paused = true)]
async fn late_prompt_answers_during_cleanup_leave_other_sessions_usable() {
    let completing = Arc::new(tokio::sync::Notify::new());
    let mut login = FakeProxySession::new(
        0x2222,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            0x2222,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        )],
    )
    .with_stalled_complete();
    login.completing = Some(Arc::clone(&completing));
    let accounting = FakeProxySession::new(
        0x3333,
        vec![test_packet(
            TacacsType::TacPlusAccounting,
            0x3333,
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        )],
    );
    let provider = Arc::new(FakeConversationProvider::new(vec![login, accounting]));
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    let proxy_task = tokio::spawn(proxy_multiplexed_connection(
        proxy_stream,
        Duration::from_secs(180),
        Duration::from_secs(180),
        None,
        provider,
    ));
    let flags = TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x1111,
            1,
            flags,
            b"start".to_vec(),
        ),
    )
    .await;
    let prompt = read_packet(&mut client_stream).await;
    assert_eq!(
        AuthenticationReply::status_from_packet(&prompt),
        Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
    );
    tokio::time::advance(Duration::from_secs(120)).await;
    completing.notified().await;

    for _ in 0..2 {
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                3,
                flags,
                b"late".to_vec(),
            ),
        )
        .await;
    }
    write_packet(
        &mut client_stream,
        &test_packet_with_sequence(TacacsType::TacPlusAccounting, 0x4444, 1, flags, Vec::new()),
    )
    .await;
    let reply = read_packet(&mut client_stream).await;
    assert_eq!(reply.header().session_id, 0x4444);
    assert_eq!(
        AccountingReply::from_bytes(reply.body()).unwrap().status,
        TacacsAccountingStatus::TacPlusAcctStatusSuccess
    );
    drop(client_stream);
    proxy_task.await.unwrap().unwrap();
}
