//! Tests for downstream obfuscation keys, cleartext rejection, and obfuscation flags on replies.

use super::*;

#[test]
fn downstream_obfuscation_uses_no_key_for_unobfuscated_clients() {
    assert_eq!(downstream_obfuscation_key(&PreparedProxyPolicy::unobfuscated()).unwrap(), None);
    assert!(downstream_obfuscation_key(&PreparedProxyPolicy::unavailable()).is_err());
}

#[test]
fn downstream_obfuscation_uses_configured_proxy_secret() {
    let policy = tacacsrs_config::proxy_policy::prepare_proxy_policy(
        &tacacsrs_config::tacacsrs::LocalServices {
            tacacs_proxy_enabled: true,
            proxy_credential_source: tacacsrs_config::tacacsrs::ProxyCredentialSource::Inline,
            proxy_shared_secret: Some(tacacsrs_secrets::SecretString::new(
                "local-proxy-secret".to_owned(),
            )),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let key = downstream_obfuscation_key(&policy).unwrap().unwrap();
    assert!(key.expose_secret() == b"local-proxy-secret");
}

#[test]
fn downstream_key_capture_and_clone_debug_is_redacted() {
    let sentinel = "proxy-downstream-key-debug-sentinel";
    let policy = tacacsrs_config::proxy_policy::prepare_proxy_policy(
        &tacacsrs_config::tacacsrs::LocalServices {
            tacacs_proxy_enabled: true,
            proxy_credential_source: tacacsrs_config::tacacsrs::ProxyCredentialSource::Inline,
            proxy_shared_secret: Some(tacacsrs_secrets::SecretString::new(sentinel.to_owned())),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let captured = downstream_obfuscation_key(&policy).unwrap();
    let cloned = captured.clone();
    drop(captured);
    drop(policy);
    let protected: &SecretBytes = cloned.as_ref().unwrap();
    assert!(protected.expose_secret() == sentinel.as_bytes());
    for output in [
        format!("{cloned:?}"),
        format!("{cloned:#?}"),
        format!("{:?}", vec![&cloned]),
        format!("{:#?}", vec![&cloned]),
    ] {
        assert!(!output.contains(sentinel), "Debug exposed a downstream key");
        assert!(
            !output.contains(&format!("{:?}", sentinel.as_bytes())),
            "Debug exposed downstream key bytes"
        );
        assert!(
            !output.contains(&format!("{:#?}", sentinel.as_bytes())),
            "Debug exposed downstream key bytes"
        );
    }
}

#[tokio::test]
async fn proxy_connection_rejects_cleartext_with_configured_key_without_forwarding() {
    let downstream_session_id = 0x1111_2222;
    let upstream_session_id = 0x3333_4444;
    let secret = "proxy-secret";
    let request = test_packet_with_sequence(
        TacacsType::TacPlusAccounting,
        downstream_session_id,
        1,
        TacacsFlags::empty(),
        b"request-body".to_vec(),
    );
    let mut fake_session = FakeProxySession::new(upstream_session_id, Vec::new());
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

    write_packet(&mut client_stream, &request).await;

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        proxy_connection_with_conversation(
            proxy_stream,
            Duration::from_secs(30),
            Some(SecretBytes::new(secret.as_bytes().to_vec())),
            &mut fake_session,
        ),
    )
    .await
    .expect("cleartext rejection must finish promptly");

    assert!(matches!(
        result,
        Err(ProxyConnectionError::Downstream(error))
            if error.to_string().contains("requires body obfuscation")
    ));
    assert!(fake_session.received_packets.lock().await.is_empty());
    assert!(fake_session.is_complete());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
            .await
            .expect("the rejected client must close without a reply")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn multiplexed_proxy_rejects_cleartext_header_before_opening_upstream() {
    for flags in [
        TacacsFlags::empty(),
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
    ] {
        let provider = Arc::new(FakeConversationProvider::new(Vec::new()));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let request = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            0x1111_2222,
            1,
            flags,
            b"request-body".to_vec(),
        );
        client_stream
            .write_all(&request.header().to_bytes())
            .await
            .unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(30),
                Duration::from_secs(30),
                Some(SecretBytes::new(b"proxy-secret".to_vec())),
                Arc::clone(&provider),
            ),
        )
        .await
        .expect("cleartext header rejection must not wait for body bytes");
        assert!(matches!(
            result,
            Err(ProxyConnectionError::Downstream(error))
                if error.to_string().contains("requires body obfuscation")
        ));
        assert_eq!(provider.opened(), 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                .await
                .expect("the rejected client must close without a reply")
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn proxy_rejects_cleartext_continuation_after_obfuscated_authentication_prompt() {
    let secret = b"proxy-secret";
    let downstream_id = 0x1111_2222;
    let upstream_id = 0x3333_4444;
    let start = raw_packet(
        TacacsType::TacPlusAuthentication,
        TacacsMinorVersion::TacacsPlusMinorVerDefault,
        downstream_id,
        1,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
        b"start".to_vec(),
    )
    .to_obfuscated(secret);
    let continuation = raw_packet(
        TacacsType::TacPlusAuthentication,
        TacacsMinorVersion::TacacsPlusMinorVerDefault,
        downstream_id,
        3,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
        b"continue".to_vec(),
    );
    let prompt_body =
        authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass);
    let prompt = test_packet(TacacsType::TacPlusAuthentication, upstream_id, prompt_body.clone());
    let mut fake_session = FakeProxySession::new(upstream_id, vec![prompt]);
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
    write_packet(&mut client_stream, &start).await;
    client_stream
        .write_all(&continuation.header().to_bytes())
        .await
        .unwrap();

    let result = tokio::time::timeout(
        Duration::from_secs(1),
        proxy_connection_with_conversation(
            proxy_stream,
            Duration::from_secs(30),
            Some(SecretBytes::new(secret.to_vec())),
            &mut fake_session,
        ),
    )
    .await
    .expect("cleartext continuation rejection must not wait for its body");
    assert!(matches!(
        result,
        Err(ProxyConnectionError::Downstream(error))
            if error.to_string().contains("requires body obfuscation")
    ));
    let received = fake_session.received_packets.lock().await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].body(), b"start");
    assert_eq!(received[0].header().seq_no, 1);
    assert!(fake_session.is_complete());

    let reply = read_packet(&mut client_stream).await;
    assert!(!reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
    assert_eq!(reply.to_deobfuscated(secret).body(), &prompt_body);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
            .await
            .expect("no reply may follow the rejected continuation")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn proxy_connection_preserves_obfuscated_downstream_reply() {
    let downstream_session_id = 0x1111_2222;
    let upstream_session_id = 0x3333_4444;
    let secret = "proxy-secret";
    let cleartext_request = test_packet_with_sequence(
        TacacsType::TacPlusAccounting,
        downstream_session_id,
        1,
        TacacsFlags::empty(),
        b"request-body".to_vec(),
    );
    let request = cleartext_request.clone().to_obfuscated(secret.as_bytes());
    let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    let upstream_reply =
        test_packet(TacacsType::TacPlusAccounting, upstream_session_id, reply_body.clone());
    let mut fake_session = FakeProxySession::new(upstream_session_id, vec![upstream_reply]);
    let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

    write_packet(&mut client_stream, &request).await;

    proxy_connection_with_conversation(
        proxy_stream,
        Duration::from_secs(1),
        Some(SecretBytes::new(secret.as_bytes().to_vec())),
        &mut fake_session,
    )
    .await
    .expect("the proxy connection must complete");

    let (received_len, received_session_id, received_flags, received_body) = {
        let received_packets = fake_session.received_packets.lock().await;
        (
            received_packets.len(),
            received_packets[0].header().session_id,
            received_packets[0].header().flags,
            received_packets[0].body().to_vec(),
        )
    };
    assert_eq!(received_len, 1);
    assert_eq!(received_session_id, upstream_session_id);
    assert!(received_flags.contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
    assert_eq!(received_body, cleartext_request.body());

    let raw_downstream_reply = read_packet(&mut client_stream).await;
    assert!(!raw_downstream_reply
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
    assert_eq!(raw_downstream_reply.header().session_id, downstream_session_id);

    let downstream_reply = raw_downstream_reply.to_deobfuscated(secret.as_bytes());
    assert_eq!(downstream_reply.body(), &reply_body);
}

#[tokio::test]
async fn multiplexed_proxy_rejects_obfuscated_header_when_unobfuscated_and_strips_downstream_flags()
{
    use tokio::io::AsyncReadExt;

    for flags in [
        TacacsFlags::empty(),
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_CUSTOM_FLAG_1,
    ] {
        let provider = Arc::new(FakeConversationProvider::new(Vec::new()));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let request = raw_packet(
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x1111_2222,
            1,
            flags,
            vec![0; 16],
        );
        client_stream
            .write_all(&request.header().to_bytes())
            .await
            .unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(30),
                Duration::from_secs(30),
                None,
                Arc::clone(&provider),
            ),
        )
        .await
        .expect("header rejection must not wait for body bytes");
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
        assert_eq!(provider.opened(), 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                .await
                .expect("rejected client must close without a reply")
                .unwrap(),
            0
        );
    }

    // Also verify obfuscated CONTINUE after unobfuscated START is rejected on header alone,
    // and that downstream SINGLE_CONNECT is stripped before reaching the upstream conversation.
    let session = FakeProxySession::new(
        0x2222,
        vec![test_packet(
            TacacsType::TacPlusAuthentication,
            0x2222,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        )],
    );
    let provider = Arc::new(FakeConversationProvider::new(vec![session]));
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
            TacacsType::TacPlusAuthentication,
            0x1111,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            b"start".to_vec(),
        ),
    )
    .await;
    let prompt = read_packet(&mut client_stream).await;
    assert!(prompt
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
    let bad_continue = raw_packet(
        TacacsType::TacPlusAuthentication,
        TacacsMinorVersion::TacacsPlusMinorVerDefault,
        0x1111,
        3,
        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        vec![0; 16],
    );
    client_stream
        .write_all(&bad_continue.header().to_bytes())
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
