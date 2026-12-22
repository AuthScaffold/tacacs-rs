//! Tests for ingress and request statistics that the raw proxy records.

use super::*;

#[tokio::test]
async fn accounting_ingress_distinguishes_upstream_error_from_synthesized_error() {
    for status in [
        Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
        Some(TacacsAccountingStatus::TacPlusAcctStatusError),
        None,
    ] {
        let sessions = status
            .map(|status| {
                FakeProxySession::new(
                    10,
                    vec![test_packet(
                        TacacsType::TacPlusAccounting,
                        10,
                        accounting_reply_body(status),
                    )],
                )
            })
            .into_iter()
            .collect();
        let provider = Arc::new(FakeConversationProvider::new(sessions));
        let (mut peer, stream) = tokio::io::duplex(256);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::empty(),
                Vec::new(),
            ),
        )
        .await;
        let reply = read_packet(&mut peer).await;
        proxy.await.unwrap().unwrap();
        assert_eq!(
            AccountingReply::status_from_packet(&reply),
            Some(status.unwrap_or(TacacsAccountingStatus::TacPlusAcctStatusError) as u8)
        );
        let row = &provider.ingress.snapshot().service_operations[5];
        assert_eq!(row.requests, 1);
        assert_eq!(row.in_flight, 0);
        assert_eq!(
            row.successes,
            u64::from(status == Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess))
        );
        assert_eq!(
            row.protocol_errors,
            u64::from(status == Some(TacacsAccountingStatus::TacPlusAcctStatusError))
        );
        assert_eq!(row.execution_failures, u64::from(status.is_none()));
        assert_eq!(row.local_error_replies, Some(u64::from(status.is_none())));
    }
}

#[tokio::test]
async fn native_proxy_statistics_do_not_count_local_errors_as_upstream_replies() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for eligible in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut server = tacacsrs_config::TacacsPlusServerBuilder::new(
                "fixture",
                crate::runtime::REQUIRED_SERVER_TYPES,
                address.ip().to_string(),
                address.port(),
            )
            .build();
            if !eligible {
                server.server_type = tacacsrs_config::TacacsPlusServerType::AUTHENTICATION;
            }
            let manager = Arc::new(UpstreamManager::new(
                vec![server],
                crate::upstream::NetworkUpstreamConnector::new(
                    crate::runtime::ProxyLoopGuard::new(None),
                    Default::default(),
                )
                .erased(),
                Duration::from_secs(30),
                crate::runtime::RuntimeHealthPublisher::new(crate::EnabledServices::TACACS_PROXY),
            ));
            let bridge = UpstreamBridge::new(Arc::clone(&manager));
            let (mut client, stream) = tokio::io::duplex(1024);
            let upstream = async {
                if eligible {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request = read_packet(&mut stream).await;
                    write_packet(
                        &mut stream,
                        &test_packet(
                            TacacsType::TacPlusAccounting,
                            request.header().session_id,
                            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusError),
                        ),
                    )
                    .await;
                }
            };
            let caller = async {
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
                let reply = read_packet(&mut client).await;
                assert_eq!(
                    AccountingReply::status_from_packet(&reply),
                    Some(TacacsAccountingStatus::TacPlusAcctStatusError as u8)
                );
            };
            let (result, (), ()) = tokio::join!(
                bridge.handle_connection(stream, "isolated-test".into(), Duration::from_secs(300)),
                upstream,
                caller,
            );
            result.unwrap();
            let statistics = manager.statistics();
            assert_eq!(statistics.servers[0].statistics.errors_received, u64::from(eligible));
            let row = &statistics.local_ingress.unwrap().service_operations[5];
            assert_eq!(row.requests, 1);
            assert_eq!(row.protocol_errors, u64::from(eligible));
            assert_eq!(row.execution_failures, u64::from(!eligible));
            assert_eq!(row.local_error_replies, Some(u64::from(!eligible)));
            assert_eq!(row.in_flight, 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn proxy_request_deadline_records_one_failed_logical_request() {
    let provider =
        Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(10, Vec::new()).with_stall_after_replies()
        ]));
    let (mut client, stream) = tokio::io::duplex(1024);
    let proxy = tokio::spawn(proxy_multiplexed_connection(
        stream,
        Duration::from_secs(60),
        Duration::from_secs(60),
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
    let reply = read_packet(&mut client).await;
    proxy.await.unwrap().unwrap();
    assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
    let row = &provider.ingress.snapshot().service_operations[5];
    assert_eq!(row.requests, 1);
    assert_eq!(row.execution_failures, 1);
    assert_eq!(row.local_error_replies, Some(1));
    assert_eq!(row.protocol_errors, 0);
    assert_eq!(row.in_flight, 0);
}
