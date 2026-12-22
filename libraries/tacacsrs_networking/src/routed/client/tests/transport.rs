use super::*;

#[tokio::test]
async fn concurrent_bindings_share_one_connection_attempt() {
    let client = controlled_client(ControlledConnector {
        block_first: true,
        ..Default::default()
    });
    let first_client = client.clone();
    let first = tokio::spawn(async move {
        first_client
            .bind(OperationKind::Accounting, Duration::from_secs(30))
            .await
    });
    client.connector.entered.notified().await;
    let second = client.bind(OperationKind::Accounting, Duration::from_secs(30));
    tokio::pin!(second);
    assert!(futures::poll!(&mut second).is_pending());
    client.connector.release.notify_one();
    let first = first.await.unwrap().unwrap();
    let second = second.await.unwrap();
    assert!(Arc::ptr_eq(first.cached_connection(), second.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn cancelling_connect_releases_reconnect_serialization() {
    let client = controlled_client(ControlledConnector {
        block_first: true,
        ..Default::default()
    });
    {
        let pending = client.bind(OperationKind::Accounting, Duration::from_secs(30));
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
        tokio::time::timeout(Duration::from_secs(1), client.connector.entered.notified())
            .await
            .unwrap();
    }
    let binding = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(**binding.cached_connection(), 2);
}

#[tokio::test(start_paused = true)]
async fn late_connection_failure_cannot_evict_a_new_connection() {
    let client = controlled_client(ControlledConnector {
        fail_first: true,
        ..Default::default()
    });
    let slot = &client.catalog.endpoints[0];
    let failure = slot
        .acquire(
            &client.connector,
            OperationKind::Accounting,
            HOLD,
            &client.catalog,
            &AdmissionContext::current(),
        )
        .await
        .err()
        .unwrap();
    // Immediate overtake before `note_connect_failure` is blocked by backoff armed under `connect_lock`.
    assert!(client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .is_err());
    tokio::time::advance(Duration::from_millis(250)).await;
    let recovered = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    let revision = slot.circuit(OperationKind::Accounting).revision();
    let request = client.request(OperationKind::Accounting);
    client.note_connect_failure(0, OperationKind::Accounting, failure, revision, &request.state);
    let current = client
        .bind(OperationKind::Accounting, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(current.cached_connection(), recovered.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
}

#[tokio::test(start_paused = true)]
async fn detected_cached_transport_failure_retires_owner_allows_immediate_recovery_then_backs_off_on_repeat_failure(
) {
    let client = controlled_client(ControlledConnector::default());
    let binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    binding.note_success().await;
    client.connector.set_transport_failed(true);

    assert!(client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .is_err());
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(snapshot.cache_state, crate::routed::ConnectionCacheState::Draining);
    assert_eq!(
        snapshot.last_retirement.unwrap().reason,
        crate::routed::ConnectionRetirementReason::TransportFailure
    );
    // Productive connection drop permits one immediate reconnect attempt (no 30s all-cold outage),
    // while still marking all operations on hold so backup servers take precedence.
    assert!(snapshot.reconnect.allowed);
    assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
    assert!(snapshot
        .operations
        .iter()
        .all(|operation| operation.on_hold));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);

    // If the immediate replacement attempt also fails (upstream genuinely down),
    // exponential ConnectionBackoff engages immediately.
    *client.connector.refused_host.lock().unwrap() = Some("127.0.0.1".to_owned());
    assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);
    let backed_off = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        backed_off.reconnect.blocked_by,
        Some(crate::routed::ReconnectBlockReason::ConnectionBackoff)
    );
    assert_eq!(backed_off.reconnect.eligible_in, Some(Duration::from_millis(500)));
    assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 2);

    *client.connector.refused_host.lock().unwrap() = None;
    client.connector.set_transport_failed(false);
    tokio::time::advance(Duration::from_millis(500)).await;
    let replacement = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert!(!Arc::ptr_eq(binding.cached_connection(), replacement.cached_connection()));
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 3);
}

#[tokio::test(start_paused = true)]
async fn stale_cached_failure_does_not_retire_a_new_transport() {
    let client = controlled_client(ControlledConnector::default());
    let binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let slot = &client.catalog.endpoints[0];
    client.connector.set_transport_failed(true);
    let failure = slot
        .acquire(
            &client.connector,
            OperationKind::Accounting,
            HOLD,
            &client.catalog,
            &AdmissionContext::current(),
        )
        .await
        .err()
        .unwrap();

    let _replacement = client.connector.transport_source.advance();
    let request = client.request(OperationKind::Accounting);
    client.note_connect_failure(
        0,
        OperationKind::Accounting,
        failure,
        slot.circuit(OperationKind::Accounting).revision(),
        &request.state,
    );
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(snapshot.last_retirement.is_none());
    assert!(snapshot.reconnect.allowed);
    assert!(snapshot
        .operations
        .iter()
        .all(|operation| !operation.on_hold));

    let current = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert!(Arc::ptr_eq(binding.cached_connection(), current.cached_connection()));
}

#[tokio::test(start_paused = true)]
async fn cached_failure_report_does_not_apply_a_different_failure_record() {
    let client = controlled_client(ControlledConnector::default());
    let _binding = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let slot = &client.catalog.endpoints[0];
    client.connector.set_transport_failed(true);
    let failure = slot
        .acquire(
            &client.connector,
            OperationKind::Accounting,
            HOLD,
            &client.catalog,
            &AdmissionContext::current(),
        )
        .await
        .err()
        .unwrap();

    let replacement = crate::TransportEpoch::default().advance();
    *client.connector.transport_failure.lock().unwrap() = Some(replacement);
    let request = client.request(OperationKind::Accounting);
    client.note_connect_failure(
        0,
        OperationKind::Accounting,
        failure,
        slot.circuit(OperationKind::Accounting).revision(),
        &request.state,
    );
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert!(snapshot.last_retirement.is_none());
    assert!(snapshot
        .operations
        .iter()
        .all(|operation| !operation.on_hold));

    assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
    assert_eq!(
        client
            .endpoint_diagnostics(HOLD)
            .next()
            .unwrap()
            .last_retirement
            .unwrap()
            .reason,
        crate::routed::ConnectionRetirementReason::TransportFailure
    );
}

#[tokio::test]
async fn binding_created_before_cached_failure_reports_the_failed_transport() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::new(
        "native",
        PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let client = RoutedClient::new(vec![endpoint]);
    let first = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let _active = first
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let pending = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();

    drop(peer);
    tokio::time::timeout(Duration::from_secs(2), async {
        while first
            .cached_connection()
            .transport_failure_origin()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the active transport failure must be recorded");
    let observation = pending.observe_failure(crate::RequestDeadline::after(HOLD).unwrap());
    assert!(pending
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .is_err());
    observation.fail();

    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        snapshot.last_retirement.unwrap().reason,
        crate::routed::ConnectionRetirementReason::TransportFailure
    );
    assert_eq!(
        snapshot.reconnect.blocked_by,
        Some(crate::routed::ReconnectBlockReason::ConnectionBackoff)
    );
    assert!(snapshot
        .operations
        .iter()
        .all(|operation| operation.on_hold));
}

#[tokio::test]
async fn native_cached_transport_failure_is_retired_without_an_attempt_report() {
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::accounting::request::AccountingRequest;
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::{
        TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationMethod,
        TacacsAuthenticationService, TacacsAuthenticationType, TacacsFlags,
    };
    use tacacsrs_protocol::exchange::accounting::AccountingExchange;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};
    use crate::{PacketReader, PacketReadResult, PacketWriter, PacketWriteResult, RequestDeadline};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::new(
        "native",
        PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let reader = PacketReader::new(None);
        let PacketReadResult::Success(request) = reader.read_packet(&mut stream).await else {
            panic!("the initial request must decode");
        };
        let body = AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            server_msg: String::new(),
            data: String::new(),
        }
        .to_bytes()
        .unwrap();
        let mut header = request.header().clone();
        header.seq_no += 1;
        header.flags =
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
        header.length = u32::try_from(body.len()).unwrap();
        assert!(matches!(
            PacketWriter::new(None)
                .write_packet(&mut stream, Packet::new(header, body).unwrap())
                .await,
            PacketWriteResult::Success
        ));
        assert!(matches!(reader.read_packet(&mut stream).await, PacketReadResult::Success(_)));
    });
    let exchange = AccountingExchange::new(AccountingRequest {
        flags: TacacsAccountingFlags::START,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNotSet,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
        user: "cache-test".to_owned(),
        port: "test".to_owned(),
        rem_address: "127.0.0.1".to_owned(),
        args: vec!["task_id=cache-test".to_owned()],
    })
    .unwrap();
    let client = RoutedClient::new(vec![endpoint]);
    let first = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    first
        .attempt()
        .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
        .await
        .unwrap();
    first.note_success().await;
    let failed = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert!(failed
        .attempt()
        .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
        .await
        .is_err());
    peer.await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while failed
            .cached_connection()
            .transport_failure_origin()
            .is_none()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the shared driver must record the transport failure");

    assert!(client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .is_err());
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        snapshot.last_retirement.unwrap().reason,
        crate::routed::ConnectionRetirementReason::TransportFailure
    );
    // Productive session prior to drop grants one immediate recovery ticket while holding circuits.
    assert!(snapshot.reconnect.allowed);
    assert_eq!(snapshot.reconnect.consecutive_connect_failures, 1);
    assert!(snapshot
        .operations
        .iter()
        .all(|operation| operation.on_hold));
    assert!(failed
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .is_err());
    // Follow-up bind adopts lazy replacement generation 2; dialing the closed listener
    // fails and enters exponential ConnectionBackoff.
    let replacement = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert!(replacement
        .attempt()
        .execute_classified_until(&exchange, RequestDeadline::after(HOLD).unwrap())
        .await
        .is_err());
    replacement
        .observe_failure(RequestDeadline::after(HOLD).unwrap())
        .fail();
    let after_retry = client.endpoint_diagnostics(HOLD).next().unwrap();
    assert_eq!(
        after_retry.reconnect.blocked_by,
        Some(crate::routed::ReconnectBlockReason::ConnectionBackoff)
    );
}

#[tokio::test(start_paused = true)]
async fn delayed_server_deadline_on_isolated_sibling_does_not_open_circuit_or_detach_primary() {
    let client = distinct_pair();
    let bound_primary = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    bound_primary.note_success().await;

    let _ = client.connector.transport_source.advance();
    // Allocate a sibling origin in the same epoch and mark it as an isolated member failure!
    let sibling_origin = client
        .connector
        .transport_source
        .sibling_origin()
        .expect("generation is open");
    sibling_origin.mark_isolated_member_failure();

    // Simulate delayed `ServerDeadline` polls across multiple operations on that dead isolated sibling!
    for op in [
        OperationKind::Authentication,
        OperationKind::Authorization,
        OperationKind::Accounting,
    ] {
        let bound = client.bind(op, HOLD).await.unwrap();
        bound.attempt().set_origin_override(sibling_origin.clone());
        let deadline = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let res = bound
            .run_exchange_deadlines(
                deadline,
                deadline,
                crate::routed::classify_anyhow_exchange_error,
                |_| std::future::pending::<anyhow::Result<()>>(),
            )
            .await;
        assert!(res.is_err());
    }

    // Neither any operation circuit nor the primary generation may be detached!
    for op in OperationKind::ALL {
        assert_eq!(client.circuit_open("primary", op), Some(false));
        assert_eq!(client.active_endpoint(op).await.unwrap().name(), "primary");
    }
    assert_eq!(client.connector.retired.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn custom_connector_advancing_epoch_on_close_does_not_deadlock() {
    #[derive(Clone, Default)]
    struct EpochAdvancingConnector {
        epoch: crate::TransportEpoch,
    }
    struct EpochAttempt(crate::TransportOrigin);
    impl crate::routed::EndpointAttempt for EpochAttempt {
        fn observed_transport(&self) -> Option<crate::ObservedTransport> {
            Some(crate::ObservedTransport {
                origin: self.0.clone(),
                phase: crate::TransportPhase::Session,
            })
        }
    }
    #[async_trait]
    impl crate::routed::EndpointConnector for EpochAdvancingConnector {
        type Connection = usize;
        type Attempt = EpochAttempt;

        async fn connect(
            &self,
            _endpoint: PreparedEndpoint,
            _operation: OperationKind,
        ) -> anyhow::Result<Arc<Self::Connection>> {
            let _ = self.epoch.advance();
            Ok(Arc::new(1))
        }
        async fn retire(&self, _connection: &Self::Connection) {}
        fn transport_failure_origin(
            &self,
            _connection: &Self::Connection,
        ) -> Option<crate::TransportOrigin> {
            None
        }
        fn shared_transport_epoch(&self, _connection: &Self::Connection) -> Option<u64> {
            Some(1)
        }
        fn start_attempt(&self, _connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
            let origin = self.epoch.current_origin();
            origin.confirm_shared();
            Arc::new(EpochAttempt(origin))
        }
        fn close(&self, _connection: &Self::Connection) {
            // Previously deadlocked if called while `TransportOrigin::with_current` held `epoch`'s mutex!
            let _ = self.epoch.advance();
        }
        async fn close_and_join(
            &self,
            _connection: &Self::Connection,
            _deadline: crate::RequestDeadline,
        ) -> anyhow::Result<()> {
            let _ = self.epoch.advance();
            Ok(())
        }
    }

    let endpoint = Endpoint::new(
        "primary",
        PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let client = RoutedClient::with_connector(vec![endpoint], EpochAdvancingConnector::default());
    let bound = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    let dl = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    // Reporting TransportFailure invokes `invalidate_failure` under `origin.with_current(...)`
    // and then detaches + calls `connector.close(...)`. Must never deadlock!
    bound.observe_failure(dl).fail();
}
