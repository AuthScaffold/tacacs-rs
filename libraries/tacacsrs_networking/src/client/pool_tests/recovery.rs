use super::*;

#[tokio::test]
async fn first_reply_fault_is_joined() {
    use tokio::io::AsyncWriteExt as _;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TacacsClient::from_prepared(PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    ));
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert!(matches!(
            PacketReader::new(None).read_packet(&mut stream).await,
            PacketReadResult::Success(_)
        ));
        stream.write_all(&[0xff; 12]).await.unwrap();
    });
    let mut conversation = client.open_conversation().await.unwrap();
    assert!(conversation
        .round_trip(accounting_packet(conversation.session_id().unwrap()))
        .await
        .is_err());
    peer.await.unwrap();
    let error = client
        .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .expect_err("first-reply failure escaped driver ownership");
    assert!(error.is::<crate::connection::failure::ConnectionFailure>());
}

#[tokio::test]
async fn protocol_eviction_keeps_the_driver_join_owned() {
    use tokio::io::AsyncWriteExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    );
    let (fault, inject_fault) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let PacketReadResult::Success(request) =
            PacketReader::new(None).read_packet(&mut stream).await
        else {
            panic!("expected warmup request")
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
        header.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
        header.length = u32::try_from(body.len()).unwrap();
        let _ = PacketWriter::new(None)
            .write_packet(&mut stream, Packet::new(header, body).unwrap())
            .await;
        inject_fault.await.unwrap();
        stream.write_all(&[0xff; 12]).await.unwrap();
    });
    let client = TacacsClient::connect_prepared(endpoint).await.unwrap();
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let connection = std::sync::Arc::downgrade(&client.shared_connection.current().await.unwrap());
    fault.send(()).unwrap();
    peer.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while connection
            .upgrade()
            .is_some_and(|conn| !conn.driver_finished())
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let error = client
        .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .expect_err("protocol eviction discarded the driver's join result");
    assert!(crate::connection::failure::ConnectionFailure::is_delivered(&error));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_fences_scale_out_and_pruner_task_registration() {
    for pruner in [false, true] {
        let (client, server) = warm_client().await;
        let client = std::sync::Arc::new(client);
        let (setup_ready, setup_reached) = oneshot::channel();
        let (resume_setup, paused_setup) = oneshot::channel();
        client
            .pool_tasks
            .lock()
            .unwrap()
            .hooks
            .scale_out_result_pause = Some((setup_ready, paused_setup));
        let (at_registration, registration_reached) = oneshot::channel();
        let (resume_registration, paused_registration) = std::sync::mpsc::channel();
        let pause: Box<dyn FnOnce() + Send> = Box::new(move || {
            let _ = at_registration.send(());
            paused_registration
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        });
        let publisher = if pruner {
            client.maybe_spawn_scale_out();
            setup_reached.await.unwrap();
            client.pool_tasks.lock().unwrap().hooks.registration_pause = Some(pause);
            resume_setup.send(()).unwrap();
            None
        } else {
            client.pool_tasks.lock().unwrap().hooks.registration_pause = Some(pause);
            let owner = client.clone();
            Some((tokio::task::spawn_blocking(move || owner.maybe_spawn_scale_out()), resume_setup))
        };
        registration_reached.await.unwrap();
        let mut closing = Box::pin(
            client.close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap()),
        );
        if pruner {
            assert!(futures::poll!(&mut closing).is_pending());
            assert!(client.lifecycle.ensure_open().is_err());
            drop(closing);
            assert_eq!(
                client.pool_tasks.lock().unwrap().tasks.len(),
                1,
                "a cancelled join discarded ownership of its running task"
            );
            resume_registration.send(()).unwrap();
            client
                .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
                .await
                .unwrap();
        } else {
            closing.await.unwrap();
            resume_registration.send(()).unwrap();
        }
        if let Some((publisher, _resume_setup)) = publisher {
            publisher.await.unwrap();
        }
        let late_tasks = client.pool_tasks.lock().unwrap().tasks.len();
        client
            .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
        server.abort();
        assert_eq!(late_tasks, 0, "a task registered after close-and-join drained its owners");
    }
}

#[tokio::test(start_paused = true)]
async fn background_setup_timeout_is_server_authoritative() {
    struct ExpireDuringPoll;
    impl crate::ConnectionGuard for ExpireDuringPoll {
        fn check_destination(&self, _: std::net::SocketAddr) -> anyhow::Result<()> {
            let mut advance = std::pin::pin!(tokio::time::advance(Duration::from_secs(6)));
            let mut context = Context::from_waker(futures::task::noop_waker_ref());
            assert!(advance.as_mut().poll(&mut context).is_pending());
            anyhow::bail!("fixture transport poll ended after its deadline")
        }
        fn check_connected(
            &self,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }
    let (mut client, server) =
        warm_client_with_options(ConnectOptions::default().with_timeout(Duration::from_secs(5)))
            .await;
    client.endpoint = client
        .endpoint
        .clone()
        .with_connection_guard(ExpireDuringPoll);
    client.maybe_spawn_scale_out();
    while client.pool_tasks.lock().unwrap().dialling() {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        client.endpoint.counters().snapshot().connection_timeouts,
        1,
        "a background server timeout was recorded as caller cancellation"
    );
    assert!(client
        .shared_connection
        .current_transport_failure_origin()
        .is_none());
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn unbound_capacity_timeout_opens_and_rearms_only_its_operation() {
    use crate::routed::{Endpoint, EndpointAttempt, RoutedClient, classify_anyhow_exchange_error};

    let options = ConnectOptions::default()
        .with_pool_options(crate::PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap());
    let (primary, primary_server) = cold_client(options, true).await;
    let (backup, backup_server) = cold_client(ConnectOptions::default(), true).await;
    let budget = primary.endpoint.socket_budget();
    let routed = RoutedClient::new(vec![
        Endpoint::new("primary", primary.endpoint.clone(), OperationKind::ALL),
        Endpoint::new("backup", backup.endpoint.clone(), OperationKind::ALL),
    ]);
    let interval = Duration::from_secs(30);
    let warm = routed
        .bind(OperationKind::Accounting, interval)
        .await
        .unwrap();
    warm.attempt()
        .execute_classified_until(
            &operation().exchange().unwrap(),
            RequestDeadline::after(interval).unwrap(),
        )
        .await
        .unwrap();
    warm.note_success().await;
    let holder = routed
        .bind(OperationKind::Accounting, interval)
        .await
        .unwrap();
    let mut held = holder
        .attempt()
        .open_conversation_for(
            OperationKind::Accounting,
            RequestDeadline::after(interval).unwrap().into(),
        )
        .await
        .unwrap();
    for recovery in [false, true] {
        if recovery {
            tokio::time::advance(interval + Duration::from_secs(1)).await;
        }
        budget.clamp_dynamic_max(1, tokio::time::Instant::now());
        let waiting = routed
            .bind(OperationKind::Accounting, interval)
            .await
            .unwrap();
        assert_eq!(waiting.endpoint().name(), "primary");
        let result = waiting
            .run_exchange_deadlines(
                RequestDeadline::after(interval).unwrap(),
                RequestDeadline::after(Duration::from_secs(1)).unwrap(),
                classify_anyhow_exchange_error,
                |deadline| {
                    waiting
                        .attempt()
                        .open_conversation_for(OperationKind::Accounting, deadline)
                },
            )
            .await;
        assert!(matches!(result, Err(_) | Ok(Err(_))));
        assert!(waiting.attempt().observed_transport().is_none());
        let state = routed.endpoint_diagnostics(interval).next().unwrap();
        assert!(
            state.operations[OperationKind::Accounting.index()].on_hold,
            "authoritative capacity timeout was discarded without a transport origin"
        );
        assert!(state.operations[OperationKind::Accounting.index()]
            .recovery_eligible_in
            .is_some_and(|remaining| remaining > Duration::ZERO));
        assert!(!state.operations[OperationKind::Authentication.index()].on_hold);
        assert!(state.last_retirement.is_none());
        let next = routed
            .bind(OperationKind::Accounting, interval)
            .await
            .unwrap();
        assert_eq!(next.endpoint().name(), "backup");
    }
    held.complete().await;
    primary_server.abort();
    backup_server.abort();
}

#[tokio::test(start_paused = true)]
async fn watchdog_preflight_obeys_the_server_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default()
            .with_timeout(Duration::from_secs(1))
            .with_preflight(crate::ConnectPreflight::AccountingWatchdog),
    );
    let attempt = tokio::spawn(TacacsClient::connect_prepared(endpoint));
    let (mut peer, _) = listener.accept().await.unwrap();
    assert!(matches!(
        PacketReader::new(None).read_packet(&mut peer).await,
        PacketReadResult::Success(_)
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    let result = tokio::time::timeout(Duration::from_millis(10), attempt)
        .await
        .expect("WATCHDOG reply wait ignored the configured server timeout")
        .unwrap();
    let error = result.err().expect("an unanswered preflight must fail");
    assert_eq!(crate::classify_exchange_fault(&error), tacacsrs_logging::FaultCode::ServerTimeout);
}

#[tokio::test(start_paused = true)]
async fn watchdog_preflight_timeout_fails_over_and_records_reconnect_backoff() {
    use crate::routed::{Endpoint, RoutedClient};

    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (backup, server) = cold_client(ConnectOptions::default(), true).await;
    let options = ConnectOptions::default()
        .with_timeout(Duration::from_secs(1))
        .with_preflight(crate::ConnectPreflight::AccountingWatchdog);
    let endpoints = [
        ("primary", primary.local_addr().unwrap().try_into().unwrap()),
        ("backup", backup.endpoint.address().clone()),
    ]
    .map(|(name, address)| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(address, PreparedTransport::Tcp, true, None, options.clone()),
            OperationKind::ALL,
        )
    });
    let routed = std::sync::Arc::new(RoutedClient::new(Vec::from(endpoints)));
    let request_client = routed.clone();
    let bind = tokio::spawn(async move {
        request_client
            .bind(OperationKind::Authentication, Duration::from_secs(30))
            .await
    });
    let (mut peer, _) = primary.accept().await.unwrap();
    assert!(matches!(
        PacketReader::new(None).read_packet(&mut peer).await,
        PacketReadResult::Success(_)
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    let bound = tokio::time::timeout(Duration::from_secs(1), bind)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(bound.endpoint().name(), "backup");
    let primary = routed
        .endpoint_diagnostics(Duration::from_secs(30))
        .next()
        .unwrap();
    assert_eq!(primary.reconnect.consecutive_connect_failures, 1);
    server.abort();
}

#[tokio::test]
async fn pruner_cannot_consume_a_failed_dials_failure_evidence() {
    struct RejectDial;
    impl crate::ConnectionGuard for RejectDial {
        fn check_destination(&self, _: std::net::SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("injected sibling setup failure")
        }
        fn check_connected(
            &self,
            _: std::net::SocketAddr,
            _: std::net::SocketAddr,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }
    let (mut client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let _active = client.create_session().await.unwrap();
    client.endpoint = client.endpoint.clone().with_connection_guard(RejectDial);
    let (observed, reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client
        .pool_tasks
        .lock()
        .unwrap()
        .hooks
        .scale_out_result_pause = Some((observed, resumed));
    client.maybe_spawn_scale_out();
    reached.await.unwrap();
    server.abort();
    let _ = server.await;
    primary.wait_driver_exited().await;
    assert!(primary.transport_origin().is_isolated_member_failure());
    assert!(client
        .shared_connection
        .current_transport_failure_origin()
        .is_none());
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(1)
    );
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while client.pool_tasks.lock().unwrap().dialling() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        client
            .shared_connection
            .current_transport_failure_origin()
            .is_some(),
        "the pruner consumed the evidence needed to attribute a failed recovery dial"
    );
}

#[tokio::test(start_paused = true)]
async fn publication_cannot_lose_pruner_ownership() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, first_tick) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    client.pool_tasks.lock().unwrap().hooks.prune_pause = Some((observed, paused));
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(first_tick.await.unwrap(), 1);
    assert!(client.pool_tasks.lock().unwrap().pruner_running);

    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, next_tick) = oneshot::channel();
    let (finish, paused) = oneshot::channel();
    client.pool_tasks.lock().unwrap().hooks.prune_pause = Some((observed, paused));
    resume.send(()).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(20)).await;
    let next = tokio::time::timeout(Duration::from_secs(6), next_tick).await;
    assert!(next.is_ok(), "publication raced pruner exit and left the pool without maintenance");
    assert_eq!(next.unwrap().unwrap(), 1);
    let _ = finish.send(());
    server.abort();
}
