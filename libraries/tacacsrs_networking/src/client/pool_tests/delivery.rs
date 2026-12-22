use super::*;

#[tokio::test]
async fn warm_activation_runs_outside_the_pool_turn_lock() {
    let (client, server) = warm_client().await;
    let scheduler = client.turn_scheduler.clone();
    let _session = crate::admission::check_activation(
        move || {
            assert!(
                scheduler.turn_lock_available(),
                "admission accounting nested under the turn lock"
            );
        },
        client.open_conversation(),
    )
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn closed_reserved_socket_reenters_paid_fifo_for_a_live_sibling() {
    retry_after_member_loss(false).await;
}

#[tokio::test]
async fn unsent_discovery_reenters_paid_fifo_before_single_connect_confirmation() {
    retry_after_member_loss(true).await;
}

async fn retry_after_member_loss(discovery: bool) {
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use crate::admission::{DispatchScheduler, notify_wire_slot_acquired};
    use crate::routed::{Endpoint, RoutedClient};

    let (template, server) = cold_client(ConnectOptions::default(), true).await;
    let op = OperationKind::Accounting;
    let routed = RoutedClient::new(vec![Endpoint::new("only", template.endpoint.clone(), [op])]);
    assert_eq!(routed.scheduled_attempt_limit(op), 2);
    let timeout = Duration::from_secs(5);
    let warm = routed.bind(op, timeout).await.unwrap();
    let client = warm.cached_connection();
    let exchange = operation().exchange().unwrap();
    client.execute(&exchange).await.unwrap();
    let primary = client.shared_connection.current().await.unwrap();
    let _slot = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let (stream, peer) = tokio::io::duplex(64);
    let cache = &client.shared_connection;
    let origin = cache.begin_sibling_transport().unwrap();
    let sibling = Arc::new(crate::connection::MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(cache),
        Arc::downgrade(&client.single_connection_state),
        origin.clone(),
        crate::PoolOptions::default(),
        timeout,
        None,
    ));
    let (reader, writer) = tokio::io::split(stream);
    sibling.run_with_halves(reader, writer);
    let publish = || async {
        let mut dial = cache.begin_sibling_dial(&origin);
        assert!(
            cache
                .publish_scale_out_if_current(
                    cache.generation(),
                    Arc::clone(&sibling),
                    &client.endpoint.socket_budget(),
                    &mut dial,
                    || {}
                )
                .await
        );
    };
    if discovery {
        publish().await;
    }
    let rate = NonZeroU32::new(1).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let deadline = RequestDeadline::after(timeout).unwrap();
    let permit = scheduler
        .queue(op)
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let request = routed.request(op);
    permit
        .scope_wire_activation(async {
            let first = scheduler
                .dispatch(op, deadline, true, request.bind(timeout))
                .await
                .unwrap()
                .unwrap();
            notify_wire_slot_acquired();
            let (failed, survivor) = if discovery {
                assert_eq!(sibling.pool_selection_metrics().load, 1);
                assert!(origin.shared_epoch().is_none());
                drop(peer);
                (&sibling, &primary)
            } else {
                publish().await;
                server.abort();
                (&primary, &sibling)
            };
            tokio::time::timeout(timeout, failed.wait_driver_exited())
                .await
                .unwrap();
            assert!(failed.transport_origin().is_isolated_member_failure());
            let failure = first
                .run_exchange_deadlines(
                    deadline,
                    deadline,
                    crate::FixedExchangeError::exchange_failure,
                    |dl| first.attempt().execute_classified_until(&exchange, dl),
                )
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(failure.transmission_state(), crate::TransmissionState::NotSent);
            drop(first);
            assert!(
                request.has_untried(),
                "the failed member must not exclude its healthy sibling"
            );
            let replacement = scheduler
                .dispatch(op, deadline, false, request.bind(timeout))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(replacement.index(), 0);
            assert_eq!(survivor.pool_selection_metrics().load, 1);
            if discovery {
                replacement
                    .attempt()
                    .execute_classified_until(&exchange, deadline)
                    .await
                    .unwrap();
            }
        })
        .await;
    server.abort();
}

#[tokio::test]
async fn cold_and_dedicated_grants_remain_unsent_until_submission() {
    for pooled in [false, true] {
        for server_first in [false, true] {
            check_pre_submission_expiry(pooled, server_first).await;
        }
    }
}

async fn check_pre_submission_expiry(pooled: bool, server_first: bool) {
    use crate::routed::{Endpoint, EndpointAttempt as _, RoutedClient};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        pooled,
        None,
        ConnectOptions::default(),
    );
    let op = OperationKind::Accounting;
    let routed = RoutedClient::new(vec![Endpoint::new("only", endpoint, [op])]);
    let timeout = Duration::from_secs(5);
    let caller = RequestDeadline::after(timeout).unwrap();
    let budget = OperationQueueBudget::new(1);
    let permit = budget
        .reserve(caller)
        .unwrap()
        .into_dispatch_permit(caller)
        .unwrap();
    let bound = permit
        .scope_wire_activation(routed.bind(op, timeout))
        .await
        .unwrap();
    let unrelated = OperationQueueBudget::new(1);
    let other = unrelated
        .reserve(caller)
        .unwrap()
        .into_dispatch_permit(caller)
        .unwrap();
    let mut conversation = other
        .scope_wire_activation(bound.attempt().open_conversation_for(op, caller.into()))
        .await
        .unwrap();
    assert_eq!(budget.snapshot().active, 1);
    assert_eq!(unrelated.snapshot().queued, 1);
    let (peer, _) = listener.accept().await.unwrap();
    let expired = RequestDeadline::at(tokio::time::Instant::now());
    let (caller, server) = if server_first {
        (caller, expired)
    } else {
        (expired, caller)
    };
    let packet = accounting_packet(conversation.session_id().unwrap());
    let result = bound
        .run_exchange_deadlines(
            caller,
            server,
            crate::routed::classify_anyhow_exchange_error,
            |dl| conversation.round_trip_until(packet, dl),
        )
        .await;
    assert_eq!(result.unwrap_err().is_server_authoritative(), server_first);
    assert_eq!(
        bound.attempt().observed_transport().unwrap().phase,
        crate::TransportPhase::Connected
    );
    assert_eq!(routed.circuit_open("only", op), Some(server_first));
    let snapshot = routed.endpoint_diagnostics(timeout).next().unwrap();
    assert!(snapshot.operations[op.index()].recent_failure.is_none());
    assert_eq!(peer.try_read(&mut [0; 12]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    conversation.complete().await;
}

#[tokio::test]
async fn typed_exchange_expiring_after_setup_is_not_sent() {
    let (client, server) = cold_client(ConnectOptions::default(), true).await;
    let observation = crate::TransportObservation::default();
    let crate::client::DispatchCapacity::Granted(grant) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("expected a cold setup grant");
    };
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let session = client
        .open_grant(
            grant,
            deadline.into(),
            &observation,
            &crate::admission::AdmissionContext::current(),
        )
        .await
        .unwrap();
    let expired = RequestDeadline::at(tokio::time::Instant::now());
    let failure = crate::client::execute_session_until(
        session,
        &operation().exchange().unwrap(),
        expired.into(),
    )
    .await
    .unwrap_err();
    assert_eq!(failure.transmission_state(), crate::TransmissionState::NotSent);
    assert_eq!(observation.observed().unwrap().phase, crate::TransportPhase::Connected);
    server.abort();
}

#[tokio::test]
async fn cold_and_dedicated_writes_are_no_longer_unsent_when_the_peer_receives_them() {
    use crate::routed::{Endpoint, EndpointAttempt as _, RoutedClient};

    for pooled in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            PreparedTransport::Tcp,
            pooled,
            None,
            ConnectOptions::default(),
        );
        let op = OperationKind::Accounting;
        let routed = RoutedClient::new(vec![Endpoint::new("only", endpoint, [op])]);
        let timeout = Duration::from_secs(5);
        let deadline = RequestDeadline::after(timeout).unwrap();
        let bound = routed.bind(op, timeout).await.unwrap();
        let mut conversation = bound
            .attempt()
            .open_conversation_for(op, deadline.into())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let packet = accounting_packet(conversation.session_id().unwrap());
        let mut exchange = Box::pin(conversation.round_trip_until(packet, deadline));
        let reader = PacketReader::new(None);
        tokio::select! {
            result = &mut exchange => panic!("exchange finished without a reply: {result:?}"),
            packet = reader.read_packet(&mut peer) => assert!(matches!(packet, PacketReadResult::Success(_))),
        }
        drop(peer);
        let failure = exchange.await.unwrap_err();
        assert!(!failure.is::<crate::PacketNotSent>());
        assert_eq!(
            bound.attempt().observed_transport().unwrap().phase,
            crate::TransportPhase::Session
        );
    }
}

#[tokio::test]
async fn consumed_grant_cannot_fall_back_to_direct_acquisition() {
    use crate::routed::{Endpoint, RoutedClient};
    let (template, server) = cold_client(ConnectOptions::default(), true).await;
    let op = OperationKind::Accounting;
    let timeout = Duration::from_secs(5);
    let routed = RoutedClient::new(vec![Endpoint::new("only", template.endpoint.clone(), [op])]);
    let warm = routed.bind(op, timeout).await.unwrap();
    let exchange = operation().exchange().unwrap();
    warm.cached_connection().execute(&exchange).await.unwrap();
    let member = warm
        .cached_connection()
        .shared_connection
        .current()
        .await
        .unwrap();
    for expired in [false, true] {
        let dl = RequestDeadline::after(timeout).unwrap();
        let permit = OperationQueueBudget::new(1)
            .reserve(dl)
            .unwrap()
            .into_dispatch_permit(dl)
            .unwrap();
        let binding = permit
            .scope_wire_activation(routed.bind(op, timeout))
            .await
            .unwrap();
        let attempt = binding.attempt();
        assert_eq!(member.pool_selection_metrics().load, 1);
        let first = if expired {
            RequestDeadline::after(Duration::ZERO).unwrap()
        } else {
            dl
        };
        let opened = attempt.open_conversation(first.into()).await;
        assert_eq!(opened.is_err(), expired);
        drop(opened);
        let err = attempt
            .execute_classified_until(&exchange, dl)
            .await
            .unwrap_err();
        assert_eq!(err.transmission_state(), crate::TransmissionState::NotSent);
        assert_eq!(member.pool_selection_metrics().load, 0);
    }
    server.abort();
}

#[tokio::test]
async fn warm_grant_is_not_a_submitted_exchange_until_the_first_packet() {
    let (client, server) = warm_client().await;
    let observation = crate::TransportObservation::default();
    let crate::client::DispatchCapacity::Granted(grant @ crate::client::DispatchGrant::Shared(_)) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("expected a session on the warm socket");
    };
    let expired = RequestDeadline::at(tokio::time::Instant::now());
    assert!(client
        .open_grant(
            grant,
            expired.into(),
            &observation,
            &crate::admission::AdmissionContext::current()
        )
        .await
        .is_err());
    assert_eq!(observation.observed().unwrap().phase, crate::TransportPhase::Connected);

    let observation = crate::TransportObservation::default();
    let crate::client::DispatchCapacity::Granted(grant) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("the expired grant must release its reservation");
    };
    let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let session = client
        .open_grant(
            grant,
            deadline.into(),
            &observation,
            &crate::admission::AdmissionContext::current(),
        )
        .await
        .unwrap();
    assert_eq!(observation.observed().unwrap().phase, crate::TransportPhase::Connected);
    session
        .round_trip_until(accounting_packet(session.session_id()), Some(deadline.into()))
        .await
        .unwrap();
    assert_eq!(observation.observed().unwrap().phase, crate::TransportPhase::Session);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn unsent_packet_does_not_increment_receive_timeouts() {
    let conn = std::sync::Arc::new(
        crate::connection::MultiplexedConnection::new_single_connect_confirmed(None, None),
    );
    let counters = crate::ServerCounters::default();
    let session = crate::session::ClientSession::shared(conn.create_session().unwrap())
        .with_counters(counters.clone());
    let mut conversation = crate::ClientConversation::new(session);
    let deadline = crate::ExchangeDeadline::for_server(
        RequestDeadline::after(Duration::from_secs(1)).unwrap(),
    );
    let error = conversation
        .round_trip_until(accounting_packet(conversation.session_id().unwrap()), deadline)
        .await
        .unwrap_err();
    assert!(error.is::<crate::PacketNotSent>());
    assert_eq!(
        counters.snapshot().diagnostics.receive_timeouts,
        0,
        "unsent packet counted as a missing reply"
    );
}
