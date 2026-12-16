use std::future::Future;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{TacacsAccountingStatus, TacacsFlags};
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::operations::AccountingOperation;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::admission::OperationQueueBudget;
use crate::routed::OperationKind;
use crate::single_connect::PooledAcquire;
use crate::{
    ConnectOptions, PacketReadResult, PacketReader, PacketWriter, PreparedEndpoint,
    PreparedTransport, RequestDeadline,
};

use super::TacacsClient;

fn operation() -> AccountingOperation {
    AccountingOperation {
        user: "review-test".into(),
        port: "tty0".into(),
        remote_address: String::new(),
        command: "show".into(),
        command_arguments: Vec::new(),
    }
}

async fn warm_client() -> (TacacsClient, JoinHandle<()>) {
    warm_client_with_options(ConnectOptions::default()).await
}

async fn warm_client_with_options(options: ConnectOptions) -> (TacacsClient, JoinHandle<()>) {
    let (client, server) = cold_client(options, true).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    (client, server)
}

async fn cold_client(
    options: ConnectOptions,
    single_connect: bool,
) -> (TacacsClient, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        options,
    );
    let server = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    connections.spawn(async move {
                        while let PacketReadResult::Success(request) =
                            PacketReader::new(None).read_packet(&mut stream).await
                        {
                            let body = AccountingReply {
                                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                                server_msg: String::new(), data: String::new(),
                            }.to_bytes().unwrap();
                            let mut header = request.header().clone();
                            header.seq_no += 1;
                            header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
                            if single_connect {
                                header.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
                            }
                            header.length = u32::try_from(body.len()).unwrap();
                            let _ = PacketWriter::new(None).write_packet(
                                &mut stream, Packet::new(header, body).unwrap(),
                            ).await;
                        }
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    let client = TacacsClient::connect_prepared(endpoint).await.unwrap();
    (client, server)
}

fn accounting_packet(session_id: u32) -> Packet {
    let exchange = operation().exchange().unwrap();
    let body = exchange.request_body();
    Packet::new(
        Header {
            major_version: tacacsrs_protocol::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: exchange.minor_version(),
            tacacs_type: exchange.packet_type(),
            seq_no: 1,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length: body.wire_length(),
        },
        body.as_bytes().to_vec(),
    )
    .unwrap()
}

#[tokio::test]
async fn review_round20_warm_activation_runs_outside_the_pool_turn_lock() {
    let (client, server) = warm_client().await;
    let scheduler = client.turn_scheduler.clone();
    crate::admission::BEFORE_ACTIVATION.with(|hook| {
        hook.replace(Some(Box::new(move || {
            assert!(
                scheduler.turn_lock_available(),
                "admission accounting nested under the turn lock"
            );
        })))
    });
    let _session = client.open_conversation().await.unwrap();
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
    let permit = OperationQueueBudget::new(1)
        .reserve(caller)
        .unwrap()
        .into_dispatch_permit(caller)
        .unwrap();
    let bound = permit
        .scope_wire_activation(routed.bind(op, timeout))
        .await
        .unwrap();
    let mut conversation = bound
        .attempt()
        .open_conversation_for(op, caller.into())
        .await
        .unwrap();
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
    let super::DispatchCapacity::Granted(grant) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("expected a cold setup grant");
    };
    let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
    let session = client
        .open_grant(grant, deadline.into(), &observation)
        .await
        .unwrap();
    let expired = RequestDeadline::at(tokio::time::Instant::now());
    let failure =
        super::execute_session_until(session, &operation().exchange().unwrap(), expired.into())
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
async fn warm_grant_is_not_a_submitted_exchange_until_the_first_packet() {
    let (client, server) = warm_client().await;
    let observation = crate::TransportObservation::default();
    let super::DispatchCapacity::Granted(grant @ super::DispatchGrant::Shared(_)) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("expected a session on the warm socket");
    };
    let expired = RequestDeadline::at(tokio::time::Instant::now());
    assert!(client
        .open_grant(grant, expired.into(), &observation)
        .await
        .is_err());
    assert_eq!(observation.observed().unwrap().phase, crate::TransportPhase::Connected);

    let observation = crate::TransportObservation::default();
    let super::DispatchCapacity::Granted(grant) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("the expired grant must release its reservation");
    };
    let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let session = client
        .open_grant(grant, deadline.into(), &observation)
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

#[tokio::test]
async fn routed_dispatch_can_repopulate_an_empty_confirmed_pool() {
    let (client, server) = warm_client().await;
    let member = client.shared_connection.current().await.unwrap();
    client.shared_connection.evict_if_same(&member, || {}).await;
    assert_eq!(
        client.single_connection_state(),
        crate::single_connect::SingleConnectionState::Supported
    );
    let observation = crate::TransportObservation::default();
    let grant = client.try_dispatch_session(&observation).await.unwrap();
    assert!(matches!(grant, super::DispatchCapacity::Granted(super::DispatchGrant::Setup(..))));
    server.abort();
}

#[tokio::test]
async fn review_round5_negotiation_followers_keep_fifo_before_new_arrivals() {
    let (client, server) = cold_client(ConnectOptions::default(), true).await;
    let mut owner = client.open_conversation().await.unwrap();
    let mut older = Box::pin(client.create_session());
    assert!(futures::poll!(&mut older).is_pending());
    owner
        .round_trip(accounting_packet(owner.session_id().unwrap()))
        .await
        .unwrap();
    let mut newer = Box::pin(client.create_session());
    assert!(
        futures::poll!(&mut newer).is_pending(),
        "a new arrival bypassed an older negotiation follower"
    );
    let _older = older.await.unwrap();
    let _newer = newer.await.unwrap();
    owner.complete().await;
    server.abort();
}

#[tokio::test]
async fn review_round5_declined_socket_releases_pooled_capacity_before_close() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = cold_client(options.clone(), false).await;
    let mut conversation = client.open_conversation().await.unwrap();
    conversation
        .round_trip(accounting_packet(conversation.session_id().unwrap()))
        .await
        .unwrap();
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        0,
        "a declined single-connect socket must stop consuming pooled capacity"
    );
    let refreshed = TacacsClient::from_prepared(
        PreparedEndpoint::new(
            client.endpoint.address().clone(),
            PreparedTransport::Tcp,
            true,
            None,
            options,
        )
        .with_shared_socket_budget(client.endpoint.socket_budget()),
    );
    let mut replacement =
        tokio::time::timeout(Duration::from_secs(1), refreshed.open_conversation())
            .await
            .expect("a new owner must negotiate while the dedicated socket drains")
            .unwrap();
    conversation.complete().await;
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        1,
        "closing the old dedicated socket must not release the new owner's permit"
    );
    replacement
        .round_trip(accounting_packet(replacement.session_id().unwrap()))
        .await
        .unwrap();
    replacement.complete().await;
    server.abort();
}

#[tokio::test]
async fn cold_setup_owner_cancellation_preserves_followers_with_a_shared_full_budget() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = cold_client(options, true).await;
    let old_generation = TacacsClient::from_prepared(client.endpoint.clone());
    let held = old_generation.turn_scheduler.claim_test_permit().unwrap();
    let mut owner = Box::pin(client.create_session());
    assert!(futures::poll!(&mut owner).is_pending());
    let mut follower = Box::pin(client.open_conversation());
    assert!(futures::poll!(&mut follower).is_pending());
    drop(owner);
    assert!(futures::poll!(&mut follower).is_pending());
    drop(held);
    let mut next = tokio::time::timeout(Duration::from_secs(1), follower)
        .await
        .expect("the selected follower must take over setup after cancellation")
        .unwrap();
    next.round_trip(accounting_packet(next.session_id().unwrap()))
        .await
        .unwrap();
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 1);
    assert!(!client.turn_scheduler.has_waiters());
    next.complete().await;
    server.abort();
}

#[tokio::test]
async fn cold_negotiation_backlog_obeys_weights_and_fifo_after_publication() {
    let (client, server) = cold_client(ConnectOptions::default(), true).await;
    let mut owner = client.open_conversation().await.unwrap();
    let mut waiting = Vec::new();
    for operation in OperationKind::ALL {
        for index in 0..8 {
            let mut future = Box::pin(client.create_session_for_kind(operation));
            assert!(futures::poll!(&mut future).is_pending());
            waiting.push((operation, index, Some(future)));
        }
    }
    owner
        .round_trip(accounting_packet(owner.session_id().unwrap()))
        .await
        .unwrap();
    let mut counts = [0; 3];
    let mut sessions = Vec::new();
    for _ in 0..14 {
        let mut served = false;
        for (operation, index, future) in waiting.iter_mut().rev() {
            if let Some(pending) = future {
                if let Poll::Ready(session) = futures::poll!(pending) {
                    assert_eq!(*index, counts[operation.index()], "operation FIFO was bypassed");
                    counts[operation.index()] += 1;
                    sessions.push(session.unwrap());
                    *future = None;
                    served = true;
                    break;
                }
            }
        }
        assert!(served, "the selected turn cannot make progress in a ready pool");
    }
    assert_eq!(counts, [8, 4, 2]);
    drop(waiting);
    drop(sessions);
    owner.complete().await;
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round5_expired_clamp_is_not_resurrected_by_later_failure() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(1);
    tokio::time::advance(Duration::from_secs(31)).await;
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
    assert_eq!(
        client.turn_scheduler.clamp_dynamic_max(3),
        3,
        "the new failure reused an expired lower clamp"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round5_orphan_exhausted_sibling_cannot_veto_scale_out() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(4, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = warm_client_with_options(options).await;
    let primary = client.shared_connection.current().await.unwrap();
    let sessions: Vec<_> = (0..48).map(|_| primary.create_session().unwrap()).collect();
    let (sibling, mut peer, _permit) = ready_sibling(&client);
    client
        .shared_connection
        .publish_if_current(client.shared_connection.generation(), &sibling, || Some(true))
        .await;
    let mut requests = JoinSet::new();
    for _ in 0..48 {
        let session = sibling.create_session().unwrap();
        requests.spawn(async move {
            session
                .round_trip(accounting_packet(session.session_id()))
                .await
        });
    }
    for _ in 0..48 {
        assert!(matches!(
            PacketReader::new(None).read_packet(&mut peer).await,
            PacketReadResult::Success(_)
        ));
    }
    requests.abort_all();
    while requests.join_next().await.is_some() {}
    let metrics = sibling.pool_selection_metrics();
    assert!(metrics.orphan_saturated);
    assert_eq!(sibling.wire_in_flight(), 48);
    let claim = client.turn_scheduler.pool_claim(None);
    assert!(
        matches!(
            client
                .shared_connection
                .acquire_pooled_session(&claim, |_| {})
                .await,
            PooledAcquire::Busy {
                should_scale_out: true
            }
        ),
        "an unusable orphan-exhausted socket vetoed spare pooled capacity"
    );
    drop(sessions);
    server.abort();
}

fn ready_sibling(
    client: &TacacsClient,
) -> (
    std::sync::Arc<crate::connection::MultiplexedConnection>,
    tokio::io::DuplexStream,
    crate::scheduler::ConnectionSlotPermit,
) {
    let permit = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let connection = std::sync::Arc::new(
        crate::connection::MultiplexedConnection::new_single_connect_confirmed(None, None),
    );
    let (stream, peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(stream);
    connection.run_with_halves(reader, writer);
    (connection, peer, permit)
}

#[tokio::test]
async fn review_round6_setup_owner_retains_fifo_when_a_sibling_repopulates() {
    let (client, server) = warm_client().await;
    let (replacement, _peer, _permit) = ready_sibling(&client);
    client.turn_scheduler.clamp_dynamic_max(1);
    let primary = client.shared_connection.current().await.unwrap();
    let _occupied: Vec<_> = (0..48).map(|_| primary.create_session().unwrap()).collect();
    let mut older = Box::pin(client.create_session());
    let mut younger = Box::pin(client.create_session());
    assert!(futures::poll!(&mut older).is_pending());
    assert!(futures::poll!(&mut younger).is_pending());
    client
        .shared_connection
        .clear_if_same(&primary, || {})
        .await;
    let (observed, mut reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client.pool_tasks.lock().unwrap().owner_recheck_pause = Some((observed, resumed));
    client.turn_scheduler.wake_selected_waiter();
    assert!(futures::poll!(&mut older).is_pending());
    reached
        .try_recv()
        .expect("the older waiter became setup owner");
    assert!(
        client
            .shared_connection
            .publish_if_current(client.shared_connection.generation(), &replacement, || Some(true),)
            .await
    );
    resume.send(()).unwrap();
    assert!(
        matches!(futures::poll!(&mut older), Poll::Ready(Ok(_))),
        "the setup owner lost its turn to a younger follower on pool repopulation"
    );
    drop(younger);
    server.abort();
}

#[tokio::test]
async fn review_round8_full_pool_scale_out_checks_neither_allocate_nor_wake_waiters() {
    let (client, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let primary = client.shared_connection.current().await.unwrap();
    let _sessions: Vec<_> = (0..48).map(|_| primary.create_session().unwrap()).collect();
    let ticket = client
        .turn_scheduler
        .enqueue(OperationKind::Authentication)
        .unwrap();
    ticket.notified().await;
    let allocations = allocation_counter::measure(|| {
        for _ in 0..100 {
            client.maybe_spawn_scale_out();
        }
    });
    let mut notified = Box::pin(ticket.notified());
    let woke = futures::poll!(&mut notified).is_ready();
    assert_eq!(
        (allocations.count_total, woke),
        (0, false),
        "a full pool allocated origins or woke its own capacity waiter"
    );
    server.abort();
}

#[tokio::test]
async fn review_round9_window_diagnostics_require_confirmed_single_connect() {
    for supported in [false, true] {
        let (client, server) = cold_client(ConnectOptions::default(), supported).await;
        let mut conversation = client.open_conversation().await.unwrap();
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            None,
            "an unnegotiated socket advertised a pooled window"
        );
        conversation
            .round_trip(accounting_packet(conversation.session_id().unwrap()))
            .await
            .unwrap();
        let expected = supported.then_some(48);
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            expected
        );
        conversation.complete().await;
        client
            .close_and_join(RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            client
                .endpoint
                .counters()
                .snapshot()
                .diagnostics
                .last_connection
                .unwrap()
                .effective_window,
            expected
        );
        server.abort();
    }
}

#[tokio::test]
async fn review_round12_persistent_demand_does_not_pause_a_parked_conversation() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let mut pinned = first.open_conversation().await.unwrap();
    pinned
        .round_trip(accounting_packet(pinned.session_id().unwrap()))
        .await
        .unwrap();
    for _ in 0..3 {
        let mut demand = Box::pin(second.open_conversation());
        assert!(futures::poll!(&mut demand).is_pending());
        let mut next = Box::pin(first.open_conversation());
        assert!(
            matches!(futures::poll!(&mut next), Poll::Ready(Ok(_))),
            "a parked route blocked both pools"
        );
    }
    server.abort();
}

#[tokio::test]
async fn review_round12_paused_window_is_not_usable_headroom() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let original = primary.pool_selection_metrics().window;
    primary.yield_capacity(true);
    let window = || {
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .last_connection
            .unwrap()
            .effective_window
    };
    assert_eq!((primary.pool_selection_metrics().window, window()), (0, Some(0)));
    primary.yield_capacity(false);
    assert_eq!(primary.pool_selection_metrics().window, original);
    assert_eq!(window(), Some(u64::try_from(original).unwrap()));
    server.abort();
}

#[tokio::test]
async fn review_round11_cancelled_demand_restores_busy_primary() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let _held = first.open_conversation().await.unwrap();
    let mut demand = Box::pin(second.open_conversation());
    assert!(futures::poll!(&mut demand).is_pending());
    drop(demand);
    let mut next = Box::pin(first.open_conversation());
    assert!(
        matches!(futures::poll!(&mut next), Poll::Ready(Ok(_))),
        "cancelled demand stranded a live socket"
    );
    server.abort();
}

#[tokio::test]
async fn review_round11_later_idle_member_beats_a_pinned_drain() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(2, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let mut primary = first.open_conversation().await.unwrap();
    first.maybe_spawn_scale_out();
    wait_for_pool(&first, 2).await;
    let mut pinned = first.open_conversation().await.unwrap();
    pinned
        .round_trip(accounting_packet(pinned.session_id().unwrap()))
        .await
        .unwrap();
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let mut demand = Box::pin(second.open_conversation());
    assert!(futures::poll!(&mut demand).is_pending());
    primary.complete().await;
    let _new = tokio::time::timeout(Duration::from_secs(2), demand)
        .await
        .expect("the newly idle socket was ignored behind a pinned drain")
        .unwrap();
    assert_eq!(first.endpoint.socket_budget().connections_in_use(), 2);
    pinned.complete().await;
    server.abort();
}

#[tokio::test]
async fn review_round11_busy_repopulation_releases_destination_demand() {
    let (first, server) = cold_client(ConnectOptions::default(), true).await;
    let (replacement, _peer, _permit) = ready_sibling(&first);
    let _sessions: Vec<_> = (0..48)
        .map(|_| replacement.create_session().unwrap())
        .collect();
    let budget = first.endpoint.socket_budget();
    budget.set_configured_max(1);
    let mut waiting = Box::pin(first.open_conversation());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(
        first
            .shared_connection
            .publish_if_current(first.shared_connection.generation(), &replacement, || {
                first.update_single_connection_state(
                    crate::single_connect::SingleConnectionState::Supported,
                );
                Some(true)
            })
            .await
    );
    first.turn_scheduler.wake_selected_waiter();
    assert!(futures::poll!(&mut waiting).is_pending());
    budget.set_configured_max(2);
    let other = TacacsClient::from_prepared(first.endpoint.clone());
    assert!(
        other.turn_scheduler.claim_test_permit().is_some(),
        "busy repopulation blocked another pool's setup"
    );
    server.abort();
}

#[test]
fn review_round11_overlapping_turns_reuse_notification_storage() {
    let scheduler = crate::scheduler::TurnScheduler::new(4, Default::default());
    let _held = scheduler.enqueue(OperationKind::Authentication).unwrap();
    drop(scheduler.enqueue(OperationKind::Accounting).unwrap());
    let measured = allocation_counter::measure(|| {
        for _ in 0..100 {
            drop(scheduler.enqueue(OperationKind::Accounting).unwrap());
        }
    });
    assert_eq!(measured.count_total, 0, "steady contention allocated once per waiter");
}

#[tokio::test(start_paused = true)]
async fn review_round11_unsent_packet_does_not_increment_receive_timeouts() {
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

#[tokio::test]
async fn review_round10_first_reply_fault_is_joined() {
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
async fn review_round10_destination_reclaims_idle_primary_after_live_session_drains() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let mut held = first.open_conversation().await.unwrap();
    let mut waiting = Box::pin(second.open_conversation());
    assert!(futures::poll!(&mut waiting).is_pending());
    held.round_trip(accounting_packet(held.session_id().unwrap()))
        .await
        .unwrap();
    assert!(futures::poll!(&mut waiting).is_pending());
    held.complete().await;
    let mut acquired = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("idle primary starved another destination claimant")
        .unwrap();
    acquired
        .round_trip(accounting_packet(acquired.session_id().unwrap()))
        .await
        .unwrap();
    assert_eq!(first.endpoint.socket_budget().connections_in_use(), 1);
    acquired.complete().await;
    server.abort();
}

#[tokio::test]
async fn review_round10_scale_out_does_not_overtake_waiting_setup() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let _held = first.open_conversation().await.unwrap();
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let mut waiting = Box::pin(second.open_conversation());
    assert!(futures::poll!(&mut waiting).is_pending());
    first.endpoint.socket_budget().set_configured_max(2);
    assert!(
        first.turn_scheduler.try_acquire_scale_out_slot().is_none(),
        "speculative scale-out bypassed registered demand"
    );
    drop(waiting);
    assert!(first.turn_scheduler.try_acquire_scale_out_slot().is_some());
    server.abort();
}

#[tokio::test]
async fn review_round9_protocol_eviction_keeps_the_driver_join_owned() {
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
async fn review_round8_close_fences_scale_out_and_pruner_task_registration() {
    for pruner in [false, true] {
        let (client, server) = warm_client().await;
        let client = std::sync::Arc::new(client);
        let (setup_ready, setup_reached) = oneshot::channel();
        let (resume_setup, paused_setup) = oneshot::channel();
        client.pool_tasks.lock().unwrap().scale_out_result_pause =
            Some((setup_ready, paused_setup));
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
            client.pool_tasks.lock().unwrap().registration_pause = Some(pause);
            resume_setup.send(()).unwrap();
            None
        } else {
            client.pool_tasks.lock().unwrap().registration_pause = Some(pause);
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
async fn review_round8_background_setup_timeout_is_server_authoritative() {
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
    while client.pool_tasks.lock().unwrap().dialling {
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
async fn review_round8_unbound_capacity_timeout_opens_and_rearms_only_its_operation() {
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

#[tokio::test]
async fn review_round7_replacement_waits_for_the_existing_sibling_setup() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let (observed, reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client.pool_tasks.lock().unwrap().scale_out_result_pause = Some((observed, resumed));
    client.maybe_spawn_scale_out();
    reached.await.unwrap();
    client
        .shared_connection
        .record_connection_failure(&primary, &primary.transport_origin());
    client
        .shared_connection
        .evict_if_same(&primary, || {
            client.update_single_connection_state(
                crate::single_connect::SingleConnectionState::Initial,
            );
        })
        .await;
    let mut waiting = Box::pin(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(
        client.pending_connect.lock().unwrap().is_none(),
        "a redundant replacement owner started beside the existing sibling setup"
    );
    resume.send(()).unwrap();
    let _session = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .unwrap()
        .unwrap();
    assert!(client
        .shared_connection
        .current_transport_failure_origin()
        .is_none());
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round7_watchdog_preflight_obeys_the_server_deadline() {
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
async fn review_round6_dedicated_socket_does_not_invent_a_negotiation_result() {
    let (source, server) = cold_client(ConnectOptions::default(), false).await;
    let client = TacacsClient::from_prepared(PreparedEndpoint::new(
        source.endpoint.address().clone(),
        PreparedTransport::Tcp,
        false,
        None,
        ConnectOptions::default(),
    ));
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .last_connection
            .unwrap()
            .single_connect,
        None,
        "a dedicated socket did not negotiate single-connect"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round6_completed_rate_wait_does_not_expire_during_later_work() {
    let budget = OperationQueueBudget::new(1);
    let caller = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let stage = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let mut ticket = budget.reserve(caller).unwrap();
    ticket.enter_wait(stage).unwrap();
    tokio::time::advance(Duration::from_millis(200)).await;
    let permit = ticket.into_dispatch_permit(stage).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(permit);
    assert_eq!(
        budget.snapshot().wait_expiries,
        0,
        "completed rate stage retained its old deadline"
    );
}

#[tokio::test]
async fn review_round6_scale_out_clamp_counts_other_destination_owners() {
    struct RejectDial;
    impl crate::ConnectionGuard for RejectDial {
        fn check_destination(&self, _: std::net::SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("injected cap refusal")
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
    let other = TacacsClient::from_prepared(client.endpoint.clone());
    let _other_first = other.turn_scheduler.claim_test_permit().unwrap();
    let _other_second = other.turn_scheduler.claim_test_permit().unwrap();
    client.endpoint = client.endpoint.clone().with_connection_guard(RejectDial);
    client.maybe_spawn_scale_out();
    tokio::time::timeout(Duration::from_secs(1), async {
        while client.pool_tasks.lock().unwrap().dialling {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(3),
        "one client's local pool count became a destination-wide clamp"
    );
    server.abort();
}

#[tokio::test]
async fn review_round4_scale_out_publication_uses_the_current_shared_cap() {
    let mut observed = Vec::new();
    for (original, updated) in [(1, 2), (4, 1)] {
        let options = ConnectOptions::default().with_pool_options(
            crate::PoolOptions::new(original, 56, crate::CongestionControl::Adaptive).unwrap(),
        );
        let (client, server) = warm_client_with_options(options).await;
        let lock = client.shared_connection.lock_for_test().await;
        if updated > original {
            client
                .endpoint
                .socket_budget()
                .set_configured_max(usize::from(updated));
        }
        client.maybe_spawn_scale_out();
        assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
        if updated < original {
            client
                .endpoint
                .socket_budget()
                .set_configured_max(usize::from(updated));
        }
        drop(lock);
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.pool_tasks.lock().unwrap().dialling {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        observed.push(client.shared_connection.live_pooled_count());
        server.abort();
    }
    assert_eq!(
        observed,
        [2, 1],
        "publication used obsolete PoolOptions instead of the shared budget"
    );
}

#[tokio::test]
async fn review_round5_pruner_cannot_consume_a_failed_dials_failure_evidence() {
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
    client.pool_tasks.lock().unwrap().scale_out_result_pause = Some((observed, resumed));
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
        while client.pool_tasks.lock().unwrap().dialling {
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

#[tokio::test]
async fn pooled_sockets_keep_independent_request_windows() {
    let options = ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(2, 56, crate::CongestionControl::Fixed).unwrap(),
    );
    let (client, server) = warm_client_with_options(options).await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let sessions = tokio::time::timeout(Duration::from_secs(1), async {
        let mut sessions = Vec::new();
        for _ in 0..96 {
            sessions.push(client.create_session().await.unwrap());
        }
        sessions
    })
    .await
    .expect("two 48-credit sockets must admit 96 reservations");
    let mut extra = Box::pin(client.create_session());
    assert!(futures::poll!(&mut extra).is_pending(), "both individual windows are full");
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
    drop(extra);
    drop(sessions);
    server.abort();
}

#[tokio::test]
async fn diagnostics_distinguish_scale_out_clamp_from_replacement_capacity() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(1);
    let _first_replacement = client.turn_scheduler.claim_test_permit().unwrap();
    let _second_replacement = client.turn_scheduler.claim_test_permit().unwrap();
    assert!(client.turn_scheduler.try_acquire_scale_out_slot().is_none());
    let diagnostics = client.endpoint.counters().snapshot().diagnostics;
    assert_eq!(diagnostics.shared_max_connections, Some(4));
    assert_eq!(diagnostics.scale_out_max_connections, Some(1));
    assert_eq!(diagnostics.pooled_connections_in_use, Some(3));
    server.abort();
}

#[tokio::test]
async fn review_followup_lazy_endpoint_reports_shared_cap_before_connecting() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let replacement = PreparedEndpoint::new(
        client.endpoint.address().clone(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    )
    .with_shared_socket_budget(client.endpoint.socket_budget());
    assert_eq!(
        replacement
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    server.abort();
}

#[tokio::test]
async fn review_followup_pool_options_rebind_only_the_modified_endpoint() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let changed = client
        .endpoint
        .clone()
        .with_pool_options(crate::PoolOptions::default());
    let changed_client = TacacsClient::from_prepared(changed);
    assert_eq!(
        changed_client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_followup_idle_probe_expiry_publishes_restored_window() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    tokio::time::advance(Duration::from_millis(251)).await;
    tokio::task::yield_now().await;
    assert_eq!(conn.pool_selection_metrics().window, 48);
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .connections[0]
            .effective_window,
        Some(48),
    );
    server.abort();
}

#[tokio::test]
async fn review_followup_repopulated_pool_releases_physical_slot_waiter() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    let (replacement, _peer, _permit) = ready_sibling(&client);
    client.endpoint.socket_budget().set_configured_max(1);
    client.shared_connection.clear_if_same(&conn, || {}).await;
    let mut waiting = std::pin::pin!(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    assert!(
        client
            .shared_connection
            .publish_if_current(client.shared_connection.generation(), &replacement, || Some(true),)
            .await
    );
    client.turn_scheduler.wake_selected_waiter();
    assert!(
        matches!(futures::poll!(&mut waiting), Poll::Ready(Ok(_))),
        "healthy repopulated pool must not wait for an unnecessary physical permit"
    );
    server.abort();
}

#[tokio::test]
async fn review_followup_single_socket_maintenance_does_not_allocate() {
    let (client, server) = warm_client().await;
    let mut prune = std::pin::pin!(client
        .shared_connection
        .prune_idle_non_best_connections(Duration::from_secs(15), |_| {},));
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    let allocations = allocation_counter::measure(|| {
        assert!(matches!(prune.as_mut().poll(&mut context), Poll::Ready(1)));
    });
    assert_eq!(allocations.count_total, 0, "one-socket maintenance must not rebuild pool metadata");
    server.abort();
}

#[tokio::test]
async fn review_round3_warm_ranking_uses_small_scratch_storage() {
    let (client, server) = warm_client().await;
    let _session = client.create_session().await.unwrap();
    assert!(
        client.shared_connection.ranking_scratch_slots_for_test() <= 4,
        "one warm socket initialized scratch space for the maximum 256-socket pool"
    );
    server.abort();
}

#[tokio::test]
async fn review_followup_promoted_follower_reenters_admission_after_repopulation() {
    check_repopulation_admission(false).await;
}

#[tokio::test]
async fn review_round15_unused_permit_preserves_the_older_waiter() {
    check_repopulation_admission(true).await;
}

async fn check_repopulation_admission(competing: bool) {
    let (client, server) = warm_client().await;
    let (replacement, _peer, _permit) = ready_sibling(&client);
    client.turn_scheduler.clamp_dynamic_max(1);
    let conn = client.shared_connection.current().await.unwrap();
    let _occupied = (0..48)
        .map(|_| conn.create_session().unwrap())
        .collect::<Vec<_>>();
    let _replacement_occupied = (0..48)
        .map(|_| replacement.create_session().unwrap())
        .collect::<Vec<_>>();
    let budget = OperationQueueBudget::new(1);
    let deadline = RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    permit
        .scope_wire_activation(async {
            let mut waiting = std::pin::pin!(client.create_session());
            assert!(futures::poll!(&mut waiting).is_pending());
            assert_eq!(budget.snapshot().queued, 1);
            client.shared_connection.clear_if_same(&conn, || {}).await;
            let (observed, mut owner_paused) = oneshot::channel();
            let (resume, paused) = oneshot::channel();
            client.pool_tasks.lock().unwrap().owner_recheck_pause = Some((observed, paused));
            client.turn_scheduler.wake_selected_waiter();
            assert!(futures::poll!(&mut waiting).is_pending());
            owner_paused
                .try_recv()
                .expect("follower became setup owner");
            let younger = competing.then(|| budget.reserve_queued(deadline));
            assert!(
                client
                    .shared_connection
                    .publish_if_current(client.shared_connection.generation(), &replacement, || {
                        Some(true)
                    },)
                    .await
            );
            resume.send(()).unwrap();
            assert!(
                futures::poll!(&mut waiting).is_pending(),
                "a newer waiter displaced the setup owner before it committed to a dial"
            );
            if let Some(younger) = younger {
                assert!(matches!(younger, Err(crate::admission::AdmissionError::Full)));
            }
            assert_eq!(
                budget.snapshot().queued,
                1,
                "reused guard must charge the second wait after owner promotion"
            );
            assert_eq!(budget.snapshot().active, 0);
        })
        .await;
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round16_correlated_loss_does_not_count_the_evicted_permit() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    let mut held = client.open_conversation().await.unwrap();
    let (observed, reached) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    client.pool_tasks.lock().unwrap().scale_out_result_pause = Some((observed, resumed));
    client.maybe_spawn_scale_out();
    reached.await.unwrap();
    // Publish the loss while the driver still owns both halves, then allow
    // the sibling to finish publication before the old transport is dropped.
    client
        .shared_connection
        .record_connection_failure(&primary, &primary.transport_origin());
    resume.send(()).unwrap();
    while client.pool_tasks.lock().unwrap().dialling {
        tokio::task::yield_now().await;
    }
    assert_eq!(client.shared_connection.live_pooled_count(), 1);
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 2);
    held.complete().await;
    primary.wait_driver_exited().await;
    assert_eq!(client.endpoint.socket_budget().connections_in_use(), 1);
    client.maybe_spawn_scale_out();
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        1,
        "the evicted socket inflated the cooldown ceiling and caused another dial"
    );
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(1)
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_round15_scale_out_can_refill_to_the_published_clamp() {
    let (client, server) = warm_client().await;
    let other = TacacsClient::from_prepared(client.endpoint.clone());
    let _held = other.turn_scheduler.claim_test_permit().unwrap();
    let relieved = other.turn_scheduler.claim_test_permit().unwrap();
    assert_eq!(client.turn_scheduler.clamp_after_capacity_failure(), 3);
    drop(relieved);
    let diagnostics = client.endpoint.counters().snapshot().diagnostics;
    assert_eq!(diagnostics.scale_out_max_connections, Some(3));
    assert_eq!(diagnostics.pooled_connections_in_use, Some(2));
    client.maybe_spawn_scale_out();
    assert_eq!(
        client.endpoint.socket_budget().connections_in_use(),
        3,
        "the published spare slot was frozen until clamp expiry"
    );
    assert!(client.turn_scheduler.try_acquire_scale_out_slot().is_none());
    server.abort();
}

#[tokio::test]
async fn unmeasured_sibling_accepts_only_one_discovery_session() {
    let (client, server) = warm_client().await;
    let primary = client.shared_connection.current().await.unwrap();
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let _discovery = client.create_session().await.unwrap();
    assert_eq!(primary.pool_selection_metrics().load, 0);
    let _next = client.create_session().await.unwrap();
    assert_eq!(
        primary.pool_selection_metrics().load,
        1,
        "the next caller must use the measured primary until discovery replies"
    );
    server.abort();
}

async fn wait_for_pool(client: &TacacsClient, size: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.shared_connection.live_pooled_count() != size {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn review_regression_reprepared_cap_uses_shared_budget() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let replacement = TacacsClient::from_prepared(client.endpoint.clone());
    assert_eq!(
        replacement
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2),
        "new owner must report the retained dynamic cap"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_cap_refresh_survives_other_observer() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(2)
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    let _permit = client.turn_scheduler.claim_test_permit().unwrap();
    client.maybe_spawn_scale_out();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4),
        "permit acquisition must not consume the diagnostics refresh"
    );
    server.abort();
}

#[tokio::test]
async fn review_regression_fast_path_cannot_overtake_registered_turn() {
    let (client, server) = warm_client().await;
    let lock = client.shared_connection.lock_for_test().await;
    let mut first =
        Box::pin(client.create_session_for_operation(OperationKind::Accounting, None, None));
    assert!(futures::poll!(&mut first).is_pending());
    assert!(client.turn_scheduler.has_waiters(), "the first caller bypassed registration");
    let mut later =
        Box::pin(client.create_session_for_operation(OperationKind::Authorization, None, None));
    assert!(futures::poll!(&mut later).is_pending());
    drop(lock);
    assert!(
        futures::poll!(&mut later).is_pending(),
        "a later caller overtook the registered accounting turn"
    );
    let _first = first.await.unwrap();
    let _later = later.await.unwrap();
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_probe_rtt_respects_zero_queue_admission() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    let _first = client.create_session().await.unwrap();
    let _second = client.create_session().await.unwrap();
    let budget = OperationQueueBudget::new(0);
    let deadline = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let result = permit
        .scope_wire_activation(client.create_session_for_operation(
            OperationKind::Accounting,
            Some(deadline.into()),
            None,
        ))
        .await;
    assert!(result.is_err(), "third request was admitted into a hidden wire queue during ProbeRtt");
    let error = result.err().unwrap();
    assert!(error
        .chain()
        .any(|cause| cause.is::<crate::admission::QueueFullError>()));
    drop(permit);
    assert_eq!(budget.snapshot().queue_full_rejections, 1);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn probe_rtt_expiry_wakes_admission_without_a_reply() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    let _first = client.create_session().await.unwrap();
    let _second = client.create_session().await.unwrap();
    let mut waiting = std::pin::pin!(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_millis(251)).await;
    let _third = tokio::time::timeout(Duration::from_millis(1), waiting)
        .await
        .expect("probe expiry must wake the waiting admission")
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn review_regression_scale_out_reports_negotiated_capability() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let snapshot = client.endpoint.counters().snapshot();
    assert_eq!(snapshot.diagnostics.connections.len(), 2);
    assert!(
        snapshot
            .diagnostics
            .connections
            .iter()
            .all(|conn| conn.single_connect == Some(true)),
        "scale-out socket omitted its negotiated capability"
    );
    server.abort();
}

#[tokio::test]
async fn review_regression_saturated_pool_ranking_does_not_allocate() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    let sessions = (0..48)
        .map(|_| conn.create_session().unwrap())
        .collect::<Vec<_>>();
    let claim = client.turn_scheduler.pool_claim(None);
    let mut acquisition = std::pin::pin!(client
        .shared_connection
        .acquire_pooled_session(&claim, |_| {}));
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    let allocations = allocation_counter::measure(|| {
        assert!(matches!(
            acquisition.as_mut().poll(&mut context),
            Poll::Ready(PooledAcquire::Busy { .. })
        ));
    });
    assert_eq!(allocations.count_total, 0, "pool ranking allocated with one warm full socket");
    drop(sessions);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_publication_cannot_lose_pruner_ownership() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, first_tick) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    client.pool_tasks.lock().unwrap().prune_pause = Some((observed, paused));
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(first_tick.await.unwrap(), 1);
    assert!(client.pool_tasks.lock().unwrap().pruner_running);

    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, next_tick) = oneshot::channel();
    let (finish, paused) = oneshot::channel();
    client.pool_tasks.lock().unwrap().prune_pause = Some((observed, paused));
    resume.send(()).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(20)).await;
    let next = tokio::time::timeout(Duration::from_secs(6), next_tick).await;
    assert!(next.is_ok(), "publication raced pruner exit and left the pool without maintenance");
    assert_eq!(next.unwrap().unwrap(), 1);
    let _ = finish.send(());
    server.abort();
}
