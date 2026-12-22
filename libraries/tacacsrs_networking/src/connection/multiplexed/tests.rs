use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use tacacsrs_protocol::constants::TACACS_MAX_BODY_LENGTH;
use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use super::MultiplexedConnection;
use crate::codec::{PacketReadResult, PacketReader};
use crate::exchange_error::{FixedExchangeError, PacketNotSent, ProtocolFailure};
use crate::session::{ClientConversation, ExpectedResponseHeader, PacketDispatchError};
use crate::single_connect::{
    FirstReplyPublication, NegotiationState, SharedConnectionCache, SingleConnectionState,
};

mod fanout;

async fn wait_for_driver(connection: &MultiplexedConnection) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while !connection.driver_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn rotated_socket_still_pins_a_prompt_after_a_late_orphan_reply() {
    use crate::scheduler::TurnScheduler;
    use crate::transport::{BoxedTransport, managed::TransportControl, mock::MockTransport};

    let budget = crate::PhysicalSocketBudget::new(1);
    let scheduler = TurnScheduler::with_budget(budget.clone(), Arc::default());
    let manager = Arc::new(crate::session::SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        crate::PoolOptions::new(1, 5, crate::CongestionControl::Fixed).unwrap(),
        Duration::from_secs(5),
        Some(scheduler.clone()),
    ));
    let connection = Arc::new(MultiplexedConnection::with_manager(
        manager.clone(),
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        false,
        None,
    ));
    let prompt = connection.create_session().unwrap();
    let id = prompt.session_id();
    let (_, _rx) = manager
        .enqueue_round_trip(id, authentication_packet(id, 1, TacacsFlags::empty(), &[1]))
        .unwrap();
    assert!(matches!(manager.poll_next_outbound(), crate::session::OutboundPoll::Ready(..)));
    manager
        .send_message_to_session(authentication_packet(
            id,
            2,
            TacacsFlags::empty(),
            &[5, 0, 0, 0, 0, 0],
        ))
        .unwrap();
    let mut orphan = 0;
    for _ in 0..4 {
        let session = connection.create_session().unwrap();
        orphan = session.session_id();
        let (_, _reply) = manager.enqueue_round_trip(orphan, request(orphan)).unwrap();
        assert!(matches!(manager.poll_next_outbound(), crate::session::OutboundPoll::Ready(..)));
        drop(session);
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(connection.retire_for_orphan_rotation(false));
    assert!(matches!(
        manager.send_message_to_session(reply(orphan)),
        Err(PacketDispatchError::SessionClosed(_))
    ));
    let (transport, _control) = TransportControl::wrap(
        BoxedTransport::new(MockTransport::new()),
        Arc::default(),
        Some(scheduler.claim_test_permit().unwrap()),
    );
    connection.run(transport);
    scheduler.register_member(&connection);
    assert!(budget.pinned_by_prompts());
    drop(prompt);
    assert!(!budget.pinned_by_prompts());
}

#[tokio::test(start_paused = true)]
async fn simultaneous_orphan_rotations_keep_one_prompt_socket_usable() {
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Supported));
    let mut connections = Vec::new();
    let mut peers = Vec::new();
    let mut prompts = Vec::new();
    for _ in 0..2 {
        let mut connection = MultiplexedConnection::new_single_connect_confirmed(None, None);
        connection.cache_eviction = Some((Arc::downgrade(&cache), Arc::downgrade(&state)));
        let connection = Arc::new(connection);
        prompts.push(connection.create_session().unwrap());
        for _ in 0..36 {
            let session = connection.create_session().unwrap();
            let id = session.session_id();
            let (_, _reply) = connection
                .session_manager
                .enqueue_round_trip(id, request(id))
                .unwrap();
            let crate::session::OutboundPoll::Ready(_, write) =
                connection.session_manager.poll_next_outbound()
            else {
                panic!("orphan request must reach the wire");
            };
            drop(write);
            drop(session);
        }
        let (client, peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(client);
        connection.run_with_halves(reader, writer);
        cache
            .publish_if_current(cache.generation(), &connection, || Some(true))
            .await;
        if connections.is_empty() {
            let scheduler = crate::scheduler::TurnScheduler::new(2, Arc::default());
            let crate::single_connect::PooledAcquire::Acquired {
                session,
                should_scale_out,
            } = cache
                .acquire_pooled_session(&scheduler.pool_claim(None), |_| {})
                .await
            else {
                panic!("last socket still has wire headroom");
            };
            assert!(should_scale_out, "orphan pressure requests a sibling even below soft-pack");
            session.complete();
        }
        peers.push(peer);
        connections.push(connection);
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::join!(
        connections[0].rotate_orphan_saturated_from_cache(),
        connections[1].rotate_orphan_saturated_from_cache(),
    );
    assert_eq!(cache.live_pooled_count(), 1);
    assert_eq!(
        connections
            .iter()
            .filter(|conn| conn.can_create_sessions())
            .count(),
        1
    );
    assert!(connections.iter().all(|conn| conn.has_live_sessions()));
    drop(prompts);
    drop(peers);
}

#[tokio::test]
async fn orphan_rotation_without_pool_membership_disables_admission() {
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Supported));
    for membership in [
        None,
        Some((std::sync::Weak::new(), std::sync::Weak::new())),
        Some((Arc::downgrade(&cache), Arc::downgrade(&state))),
    ] {
        let mut connection = MultiplexedConnection::new_single_connect_confirmed(None, None);
        connection.cache_eviction = membership;
        let connection = Arc::new(connection);
        connection.rotate_orphan_saturated_from_cache().await;
        assert!(!connection.can_create_sessions());
    }
}

#[tokio::test]
async fn clean_idle_peer_close_is_successful_retirement() {
    let owner = crate::ServerCounters::default();
    let counters = owner.for_connection(None, None);
    let connection =
        Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, Some(counters)));
    let (client, peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    drop(peer);
    wait_for_driver(&connection).await;
    assert!(connection.create_session().is_err());
    connection
        .close_and_join(crate::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .unwrap();
    let diagnostics = owner.snapshot().diagnostics;
    assert_eq!(diagnostics.read_errors, 0);
    assert_eq!(diagnostics.peer_disconnects, 0);
}

fn negotiating_connection(
) -> (Arc<SharedConnectionCache>, Arc<NegotiationState>, Arc<MultiplexedConnection>) {
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let origin = cache.begin_transport();
    let publication =
        FirstReplyPublication::begin(Arc::clone(&cache), Arc::clone(&state), origin.clone())
            .expect("the initial negotiation can begin");
    let connection = Arc::new(MultiplexedConnection::new_negotiating(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        publication,
        Arc::downgrade(&cache),
        Arc::downgrade(&state),
        origin,
        crate::PoolOptions::default(),
        Duration::from_secs(15),
        None,
    ));
    (cache, state, connection)
}

#[tokio::test]
async fn cancelled_negotiation_finishes_the_original_frame_and_closes_without_a_reply() {
    let (cache, state, connection) = negotiating_connection();
    let session = connection.create_session().unwrap();
    let packet = request(session.session_id());
    let expected = request(session.session_id())
        .with_flags(packet.header().flags | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG)
        .to_bytes();
    let (client, mut peer) = tokio::io::duplex(1);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);

    tokio::time::timeout(Duration::from_secs(1), async {
        let mut received = vec![0; expected.len()];
        let mut exchange = Box::pin(session.round_trip(packet));
        assert!(futures::poll!(&mut exchange).is_pending());
        peer.read_exact(&mut received[..1]).await.unwrap();
        drop(exchange);
        drop(session);
        assert_eq!(state.snapshot(), SingleConnectionState::Negotiating);

        peer.read_exact(&mut received[1..]).await.unwrap();
        assert_eq!(received, expected);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .expect("a cancelled first write must drain without waiting for a server timeout");
    wait_for_driver(&connection).await;
    assert_eq!(state.snapshot(), SingleConnectionState::Initial);
    assert!(cache.transport_failure_origin().is_none());
}

#[tokio::test]
async fn malformed_connection_records_failure_before_cache_eviction_resets_negotiation() {
    let (cache, state, connection) = negotiating_connection();
    cache.store_for_test(Arc::clone(&connection)).await;

    let cache_lock = cache.lock_for_test().await;
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    peer.write_all(&[0xff; 12]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while cache.transport_failure_origin().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("failure is recorded before eviction waits for the cache lock");
    assert!(
        cache.begin_transport_unless_failed().is_err(),
        "a concurrent caller must not start a replacement transport in the eviction gap"
    );

    drop(cache_lock);
    wait_for_driver(&connection).await;
    assert_eq!(state.snapshot(), SingleConnectionState::Initial);
    assert!(cache.current().await.is_none());
}

struct FailureWake {
    cache: Arc<SharedConnectionCache>,
    connection: Arc<MultiplexedConnection>,
    called: AtomicBool,
}

impl Wake for FailureWake {
    fn wake(self: Arc<Self>) {
        assert!(self.cache.current_transport_failure_origin().is_some());
        assert!(!self.connection.can_create_sessions());
        self.called.store(true, Ordering::Release);
    }
}

async fn failure_wakes_blocked_senders_after_publication(fail_read: bool) {
    let (cache, _state, connection) = negotiating_connection();
    let session = connection.create_session().unwrap();
    connection.session_manager.set_single_connection_state(true);
    let (reader, read_peer) = tokio::io::duplex(32);
    let (writer, mut write_peer) = tokio::io::duplex(1);
    connection.run_with_halves(reader, writer);
    let admitted = session.round_trip(request(session.session_id()));
    tokio::pin!(admitted);
    assert!(futures::poll!(&mut admitted).is_pending());
    write_peer.read_exact(&mut [0]).await.unwrap();

    // The in-flight frame fills the one-byte write buffer, so the remaining
    // requests saturate the packet queue without letting the writer advance.
    let sessions: Vec<_> = (0..128)
        .map(|_| connection.create_session().unwrap())
        .collect();
    let mut queued = Box::pin(futures::future::join_all(
        sessions
            .iter()
            .map(|session| session.round_trip(request(session.session_id()))),
    ));
    assert!(futures::poll!(&mut queued).is_pending());

    let blocked_session = connection.create_session().unwrap();
    let mut blocked = Box::pin(blocked_session.round_trip(request(blocked_session.session_id())));
    let wake = Arc::new(FailureWake {
        cache,
        connection: Arc::clone(&connection),
        called: AtomicBool::new(false),
    });
    let waker = Waker::from(Arc::clone(&wake));
    assert!(blocked
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());

    let surviving_write_peer = if fail_read {
        drop(read_peer);
        Some(write_peer)
    } else {
        drop(write_peer);
        None
    };
    wait_for_driver(&connection).await;
    assert!(wake.called.load(Ordering::Acquire));
    let not_sent = blocked.await.unwrap_err();
    assert!(not_sent.is::<PacketNotSent>());
    assert_eq!(
        FixedExchangeError::from_round_trip(not_sent).transmission_state(),
        crate::TransmissionState::NotSent,
    );
    assert_eq!(
        FixedExchangeError::from_round_trip(admitted.await.unwrap_err()).transmission_state(),
        crate::TransmissionState::OutcomeUnknown,
    );
    if let Some(mut write_peer) = surviving_write_peer {
        let mut tail = Vec::new();
        write_peer.read_to_end(&mut tail).await.unwrap();
        assert!(tail.len() <= 1, "the driver must not drain the queue on failure");
    }
}

#[tokio::test]
async fn read_failure_is_published_before_waking_blocked_senders() {
    failure_wakes_blocked_senders_after_publication(true).await;
}

#[tokio::test]
async fn write_failure_is_published_before_waking_blocked_senders() {
    failure_wakes_blocked_senders_after_publication(false).await;
}

#[tokio::test]
async fn peer_close_with_an_active_session_remains_an_error() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let (client, peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    drop(peer);
    assert!(session
        .round_trip(request(session.session_id()))
        .await
        .is_err());
    assert!(connection
        .close_and_join(crate::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .is_err());
}

#[tokio::test]
async fn partial_idle_header_is_not_a_clean_peer_close() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    peer.write_all(&[0xc0]).await.unwrap();
    drop(peer);
    wait_for_driver(&connection).await;
    assert!(connection
        .close_and_join(crate::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .is_err());
}

fn conversation_packet(session_id: u32, seq_no: u8) -> Packet {
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthorisation,
            seq_no,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length: 0,
        },
        Vec::new(),
    )
    .unwrap()
}

fn request(session_id: u32) -> Packet {
    conversation_packet(session_id, 1)
}

#[tokio::test(start_paused = true)]
async fn writer_skips_expired_packets_before_callers_repoll() {
    for (sequence, server) in [(1, false), (3, true)] {
        let conn = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let expired = conn.create_session().unwrap();
        let live = conn.create_session().unwrap();
        let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let deadline = if server {
            crate::ExchangeDeadline::for_server(deadline)
        } else {
            deadline.into()
        };
        let mut delayed =
            Box::pin(expired.round_trip_until(
                conversation_packet(expired.session_id(), sequence),
                Some(deadline),
            ));
        assert!(futures::poll!(&mut delayed).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        let mut next = Box::pin(live.round_trip(request(live.session_id())));
        assert!(futures::poll!(&mut next).is_pending());

        let (socket, mut peer) = tokio::io::duplex(128);
        let (reader, writer) = tokio::io::split(socket);
        conn.run_with_halves(reader, writer);
        let PacketReadResult::Success(packet) =
            PacketReader::new(None).read_packet(&mut peer).await
        else {
            panic!("the live request must progress");
        };
        assert_eq!(packet.header().session_id, live.session_id());
        assert_eq!(conn.wire_in_flight(), 1);
        let error = delayed.await.unwrap_err();
        assert!(error.is::<PacketNotSent>());
        assert_eq!(
            error
                .chain()
                .find_map(|e| e.downcast_ref::<crate::DeadlineElapsed>()),
            Some(&deadline.elapsed())
        );
        assert_eq!(conn.session_manager.orphaned_in_flight(), 0);
        peer.write_all(&reply(live.session_id()).to_bytes())
            .await
            .unwrap();
        next.await.unwrap();
        assert_eq!(conn.wire_in_flight(), 0);
    }
}

#[tokio::test]
async fn closed_writer_does_not_count_an_unaccepted_request() {
    let counters = crate::ServerCounters::default();
    let conn =
        Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, Some(counters.clone())));
    let session = crate::session::ClientSession::shared(conn.create_session().unwrap())
        .with_counters(counters.clone());
    let mut conversation = ClientConversation::new(session);
    conn.session_manager.begin_driver_close();
    let error = conversation
        .round_trip(request(conversation.session_id().unwrap()))
        .await
        .unwrap_err();
    assert!(error.is::<PacketNotSent>());
    assert_eq!(counters.snapshot().diagnostics.authorization.requests, 0);
}

fn reply(session_id: u32) -> Packet {
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthorisation,
            seq_no: 2,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            session_id,
            length: 0,
        },
        Vec::new(),
    )
    .unwrap()
}

fn authentication_packet(session_id: u32, seq_no: u8, flags: TacacsFlags, body: &[u8]) -> Packet {
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthentication,
            seq_no,
            flags: flags | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length: u32::try_from(body.len()).unwrap(),
        },
        body.to_vec(),
    )
    .unwrap()
}

async fn draining_authentication_conversation(
    single_connect: bool,
) -> (Arc<MultiplexedConnection>, ClientConversation, tokio::io::DuplexStream) {
    let (_cache, _state, connection) = negotiating_connection();
    let session = connection.create_session().unwrap();
    let id = session.session_id();
    let mut conversation = ClientConversation::new(crate::session::ClientSession::shared(session));
    let (client, mut peer) = tokio::io::duplex(1);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);

    {
        let start = conversation.round_trip(authentication_packet(
            id,
            1,
            TacacsFlags::empty(),
            &[1, 1, 1, 1, 0, 0, 0, 0],
        ));
        tokio::pin!(start);
        assert!(futures::poll!(&mut start).is_pending());
        let PacketReadResult::Success(packet) =
            PacketReader::new(None).read_packet(&mut peer).await
        else {
            panic!("the authentication START must arrive");
        };
        assert!(packet
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
        let flags = if single_connect {
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
        } else {
            TacacsFlags::empty()
        };
        peer.write_all(&authentication_packet(id, 2, flags, &[5, 0, 0, 0, 0, 0]).to_bytes())
            .await
            .unwrap();
        start.await.unwrap();
    }

    if single_connect {
        assert_eq!(connection.single_connection_state(), SingleConnectionState::Supported);
        connection.disable_new_sessions();
    } else {
        assert_eq!(connection.single_connection_state(), SingleConnectionState::NotSupported);
    }
    assert!(!connection.can_create_sessions());
    (connection, conversation, peer)
}

async fn abort_is_written_before_last_session_closes(single_connect: bool) {
    let (_connection, mut conversation, mut peer) =
        draining_authentication_conversation(single_connect).await;
    let id = conversation.session_id().unwrap();
    let abort = authentication_packet(id, 3, TacacsFlags::empty(), &[0, 0, 0, 0, 1]);
    let expected = abort.to_bytes();
    let result = conversation.send_abort(abort);
    tokio::pin!(result);
    assert!(futures::poll!(&mut result).is_pending(), "enqueue must not complete the abort");
    let mut received = vec![0; expected.len()];
    peer.read_exact(&mut received[..1]).await.unwrap();
    assert!(
        futures::poll!(&mut result).is_pending(),
        "a partial write must not complete the abort"
    );
    peer.read_exact(&mut received[1..]).await.unwrap();
    result.await.unwrap();
    assert_eq!(received, expected);
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn conversation_rejects_obfuscated_input_without_consuming_the_turn() {
    fn rejected<T>(attempt: impl Future<Output = anyhow::Result<T>>) {
        use futures::FutureExt as _;

        let Some(Err(error)) = attempt.now_or_never() else {
            panic!("an obfuscated packet reached session I/O");
        };
        assert!(error.is::<crate::InvalidConversationRequest>());
        assert!(format!("{error:#}").contains("cleartext"), "{error:#}");
    }

    let (_owner, mut conversation, mut peer) = draining_authentication_conversation(true).await;
    let id = conversation.session_id().unwrap();
    let abort = authentication_packet(id, 3, TacacsFlags::empty(), &[0, 0, 0, 0, 1]);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();

    // The header must determine rejection, even if the body resembles an ABORT.
    let opaque = abort.clone().with_flags(TacacsFlags::empty());
    let wire = abort.clone().to_obfuscated(b"fixture-key");
    for packet in [opaque, wire] {
        rejected(conversation.send_abort(packet.clone()));
        rejected(conversation.round_trip(packet.clone()));
        rejected(conversation.round_trip_until(packet, deadline));
    }
    assert_eq!(conversation.session_id(), Some(id));
    let expected = abort.to_bytes();
    let mut received = Vec::new();
    tokio::try_join!(conversation.send_abort(abort), async {
        peer.read_to_end(&mut received).await?;
        Ok(())
    })
    .unwrap();
    assert_eq!(received, expected);
}

#[tokio::test(start_paused = true)]
async fn feedback_session_round_trips_reject_abort_without_consuming_the_turn() {
    let (_owner, mut conversation, mut peer) = draining_authentication_conversation(true).await;
    let id = conversation.session_id().unwrap();
    let abort = authentication_packet(id, 3, TacacsFlags::empty(), &[0, 0, 0, 0, 1]);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    for timed in [false, true] {
        let attempt = async {
            if timed {
                conversation.round_trip_until(abort.clone(), deadline).await
            } else {
                conversation.round_trip(abort.clone()).await
            }
        };
        assert!(matches!(
            futures::poll!(Box::pin(attempt)),
            std::task::Poll::Ready(Err(error)) if error.is::<crate::InvalidConversationRequest>()
        ));
        assert_eq!(conversation.session_id(), Some(id));
    }
    let expected = abort.to_bytes();
    let mut received = Vec::new();
    tokio::try_join!(conversation.send_abort(abort), async {
        peer.read_to_end(&mut received).await?;
        Ok(())
    })
    .unwrap();
    assert_eq!(received, expected);
    assert_eq!(conversation.session_id(), None);
}

#[tokio::test(start_paused = true)]
async fn no_reply_lane_requires_an_abort() {
    let (_owner, mut conversation, _peer) = draining_authentication_conversation(true).await;
    let id = conversation.session_id().unwrap();
    let ordinary = authentication_packet(id, 3, TacacsFlags::empty(), &[0, 0, 0, 0, 0]);
    let result =
        tokio::time::timeout(Duration::from_secs(1), conversation.send_abort(ordinary)).await;
    assert!(
        matches!(result, Ok(Err(ref error)) if error.is::<crate::InvalidConversationRequest>()),
        "ordinary CONTINUE entered the no-reply lane: {result:?}"
    );
    assert_eq!(conversation.session_id(), Some(id));
}

#[tokio::test(start_paused = true)]
async fn abort_is_written_before_draining_connection_closes() {
    tokio::time::timeout(Duration::from_secs(1), abort_is_written_before_last_session_closes(true))
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn abort_is_written_when_server_declines_single_connect() {
    tokio::time::timeout(
        Duration::from_secs(1),
        abort_is_written_before_last_session_closes(false),
    )
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancelling_abort_releases_session_without_truncating_the_in_flight_write() {
    tokio::time::timeout(Duration::from_secs(1), async {
        let (_connection, mut conversation, mut peer) =
            draining_authentication_conversation(true).await;
        let id = conversation.session_id().unwrap();
        let abort = authentication_packet(id, 3, TacacsFlags::empty(), &[0, 0, 0, 0, 1]);
        let expected = abort.to_bytes();
        let mut received = vec![0; expected.len()];
        {
            let send_abort = conversation.send_abort(abort);
            tokio::pin!(send_abort);
            assert!(futures::poll!(&mut send_abort).is_pending());
            peer.read_exact(&mut received[..1]).await.unwrap();
            assert!(futures::poll!(&mut send_abort).is_pending());
        }

        assert_eq!(conversation.session_id(), None);
        peer.read_exact(&mut received[1..]).await.unwrap();
        assert_eq!(received, expected);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[test]
fn test_connection_creation() {
    let _conn = MultiplexedConnection::new(Some(b"test_key"));
}

#[test]
fn test_connection_without_obfuscation() {
    let _conn = MultiplexedConnection::new(None);
}

#[test]
fn shared_runtime_retains_protected_key_until_last_owner_drops() {
    let key = tacacsrs_secrets::SecretBytes::new(b"shared-key-owner-sentinel".to_vec());
    let allocation = key.expose_secret().as_ptr();
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(Some(key), None));
    let runtime = Arc::downgrade(&connection.runtime);
    let remaining = Arc::clone(&connection);
    drop(connection);
    let protected: &tacacsrs_secrets::SecretBytes =
        remaining.runtime.packet_writer.obfuscation_key().unwrap();
    assert!(protected.expose_secret().as_ptr() == allocation);
    assert!(protected.expose_secret() == b"shared-key-owner-sentinel");
    assert!(runtime.upgrade().is_some());
    drop(remaining);
    assert!(runtime.upgrade().is_none());
}

#[tokio::test]
async fn final_driver_owner_drop_closes_transport_without_a_join_caller() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    drop(connection);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn explicit_close_joins_idle_driver_and_is_repeatable() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    connection.close_and_join(deadline).await.unwrap();
    connection.close_and_join(deadline).await.unwrap();
    assert!(connection.create_session().is_err());
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn forced_close_joins_driver_and_wakes_active_session() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    connection
        .close_and_join(crate::RequestDeadline::after(Duration::from_secs(1)).unwrap())
        .await
        .unwrap();
    assert!(session
        .round_trip(request(session.session_id()))
        .await
        .is_err());
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn retirement_closes_idle_transport_without_peer_cooperation() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.disable_new_sessions();

    tokio::time::timeout(
        Duration::from_secs(1),
        connection.handle_connection_with_halves(reader, writer),
    )
    .await
    .expect("retired idle driver must finish")
    .expect("retirement must close cleanly");
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn retirement_waits_for_active_session_then_closes_transport() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.disable_new_sessions();
    assert!(connection.create_session().is_err());

    let driver = connection.handle_connection_with_halves(reader, writer);
    tokio::pin!(driver);
    assert!(futures::poll!(&mut driver).is_pending());
    drop(session);
    tokio::time::timeout(Duration::from_secs(1), &mut driver)
        .await
        .expect("driver must finish after the last session drops")
        .expect("retirement must close cleanly");
    assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelled_exchange_releases_unsent_route_and_retains_wire_orphan_until_reply() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    // Case A: Cancelled BEFORE the writer pulls the packet -> removed immediately, zero wire load.
    let unsent = connection.create_session().unwrap();
    let unsent_id = unsent.session_id();
    {
        let exchange = async move { unsent.round_trip(request(unsent_id)).await };
        tokio::pin!(exchange);
        assert!(futures::poll!(&mut exchange).is_pending());
    }
    assert!(matches!(
        connection
            .session_manager
            .send_message_to_session(reply(unsent_id)),
        Err(PacketDispatchError::UnknownSession(_)),
    ));

    // Case B: Cancelled AFTER the writer pulled the packet -> retained as Orphaned until late reply.
    let sent = connection.create_session().unwrap();
    let sent_id = sent.session_id();
    {
        let exchange = async move { sent.round_trip(request(sent_id)).await };
        tokio::pin!(exchange);
        assert!(futures::poll!(&mut exchange).is_pending());
        let crate::session::OutboundPoll::Ready(pulled, guard) =
            connection.session_manager.poll_next_outbound()
        else {
            panic!("writer must pull the queued packet");
        };
        assert_eq!(pulled.packet.header().session_id, sent_id);
        drop(guard);
    }
    connection.disable_new_sessions();
    assert_eq!(connection.session_manager.wire_in_flight(), 1);
    assert!(matches!(
        connection
            .session_manager
            .send_message_to_session(reply(sent_id)),
        Err(PacketDispatchError::SessionClosed(id)) if id == sent_id,
    ));
    assert_eq!(connection.session_manager.wire_in_flight(), 0);
    tokio::time::timeout(Duration::from_secs(1), connection.session_manager.wait_for_close())
        .await
        .expect("late reply on orphaned exchange must complete retirement");
}

#[tokio::test]
async fn completed_session_rejects_late_reply() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let session_id = session.session_id();

    session.complete();

    let result = connection
        .session_manager
        .send_message_to_session(reply(session_id));
    assert!(result.is_err());
}

#[tokio::test]
async fn unsolicited_reply_flood_is_discarded_without_stalling_other_sessions() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let (client, mut peer) = tokio::io::duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let packet_reader = PacketReader::new(None);

    let idle = connection.create_session().unwrap();
    let active = connection.create_session().unwrap();
    let idle_id = idle.session_id();
    let active_id = active.session_id();

    let active_exchange = active.round_trip(request(active_id));
    tokio::pin!(active_exchange);
    assert!(futures::poll!(&mut active_exchange).is_pending());
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), packet_reader.read_packet(&mut peer))
            .await
            .unwrap(),
        PacketReadResult::Success(_)
    ));

    // More replies than the connection queue holds: unsolicited replies must
    // not block the read loop or reach the idle session.
    for _ in 0..128 {
        peer.write_all(&reply(idle_id).to_bytes()).await.unwrap();
    }
    peer.write_all(&reply(active_id).to_bytes()).await.unwrap();
    let active_reply = tokio::time::timeout(Duration::from_secs(1), active_exchange)
        .await
        .expect("an unsolicited flood must not stall another session")
        .unwrap();
    assert_eq!(active_reply.header().session_id, active_id);

    let idle_exchange = idle.round_trip(request(idle_id));
    tokio::pin!(idle_exchange);
    assert!(futures::poll!(&mut idle_exchange).is_pending());
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), packet_reader.read_packet(&mut peer))
            .await
            .unwrap(),
        PacketReadResult::Success(_)
    ));
    peer.write_all(&reply(idle_id).to_bytes()).await.unwrap();
    let idle_reply = tokio::time::timeout(Duration::from_secs(1), idle_exchange)
        .await
        .expect("the idle session must stay open after discarded replies")
        .unwrap();
    assert_eq!(idle_reply.header().session_id, idle_id);
    assert!(connection.can_create_sessions());

    idle.complete();
    active.complete();
}

#[tokio::test]
async fn routes_out_of_order_replies_by_session_id() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let first = connection.create_session().unwrap();
    let second = connection.create_session().unwrap();
    let first_receiver = connection
        .session_manager
        .arm_reply(
            first.session_id(),
            ExpectedResponseHeader::for_request(&request(first.session_id())),
        )
        .unwrap();
    let second_receiver = connection
        .session_manager
        .arm_reply(
            second.session_id(),
            ExpectedResponseHeader::for_request(&request(second.session_id())),
        )
        .unwrap();

    connection
        .session_manager
        .send_message_to_session(reply(second.session_id()))
        .unwrap();
    connection
        .session_manager
        .send_message_to_session(reply(first.session_id()))
        .unwrap();

    let first_reply = first_receiver.await.unwrap().unwrap();
    let second_reply = second_receiver.await.unwrap().unwrap();
    assert_eq!(first_reply.header().session_id, first.session_id());
    assert_eq!(second_reply.header().session_id, second.session_id());

    first.complete();
    second.complete();
}

#[tokio::test]
async fn rejects_invalid_reply_metadata() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let receiver = connection
        .session_manager
        .arm_reply(
            session.session_id(),
            ExpectedResponseHeader::for_request(&request(session.session_id())),
        )
        .unwrap();
    let invalid_reply = request(session.session_id());

    let dispatch = connection
        .session_manager
        .send_message_to_session(invalid_reply);
    assert!(matches!(dispatch, Err(PacketDispatchError::ProtocolViolation { .. })));
    assert!(receiver.await.unwrap().is_err());

    session.complete();
}

#[tokio::test]
async fn stalled_peer_writer_times_out_and_tears_down_connection() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct PendingWriter(#[allow(dead_code)] std::sync::Arc<crate::statistics::ConnectionRecord>);
    impl tokio::io::AsyncWrite for PendingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let counters = crate::ServerCounters::default();
    let conn_counters = counters.for_connection(None, None);
    let record =
        std::sync::Arc::new(crate::statistics::ConnectionRecord::new(conn_counters.clone()));
    let options = crate::PoolOptions::default();
    let connection = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        Some(conn_counters),
        std::sync::Weak::new(),
        std::sync::Weak::new(),
        crate::TransportOrigin::fixed(None),
        options,
        Duration::from_millis(50),
        None,
    ));
    let (_peer_tx, reader) = tokio::io::duplex(64);
    connection.run_with_halves(reader, PendingWriter(record));

    let session = connection.create_session().unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        session.round_trip(request(session.session_id())),
    )
    .await
    .expect("stalled writer must time out via orphan_wedge_timeout instead of hanging forever");
    assert!(result.is_err());
    tokio::time::timeout(Duration::from_secs(1), connection.wait_driver_exited())
        .await
        .expect("driver must exit after write stall timeout");
    let diagnostics = counters.snapshot().diagnostics;
    assert_eq!(diagnostics.last_disconnect_reason, Some(crate::DisconnectReason::WriteError));
    assert_eq!(diagnostics.send_timeouts, 1);
    assert_eq!(diagnostics.no_response_disconnects, 0);
}

async fn fixed_channel_error(response: impl FnOnce(&Packet) -> Vec<u8>) -> anyhow::Error {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let session_id = session.session_id();
    let (client, mut peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let exchange = tokio::spawn(async move { session.round_trip(request(session_id)).await });

    let PacketReadResult::Success(outbound) = tokio::time::timeout(
        Duration::from_secs(1),
        PacketReader::new(None).read_packet(&mut peer),
    )
    .await
    .expect("the fixed request must arrive") else {
        panic!("the fixed request must parse");
    };
    peer.write_all(&response(&outbound)).await.unwrap();

    let error = tokio::time::timeout(Duration::from_secs(1), exchange)
        .await
        .expect("the fixed exchange must finish")
        .unwrap()
        .unwrap_err();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !connection.driver_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the shared driver must finish");
    error
}

async fn two_fixed_channel_errors(
    response: impl FnOnce(u32, u32) -> Vec<u8>,
) -> (anyhow::Error, anyhow::Error) {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let first = connection.create_session().unwrap();
    let second = connection.create_session().unwrap();
    let first_id = first.session_id();
    let second_id = second.session_id();
    let (client, mut peer) = tokio::io::duplex(512);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let first_task = tokio::spawn(async move { first.round_trip(request(first_id)).await });
    let second_task = tokio::spawn(async move { second.round_trip(request(second_id)).await });

    let reader = PacketReader::new(None);
    for _ in 0..2 {
        let PacketReadResult::Success(_) =
            tokio::time::timeout(Duration::from_secs(1), reader.read_packet(&mut peer))
                .await
                .expect("the fixed request must arrive")
        else {
            panic!("the fixed request must parse");
        };
    }
    peer.write_all(&response(first_id, second_id))
        .await
        .unwrap();

    let (first_result, second_result) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(first_task, second_task)
    })
    .await
    .expect("both fixed exchanges must finish");
    tokio::time::timeout(Duration::from_secs(1), async {
        while !connection.driver_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the shared driver must finish");
    (first_result.unwrap().unwrap_err(), second_result.unwrap().unwrap_err())
}

#[tokio::test]
async fn fixed_channel_marks_wrong_type_sequence_and_minor_version_as_protocol() {
    for mutate in [
        (|header: &mut Header| header.tacacs_type = TacacsType::TacPlusAccounting)
            as fn(&mut Header),
        |header| header.seq_no = 4,
        |header| header.minor_version = TacacsMinorVersion::TacacsPlusMinorVerOne,
    ] {
        let error = fixed_channel_error(|request| {
            let mut header = reply(request.header().session_id).header().clone();
            mutate(&mut header);
            Packet::new(header, Vec::new()).unwrap().to_bytes()
        })
        .await;
        assert!(error.is::<ProtocolFailure>(), "unexpected error: {error:#}");
    }
}

#[tokio::test]
async fn later_cleartext_response_closes_keyed_connection_and_wakes_pending_sessions() {
    let key = b"shared-secret";
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(
        Some(tacacsrs_secrets::SecretBytes::new(key.to_vec())),
        None,
    ));
    let (client, mut peer) = tokio::io::duplex(512);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let packet_reader = PacketReader::new(Some(tacacsrs_secrets::SecretBytes::new(key.to_vec())));

    let initial = connection.create_session().unwrap();
    let initial_id = initial.session_id();
    let initial_task = tokio::spawn(async move { initial.round_trip(request(initial_id)).await });
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), packet_reader.read_packet(&mut peer))
            .await
            .unwrap(),
        PacketReadResult::Success(_)
    ));
    peer.write_all(&reply(initial_id).to_obfuscated(key).to_bytes())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), initial_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let first = connection.create_session().unwrap();
    let second = connection.create_session().unwrap();
    let first_id = first.session_id();
    let second_id = second.session_id();
    let first_task = tokio::spawn(async move { first.round_trip(request(first_id)).await });
    let second_task = tokio::spawn(async move { second.round_trip(request(second_id)).await });
    for _ in 0..2 {
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), packet_reader.read_packet(&mut peer))
                .await
                .unwrap(),
            PacketReadResult::Success(_)
        ));
    }
    let mut cleartext_header = reply(first_id).header().clone();
    cleartext_header.length = 8;
    peer.write_all(&cleartext_header.to_bytes()).await.unwrap();

    let (first_result, second_result) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(first_task, second_task)
    })
    .await
    .expect("cleartext rejection must wake both sessions without waiting for the body");
    let affected = first_result.unwrap().unwrap_err();
    let collateral = second_result.unwrap().unwrap_err();
    assert!(affected.is::<ProtocolFailure>(), "unexpected error: {affected:#}");
    assert!(!collateral.is::<ProtocolFailure>(), "unexpected collateral error: {collateral:#}");
    wait_for_driver(&connection).await;
    assert!(!connection.can_create_sessions());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
            .await
            .expect("the rejected shared connection must close")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn fixed_channel_propagates_unrouteable_header_protocol_failure() {
    let error = fixed_channel_error(|_| [0xff; 12].to_vec()).await;
    assert!(error.is::<ProtocolFailure>(), "unexpected error: {error:#}");
}

#[tokio::test]
async fn known_session_oversized_body_only_marks_affected_waiter_as_protocol() {
    let (affected, collateral) = two_fixed_channel_errors(|first_id, _| {
        let mut header = reply(first_id).header().clone();
        header.length = TACACS_MAX_BODY_LENGTH + 1;
        header.to_bytes().to_vec()
    })
    .await;

    assert!(affected.is::<ProtocolFailure>(), "unexpected error: {affected:#}");
    assert!(!collateral.is::<ProtocolFailure>(), "unexpected collateral error: {collateral:#}");
}

#[tokio::test]
async fn unknown_session_oversized_body_does_not_mark_pending_waiters_as_protocol() {
    let (first, second) = two_fixed_channel_errors(|_, _| {
        let mut header = reply(0x1234_5678).header().clone();
        header.length = TACACS_MAX_BODY_LENGTH + 1;
        header.to_bytes().to_vec()
    })
    .await;

    assert!(!first.is::<ProtocolFailure>(), "unexpected error: {first:#}");
    assert!(!second.is::<ProtocolFailure>(), "unexpected error: {second:#}");
}

#[tokio::test]
async fn raw_unrouteable_header_failure_marks_all_pending_waiters_as_protocol() {
    let (first, second) = two_fixed_channel_errors(|_, _| [0xff; 12].to_vec()).await;

    assert!(first.is::<ProtocolFailure>(), "unexpected error: {first:#}");
    assert!(second.is::<ProtocolFailure>(), "unexpected error: {second:#}");
}

#[tokio::test]
async fn routable_header_violation_does_not_relabel_collateral_waiters() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let first = connection.create_session().unwrap();
    let second = connection.create_session().unwrap();
    let first_id = first.session_id();
    let second_id = second.session_id();
    let (client, mut peer) = tokio::io::duplex(512);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);
    let first_task = tokio::spawn(async move { first.round_trip(request(first_id)).await });
    let second_task = tokio::spawn(async move { second.round_trip(request(second_id)).await });
    let reader = PacketReader::new(None);
    let mut requests = Vec::new();
    for _ in 0..2 {
        let PacketReadResult::Success(packet) = reader.read_packet(&mut peer).await else {
            panic!("fixed request must parse");
        };
        requests.push(packet);
    }
    let first_request = requests
        .iter()
        .find(|packet| packet.header().session_id == first_id)
        .unwrap();
    let mut invalid = reply(first_request.header().session_id).header().clone();
    invalid.seq_no = 4;
    peer.write_all(&Packet::new(invalid, Vec::new()).unwrap().to_bytes())
        .await
        .unwrap();

    let first_error = first_task.await.unwrap().unwrap_err();
    let second_error = second_task.await.unwrap().unwrap_err();
    assert!(first_error.is::<ProtocolFailure>());
    assert!(!second_error.is::<ProtocolFailure>());
}

#[tokio::test]
async fn later_unset_flag_does_not_close_confirmed_connection() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let receiver = connection
        .session_manager
        .arm_reply(
            session.session_id(),
            ExpectedResponseHeader::for_request(&request(session.session_id())),
        )
        .unwrap();

    connection
        .session_manager
        .set_single_connection_state(false);
    connection
        .session_manager
        .send_message_to_session(reply(session.session_id()))
        .unwrap();
    receiver.await.unwrap().unwrap();

    let close = connection.session_manager.wait_for_close();
    tokio::pin!(close);
    assert!(tokio::time::timeout(Duration::from_millis(25), &mut close)
        .await
        .is_err());

    session.complete();
    assert!(tokio::time::timeout(Duration::from_millis(25), &mut close)
        .await
        .is_err());
}

#[tokio::test]
async fn conversation_enforces_multi_round_sequence_progression() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let session_id = session.session_id();
    let mut conversation = ClientConversation::new(crate::session::ClientSession::shared(session));

    let conversation_task = tokio::spawn(async move {
        assert_eq!(conversation.session_id(), Some(session_id));
        let first = conversation
            .round_trip(conversation_packet(session_id, 1))
            .await
            .unwrap();
        let second = conversation
            .round_trip(conversation_packet(session_id, 3))
            .await
            .unwrap();
        conversation.complete().await;
        assert_eq!(conversation.session_id(), None);
        (first, second)
    });

    tokio::task::yield_now().await;
    let crate::session::OutboundPoll::Ready(pulled1, guard1) =
        connection.session_manager.poll_next_outbound()
    else {
        panic!("round 1 packet must be queued");
    };
    assert_eq!(pulled1.packet.header().seq_no, 1);
    drop(guard1);
    connection
        .session_manager
        .send_message_to_session(conversation_packet(session_id, 2))
        .unwrap();
    tokio::task::yield_now().await;
    let crate::session::OutboundPoll::Ready(pulled2, guard2) =
        connection.session_manager.poll_next_outbound()
    else {
        panic!("round 2 packet must be queued");
    };
    assert_eq!(pulled2.packet.header().seq_no, 3);
    drop(guard2);
    connection
        .session_manager
        .send_message_to_session(conversation_packet(session_id, 4))
        .unwrap();

    let (first, second) = conversation_task.await.unwrap();
    assert_eq!(first.header().seq_no, 2);
    assert_eq!(second.header().seq_no, 4);
    assert!(matches!(
        connection
            .session_manager
            .send_message_to_session(conversation_packet(session_id, 6)),
        Err(PacketDispatchError::UnknownSession(id)) if id == session_id
    ));
}

#[tokio::test]
async fn invalid_conversation_reply_completes_session() {
    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let session = connection.create_session().unwrap();
    let session_id = session.session_id();
    let mut conversation = ClientConversation::new(crate::session::ClientSession::shared(session));

    let conversation_task = tokio::spawn(async move {
        conversation
            .round_trip(conversation_packet(session_id, 1))
            .await
    });
    tokio::task::yield_now().await;
    let crate::session::OutboundPoll::Ready(_, guard) =
        connection.session_manager.poll_next_outbound()
    else {
        panic!("round 1 packet must be queued");
    };
    drop(guard);
    assert!(matches!(
        connection
            .session_manager
            .send_message_to_session(conversation_packet(session_id, 4)),
        Err(PacketDispatchError::ProtocolViolation { .. })
    ));

    let error = conversation_task.await.unwrap().unwrap_err();
    assert!(error.is::<ProtocolFailure>(), "unexpected error: {error:#}");
    tokio::task::yield_now().await;
    assert!(matches!(
        connection
            .session_manager
            .send_message_to_session(conversation_packet(session_id, 2)),
        Err(PacketDispatchError::UnknownSession(id)) if id == session_id
    ));
}

#[tokio::test]
#[ignore = "manual multiplexed routing baseline"]
async fn shared_session_routing_burst_baseline() {
    const EXCHANGE_COUNT: usize = 512;

    let connection = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let manager = Arc::clone(&connection.session_manager);
    let responder = tokio::spawn(async move {
        let mut handled = 0;
        while handled < EXCHANGE_COUNT {
            let notified = manager.write_notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut batch = Vec::new();
            while let crate::session::OutboundPoll::Ready(pulled, guard) =
                manager.poll_next_outbound()
            {
                batch.push(pulled.packet);
                drop(guard);
            }
            if batch.is_empty() {
                notified.await;
                continue;
            }
            handled += batch.len();
            for req in batch.into_iter().rev() {
                manager
                    .send_message_to_session(reply(req.header().session_id))
                    .unwrap();
            }
        }
    });
    let started = Instant::now();
    let sessions: Vec<_> = (0..EXCHANGE_COUNT)
        .map(|_| connection.create_session().unwrap())
        .collect();

    futures::future::join_all(
        sessions
            .iter()
            .map(|session| session.round_trip(request(session.session_id()))),
    )
    .await
    .into_iter()
    .for_each(|result| {
        result.unwrap();
    });
    responder.await.unwrap();
    drop(sessions);

    let elapsed = started.elapsed();
    eprintln!(
        "shared routing baseline: {EXCHANGE_COUNT} exchanges in {elapsed:?} ({:.0} exchanges/s)",
        f64::from(u32::try_from(EXCHANGE_COUNT).unwrap()) / elapsed.as_secs_f64(),
    );
}

#[tokio::test]
async fn single_connect_and_idle_close_logs_carry_server_and_connection_identity() {
    let capture = tacacsrs_logging::MemoryJsonCapture::new();
    let slot = tacacsrs_logging::DeviceMetadataSlot::new(tacacsrs_logging::DeviceIdentity {
        host: "sonic-tor-01".to_owned(),
        hwsku: Some("Arista-7050CX3".to_owned()),
        role: Some("ToRRouter".to_owned()),
        deployment_id: None,
        subtype: None,
    });
    let subscriber = tacacsrs_logging::build_subscriber(
        "tacacsrs-agentd",
        Some("sonic"),
        "info",
        slot,
        capture.clone(),
    )
    .unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);

    let peer_addr: std::net::SocketAddr = "10.0.2.2:5449".parse().unwrap();
    let mut endpoint_id = tacacsrs_logging::EndpointLogIdentity::new("10.0.2.2:5449", "tcp");
    endpoint_id.name = Some("tacacs-west-02".into());
    endpoint_id.vrf = Some("mgmt".into());
    let endpoint_id = Arc::new(endpoint_id);

    let owner = crate::ServerCounters::default();
    let counters = owner.for_connection(Some(peer_addr), None);
    let expected_conn_id = owner.snapshot().diagnostics.last_connection.unwrap().id;

    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let origin = cache.begin_transport();
    let publication =
        FirstReplyPublication::begin(Arc::clone(&cache), Arc::clone(&state), origin.clone())
            .unwrap();
    let connection = Arc::new(MultiplexedConnection::new_negotiating(
        Some(endpoint_id),
        None,
        crate::PacketBodyLimit::default(),
        Some(counters),
        publication,
        Arc::downgrade(&cache),
        Arc::downgrade(&state),
        origin,
        crate::PoolOptions::default(),
        Duration::from_secs(15),
        None,
    ));

    let session = connection.create_session().unwrap();
    let session_id = session.session_id();
    let (client, mut peer) = tokio::io::duplex(512);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);

    let round_trip = tokio::spawn(async move { session.round_trip(request(session_id)).await });
    let packet_reader = PacketReader::new(None);
    assert!(matches!(packet_reader.read_packet(&mut peer).await, PacketReadResult::Success(_)));
    let reply_packet = reply(session_id);
    let flags = reply_packet.header().flags | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    let reply_packet = reply_packet.with_flags(flags);
    peer.write_all(&reply_packet.to_bytes()).await.unwrap();
    round_trip.await.unwrap().unwrap();

    drop(peer);
    wait_for_driver(&connection).await;

    let records = capture.records();
    let negotiated = records
        .iter()
        .find(|r| r["event"] == "upstream.single_connect.negotiated")
        .expect("single-connect negotiation event must be logged");
    assert_eq!(negotiated["code"], "SINGLE_CONNECT_SUPPORTED");
    assert_eq!(negotiated["server"]["name"], "tacacs-west-02");
    assert_eq!(negotiated["server"]["addr"], "10.0.2.2:5449");
    assert_eq!(negotiated["server"]["peer_addr"], "10.0.2.2:5449");
    assert_eq!(negotiated["server"]["vrf"], "mgmt");
    assert_eq!(negotiated["conn"]["id"], expected_conn_id);
    assert_eq!(negotiated["conn"]["single_connect"], "supported");
    assert_eq!(negotiated["device"]["host"], "sonic-tor-01");
    assert_eq!(negotiated["device"]["hwsku"], "Arista-7050CX3");

    let closed = records
        .iter()
        .find(|r| r["event"] == "upstream.connection.closed")
        .expect("idle close event must be logged");
    assert_eq!(closed["code"], "CONN_IDLE_EOF");
    assert_eq!(closed["server"]["name"], "tacacs-west-02");
    assert_eq!(closed["server"]["peer_addr"], "10.0.2.2:5449");
    assert_eq!(closed["conn"]["id"], expected_conn_id);
    assert_eq!(closed["conn"]["single_connect"], "supported");
    assert_eq!(closed["conn"]["sessions_served"], 1);
    assert_eq!(closed["conn"]["active_sessions"], 0);
    assert_eq!(closed["conn"]["pending_replies"], 0);
}

#[tokio::test]
async fn mid_flight_close_negotiation_abort_and_force_abort_log_pending_replies_and_server_context()
{
    let capture = tacacsrs_logging::MemoryJsonCapture::new();
    let subscriber = tacacsrs_logging::build_subscriber(
        "tacacsrs-agentd",
        Some("sonic"),
        "info",
        tacacsrs_logging::DeviceMetadataSlot::default(),
        capture.clone(),
    )
    .unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);

    let peer_addr: std::net::SocketAddr = "10.0.2.9:5449".parse().unwrap();
    let mut endpoint_id = tacacsrs_logging::EndpointLogIdentity::new("10.0.2.9:5449", "tls");
    endpoint_id.name = Some("tac-plus-ng-01".into());
    let endpoint_id = Arc::new(endpoint_id);

    // 1. Mid-flight peer close with 2 pending replies + 1 late reply + 1 unsolicited packet.
    let owner = crate::ServerCounters::default();
    let counters = owner.for_connection(Some(peer_addr), None);
    let expected_conn_id = owner.snapshot().diagnostics.last_connection.unwrap().id;
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let origin = cache.begin_transport();
    let publication =
        FirstReplyPublication::begin(Arc::clone(&cache), Arc::clone(&state), origin.clone())
            .unwrap();
    let connection = Arc::new(MultiplexedConnection::new_negotiating(
        Some(Arc::clone(&endpoint_id)),
        None,
        crate::PacketBodyLimit::default(),
        Some(counters),
        publication,
        Arc::downgrade(&cache),
        Arc::downgrade(&state),
        origin,
        crate::PoolOptions::default(),
        Duration::from_secs(15),
        None,
    ));

    let s0 = connection.create_session().unwrap();
    let s0_id = s0.session_id();
    let (client, mut peer) = tokio::io::duplex(2048);
    let (reader, writer) = tokio::io::split(client);
    connection.run_with_halves(reader, writer);

    // Establish single-connect on s0 so multiple concurrent sessions can queue.
    let rt0 = tokio::spawn(async move {
        let _ = s0.round_trip(request(s0_id)).await.unwrap();
        s0
    });
    let packet_reader = PacketReader::new(None);
    assert!(matches!(packet_reader.read_packet(&mut peer).await, PacketReadResult::Success(_)));
    let r0 = reply(s0_id)
        .with_flags(reply(s0_id).header().flags | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG);
    peer.write_all(&r0.to_bytes()).await.unwrap();
    let idle_s0 = rt0.await.unwrap();

    // Send an unsolicited reply on idle_s0 (which has no pending request) and a late reply for an unknown session.
    peer.write_all(&r0.to_bytes()).await.unwrap();
    let late_unknown = reply(s0_id.wrapping_add(999))
        .with_flags(reply(s0_id).header().flags | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG);
    peer.write_all(&late_unknown.to_bytes()).await.unwrap();

    // Queue 2 concurrent in-flight requests and then drop peer mid-flight (simulating reply-queue overflow close).
    let s1 = connection.create_session().unwrap();
    let s1_id = s1.session_id();
    let s2 = connection.create_session().unwrap();
    let s2_id = s2.session_id();
    let rt1 = tokio::spawn(async move { s1.round_trip(request(s1_id)).await });
    let rt2 = tokio::spawn(async move { s2.round_trip(request(s2_id)).await });
    assert!(matches!(packet_reader.read_packet(&mut peer).await, PacketReadResult::Success(_)));
    assert!(matches!(packet_reader.read_packet(&mut peer).await, PacketReadResult::Success(_)));
    drop(peer);

    assert!(rt1.await.unwrap().is_err());
    assert!(rt2.await.unwrap().is_err());
    wait_for_driver(&connection).await;
    drop(idle_s0);

    // 2. First-packet single-connect negotiation aborted when caller times out and drops initial session.
    let neg_cache = Arc::new(SharedConnectionCache::default());
    let neg_state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let neg_origin = neg_cache.begin_transport();
    let neg_pub = FirstReplyPublication::begin(
        Arc::clone(&neg_cache),
        Arc::clone(&neg_state),
        neg_origin.clone(),
    )
    .unwrap();
    let neg_conn = Arc::new(MultiplexedConnection::new_negotiating(
        Some(Arc::clone(&endpoint_id)),
        None,
        crate::PacketBodyLimit::default(),
        None,
        neg_pub,
        Arc::downgrade(&neg_cache),
        Arc::downgrade(&neg_state),
        neg_origin,
        crate::PoolOptions::default(),
        Duration::from_secs(15),
        None,
    ));
    let neg_session = neg_conn.create_session().unwrap();
    let (neg_client, _neg_peer) = tokio::io::duplex(512);
    let (neg_reader, neg_writer) = tokio::io::split(neg_client);
    neg_conn.run_with_halves(neg_reader, neg_writer);
    drop(neg_session);
    wait_for_driver(&neg_conn).await;

    // 3. Forced abort before active sessions drain.
    let abort_cache = Arc::new(SharedConnectionCache::default());
    let abort_state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let abort_origin = abort_cache.begin_transport();
    let abort_pub = FirstReplyPublication::begin(
        Arc::clone(&abort_cache),
        Arc::clone(&abort_state),
        abort_origin.clone(),
    )
    .unwrap();
    let abort_conn = Arc::new(MultiplexedConnection::new_negotiating(
        Some(Arc::clone(&endpoint_id)),
        None,
        crate::PacketBodyLimit::default(),
        None,
        abort_pub,
        Arc::downgrade(&abort_cache),
        Arc::downgrade(&abort_state),
        abort_origin,
        crate::PoolOptions::default(),
        Duration::from_secs(15),
        None,
    ));
    let abort_session = abort_conn.create_session().unwrap();
    let abort_sid = abort_session.session_id();
    let (abort_client, mut abort_peer) = tokio::io::duplex(512);
    let (abort_reader, abort_writer) = tokio::io::split(abort_client);
    abort_conn.run_with_halves(abort_reader, abort_writer);
    let pending_rt =
        tokio::spawn(async move { abort_session.round_trip(request(abort_sid)).await });
    assert!(matches!(
        packet_reader.read_packet(&mut abort_peer).await,
        PacketReadResult::Success(_)
    ));
    let _ = abort_conn
        .close_and_join(crate::RequestDeadline::at(tokio::time::Instant::now()))
        .await;
    assert!(pending_rt.await.unwrap().is_err());

    let records = capture.records();
    let unsolicited = records
        .iter()
        .find(|r| r["event"] == "upstream.packet.unsolicited")
        .expect("unsolicited packet warning must be logged");
    assert_eq!(unsolicited["server"]["name"], "tac-plus-ng-01");
    assert_eq!(unsolicited["conn"]["id"], expected_conn_id);

    let mid_flight = records
        .iter()
        .find(|r| {
            r["event"] == "upstream.connection.closed" && r["code"] == "CONN_CLOSED_MID_FLIGHT"
        })
        .expect("mid-flight close must be logged");
    assert_eq!(mid_flight["server"]["name"], "tac-plus-ng-01");
    assert_eq!(mid_flight["conn"]["pending_replies"], 2);
    assert_eq!(mid_flight["conn"]["active_sessions"], 3);
    assert_eq!(mid_flight["conn"]["late_replies_ignored"], 1);

    let neg_aborted = records
        .iter()
        .find(|r| {
            r["event"] == "upstream.connection.closed"
                && r["code"] == "SINGLE_CONNECT_NEGOTIATION_ABORTED"
        })
        .expect("aborted single-connect negotiation must emit WARN");
    assert_eq!(neg_aborted["level"], "WARN");
    assert_eq!(neg_aborted["server"]["name"], "tac-plus-ng-01");

    let force_aborted = records
        .iter()
        .find(|r| r["event"] == "upstream.connection.closed" && r["code"] == "CONN_FORCE_ABORTED")
        .expect("forced drain abort must emit WARN");
    assert_eq!(force_aborted["level"], "WARN");
    assert_eq!(force_aborted["conn"]["pending_replies"], 1);
}
