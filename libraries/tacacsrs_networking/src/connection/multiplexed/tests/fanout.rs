//! Exercise the complete driver lifecycle, including the final route drain.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::DuplexStream;

use crate::complexity::DEPTHS;
use crate::routed::OperationKind;
use crate::scheduler::TurnScheduler;
use crate::single_connect::{
    FirstReplyPublication, NegotiationState, PooledAcquire, SharedConnectionCache,
    SingleConnectFlag, SingleConnectionState,
};
use crate::{PacketBodyLimit, PoolOptions};

use super::{MultiplexedConnection, request};

#[derive(Clone, Copy, Debug)]
enum Event {
    ScaleIn,
    IdleEof,
    OrphanRotation,
    OneFailure,
    TwoFailures,
    PoolFailure,
}

async fn member(
    cache: &Arc<SharedConnectionCache>,
    state: &Arc<NegotiationState>,
    turns: &Arc<TurnScheduler>,
) -> (Arc<MultiplexedConnection>, DuplexStream) {
    let origin = cache
        .begin_sibling_transport()
        .unwrap_or_else(|| cache.begin_transport());
    let connection = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        PacketBodyLimit::default(),
        None,
        Arc::downgrade(cache),
        Arc::downgrade(state),
        origin,
        PoolOptions::default(),
        Duration::from_secs(15),
        Some(turns.clone()),
    ));
    let initial = connection.create_session().unwrap();
    connection.session_manager.set_single_connection_state(true);
    drop(initial);
    let (stream, peer) = tokio::io::duplex(256);
    let (reader, writer) = tokio::io::split(stream);
    connection.run_with_halves(reader, writer);
    assert!(
        cache
            .publish_if_current(cache.generation(), &connection, || Some(true))
            .await
    );
    (connection, peer)
}

fn orphan_window(connection: &Arc<MultiplexedConnection>) {
    let manager = &connection.session_manager;
    for _ in 0..36 {
        let session = connection.create_session().unwrap();
        let id = session.session_id();
        let (_, _reply) = manager.enqueue_round_trip(id, request(id)).unwrap();
        let crate::session::OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("expected an outstanding packet");
        };
        drop(write);
        drop(session);
    }
}

async fn check(event: Event, depth: usize) {
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Supported));
    let turns = TurnScheduler::new(3, Arc::default());
    let (a, peer_a) = member(&cache, &state, &turns).await;
    let (b, peer_b) = member(&cache, &state, &turns).await;
    let (c, peer_c) = member(&cache, &state, &turns).await;
    let mut held = Vec::new();
    if matches!(event, Event::OneFailure | Event::TwoFailures | Event::PoolFailure) {
        held.push(a.create_session().unwrap());
        if !matches!(event, Event::OneFailure) {
            held.push(b.create_session().unwrap());
        }
        if matches!(event, Event::PoolFailure) {
            held.push(c.create_session().unwrap());
        }
    } else if matches!(event, Event::OrphanRotation) {
        orphan_window(&a);
    }

    let tickets: Vec<_> = (0..depth)
        .map(|_| turns.enqueue(OperationKind::Accounting).unwrap())
        .collect();
    tickets[0].notified().await;
    let mut signals: Vec<_> = tickets.iter().map(|t| Box::pin(t.notified())).collect();
    for signal in &mut signals {
        assert!(futures::poll!(signal).is_pending());
    }
    let mut global = Box::pin(turns.capacity_changed());
    let before = turns.broadcasts();
    match event {
        Event::ScaleIn => assert!(a.retire_for_scale_in()),
        Event::IdleEof | Event::OneFailure => drop(peer_a),
        Event::OrphanRotation => tokio::time::advance(Duration::from_secs(2)).await,
        Event::TwoFailures => drop((peer_a, peer_b)),
        Event::PoolFailure => drop((peer_a, peer_b, peer_c)),
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        a.wait_driver_exited().await;
        if matches!(event, Event::TwoFailures | Event::PoolFailure) {
            b.wait_driver_exited().await;
        }
        if matches!(event, Event::PoolFailure) {
            c.wait_driver_exited().await;
        }
    })
    .await
    .unwrap();

    let terminal = matches!(event, Event::PoolFailure);
    assert_eq!(cache.current_transport_failure_origin().is_some(), terminal, "{event:?}");
    assert!(futures::poll!(&mut global).is_ready());
    let mut ready = 0;
    for signal in &mut signals {
        ready += usize::from(futures::poll!(signal).is_ready());
    }
    assert_eq!(
        ready,
        if terminal {
            depth
        } else {
            1
        },
        "{event:?} depth={depth}"
    );
    assert_eq!(turns.broadcasts() - before, usize::from(terminal), "{event:?} depth={depth}");
    if !terminal {
        let claim = turns.pool_claim(Some(&tickets[0]));
        let selected = cache
            .acquire_pooled_session(&claim, |_| panic!("lost survivor"))
            .await;
        assert!(matches!(selected, PooledAcquire::Acquired { .. }));
        if depth > 1 {
            assert!(futures::poll!(&mut signals[1]).is_ready());
            for signal in &mut signals[2..] {
                assert!(futures::poll!(signal).is_pending());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn retiring_members_do_not_broadcast_to_the_direct_backlog() {
    for depth in DEPTHS {
        for event in [
            Event::ScaleIn,
            Event::IdleEof,
            Event::OrphanRotation,
            Event::OneFailure,
            Event::TwoFailures,
        ] {
            check(event, depth).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn simultaneous_pool_loss_broadcasts_once() {
    for depth in DEPTHS {
        check(Event::PoolFailure, depth).await;
    }
}

#[tokio::test]
async fn concurrent_failure_publishers_share_one_pool_failure_edge() {
    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Supported));
    let turns = TurnScheduler::new(3, Arc::default());
    let members = [
        member(&cache, &state, &turns).await,
        member(&cache, &state, &turns).await,
        member(&cache, &state, &turns).await,
    ];
    // Force the race where all drivers have stopped accepting work before
    // any driver checks the membership fence.
    let barrier = std::sync::Barrier::new(members.len());
    std::thread::scope(|scope| {
        for (connection, _) in &members {
            let barrier = &barrier;
            scope.spawn(move || {
                connection.disable_new_sessions();
                barrier.wait();
                connection.record_transport_failure();
            });
        }
    });
    assert!(cache.current_transport_failure_origin().is_some());
    assert_eq!(turns.broadcasts(), 1);
}

#[tokio::test]
async fn only_published_denial_and_client_shutdown_release_the_whole_backlog() {
    for depth in DEPTHS {
        let cache = Arc::new(SharedConnectionCache::default());
        let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
        let turns = TurnScheduler::new(2, Arc::default());
        let origin = cache.begin_transport();
        let publication =
            FirstReplyPublication::begin(cache.clone(), state.clone(), origin.clone()).unwrap();
        let connection = Arc::new(MultiplexedConnection::new_negotiating(
            None,
            None,
            PacketBodyLimit::default(),
            None,
            publication,
            Arc::downgrade(&cache),
            Arc::downgrade(&state),
            origin,
            PoolOptions::default(),
            Duration::from_secs(15),
            Some(turns.clone()),
        ));
        let _discovery = connection.create_session().unwrap();
        let tickets: Vec<_> = (0..depth)
            .map(|_| turns.enqueue(OperationKind::Accounting).unwrap())
            .collect();
        tickets[0].notified().await;
        connection
            .session_manager
            .set_single_connection_state(false);
        assert_eq!(turns.broadcasts(), 0);
        tickets[0].notified().await;
        connection
            .session_manager
            .take_publication()
            .unwrap()
            .settle(&connection, SingleConnectFlag::NotSet)
            .await;
        assert_eq!(state.snapshot(), SingleConnectionState::NotSupported);
        assert_eq!(turns.broadcasts(), 1);
        for ticket in &tickets {
            assert!(futures::poll!(Box::pin(ticket.notified())).is_ready());
        }
        turns.close();
        assert_eq!(turns.broadcasts(), 2);
        for ticket in &tickets {
            assert!(futures::poll!(Box::pin(ticket.notified())).is_ready());
        }
    }
}
