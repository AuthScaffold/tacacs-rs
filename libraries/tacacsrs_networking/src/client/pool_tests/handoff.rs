use std::sync::Arc;

use crate::connection::MultiplexedConnection;
use crate::transport::{BoxedTransport, Transport};
use crate::transport::managed::TransportControl;

use super::*;

#[tokio::test(start_paused = true)]
async fn physical_reset_clamps_once_after_managed_io_closes() {
    struct Reset;
    impl tokio::io::AsyncRead for Reset {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }
    impl Transport for Reset {
        type ReadHalf = Self;
        type WriteHalf = tokio::io::Sink;

        fn split(self) -> (Self, Self::WriteHalf) {
            (self, tokio::io::sink())
        }
    }

    let options = crate::PoolOptions::new(4, 2, crate::CongestionControl::Fixed).unwrap();
    let (client, server) =
        warm_client_with_options(ConnectOptions::default().with_pool_options(options)).await;
    let budget = client.endpoint.socket_budget();
    let cache = &client.shared_connection;
    let origin = cache.begin_sibling_transport().unwrap();
    let mut dial = cache.begin_sibling_dial(&origin);
    let incumbent = Arc::new(MultiplexedConnection::new_scale_out(
        None,
        None,
        crate::PacketBodyLimit::default(),
        None,
        Arc::downgrade(cache),
        Arc::downgrade(&client.single_connection_state),
        origin,
        options,
        Duration::from_secs(15),
        Some(client.turn_scheduler.clone()),
    ));
    let permit = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let (transport, control) =
        TransportControl::wrap(BoxedTransport::new(Reset), Arc::default(), Some(permit));
    incumbent.run(transport);
    assert!(
        cache
            .publish_scale_out_if_current(
                cache.generation(),
                incumbent.clone(),
                &budget,
                &mut dial,
                || {},
            )
            .await
    );
    let _incoming = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let _dial = cache.begin_sibling_dial(&cache.begin_sibling_transport().unwrap());
    incumbent.wait_driver_exited().await;
    assert_eq!(budget.connections_in_use(), 2);
    assert_eq!(budget.snapshot().scale_out_max, 2);
    tokio::time::advance(Duration::from_secs(31)).await;
    control.close();
    incumbent.record_eviction();
    assert_eq!(budget.connections_in_use(), 2);
    assert_eq!(budget.snapshot().scale_out_max, 4);
    server.abort();
}

#[tokio::test]
async fn physical_handoff_reclaims_again_before_retired_driver_exits() {
    let (client, server) = warm_client().await;
    let budget = client.endpoint.socket_budget();
    let primary = client.shared_connection.current().await.unwrap();
    let member = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
    let permit = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let (transport, control) = TransportControl::wrap(
        BoxedTransport::new(crate::transport::mock::MockTransport::new()),
        Arc::default(),
        Some(permit),
    );
    member.run(transport);
    client.turn_scheduler.register_member(&member);
    budget.set_configured_max(1);
    let mut demand = crate::scheduler::DispatchDemands::default();
    demand.refresh(std::iter::once(&budget));
    demand.refresh(std::iter::once(&budget));
    assert!(!member.can_create_sessions());
    assert!(primary.can_create_sessions());
    let mut changed = Box::pin(client.turn_scheduler.capacity_changed());
    assert!(futures::poll!(&mut changed).is_pending());
    control.close();
    assert!(futures::poll!(&mut changed).is_ready());
    assert!(!member.driver_finished());
    assert_eq!(budget.connections_in_use(), 1);
    demand.refresh(std::iter::once(&budget));
    assert!(!primary.can_create_sessions(), "the released permit must unblock the next retirement");
    tokio::time::timeout(Duration::from_secs(2), primary.wait_driver_exited())
        .await
        .unwrap();
    let replacement = client.turn_scheduler.try_dispatch_socket().unwrap();
    assert_eq!(budget.connections_in_use(), 1);
    drop(replacement);
    server.abort();
}

#[tokio::test]
async fn two_disconnected_members_wake_only_the_oldest_blocked_direct_acquisition() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    // One ordinary credit per connection. Keep the confirmed primary busy
    // while both scale-out members disappear during their first exchange.
    let options = crate::PoolOptions::new(3, 2, crate::CongestionControl::Fixed).unwrap();
    let (client, server) =
        warm_client_with_options(ConnectOptions::default().with_pool_options(options)).await;
    let cache = &client.shared_connection;
    let primary = cache.current().await.unwrap();
    let held = primary.create_session().unwrap();
    let mut siblings = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..2 {
        let permit = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
        let origin = cache.begin_sibling_transport().unwrap();
        let mut dial = cache.begin_sibling_dial(&origin);
        let sibling = Arc::new(crate::connection::MultiplexedConnection::new_scale_out(
            None,
            None,
            crate::PacketBodyLimit::default(),
            None,
            Arc::downgrade(cache),
            Arc::downgrade(&client.single_connection_state),
            origin,
            options,
            Duration::from_secs(15),
            Some(client.turn_scheduler.clone()),
        ));
        let (stream, peer) = tokio::io::duplex(256);
        let (reader, writer) = tokio::io::split(stream);
        sibling.run_with_halves(reader, writer);
        assert!(
            cache
                .publish_scale_out_if_current(
                    cache.generation(),
                    sibling.clone(),
                    &client.endpoint.socket_budget(),
                    &mut dial,
                    || {}
                )
                .await
        );
        let discovery = sibling.create_session().unwrap();
        siblings.push((sibling, discovery, permit));
        peers.push(peer);
    }
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(wakes.clone());
    let mut context = Context::from_waker(&waker);
    let mut waiting: Vec<_> = (0..1_024)
        .map(|_| Box::pin(client.create_session()))
        .collect();
    for future in &mut waiting {
        assert!(future.as_mut().poll(&mut context).is_pending());
    }
    wakes.0.store(0, Ordering::Relaxed);
    drop(peers);
    for (sibling, _, _) in &siblings {
        tokio::time::timeout(Duration::from_secs(5), sibling.wait_driver_exited())
            .await
            .unwrap();
    }
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(waiting[0].as_mut().poll(&mut context).is_pending());
    drop(held);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    let Poll::Ready(Ok(_session)) = waiting[0].as_mut().poll(&mut context) else {
        panic!("the selected direct caller must acquire the survivor's released credit");
    };
    assert_eq!(wakes.0.load(Ordering::Relaxed), 3, "only the next turn should wake");
    server.abort();
}

#[tokio::test]
async fn setup_owner_retains_fifo_when_a_sibling_repopulates() {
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
    client.pool_tasks.lock().unwrap().hooks.owner_recheck_pause = Some((observed, resumed));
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
async fn persistent_demand_does_not_pause_a_parked_conversation() {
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
async fn paused_window_is_not_usable_headroom() {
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
async fn repeated_routed_scans_keep_the_incumbent_draining_until_cancellation() {
    let (first, server) = warm_client_with_options(ConnectOptions::default().with_pool_options(
        crate::PoolOptions::new(1, 56, crate::CongestionControl::Fixed).unwrap(),
    ))
    .await;
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    let _held = first.open_conversation().await.unwrap();
    let mut resumed = Box::pin(first.turn_scheduler.capacity_changed());
    let mut demands = crate::scheduler::DispatchDemands::default();
    for _ in 0..4 {
        let crate::client::DispatchCapacity::Busy(wait) = second
            .try_dispatch_session(&crate::TransportObservation::default())
            .await
            .unwrap()
        else {
            panic!("the physical connection is still occupied")
        };
        demands.refresh(wait.budget.iter());
        drop(wait);
        assert!(futures::poll!(&mut resumed).is_pending());
        assert!(first
            .shared_connection
            .current()
            .await
            .unwrap()
            .yielding_capacity());
    }
    drop(demands);
    assert!(futures::poll!(&mut resumed).is_ready());
    server.abort();
}

#[tokio::test]
async fn cancelled_demand_restores_busy_primary() {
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
async fn later_idle_member_beats_a_pinned_drain() {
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
async fn busy_repopulation_releases_destination_demand() {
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
fn overlapping_turns_reuse_notification_storage() {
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

#[tokio::test]
async fn destination_reclaims_idle_primary_after_live_session_drains() {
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
async fn cancelling_last_demand_wakes_expansion_after_an_idle_member_retired() {
    let options = crate::PoolOptions::new(2, 1, crate::CongestionControl::Fixed).unwrap();
    let (first, server) =
        warm_client_with_options(ConnectOptions::default().with_pool_options(options)).await;
    let primary = first.shared_connection.current().await.unwrap();
    let _held = primary.create_session().unwrap();
    let second = TacacsClient::from_prepared(first.endpoint.clone());
    second
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let idle = second.shared_connection.current().await.unwrap();
    let third = TacacsClient::from_prepared(first.endpoint.clone());
    let mut expansion = Box::pin(first.create_session());
    assert!(futures::poll!(&mut expansion).is_pending());
    let mut demand = Box::pin(third.create_session());
    assert!(futures::poll!(&mut demand).is_pending());
    tokio::time::timeout(Duration::from_secs(2), idle.wait_driver_exited())
        .await
        .unwrap();
    assert!(futures::poll!(&mut expansion).is_pending());
    assert_eq!(first.endpoint.socket_budget().connections_in_use(), 1);
    drop(demand);
    let _session = tokio::time::timeout(Duration::from_secs(2), expansion)
        .await
        .expect("cancelling the last setup did not wake expansion")
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn scale_out_does_not_overtake_waiting_setup() {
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
async fn repopulated_pool_releases_physical_slot_waiter() {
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
async fn promoted_follower_reenters_admission_after_repopulation() {
    check_repopulation_admission(false).await;
}

#[tokio::test]
async fn unused_permit_preserves_the_older_waiter() {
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
            client.pool_tasks.lock().unwrap().hooks.owner_recheck_pause = Some((observed, paused));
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

#[tokio::test]
async fn fast_path_cannot_overtake_registered_turn() {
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
