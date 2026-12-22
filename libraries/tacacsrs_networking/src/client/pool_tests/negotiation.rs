use super::*;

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
    assert!(matches!(
        grant,
        crate::client::DispatchCapacity::Granted(crate::client::DispatchGrant::Setup(..))
    ));
    server.abort();
}

#[tokio::test]
async fn routed_probe_waits_for_negotiation_without_bypassing_a_direct_turn() {
    use crate::client::{DispatchCapacity, DispatchGrant};

    let (client, server) = cold_client(ConnectOptions::default(), true).await;
    let mut owner = client.open_conversation().await.unwrap();
    let observation = crate::TransportObservation::default();
    let DispatchCapacity::Busy(negotiated) =
        client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("a routed probe must wait for the first reply");
    };
    assert!(!client.turn_scheduler.has_waiters());
    let mut direct = Box::pin(client.create_session());
    assert!(futures::poll!(&mut direct).is_pending());
    owner
        .round_trip(accounting_packet(owner.session_id().unwrap()))
        .await
        .unwrap();
    assert!(futures::poll!(std::pin::pin!(negotiated.wait())).is_ready());
    let DispatchCapacity::Busy(blocked) = client.try_dispatch_session(&observation).await.unwrap()
    else {
        panic!("a routed probe must respect the selected direct ticket");
    };
    let mut blocked = std::pin::pin!(blocked.wait());
    assert!(futures::poll!(&mut blocked).is_pending());
    let _direct = direct.await.unwrap();
    assert!(futures::poll!(&mut blocked).is_ready());
    assert!(matches!(
        client.try_dispatch_session(&observation).await.unwrap(),
        DispatchCapacity::Granted(DispatchGrant::Shared(_))
    ));
    owner.complete().await;
    server.abort();
}

#[tokio::test]
async fn negotiation_followers_keep_fifo_before_new_arrivals() {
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
async fn declined_socket_releases_pooled_capacity_before_close() {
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

#[tokio::test]
async fn feedback_dedicated_denial_is_scoped_to_the_negotiating_socket() {
    let (client, server) = cold_client(ConnectOptions::default(), false).await;
    let mut discovery = client.open_conversation().await.unwrap();
    discovery
        .round_trip(accounting_packet(discovery.session_id().unwrap()))
        .await
        .unwrap();
    let counters = client.endpoint.counters();
    let first = counters.snapshot().diagnostics.last_connection.unwrap();
    assert_eq!(first.single_connect, Some(false));
    assert_eq!(
        client.single_connection_state(),
        crate::single_connect::SingleConnectionState::NotSupported
    );
    let mut dedicated = client.open_conversation().await.unwrap();
    dedicated
        .round_trip(accounting_packet(dedicated.session_id().unwrap()))
        .await
        .unwrap();
    let snapshot = counters.snapshot().diagnostics;
    let second = snapshot.last_connection.unwrap();
    assert_ne!(first.id, second.id);
    assert_eq!(second.single_connect, None);
    assert_eq!(second.effective_window, None);
    assert_eq!(second.wire_in_flight, 0);
    assert!(snapshot
        .connections
        .iter()
        .any(|row| row.id == first.id && row.single_connect == Some(false)));
    assert!(snapshot
        .connections
        .iter()
        .any(|row| row.id == second.id && row.single_connect.is_none()));
    dedicated.complete().await;
    discovery.complete().await;
    server.abort();
}

#[tokio::test]
async fn dedicated_socket_does_not_invent_a_negotiation_result() {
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
async fn completed_rate_wait_does_not_expire_during_later_work() {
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
