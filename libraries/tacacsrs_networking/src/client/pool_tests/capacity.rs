use super::*;

#[tokio::test]
async fn single_socket_maintenance_does_not_allocate() {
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
async fn warm_ranking_uses_small_scratch_storage() {
    let (client, server) = warm_client().await;
    let _session = client.create_session().await.unwrap();
    assert!(
        client.shared_connection.ranking_scratch_slots_for_test() <= 4,
        "one warm socket initialized scratch space for the maximum 256-socket pool"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn probe_rtt_respects_zero_queue_admission() {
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
async fn saturated_pool_ranking_does_not_allocate() {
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
