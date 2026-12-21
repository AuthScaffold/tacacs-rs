use super::*;

#[tokio::test(start_paused = true)]
async fn configuration_retirement_logs_once_with_the_published_pool_name() {
    check_configuration_retirement(false).await;
}

#[tokio::test(start_paused = true)]
async fn idle_release_during_grace_does_not_log_a_second_retirement() {
    check_configuration_retirement(true).await;
}

async fn check_configuration_retirement(idle: bool) {
    let capture = tacacsrs_logging::MemoryJsonCapture::new();
    let subscriber = tacacsrs_logging::build_subscriber(
        "agent",
        None,
        "info",
        tacacsrs_logging::DeviceMetadataSlot::default(),
        capture.clone(),
    )
    .unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);
    let client = controlled_client(ControlledConnector::default());
    let held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let mut entries = vec![held.endpoint().pool_alias("published", OperationKind::ALL)];
    if idle {
        entries.insert(0, distinct_pair().catalog.endpoints[1].endpoint.clone());
    }
    let renamed = client.with_endpoints(entries).await;
    client.retire_replaced(&renamed).await;
    let empty = renamed.with_endpoints(Vec::new()).await;
    for seconds in [30, 10] {
        client.retire_replaced_until(
            &empty,
            crate::RequestDeadline::after(Duration::from_secs(seconds)).unwrap(),
        );
    }
    client.retire_replaced(&empty).await;
    let records = capture.records();
    let names: Vec<_> = records
        .iter()
        .filter(|record| record["event"] == "routing.connection.retired")
        .map(|record| record["server"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["published"]);
    let captured = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    assert!(Arc::ptr_eq(held.cached_connection(), captured.cached_connection()));
    if idle {
        client.set_idle_timeout(Duration::ZERO).unwrap();
        drop(captured);
        drop(held);
        wait_for_retired(&client, 1).await;
    } else {
        captured
            .observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
            .fail();
    }
    assert!(client.catalog.endpoints[0].state().connection.is_none());
    assert_eq!(
        capture
            .records()
            .iter()
            .filter(|record| record["event"] == "routing.connection.retired")
            .count(),
        1
    );
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(client.bind(OperationKind::Accounting, HOLD).await.is_err());
}

#[tokio::test]
async fn discarded_replacement_releases_speculative_lifecycle() {
    let client = controlled_client(ControlledConnector::default());
    let endpoint = Endpoint::new(
        "discarded",
        PreparedEndpoint::new(
            crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let replacement = client.with_endpoints(vec![endpoint.clone()]).await;
    assert!(client.retains_endpoint(&endpoint));
    drop(replacement);
    assert!(!client.retains_endpoint(&endpoint));
}

/// Both old catalog-count checks finish before either client releases its catalog.
#[tokio::test]
async fn concurrent_disposal_of_final_client_clones() {
    assert_concurrent_disposal(true).await;
}

/// Both old slot-count scans finish before either catalog releases the shared slot.
#[tokio::test]
async fn concurrent_disposal_of_catalogs_sharing_slot() {
    assert_concurrent_disposal(false).await;
}

#[tokio::test]
async fn disposal_of_one_catalog_preserves_reused_slot_and_connection() {
    let first = controlled_client(ControlledConnector::default());
    let endpoint = first.catalog.endpoints[0].endpoint.clone();
    let replacement = first.with_endpoints(vec![endpoint.clone()]).await;
    let observer = first.with_endpoints(Vec::new()).await;
    drop(first);
    assert!(observer.retains_endpoint(&endpoint));

    let binding = replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let remaining = replacement.clone();
    drop(replacement);
    assert!(observer.retains_endpoint(&endpoint));
    let reused = remaining
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(binding.cached_connection(), reused.cached_connection()));
    assert_eq!(observer.connector.attempts.load(Ordering::SeqCst), 1);
    drop(binding);
    drop(reused);
    drop(remaining);
    assert!(observer.retains_endpoint(&endpoint));
    observer
        .close_and_join(crate::RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
}

#[test]
fn disposal_of_slot_after_runtime_releases_lifecycle() {
    let client = controlled_client(ControlledConnector::default());
    let slot = client.catalog.endpoints[0].clone();
    let runtime = Arc::downgrade(&client.runtime);
    let lifecycle = Arc::downgrade(&slot.lifecycle);
    drop(client);
    assert!(runtime.upgrade().is_none());
    assert!(lifecycle.upgrade().is_some());
    drop(slot);
    assert!(lifecycle.upgrade().is_none());
}

#[tokio::test(start_paused = true)]
async fn per_endpoint_retirement_preserves_unrelated_grace_and_retained_identity() {
    use crate::RequestDeadline;
    let endpoint = |name, operation| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            [operation],
        )
    };
    let retained = endpoint("retained", OperationKind::Authorization);
    let client = RoutedClient::with_connector(
        vec![
            endpoint("urgent", OperationKind::Authentication),
            endpoint("grace", OperationKind::Accounting),
            retained.clone(),
        ],
        ControlledConnector::default(),
    );
    let original = client
        .bind(OperationKind::Authorization, Duration::ZERO)
        .await
        .unwrap();
    let replacement = client
        .with_endpoints(vec![
            endpoint("urgent", OperationKind::Authentication),
            endpoint("grace", OperationKind::Accounting),
            retained,
        ])
        .await;
    let now = tokio::time::Instant::now();
    let mut selected = Vec::new();
    client.retire_replaced_with_deadlines(&replacement, |name| {
        selected.push(name.to_owned());
        RequestDeadline::at(if name == "urgent" {
            now
        } else {
            now + Duration::from_secs(5)
        })
    });
    assert_eq!(selected, ["urgent", "grace"]);
    client.retire_replaced_until(
        &replacement,
        RequestDeadline::after(Duration::from_secs(60)).unwrap(),
    );
    assert!(client
        .bind(OperationKind::Authentication, Duration::ZERO)
        .await
        .is_err());
    client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .is_err());
    let unchanged = client
        .bind(OperationKind::Authorization, Duration::ZERO)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(original.cached_connection(), unchanged.cached_connection()));
    for operation in OperationKind::ALL {
        replacement.bind(operation, Duration::ZERO).await.unwrap();
    }
    replacement
        .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn replacement_prefers_an_earlier_endpoint_with_a_closed_circuit() {
    let endpoint = |name: &str, port: u16| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse(&format!("127.0.0.1:{port}"), port).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let (a, b) = (endpoint("a", 49), endpoint("b", 50));
    let client =
        RoutedClient::with_connector(vec![a.clone(), b.clone()], ControlledConnector::default());
    let operation = OperationKind::Authorization;
    client.catalog.endpoints[0].circuit(operation).open();
    let _advanced = client.catalog.route(operation).advance_if_active(0);
    let active = |client: &RoutedClient<ControlledConnector>, operation| {
        let route = client.catalog.route(operation);
        route
            .active_index()
            .map(|index| client.catalog.endpoints[index].endpoint.name().to_owned())
    };

    let kept = client.with_endpoints(vec![a.clone(), b.clone()]).await;
    assert_eq!(active(&kept, operation).as_deref(), Some("b"));
    assert_eq!(active(&kept, OperationKind::Authentication).as_deref(), Some("a"));

    let inserted = kept.with_endpoints(vec![endpoint("c", 51), a, b]).await;
    assert_eq!(active(&inserted, operation).as_deref(), Some("c"));
    assert_eq!(active(&inserted, OperationKind::Authentication).as_deref(), Some("c"));
}

#[tokio::test(start_paused = true)]
async fn selective_retirement_reaches_older_generations_but_not_unpublished_candidates() {
    use crate::RequestDeadline;
    let endpoint = || {
        Endpoint::new(
            "primary",
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let first = RoutedClient::with_connector(vec![endpoint()], ControlledConnector::default());
    let second = first.with_endpoints(vec![endpoint()]).await;
    first.retire_replaced_until(&second, RequestDeadline::after(Duration::from_secs(60)).unwrap());
    let third = second.with_endpoints(vec![endpoint()]).await;
    let candidate = third.with_endpoints(vec![endpoint()]).await;
    first
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    second
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    second.retire_replaced_with_deadlines(&third, |_| {
        RequestDeadline::at(tokio::time::Instant::now())
    });
    assert!(first
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .is_err());
    assert!(second
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .is_err());
    third
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    candidate
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    third
        .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
}

#[test]
fn failure_guard_can_be_dropped_outside_runtime_context() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let endpoint = |name| {
        Endpoint::new(
            name,
            PreparedEndpoint::new(
                crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            [OperationKind::Accounting],
        )
    };
    let client = runtime.block_on(async {
        RoutedClient::with_connector(
            vec![endpoint("primary"), endpoint("secondary")],
            ControlledConnector::default(),
        )
    });
    client.set_idle_timeout(Duration::ZERO).unwrap();
    let bound = runtime
        .block_on(client.bind(OperationKind::Accounting, Duration::ZERO))
        .unwrap();
    drop(bound.observe_failure(crate::RequestDeadline::after(Duration::ZERO).unwrap()));
    // No route prefers the primary now, so dropping its last binding retires it.
    drop(bound);
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(1), async {
            while client.connector.retired.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    });
    assert!(client.catalog.endpoints[0]
        .circuit(OperationKind::Accounting)
        .is_open());
}

#[tokio::test]
async fn direct_conversation_keeps_original_cutoff_after_catalog_drop() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::new(
        "direct",
        PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let client = RoutedClient::new(vec![endpoint]);
    let bound = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    let _session = bound
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    drop(bound);
    let replacement = client.with_endpoints(Vec::new()).await;
    tokio::time::pause();
    let cutoff = crate::RequestDeadline::after(Duration::from_secs(5)).unwrap();
    client.retire_replaced_until(&replacement, cutoff);
    drop(client);
    let mut byte = [0];
    assert!(tokio::time::timeout(Duration::from_secs(2), peer.read(&mut byte))
        .await
        .is_err());
    tokio::time::resume();
    replacement
        .close_and_join(crate::RequestDeadline::at(tokio::time::Instant::now()))
        .await
        .unwrap();
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn removed_endpoint_closes_at_cutoff_without_closing_replacement() {
    use tokio::io::AsyncReadExt;
    use crate::RequestDeadline;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint::new(
        "server",
        PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        ),
        OperationKind::ALL,
    );
    let client = RoutedClient::new(vec![endpoint.clone()]);
    let old = client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let _old_session = old
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .unwrap();
    let (mut old_peer, _) = listener.accept().await.unwrap();
    let replacement = client
        .with_endpoints(vec![Endpoint::new(
            "replacement",
            endpoint.prepared().clone(),
            OperationKind::ALL,
        )])
        .await;
    let current = replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    let _current_session = current
        .attempt()
        .open_conversation(test_setup_deadline())
        .await
        .unwrap();
    let (mut current_peer, _) = listener.accept().await.unwrap();
    client.retire_replaced_until(
        &replacement,
        RequestDeadline::after(Duration::from_millis(25)).unwrap(),
    );
    client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), old_peer.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(client
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .is_err());
    replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .unwrap();
    replacement
        .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
    assert_eq!(current_peer.read(&mut [0; 1]).await.unwrap(), 0);
    assert!(client
        .bind(OperationKind::Authorization, Duration::ZERO)
        .await
        .is_err());
}

#[tokio::test]
async fn shutdown_joins_connections_retained_across_multiple_catalogs() {
    use crate::RequestDeadline;
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = || {
        Endpoint::new(
            "server",
            PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                crate::PreparedTransport::Tcp,
                false,
                None,
                ConnectOptions::default(),
            ),
            OperationKind::ALL,
        )
    };
    let mut client = RoutedClient::new(vec![endpoint()]);
    let mut held = Vec::new();
    let mut peers = Vec::new();
    for _generation in 0..4 {
        let bound = client
            .bind(OperationKind::Accounting, Duration::ZERO)
            .await
            .unwrap();
        let session = bound
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .unwrap();
        peers.push(listener.accept().await.unwrap().0);
        held.push((bound, session));
        let replacement = client.with_endpoints(vec![endpoint()]).await;
        client.retire_replaced_until(
            &replacement,
            RequestDeadline::after(Duration::from_secs(30)).unwrap(),
        );
        client = replacement;
    }
    client
        .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
    for mut peer in peers {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
    for (bound, _session) in held {
        assert!(bound
            .attempt()
            .open_conversation(test_setup_deadline())
            .await
            .is_err());
    }
}

#[tokio::test]
async fn terminal_close_cancels_parked_bind_and_rejects_replacement_catalogs() {
    use crate::RequestDeadline;

    let client = controlled_client(ControlledConnector {
        block_first: true,
        ..Default::default()
    });
    let pending = client.bind(OperationKind::Accounting, Duration::ZERO);
    tokio::pin!(pending);
    assert!(futures::poll!(&mut pending).is_pending());
    client.connector.entered.notified().await;
    client
        .close_and_join(RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
    assert!(pending.await.is_err());
    let replacement = client
        .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
        .await;
    assert!(replacement
        .bind(OperationKind::Accounting, Duration::ZERO)
        .await
        .is_err());
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
}
