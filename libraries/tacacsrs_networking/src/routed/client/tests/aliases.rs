use super::*;

fn shared_routes(block_first: bool) -> RoutedClient<ControlledConnector> {
    let primary = &distinct_pair().catalog.endpoints[0].endpoint;
    RoutedClient::with_connector(
        vec![
            primary.pool_alias("auth", [OperationKind::Authentication]),
            primary.pool_alias("acct", [OperationKind::Accounting]),
        ],
        ControlledConnector {
            block_first,
            ..Default::default()
        },
    )
}

#[tokio::test(start_paused = true)]
async fn gemini_duplicate_clones_retain_independent_circuits_across_reload() {
    let endpoint = distinct_pair().catalog.endpoints[0].endpoint.clone();
    let entries = vec![endpoint.clone(), endpoint];
    let client = RoutedClient::with_connector(entries.clone(), ControlledConnector::default());
    let auth = OperationKind::Authentication;
    client.catalog.endpoints[1].circuit(auth).open();
    let next = client.with_endpoints(entries).await;
    client.retire_replaced_until(&next, crate::RequestDeadline::at(tokio::time::Instant::now()));
    assert!(!next.catalog.endpoints[0].circuit(auth).is_open());
    assert!(next.catalog.endpoints[1].circuit(auth).is_open());
    assert!(client.catalog.endpoints[1].is_open());
}

#[tokio::test(start_paused = true)]
async fn feedback_route_removed_alias_expires_without_closing_shared_transport() {
    let client = shared_routes(false);
    let auth = OperationKind::Authentication;
    let acct = OperationKind::Accounting;
    let request = client.request(acct);
    let held = client.bind(auth, HOLD).await.unwrap();
    let replacement = client.with_endpoints(vec![held.endpoint().clone()]).await;
    let grace = Duration::from_secs(2);
    client.retire_replaced_until(&replacement, crate::RequestDeadline::after(grace).unwrap());
    client.bind(acct, HOLD).await.unwrap();
    tokio::time::advance(grace).await;
    assert!(request.bind(HOLD).await.is_err(), "removed accounting route bound after cutoff");
    assert!(!client.request(acct).has_untried());
    for catalog in [&client, &replacement] {
        let retained = catalog.bind(auth, HOLD).await.unwrap();
        assert!(Arc::ptr_eq(held.cached_connection(), retained.cached_connection()));
    }
}

#[tokio::test(start_paused = true)]
async fn feedback_route_shorten_history_without_retiring_reintroduced_alias() {
    let client = shared_routes(false);
    let auth = client.catalog.endpoints[0].endpoint.clone();
    let acct = client.catalog.endpoints[1].endpoint.clone();
    let middle = client.with_endpoints(vec![auth.clone()]).await;
    client.retire_replaced_until(&middle, crate::RequestDeadline::after(HOLD).unwrap());
    let latest = middle.with_endpoints(vec![auth, acct]).await;
    middle.retire_replaced_with_deadlines(&latest, |name| {
        assert_eq!(name, "acct");
        crate::RequestDeadline::at(tokio::time::Instant::now())
    });
    let operation = OperationKind::Accounting;
    assert!(!client.request(operation).has_untried(), "historical cutoff was not shortened");
    latest.bind(operation, HOLD).await.unwrap();
    let renewed = client
        .with_endpoints(vec![client.catalog.endpoints[1].endpoint.clone()])
        .await;
    renewed.bind(operation, HOLD).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn feedback_route_cutoff_wakes_capacity_wait_before_factory_finishes() {
    let client = shared_routes(true);
    let auth = OperationKind::Authentication;
    let acct = OperationKind::Accounting;
    let mut owner = Box::pin(client.bind(auth, HOLD));
    assert!(futures::poll!(&mut owner).is_pending());
    client.connector.entered.notified().await;
    let rate = std::num::NonZeroU32::new(1).unwrap();
    let scheduler = crate::admission::DispatchScheduler::new([rate; 3], rate);
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let mut waiting = Box::pin(scheduler.dispatch(acct, deadline, true, client.bind(acct, HOLD)));
    assert!(futures::poll!(&mut waiting).is_pending());
    let replacement = client
        .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
        .await;
    let grace = Duration::from_secs(2);
    client.retire_replaced_until(&replacement, crate::RequestDeadline::after(grace).unwrap());
    let result = tokio::time::timeout(grace * 2, waiting).await;
    assert!(matches!(result, Ok(Ok(Err(_)))), "removed route remained queued past cutoff");
    client.connector.release.notify_one();
    owner.await.unwrap();
    replacement.bind(auth, HOLD).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn expired_alias_cannot_start_a_factory_when_the_setup_lock_becomes_available() {
    let client = shared_routes(true);
    let auth = OperationKind::Authentication;
    let acct = OperationKind::Accounting;
    let mut owner = Box::pin(client.bind(auth, HOLD));
    assert!(futures::poll!(&mut owner).is_pending());
    client.connector.entered.notified().await;
    let mut follower = Box::pin(client.bind(acct, HOLD));
    assert!(futures::poll!(&mut follower).is_pending());
    let replacement = client
        .with_endpoints(vec![client.catalog.endpoints[0].endpoint.clone()])
        .await;
    client.retire_replaced_until(
        &replacement,
        crate::RequestDeadline::at(tokio::time::Instant::now()),
    );
    drop(owner);
    assert!(matches!(futures::poll!(&mut follower), Poll::Ready(Err(_))));
    tokio::task::yield_now().await;
    assert_eq!(client.connector.attempts.load(Ordering::Acquire), 1);
    replacement.bind(auth, HOLD).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn last_pool_removal_preserves_the_longer_alias_grace_period() {
    let client = shared_routes(false);
    let empty = client.with_endpoints(Vec::new()).await;
    client.retire_replaced_with_deadlines(&empty, |name| {
        crate::RequestDeadline::after(if name == "acct" {
            HOLD
        } else {
            Duration::ZERO
        })
        .unwrap()
    });
    assert!(client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .is_err());
    client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    tokio::time::advance(HOLD).await;
    assert!(!client.request(OperationKind::Accounting).has_untried());
}

#[tokio::test(start_paused = true)]
async fn renamed_pool_idle_retirement_uses_the_latest_preferences_after_old_binding_drops() {
    for still_preferred in [false, true] {
        let client = distinct_pair();
        client.set_idle_timeout(Duration::from_secs(1)).unwrap();
        let held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
        let renamed = held.endpoint().pool_alias("renamed", OperationKind::ALL);
        let mut endpoints = vec![client.catalog.endpoints[1].endpoint.clone(), renamed];
        if still_preferred {
            endpoints[0] = endpoints[0].pool_alias("backup", [OperationKind::Accounting]);
            endpoints[1] = held
                .endpoint()
                .pool_alias("renamed", [OperationKind::Accounting]);
            endpoints.push(
                held.endpoint()
                    .pool_alias("auth", [OperationKind::Authentication]),
            );
        }
        let replacement = client.with_endpoints(endpoints).await;
        client.retire_replaced(&replacement).await;
        drop(client);
        drop(held);
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            replacement.catalog.endpoints[1]
                .state()
                .connection
                .is_some(),
            still_preferred
        );
    }
}

#[tokio::test]
async fn alias_evidence_is_visible_only_for_eligible_operations() {
    let client = split_roles();
    client
        .bind(OperationKind::Accounting, HOLD)
        .await
        .unwrap()
        .note_server_error()
        .await;
    let rows = client.endpoint_diagnostics(HOLD).collect::<Vec<_>>();
    let acct = OperationKind::Accounting.index();
    assert!(rows[1].operations[acct].recent_failure.is_some());
    assert!(
        rows[0].operations[acct].recent_failure.is_none(),
        "ineligible route borrowed accounting failure evidence"
    );
}

#[tokio::test]
async fn circuit_events_use_each_affected_route() {
    let capture = tacacsrs_logging::MemoryJsonCapture::new();
    let slot = tacacsrs_logging::DeviceMetadataSlot::new(tacacsrs_logging::DeviceIdentity {
        host: "test".into(),
        hwsku: None,
        role: None,
        deployment_id: None,
        subtype: None,
    });
    let subscriber =
        tacacsrs_logging::build_subscriber("agent", None, "info", slot, capture.clone()).unwrap();
    let _guard = tracing::subscriber::set_default(subscriber);
    let client = split_roles();
    let auth = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    auth.observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
        .fail();
    let records = capture.records();
    let names: Vec<_> = records
        .iter()
        .filter(|r| r["event"] == "routing.circuit.opened")
        .map(|r| r["server"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["auth", "acct"]);
}

#[tokio::test]
async fn pool_preflight_uses_all_compatible_roles() {
    let client = split_roles();
    let _auth = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    assert!(
        client.connector.preflight_eligible.load(Ordering::Acquire),
        "auth-first selection suppressed watchdog for the accounting alias"
    );
}

#[tokio::test]
async fn historical_deadlines_include_each_captured_name_after_pool_removal() {
    let client = controlled_client(ControlledConnector::default());
    let _held = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let renamed = client
        .with_endpoints(vec![client.catalog.endpoints[0]
            .endpoint
            .pool_alias("renamed", OperationKind::ALL)])
        .await;
    let deadline = crate::RequestDeadline::after(HOLD).unwrap();
    let source = client
        .connector
        .dial_source
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    let existing = source.for_dial();
    assert_eq!(existing.server_name(), Some("primary"));
    client.retire_replaced_until(&renamed, deadline);
    assert_eq!(source.for_dial().server_name(), Some("renamed"));
    assert_eq!(existing.server_name(), Some("primary"));
    let empty = renamed.with_endpoints(Vec::new()).await;
    renamed.retire_replaced_until(&empty, deadline);
    let next = empty.with_endpoints(Vec::new()).await;
    let mut names = Vec::new();
    empty.retire_replaced_with_deadlines(&next, |name| {
        names.push(name.to_owned());
        deadline
    });
    assert_eq!(names, ["primary", "renamed"]);
}

#[tokio::test]
async fn pool_transport_failure_advances_both_aliases() {
    let client = split_roles();
    let auth = client
        .bind(OperationKind::Authentication, HOLD)
        .await
        .unwrap();
    auth.observe_failure(crate::RequestDeadline::after(HOLD).unwrap())
        .fail();
    assert_eq!(client.circuit_open("acct", OperationKind::Accounting), Some(true));
    assert_eq!(
        client
            .active_endpoint(OperationKind::Accounting)
            .await
            .unwrap()
            .name(),
        "secondary"
    );
}

#[tokio::test]
async fn split_role_errors_retire_the_shared_generation() {
    let client = split_roles();
    for kind in [OperationKind::Authentication, OperationKind::Accounting] {
        client
            .bind(kind, HOLD)
            .await
            .unwrap()
            .note_server_error()
            .await;
    }
    assert_eq!(client.connector.attempts.load(Ordering::Relaxed), 1);
    assert!(
        client.catalog.endpoints[0].state().connection.is_none(),
        "the pool evaluated only the last alias's operation mask"
    );
}

#[tokio::test(start_paused = true)]
async fn unsent_session_deadline_has_no_reply_failure_evidence() {
    let client = distinct_pair();
    let bound = client.bind(OperationKind::Accounting, HOLD).await.unwrap();
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let result = bound
        .run_exchange_deadlines(
            crate::RequestDeadline::after(HOLD).unwrap(),
            deadline,
            crate::routed::classify_anyhow_exchange_error,
            |_| async {
                tokio::time::sleep_until(deadline.expires_at()).await;
                Err::<(), anyhow::Error>(
                    crate::PacketNotSent::from_source(
                        tacacsrs_logging::FaultCode::RequestDeadlineElapsed,
                        crate::DeadlineElapsed::server(),
                    )
                    .into(),
                )
            },
        )
        .await;
    assert!(matches!(result, Ok(Err(_))));
    let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
    let accounting = &snapshot.operations[OperationKind::Accounting.index()];
    assert!(accounting.on_hold);
    assert!(accounting.recent_failure.is_none(), "unsent packet counted as wire failure");
}
