use super::*;

#[tokio::test(start_paused = true)]
async fn shutdown_wakes_admission_and_rejects_reload_and_captured_routes() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    let connection = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        Arc::new(FakeConnector::new(HashMap::from([(
            connection.address.clone(),
            connection.clone(),
        )]))),
        Duration::from_secs(30),
        test_health(),
    );
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_max_packets_per_second(1)
        .unwrap();
    state.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let lease = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    let active = lease.admit(1).await.unwrap();
    let _bound = active
        .scope_wire_activation(state.bind_request(&lease))
        .await
        .unwrap();
    let next = state.capture_request(PolicyService::ClientApi, OperationKind::Accounting);
    let _front = next.reserve(1).unwrap();
    let pending = next.admit(1);
    tokio::pin!(pending);
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(pending.as_mut(), context).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    state
        .close_and_join(tacacsrs_networking::RequestDeadline::after(Duration::ZERO).unwrap())
        .await
        .unwrap();
    assert!(matches!(pending.await, Err(AdmissionError::Closed)));
    assert!(state.bind_request(&lease).await.is_err());
    assert!(state
        .reload_servers(vec![test_server("server-b:49")])
        .await
        .is_err());
    assert!(!connection.usable.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn rate_admission_uses_caller_budget_before_endpoint_selection() {
    use crate::config::{PolicyService, RequestLimits};

    for continuation in [false, true] {
        let mut first = test_server("192.0.2.1:49");
        first.timeout = 1;
        let state = UpstreamManager::new(
            vec![first],
            Arc::new(FakeConnector::new(HashMap::new())),
            Duration::from_secs(30),
            test_health(),
        );
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap()
            .with_request_timeout(Duration::from_secs(30))
            .unwrap();
        state.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let lease =
            state.capture_request(PolicyService::TacacsProxy, OperationKind::Authentication);
        drop(
            lease
                .admit_continuation_at(1, lease.deadline())
                .await
                .unwrap(),
        );
        let result = if continuation {
            lease.admit_continuation_at(1, lease.deadline()).await
        } else {
            state
                .current_runtime()
                .admission
                .acquire(OperationKind::Authentication, Duration::from_secs(30))
                .await
        };
        assert!(result.is_ok(), "an unrelated endpoint timeout cut short local rate admission");
    }
}

#[tokio::test(start_paused = true)]
async fn deadline_cancels_connection_setup_and_releases_reconnect_lock() {
    use crate::config::RequestLimits;

    let release = Arc::new(Notify::new());
    let connector = Arc::new(BlockingConnector {
        connection: Arc::new(FakeConnection {
            address: "server-a:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        }),
        started: Arc::new(Notify::new()),
        release: release.clone(),
    });
    let health = test_health();
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector,
        Duration::from_secs(30),
        health.clone(),
    );
    let limits = RequestLimits::new(1024, 1)
        .unwrap()
        .with_request_timeout(Duration::from_secs(1))
        .unwrap();
    state.reload_runtime_policy(
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let started = tokio::time::Instant::now();
    let error = state.bind_server_for_new_session().await.err().unwrap();
    assert!(error.is::<tacacsrs_networking::DeadlineElapsed>());
    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(
        health.snapshot().upstream_availability(),
        crate::runtime::UpstreamAvailability::Unknown
    );
    release.notify_one();
    state.bind_server_for_new_session().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn immediate_retirement_blocks_old_bindings_without_replacing_admission() {
    let old = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let fresh = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (old.address.clone(), old.clone()),
        (fresh.address.clone(), fresh.clone()),
    ])));
    let state = UpstreamManager::new(
        vec![test_server("server-a:49")],
        connector,
        Duration::from_secs(30),
        test_health(),
    );
    let retained =
        state.capture_request(crate::PolicyService::ClientApi, OperationKind::Accounting);
    state.bind_request(&retained).await.unwrap();
    state
        .reload_shared_servers_with_retirement(
            PublicationCandidate::new(
                Vec::new(),
                PreparedProxyPolicy::unobfuscated(),
                None,
                None,
                || None,
            ),
            Some(tacacsrs_networking::RequestDeadline::at(tokio::time::Instant::now())),
        )
        .await
        .unwrap();
    assert_eq!(state.server_count(), 0);
    assert!(!old.usable.load(Ordering::Acquire));
    assert!(state.bind_request(&retained).await.is_err());
    state
        .reload_servers(vec![test_server("server-b:49")])
        .await
        .unwrap();
    let restored =
        state.capture_request(crate::PolicyService::ClientApi, OperationKind::Accounting);
    assert!(Arc::ptr_eq(&retained.runtime.admission, &restored.runtime.admission));
    state.bind_request(&restored).await.unwrap();
    assert!(fresh.usable.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn captured_request_keeps_policy_while_admission_waits() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    for service in [PolicyService::ClientApi, PolicyService::TacacsProxy] {
        let connector = Arc::new(FakeConnector::new(
            ["server-a:49", "server-b:49"]
                .into_iter()
                .map(|address| {
                    (
                        address.to_owned(),
                        Arc::new(FakeConnection {
                            address: address.to_owned(),
                            usable: AtomicBool::new(true),
                            fail_next_request: AtomicBool::new(false),
                        }),
                    )
                })
                .collect(),
        ));
        let state = UpstreamManager::new(
            vec![test_server("server-a:49")],
            connector,
            Duration::from_secs(30),
            test_health(),
        );
        let policy = |body, pps, queued| {
            let limits = RequestLimits::new(body, 4)
                .unwrap()
                .with_max_packets_per_second(pps)
                .unwrap()
                .with_max_queued_requests(queued);
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
        };
        state.reload_runtime_policy(policy(1024, 2, 3));
        let captured = state.capture_request(service, OperationKind::Authentication);
        let first = captured
            .admit_continuation_at(1, captured.deadline())
            .await
            .unwrap();
        let second = captured
            .admit_continuation_at(1, captured.deadline())
            .await
            .unwrap();
        let waiting = async {
            let permit = captured.admit(768).await.unwrap();
            let bound = permit
                .scope_wire_activation(state.bind_request(&captured))
                .await?;
            Ok::<_, anyhow::Error>((permit, bound))
        };
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(waiting.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;

        state
            .reload_servers(vec![test_server("server-b:49")])
            .await
            .unwrap();
        state.reload_runtime_policy(policy(512, 1, 0));
        let current = state.capture_request(service, OperationKind::Authentication);
        assert_ne!(captured.generation(), current.generation());
        assert!(Arc::ptr_eq(&captured.runtime.admission, &current.runtime.admission));
        assert_ne!(captured.runtime.runtime_policy, current.runtime.runtime_policy);
        assert!(matches!(
            current.validate_body_length(768),
            Err(AdmissionError::BodyTooLarge { maximum: 512, .. })
        ));
        captured.validate_body_length(768).unwrap();
        assert!(matches!(current.admit(1).await, Err(AdmissionError::Full)));

        drop((first, second));
        tokio::time::advance(Duration::from_secs(1)).await;
        let (retained_permit, retained) = waiting.await.unwrap();
        assert_eq!(retained.attempt().server_address(), "server-a:49");
        tokio::time::advance(Duration::from_secs(1)).await;
        let replacement = state.bind_request(&current).await.unwrap();
        assert_eq!(replacement.attempt().server_address(), "server-b:49");
        drop(retained_permit);
        tokio::time::advance(Duration::from_secs(1)).await;
        state
            .capture_request(service, OperationKind::Authentication)
            .admit(1)
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn captured_lease_admission_outlives_manager() {
    use crate::config::{PolicyService, RequestLimits};
    use crate::upstream::AdmissionError;

    for service in [PolicyService::ClientApi, PolicyService::TacacsProxy] {
        let connector = Arc::new(FakeConnector::new(HashMap::new()));
        let manager = Arc::new(UpstreamManager::new(
            vec![test_server("server-a:49")],
            connector.clone(),
            Duration::from_secs(30),
            test_health(),
        ));
        let limits = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap()
            .with_max_queued_requests(1);
        assert!(manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap(),
        ));
        let captured = manager.capture_request(service, OperationKind::Accounting);
        let deadline = captured.deadline().expires_at();
        let owner = Arc::downgrade(&manager);
        drop(manager);
        assert!(owner.upgrade().is_none());

        assert!(matches!(
            captured.reserve(1025),
            Err(AdmissionError::BodyTooLarge {
                actual: 1025,
                maximum: 1024
            })
        ));
        let active = captured
            .admit_continuation_at(1024, captured.deadline())
            .await
            .unwrap();
        let waiting = async {
            let permit = captured.admit(1).await.unwrap();
            permit
                .scope_wire_activation(captured.runtime.admission.dispatch(
                    captured.operation,
                    captured.deadline(),
                    async { Ok(()) },
                ))
                .await?;
            Ok::<_, anyhow::Error>(permit)
        };
        tokio::pin!(waiting);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(waiting.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert!(matches!(captured.admit(1).await, Err(AdmissionError::Full)));
        drop(active);
        tokio::time::advance(Duration::from_secs(1)).await;
        let admitted = waiting.await.unwrap();
        drop(admitted);
        assert_eq!(captured.deadline().expires_at(), deadline);
        tokio::time::advance(deadline - tokio::time::Instant::now()).await;
        assert!(matches!(captured.reserve(0), Err(AdmissionError::CapacityTimeout { .. })));
        assert_eq!(connector.connect_attempts_for("server-a:49").await, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn binding_outcomes_outlive_router_and_manager() {
    use crate::config::PolicyService;
    use crate::upstream::OperationRouter;

    let primary = Arc::new(FakeConnection {
        address: "server-a:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let backup = Arc::new(FakeConnection {
        address: "server-b:49".to_owned(),
        usable: AtomicBool::new(true),
        fail_next_request: AtomicBool::new(false),
    });
    let connector = Arc::new(FakeConnector::new(HashMap::from([
        (primary.address.clone(), primary.clone()),
        (backup.address.clone(), backup.clone()),
    ])));
    let manager = Arc::new(UpstreamManager::new(
        vec![test_server("server-a:49"), test_server("server-b:49")],
        connector,
        Duration::from_secs(5),
        test_health(),
    ));
    let client = manager.current_server_set().client.clone();
    let router = OperationRouter::new(manager.clone(), PolicyService::ClientApi);
    let request = router.capture_request(OperationKind::Authentication);
    let initial = request.bind().await.unwrap();
    initial.note_operation_failure().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let recovery_request = router.capture_request(OperationKind::Authentication);
    let recovery = recovery_request.bind().await.unwrap();
    assert_eq!(recovery.attempt().server_address(), primary.address);
    let owner = Arc::downgrade(&manager);
    drop(initial);
    drop(request);
    drop(recovery_request);
    drop(router);
    drop(manager);
    assert!(owner.upgrade().is_none());

    recovery.note_success().await;
    let restored = client
        .bind(OperationKind::Authentication, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(restored.attempt().server_address(), primary.address);
    restored.note_operation_failure().await;
    let fallback = client
        .bind(OperationKind::Authentication, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(fallback.attempt().server_address(), backup.address);
}
