use super::*;

#[tokio::test]
async fn budget_identity_follows_destination_not_server_name() {
    let mut original = test_server("192.0.2.1:49");
    original.single_connection = true;
    original.name = "original".into();
    let state = UpstreamManager::new(
        vec![original.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let first = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    let mut renamed = original;
    renamed.name = "renamed".into();
    state.reload_servers(vec![renamed.clone()]).await.unwrap();
    let second = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    renamed.address = "192.0.2.2".into();
    state.reload_servers(vec![renamed]).await.unwrap();
    let third = state.active_snapshot.read().unwrap().server_set.servers[0]
        .endpoint
        .prepared()
        .socket_budget();
    second.set_configured_max(1);
    let cap = state.active_snapshot.read().unwrap().server_set.servers[0]
        .counters
        .snapshot()
        .diagnostics
        .scale_out_max_connections;
    assert_eq!(
        (Arc::ptr_eq(&first, &second), !Arc::ptr_eq(&second, &third), cap),
        (true, true, Some(4)),
        "renaming must retain capacity; repointing must isolate it"
    );
}

#[tokio::test]
async fn alias_material_charges_shared_transport_once_and_each_name_twice() {
    use crate::runtime::candidate_preparation::CandidateAdmission;
    let mut server = test_server("192.0.2.1:49");
    server.single_connection = true;
    server.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-material".into()));
    let entries: Vec<_> = ["a", "second", "third"]
        .into_iter()
        .map(|name| {
            let mut entry = server.clone();
            entry.name = name.to_owned();
            Arc::new(entry)
        })
        .collect();
    let state = UpstreamManager::new(
        Vec::new(),
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let expected =
        u64::try_from("fixture-material".len() + 2 * ("a".len() + "second".len() + "third".len()))
            .unwrap();
    let mut charges = Vec::new();
    for _ in 0..2 {
        let admission =
            CandidateAdmission::new(crate::config::RuntimeCandidateLimits::default()).unwrap();
        let preparation = admission
            .acquire(&Arc::new(tokio::sync::Semaphore::new(1)))
            .await
            .unwrap();
        let mut candidate = state.capture_upstream_reload(entries.clone());
        candidate.preparation = Some(preparation.clone());
        let prepared = state.prepare_candidate(candidate).await.unwrap();
        charges.push(
            preparation
                .with_ledger(|budget| Ok(budget.charges()))
                .unwrap(),
        );
        state
            .reload_shared_servers_with_retirement(prepared, None)
            .await
            .unwrap();
    }
    assert_eq!(
        charges,
        [(0, expected, expected), (expected, 0, expected)],
        "initial and unchanged alias catalogs must have the same retained charge"
    );
}

#[tokio::test]
async fn cap_only_reload_preserves_route_identity() {
    let mut server = test_server("192.0.2.1:49");
    server.single_connection = true;
    let state = UpstreamManager::new(
        vec![server.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let first = state.current_runtime();
    server.max_connections = 1;
    state.reload_servers(vec![server]).await.unwrap();
    let current = state.current_runtime();
    assert!(
        first.server_set.servers[0]
            .endpoint
            .same_identity(&current.server_set.servers[0].endpoint),
        "capacity-only reload reset the operation circuit owner"
    );
    assert_eq!(
        current.server_set.servers[0]
            .counters
            .snapshot()
            .diagnostics
            .shared_max_connections,
        Some(1)
    );
}

#[tokio::test]
async fn dedicated_entry_neither_clamps_nor_reports_a_pool() {
    let mut pooled = test_server("192.0.2.1:49");
    pooled.single_connection = true;
    pooled.max_connections = 16;
    let mut dedicated = pooled.clone();
    dedicated.name = "dedicated".into();
    dedicated.single_connection = false;
    dedicated.max_connections = 1;
    let manager = UpstreamManager::new(
        vec![dedicated, pooled],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let snapshot = manager.active_snapshot.read().unwrap();
    let caps: Vec<_> = snapshot
        .server_set
        .servers
        .iter()
        .map(|s| {
            let d = s.counters.snapshot().diagnostics;
            (d.shared_max_connections, d.pooled_connections_in_use)
        })
        .collect();
    assert_eq!(caps, [(None, None), (Some(16), Some(0))]);
}

#[tokio::test]
async fn feedback_rollover_replacing_pool_policy_isolates_the_retiring_budget() {
    use tacacsrs_config::tacacsrs::{CongestionControlMode, ConnectionSelectionMode};

    let mut server = test_server("192.0.2.1:49");
    server.single_connection = true;
    let state = UpstreamManager::new(
        vec![server.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let current = || {
        state.current_runtime().server_set.servers[0]
            .endpoint
            .clone()
    };
    let initial = current();
    server.connection_selection = ConnectionSelectionMode::LeastOutstanding;
    state.reload_servers(vec![server.clone()]).await.unwrap();
    let reranked = current();
    server.congestion_control = CongestionControlMode::Passive;
    state.reload_servers(vec![server]).await.unwrap();
    let resized = current();
    for endpoint in [&reranked, &resized] {
        assert!(!Arc::ptr_eq(
            &initial.prepared().socket_budget(),
            &endpoint.prepared().socket_budget()
        ));
    }
    assert!(!initial.shares_pool(&reranked));
    assert!(!reranked.shares_pool(&resized));
}

#[tokio::test]
async fn feedback_rollover_replaces_only_the_affected_destination_budget() {
    let mut first = test_server("192.0.2.1:49");
    first.single_connection = true;
    first.max_connections = 1;
    let mut sibling = first.clone();
    sibling.name = "sibling".into();
    sibling.timeout += 1;
    let mut other = first.clone();
    other.name = "other".into();
    other.address = "192.0.2.2".into();
    let manager = UpstreamManager::new(
        vec![first.clone(), sibling.clone(), other.clone()],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let budgets = || {
        manager
            .current_server_set()
            .servers
            .iter()
            .map(|s| s.endpoint.prepared().socket_budget())
            .collect::<Vec<_>>()
    };
    let old = budgets();
    sibling.timeout += 1;
    manager
        .reload_servers(vec![sibling, first, other])
        .await
        .unwrap();
    let new = budgets();
    assert!(Arc::ptr_eq(&new[0], &new[1]));
    assert!(!Arc::ptr_eq(&old[0], &new[0]));
    assert!(Arc::ptr_eq(&old[2], &new[2]));
}

#[tokio::test]
async fn same_destination_entries_share_the_lowest_cap() {
    let mut first = test_server("192.0.2.1:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "first".into();
    let mut second = first.clone();
    second.name = "second".into();
    second.max_connections = 2;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first.clone(), second],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let caps = state
        .active_snapshot
        .read()
        .unwrap()
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .scale_out_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2)], "aliases did not share the lowest configured cap");
    state.reload_servers(vec![first]).await.unwrap();
    assert_eq!(
        state.active_snapshot.read().unwrap().server_set.servers[0]
            .counters
            .snapshot()
            .diagnostics
            .scale_out_max_connections,
        Some(4)
    );
}

#[tokio::test]
async fn destination_budget_normalizes_dns_case_but_preserves_routing_context() {
    let mut first = test_server("AAA.EXAMPLE.:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "first".into();
    let mut second = test_server("aaa.example.:49");
    second.single_connection = true;
    second.shared_secret = first.shared_secret.clone();
    second.name = "second".into();
    second.max_connections = 2;
    let mut relative = test_server("aaa.example:49");
    relative.single_connection = true;
    relative.shared_secret = first.shared_secret.clone();
    relative.name = "relative".into();
    relative.max_connections = 3;
    let mut routed = second.clone();
    routed.name = "different-route".into();
    routed.source_ip = Some("192.0.2.10".into());
    routed.max_connections = 1;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second, &relative, &routed],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first, second, relative, routed],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let caps = state
        .active_snapshot
        .read()
        .unwrap()
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .shared_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2), Some(3), Some(1)]);
}

#[tokio::test]
async fn binding_failure_policy_does_not_split_socket_capacity() {
    let mut first = test_server("192.0.2.1:49");
    first.single_connection = true;
    first.shared_secret = Some(tacacsrs_secrets::SecretString::new("fixture-key".into()));
    first.name = "strict".into();
    first.binding_policy = tacacsrs_config::tacacsrs::BindingPolicy::Strict;
    let mut second = first.clone();
    second.name = "best-effort".into();
    second.binding_policy = tacacsrs_config::tacacsrs::BindingPolicy::BestEffort;
    second.max_connections = 2;
    tacacsrs_config::prepare::validate_materialized_servers(
        [&first, &second],
        &tacacsrs_config::ValidationOptions::default(),
    )
    .unwrap();
    let state = UpstreamManager::new(
        vec![first, second],
        Arc::new(FakeConnector::new(HashMap::new())),
        Duration::from_secs(30),
        test_health(),
    );
    let snapshot = state.active_snapshot.read().unwrap();
    let caps = snapshot
        .server_set
        .servers
        .iter()
        .map(|server| {
            server
                .counters
                .snapshot()
                .diagnostics
                .shared_max_connections
        })
        .collect::<Vec<_>>();
    assert_eq!(caps, [Some(2), Some(2)], "failure handling split identical routing constraints");
}
