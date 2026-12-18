use super::*;

#[tokio::test]
async fn diagnostics_are_read_only_filtered_bounded_and_secret_free() {
    let connector = Arc::new(FakeConnector::new(HashMap::new()));
    let mut server = test_server("192.0.2.10:49");
    server.shared_secret =
        Some(tacacsrs_secrets::SecretString::new("diagnostics-secret-sentinel".to_owned()));
    let state = UpstreamManager::new(
        vec![server, test_server("192.0.2.11:49")],
        connector.clone() as Arc<UpstreamConnector>,
        Duration::from_secs(1),
        RuntimeHealthPublisher::new(EnabledServices::CLIENT_API),
    );
    let json = state
        .diagnostics_json(Some("192.0.2.10:49"), 120 * 1024)
        .unwrap();
    assert!(!json.contains("diagnostics-secret-sentinel"));
    assert!(!json.contains("shared-secret"));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    let servers = parsed["ietf-system-tacacs-plus:tacacs-plus"]["server"]
        .as_array()
        .unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0]["tacacsrs:diagnostics"]["state"], "not-attempted");
    assert_eq!(servers[0]["statistics"]["connection-opens"], "0");
    let policy = &servers[0]["tacacsrs:diagnostics"]["connection-policy"];
    assert_eq!(policy["cache-state"], "absent");
    assert_eq!(policy["cold-reconnect-allowed"], true);
    assert_eq!(policy["reconnect-eligible-in-milliseconds"], "0");
    assert!(policy.get("generation").is_none());
    assert!(state.diagnostics_json(Some("missing"), 120 * 1024).is_err());
    assert!(state.diagnostics_json(None, 16).is_err());
    assert_eq!(connector.connect_attempts_for("192.0.2.10:49").await, 0);
    assert!(tacacsrs_config::parse_yang_json(&json).is_err());
}

#[tokio::test(start_paused = true)]
async fn diagnostics_project_backoff_without_resetting_it_or_starting_a_trial() {
    let connector = Arc::new(FakeConnector::new(HashMap::new()));
    let state = UpstreamManager::new(
        vec![test_server("192.0.2.10:49")],
        connector.clone() as Arc<UpstreamConnector>,
        Duration::from_secs(5),
        test_health(),
    );
    assert!(state
        .bind_server_for_operation(OperationKind::Authorization)
        .await
        .is_err());
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..10 {
        let value: serde_json::Value =
            serde_json::from_str(&state.diagnostics_json(None, 120 * 1024).unwrap()).unwrap();
        let diagnostics =
            &value["ietf-system-tacacs-plus:tacacs-plus"]["server"][0]["tacacsrs:diagnostics"];
        assert_eq!(
            diagnostics["connection-policy"]["cold-reconnect-blocked-by"],
            "connection-backoff"
        );
        assert_eq!(diagnostics["connection-policy"]["reconnect-eligible-in-milliseconds"], "150");
        assert_eq!(diagnostics["connection-policy"]["consecutive-connect-failures"], "1");
        assert_eq!(diagnostics["connection-policy"]["generation"], "1");
        assert!(diagnostics["routing"]
            .as_array()
            .unwrap()
            .iter()
            .all(|route| route["recovery-trial-in-progress"] == false));
    }
    tokio::time::advance(Duration::from_millis(150)).await;
    let value: serde_json::Value =
        serde_json::from_str(&state.diagnostics_json(None, 120 * 1024).unwrap()).unwrap();
    assert_eq!(
        value["ietf-system-tacacs-plus:tacacs-plus"]["server"][0]["tacacsrs:diagnostics"]
            ["connection-policy"]["cold-reconnect-allowed"],
        true
    );
    assert_eq!(connector.connect_attempts_for("192.0.2.10:49").await, 1);
}
