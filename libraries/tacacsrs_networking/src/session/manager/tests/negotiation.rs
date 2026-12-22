use super::*;

fn negotiating_manager(counters: &crate::ServerCounters) -> SessionManager {
    SessionManager::new_pooled(
        SingleConnectionState::Negotiating,
        None,
        Some(counters.clone()),
        PoolOptions::default(),
        DEFAULT_ORPHAN_WEDGE_TIMEOUT,
        None,
    )
}

#[test]
fn feedback_registry_disconnect_during_negotiation_preserves_a_coherent_snapshot() {
    let counters = crate::ServerCounters::default().for_connection(None, None);
    let record = crate::statistics::ConnectionRecord::new(counters.clone());
    let manager = negotiating_manager(&counters);
    std::thread::scope(|scope| {
        let wire = manager.lock_state();
        scope.spawn(|| manager.set_single_connection_state(true));
        let deadline = Instant::now() + Duration::from_secs(5);
        while manager.single_connection_state() == SingleConnectionState::Negotiating {
            assert!(Instant::now() < deadline, "negotiation did not progress");
            std::thread::yield_now();
        }
        let pending = counters.snapshot().diagnostics;
        // Freeze the last connection before the manager can publish its window.
        record.close(true);
        drop(wire);
        for detail in pending.connections.iter().chain(&pending.last_connection) {
            assert_eq!((detail.single_connect, detail.effective_window), (None, None));
        }
    });
    let last = counters.snapshot().diagnostics.last_connection.unwrap();
    assert_eq!((last.single_connect, last.effective_window), (None, None));
}

#[test]
fn feedback_registry_negotiation_publishes_support_and_window_together() {
    for supported in [false, true] {
        let counters = crate::ServerCounters::default().for_connection(None, None);
        let record = crate::statistics::ConnectionRecord::new(counters.clone());
        let manager = negotiating_manager(&counters);
        manager.set_single_connection_state(supported);
        let diagnostics = counters.snapshot().diagnostics;
        let connection = &diagnostics.connections[0];
        assert_eq!(connection.single_connect, Some(supported));
        assert_eq!(connection.effective_window.is_some(), supported);
        assert_eq!(diagnostics.last_connection.as_ref(), Some(connection));
        record.close(true);
        assert_eq!(counters.snapshot().diagnostics.last_connection.as_ref(), Some(connection));
    }
}

#[tokio::test]
async fn test_single_connection_state_starts_initial() {
    let session_manager = SessionManager::new();
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
}

#[tokio::test]
async fn test_initial_state_ignores_single_connection_updates() {
    let session_manager = SessionManager::new();
    session_manager.set_single_connection_state(true);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
    session_manager.set_single_connection_state(false);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);
}

#[tokio::test]
async fn cancelling_during_first_write_releases_negotiation_when_the_write_finishes() {
    use crate::single_connect::{FirstReplyPublication, NegotiationState, SharedConnectionCache};

    let cache = Arc::new(SharedConnectionCache::default());
    let state = Arc::new(NegotiationState::new(SingleConnectionState::Initial));
    let publication = FirstReplyPublication::begin(
        Arc::clone(&cache),
        Arc::clone(&state),
        cache.begin_transport(),
    )
    .unwrap();
    let manager = Arc::new(SessionManager::with_publication(
        publication,
        None,
        None,
        PoolOptions::default(),
        DEFAULT_ORPHAN_WEDGE_TIMEOUT,
        None,
    ));
    let session = manager.create_session().unwrap();
    let mut exchange = Box::pin(session.round_trip(accounting_packet(session.session_id(), 1)));
    assert!(futures::poll!(&mut exchange).is_pending());
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("the writer must claim the negotiating packet");
    };

    // Keep the frame write in progress while the caller and session disappear.
    drop(exchange);
    drop(session);
    assert_eq!(manager.orphaned_in_flight(), 1);
    assert_eq!(state.snapshot(), SingleConnectionState::Negotiating);
    let mut close = Box::pin(manager.wait_for_close());
    assert!(futures::poll!(&mut close).is_pending());

    drop(write);
    assert_eq!(
        state.snapshot(),
        SingleConnectionState::Initial,
        "new requests must be able to negotiate without waiting for an orphan timeout"
    );
    assert!(manager.negotiation_aborted());
    assert!(futures::poll!(&mut close).is_ready());
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Close));
}

#[tokio::test]
async fn test_single_connection_state_transitions_to_negotiating() {
    let session_manager = Arc::new(SessionManager::new());

    // The state is Initial before session creation.
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Initial);

    // Create the first session and change the state to Negotiating.
    let _session1 = session_manager.create_session().unwrap();
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Negotiating);
}

#[tokio::test]
async fn test_single_connection_state_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create a session to change the state to Negotiating.
    let _session1 = session_manager.create_session().unwrap();

    // Simulate a server response that confirms support.
    session_manager.set_single_connection_state(true);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
}

#[tokio::test]
async fn test_single_connection_state_not_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create a session to change the state to Negotiating.
    let _session1 = session_manager.create_session().unwrap();

    // Simulate a server response that denies support.
    session_manager.set_single_connection_state(false);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);
}

#[tokio::test]
async fn test_single_connection_state_cannot_transition_from_not_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create a session and set the state to NotSupported.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(false);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);

    // Try to change the state to Supported. NotSupported is terminal.
    session_manager.set_single_connection_state(true);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::NotSupported);
}

#[tokio::test]
async fn test_supported_state_ignores_later_unset_flag() {
    let session_manager = Arc::new(SessionManager::new());

    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);

    session_manager.set_single_connection_state(false);

    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
    assert!(session_manager.can_create_sessions());
    assert!(!session_manager.should_close_after_session());
}

/// Makes sure that the state remains Supported while the server sends the flag.
///
/// This prevents unnecessary logs and state updates.
#[tokio::test]
async fn test_supported_state_remains_supported_when_flag_still_set() {
    let session_manager = Arc::new(SessionManager::new());

    // Create a session and set the state to Supported.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);

    // Process multiple packets that contain the flag.
    session_manager.set_single_connection_state(true);
    session_manager.set_single_connection_state(true);
    session_manager.set_single_connection_state(true);

    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Supported);
}

/// Tests the complete graceful-shutdown flow.
///
/// The server initially supports single-connection mode and then signals
/// shutdown. The test makes sure that:
/// 1. The connection blocks new sessions after the shutdown signal.
/// 2. Active sessions can complete.
/// 3. The connection signals closure after the last session completes.
#[tokio::test]
async fn test_cannot_create_second_session_when_negotiating() {
    let session_manager = Arc::new(SessionManager::new());

    // The first session succeeds and changes the state to Negotiating.
    let _session1 = session_manager.create_session().unwrap();
    assert_eq!(session_manager.single_connection_state(), SingleConnectionState::Negotiating);

    // The second session fails because negotiation is still active.
    let result = session_manager.create_session();
    assert!(result.is_err());
    assert!(result
        .err()
        .unwrap()
        .to_string()
        .contains("not accepting new sessions"));
}

#[tokio::test]
async fn test_can_create_multiple_sessions_when_state_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create the first session and simulate a response with the single-connect flag.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);

    // Multiple sessions succeed when single-connection mode is supported.
    let _session2 = session_manager.create_session().unwrap();
    let _session3 = session_manager.create_session().unwrap();
}

#[tokio::test]
async fn test_cannot_create_session_when_state_not_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create the first session before support is known.
    let _session1 = session_manager.create_session().unwrap();

    // Set the state to NotSupported.
    session_manager.set_single_connection_state(false);

    // New sessions fail when single-connection mode is not supported.
    let result = session_manager.create_session();
    assert!(result.is_err());
}

#[tokio::test]
async fn test_should_close_after_session() {
    let session_manager = Arc::new(SessionManager::new());

    // The connection stays open in the Initial state.
    assert!(!session_manager.should_close_after_session());

    // Create a session and set the state to Supported.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);

    // The connection stays open in the Supported state.
    assert!(!session_manager.should_close_after_session());
}

#[tokio::test]
async fn test_should_close_after_session_when_not_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create a session and set the state to NotSupported.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(false);

    // The connection closes in the NotSupported state.
    assert!(session_manager.should_close_after_session());
}

/// Makes sure that concurrent session creation permits only one initial session.
///
/// This test covers a race that previously let multiple tasks create sessions
/// before the state changed from Initial to Negotiating.
#[tokio::test]
async fn test_concurrent_session_creation_from_initial_state() {
    // Run multiple iterations to increase the chance of detecting a race.
    for _ in 0..100 {
        let session_manager = Arc::new(SessionManager::new());

        // Start multiple concurrent session-creation tasks.
        let mut handles = Vec::new();
        for _ in 0..10 {
            let sm = Arc::clone(&session_manager);
            handles.push(tokio::spawn(async move { sm.create_session() }));
        }

        // Wait for all tasks.
        let results: Vec<_> = futures::future::join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();

        // Exactly one session succeeds and changes the state to Negotiating.
        // All other sessions fail.
        let successes: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        let failures: Vec<_> = results.iter().filter(|r| r.is_err()).collect();

        assert_eq!(
            successes.len(),
            1,
            "expected exactly one successful session creation, but got {}. \
             Multiple tasks created sessions before the state changed to Negotiating",
            successes.len()
        );
        assert_eq!(
            failures.len(),
            9,
            "expected nine failed session creations, but got {}",
            failures.len()
        );

        // Make sure that the first session changed the state to Negotiating.
        assert_eq!(
            session_manager.single_connection_state(),
            SingleConnectionState::Negotiating,
            "state must be Negotiating after the first session is created"
        );
    }
}

/// Makes sure that concurrent session creation works in the Supported state.
///
/// All concurrent session-creation tasks must succeed when the server
/// supports single-connection mode.
#[tokio::test]
async fn test_concurrent_session_creation_when_supported() {
    let session_manager = Arc::new(SessionManager::new());

    // Create the first session and enable single-connection mode.
    let _session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);

    // Start multiple concurrent session-creation tasks.
    let mut handles = Vec::new();
    for _ in 0..10 {
        let sm = Arc::clone(&session_manager);
        handles.push(tokio::spawn(async move { sm.create_session() }));
    }

    // Wait for all tasks.
    let results: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    // Make sure that all sessions succeed.
    let successes: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
    assert_eq!(
        successes.len(),
        10,
        "all session creations must succeed in the Supported state, but got {} successes",
        successes.len()
    );
}

/// Makes sure that session creation and removal do not race with close notification.
///
/// This test covers a race that previously let a new session start after
/// removal of the last session but before the close check.
#[tokio::test]
async fn test_remove_session_and_create_session_no_race_on_close() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{timeout, Duration};

    // Run multiple iterations to increase the chance of detecting a race.
    for iteration in 0..50 {
        let session_manager = Arc::new(SessionManager::new());
        let close_notifications = Arc::new(AtomicUsize::new(0));

        // Create the first session. Closure of the last session causes a
        // close notification after the state changes to NotSupported.
        let session1 = session_manager.create_session().unwrap();
        session_manager.set_single_connection_state(true);

        // Start a close-notification waiter.
        let sm_for_waiter = Arc::clone(&session_manager);
        let close_count = Arc::clone(&close_notifications);
        let waiter_handle = tokio::spawn(async move {
            // Use a timeout to prevent the test from waiting indefinitely.
            if timeout(Duration::from_millis(100), sm_for_waiter.wait_for_close())
                .await
                .is_ok()
            {
                close_count.fetch_add(1, Ordering::SeqCst);
            }
        });

        // Change the state to NotSupported.
        {
            let mut state = session_manager.connection_state();
            *state = SingleConnectionState::NotSupported;
        }

        // Start a task that completes the session.
        let sm_for_complete = Arc::clone(&session_manager);
        let session_id = session1.session_id();
        let complete_handle = tokio::spawn(async move {
            drop(session1); // Drop schedules removal from the session registry.
            sm_for_complete.remove_session(session_id);
        });

        // Wait for completion.
        complete_handle.await.unwrap();

        // Let the waiter process the notification.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Cancel the waiter if it still waits.
        waiter_handle.abort();
        let _ = waiter_handle.await;

        // Read the close-notification count.
        let notifications = close_notifications.load(Ordering::SeqCst);

        // Read the current session count.
        let session_count = session_manager.lock_state().table.routes.len();

        // If no sessions remain, make sure that one close notification occurred.
        if session_count == 0 {
            assert_eq!(
                notifications, 1,
                "iteration {iteration}: expected one close notification after the last session \
                 completed in the NotSupported state, but got {notifications}"
            );
        }
    }
}

/// Makes sure that close notification occurs only after the last session completes.
///
/// The notification must not occur while another session remains active.
#[tokio::test]
async fn test_close_not_signaled_while_sessions_exist() {
    let session_manager = Arc::new(SessionManager::new());

    // Create the first session and set the state to Supported.
    let session1 = session_manager.create_session().unwrap();
    session_manager.set_single_connection_state(true);

    // Create a second session.
    let _session2 = session_manager.create_session().unwrap();

    // Change the state to NotSupported.
    {
        let mut state = session_manager.connection_state();
        *state = SingleConnectionState::NotSupported;
    }

    // Start a waiter that must not receive a notification.
    let sm_for_waiter = Arc::clone(&session_manager);
    let waiter_handle = tokio::spawn(async move {
        tokio::time::timeout(
            tokio::time::Duration::from_millis(100),
            sm_for_waiter.wait_for_close(),
        )
        .await
    });

    // Complete session1. Session2 remains active.
    session1.complete();

    // Wait for the timeout.
    let result = waiter_handle.await.unwrap();

    // Make sure that the wait times out while session2 is active.
    assert!(result.is_err(), "the connection must not close while a session is active");

    // Make sure that the registry still contains session2.
    let session_count = session_manager.lock_state().table.routes.len();
    assert_eq!(session_count, 1, "session2 must remain in the registry");
}
