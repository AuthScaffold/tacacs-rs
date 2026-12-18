use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
use tacacsrs_protocol::header::Header;

use super::*;

mod negotiation;
mod proptest_session_manager;
mod prompts;
mod wire_credits;

#[tokio::test]
async fn retiring_one_member_wakes_the_selected_turn_but_terminal_close_wakes_everyone() {
    let turns = crate::scheduler::TurnScheduler::new(2, Arc::default());
    let manager = SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::default(),
        Duration::from_secs(10),
        Some(turns.clone()),
    );
    let tickets: Vec<_> = (0..256)
        .map(|_| {
            turns
                .enqueue(crate::routed::OperationKind::Accounting)
                .unwrap()
        })
        .collect();
    tickets[0].notified().await;
    let mut signals: Vec<_> = tickets
        .iter()
        .map(|ticket| Box::pin(ticket.notified()))
        .collect();
    for signal in &mut signals {
        assert!(futures::poll!(signal).is_pending());
    }
    let mut global = Box::pin(turns.capacity_changed());
    assert!(manager.retire_for_scale_in());
    assert!(futures::poll!(&mut global).is_ready());
    assert!(futures::poll!(&mut signals[0]).is_ready());
    for signal in &mut signals[1..] {
        assert!(futures::poll!(signal).is_pending());
    }
    manager.begin_driver_close();
    manager.close_all_sessions_with_error(None);
    for signal in &mut signals[1..] {
        assert!(futures::poll!(signal).is_ready());
    }
}

#[tokio::test]
async fn test_insert_route() {
    let session_manager = SessionManager::new();

    let session_id = session_manager.insert_route(&mut session_manager.lock_state());

    assert_ne!(session_id, 0);
}

#[tokio::test]
async fn test_insert_route_generates_unique_session_ids() {
    let session_manager = SessionManager::new();

    let session_id = session_manager.insert_route(&mut session_manager.lock_state());
    let session_id2 = session_manager.insert_route(&mut session_manager.lock_state());

    assert_ne!(session_id, session_id2);
}

#[tokio::test]
async fn test_create_session() {
    let session_manager = Arc::new(SessionManager::new());

    let session = session_manager.create_session().unwrap();

    assert_ne!(session.session_id(), 0);
}

#[tokio::test]
async fn test_create_session_when_connection_is_not_accepting_new_sessions() {
    let session_manager = Arc::new(SessionManager::new());

    session_manager.disable_new_sessions();

    let result = session_manager.create_session();

    assert!(result.is_err());
}

#[tokio::test]
async fn test_create_session_when_connection_is_not_accepting_new_sessions_and_has_existing_sessions(
) {
    let session_manager = Arc::new(SessionManager::new());

    // Session creation succeeds while the connection accepts new sessions.
    _ = session_manager.create_session().unwrap();

    session_manager.disable_new_sessions();

    // Session creation fails after the connection stops accepting new sessions.
    let result = session_manager.create_session();

    assert!(result.is_err());
}

#[tokio::test]
async fn test_session_complete_removes_from_registry() {
    let session_manager = Arc::new(SessionManager::new());

    let session = session_manager.create_session().unwrap();
    let session_id = session.session_id();

    // Make sure that the registry contains the session.
    let contains_session = {
        let state = session_manager.lock_state();
        state.table.routes.contains_key(&session_id)
    };
    assert!(contains_session);

    // Complete the session to remove it from the registry.
    session.complete();

    // Make sure that the registry no longer contains the session.
    let contains_session = {
        let state = session_manager.lock_state();
        state.table.routes.contains_key(&session_id)
    };
    assert!(!contains_session);
}

#[tokio::test]
async fn test_dropping_session_removes_it_from_registry() {
    let session_manager = Arc::new(SessionManager::new());

    let session = session_manager.create_session().unwrap();
    let session_id = session.session_id();
    session_manager.set_single_connection_state(true);

    drop(session);

    assert!(!session_manager
        .lock_state()
        .table
        .routes
        .contains_key(&session_id));
}

fn accounting_packet(session_id: u32, seq_no: u8) -> Packet {
    Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length: 0,
        },
        Vec::new(),
    )
    .unwrap()
}

#[tokio::test]
async fn closed_receiver_preserves_the_unsent_session_reservation() {
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap(),
        Duration::from_secs(10),
        None,
    ));
    let session = manager.create_session().unwrap();
    let id = session.session_id();
    let (_, receiver) = manager
        .enqueue_round_trip(id, accounting_packet(id, 1))
        .unwrap();
    drop(receiver);
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
    assert!(
        manager
            .try_create_session_within_window()
            .unwrap()
            .is_none(),
        "skipping a closed receiver released a live initial reservation"
    );
    session.complete();
    assert!(manager
        .try_create_session_within_window()
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn reply_for_cancelled_request_is_dropped_and_session_stays_usable() {
    let session_manager = Arc::new(SessionManager::new());
    let session = session_manager.create_session().unwrap();
    let session_id = session.session_id();
    let request = accounting_packet(session_id, 1);

    let cancelled = session_manager
        .arm_reply(session_id, ExpectedResponseHeader::for_request(&request))
        .unwrap();
    drop(cancelled);
    assert!(matches!(
        session_manager.send_message_to_session(accounting_packet(session_id, 2)),
        Err(PacketDispatchError::SessionClosed(id)) if id == session_id
    ));
    assert!(session_manager
        .lock_state()
        .table
        .routes
        .contains_key(&session_id));

    let reply = session_manager
        .arm_reply(session_id, ExpectedResponseHeader::for_request(&request))
        .unwrap();
    session_manager
        .send_message_to_session(accounting_packet(session_id, 2))
        .unwrap();
    assert_eq!(reply.await.unwrap().unwrap().header().seq_no, 2);
}

#[tokio::test]
async fn dropping_a_receiver_cannot_replace_an_outstanding_reply() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let session = manager.create_session().unwrap();
    let id = session.session_id();
    let expected = ExpectedResponseHeader::for_request(&accounting_packet(id, 1));
    drop(manager.arm_reply(id, expected).unwrap());
    assert!(manager
        .enqueue_round_trip(id, accounting_packet(id, 3))
        .is_err());
    assert!(manager.enqueue_abort(id, accounting_packet(id, 3)).is_err());
    assert_eq!(manager.wire_in_flight(), 1);
    assert!(matches!(
        manager.send_message_to_session(accounting_packet(id, 2)),
        Err(PacketDispatchError::SessionClosed(_))
    ));
    assert_eq!(manager.load_window_and_soft_pack().0, 0);
}

#[tokio::test]
async fn second_outstanding_request_is_rejected() {
    let session_manager = Arc::new(SessionManager::new());
    let session = session_manager.create_session().unwrap();
    let expected = ExpectedResponseHeader::for_request(&accounting_packet(session.session_id(), 1));

    let _waiting = session_manager
        .arm_reply(session.session_id(), expected)
        .unwrap();
    assert!(session_manager
        .arm_reply(session.session_id(), expected)
        .is_err());
}
