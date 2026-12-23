use super::*;

mod prompt_model;

fn authentication_packet(id: u32, seq_no: u8, body: Vec<u8>) -> Packet {
    let mut header = accounting_packet(id, seq_no).header().clone();
    header.tacacs_type = TacacsType::TacPlusAuthentication;
    header.length = body.len().try_into().unwrap();
    Packet::new(header, body).unwrap()
}

#[tokio::test(start_paused = true)]
async fn queued_abort_survives_caller_expiry_only_on_its_original_connection() {
    for disconnect in [false, true] {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let mut conversation =
            crate::ClientConversation::new(crate::session::ClientSession::shared(session));
        let mut start = Box::pin(conversation.round_trip(authentication_packet(
            id,
            1,
            vec![1, 1, 1, 1, 0, 0, 0, 0],
        )));
        assert!(futures::poll!(&mut start).is_pending());
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Ready(..)));
        manager
            .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
            .unwrap();
        start.await.unwrap();

        let abort = authentication_packet(id, 3, vec![0, 0, 0, 0, 1]);
        let result =
            tokio::time::timeout(Duration::from_secs(1), conversation.send_abort(abort.clone()))
                .await;
        assert!(result.is_err());
        assert_eq!(conversation.session_id(), None);
        assert_eq!(manager.wire_in_flight(), 0);
        if disconnect {
            manager.close_all_sessions_with_error(None);
            assert!(!matches!(manager.poll_next_outbound(), OutboundPoll::Ready(..)));
        } else {
            let OutboundPoll::Ready(packet, write) = manager.poll_next_outbound() else {
                panic!("caller expiry must not withdraw accepted cleanup");
            };
            assert_eq!(packet.packet.to_bytes(), abort.to_bytes());
            assert_eq!(manager.wire_in_flight(), 0);
            drop(write);
        }
        assert!(!manager.has_live_sessions());
    }
}

#[tokio::test]
async fn destination_rechecks_on_challenge_and_prompt_completion() {
    let budget = crate::PhysicalSocketBudget::new(1);
    let owner = crate::scheduler::TurnScheduler::with_budget(budget.clone(), Arc::default());
    let other = crate::scheduler::TurnScheduler::with_budget(budget, Arc::default());
    let _permit = owner.claim_test_permit().unwrap();
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::default(),
        Duration::from_secs(5),
        Some(owner),
    ));
    let _busy = manager.create_session().unwrap();
    let prompt = manager.create_session().unwrap();
    let id = prompt.session_id();
    let (_, _receiver) = manager
        .enqueue_round_trip(id, authentication_packet(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
        .unwrap();
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("expected START")
    };
    drop(write);
    let ticket = other
        .enqueue(crate::routed::OperationKind::Accounting)
        .unwrap();
    ticket.notified().await;
    let _demand = ticket.request_socket();
    assert!(manager.yield_capacity(true));
    manager
        .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
        .unwrap();
    assert!(!manager.yielding_capacity());
    let challenge_woke = futures::poll!(Box::pin(ticket.notified())).is_ready();
    drop(prompt);
    let completion_woke = futures::poll!(Box::pin(ticket.notified())).is_ready();
    assert_eq!(
        (challenge_woke, completion_woke),
        (true, true),
        "a busy incumbent hid prompt transitions from the other pool"
    );
}

#[tokio::test]
async fn confirmed_negotiation_wakes_only_the_selected_turn() {
    let scheduler = crate::scheduler::TurnScheduler::new(4, Arc::default());
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Initial,
        None,
        None,
        PoolOptions::default(),
        Duration::from_secs(5),
        Some(scheduler.clone()),
    ));
    let _discovery = manager.create_session().unwrap();
    let tickets: Vec<_> = (0..32)
        .map(|_| {
            scheduler
                .enqueue(crate::routed::OperationKind::Authentication)
                .unwrap()
        })
        .collect();
    tickets[0].notified().await;
    let allocations = allocation_counter::measure(|| manager.set_single_connection_state(true));
    let mut woke = 0;
    for ticket in &tickets {
        let mut notification = Box::pin(ticket.notified());
        woke += usize::from(futures::poll!(&mut notification).is_ready());
    }
    assert_eq!(
        (allocations.count_total, woke),
        (0, 1),
        "one socket negotiation woke the whole client backlog"
    );
}

#[tokio::test(start_paused = true)]
async fn orphan_recovery_with_parked_prompt_uses_the_clamped_window() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let prompt = manager.create_session().unwrap();
    let id = prompt.session_id();
    let (_, _reply) = manager
        .enqueue_round_trip(id, authentication_packet(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
        .unwrap();
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("missing start")
    };
    drop(write);
    manager
        .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
        .unwrap();
    let window = {
        let mut state = manager.lock_state();
        let mut now = Instant::now();
        for _ in 0..240 {
            now += Duration::from_millis(5);
            let window = state.congestion.effective_window();
            state.congestion.on_reply(
                now,
                Duration::from_millis(5 * window as u64),
                window,
                window as u64,
            );
        }
        state.congestion.scheduling_window()
    };
    assert_eq!(window, 4);
    for _ in 0..window {
        let session = manager.try_create_session_within_window().unwrap().unwrap();
        let id = session.session_id();
        let (_, _reply) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("missing request")
        };
        drop(write);
        drop(session);
    }
    assert!(manager
        .try_create_session_within_window()
        .unwrap()
        .is_none());
    tokio::time::timeout(Duration::from_secs(2), manager.wait_for_orphan_rotation(|| false))
        .await
        .unwrap();
    tokio::time::timeout(manager.orphan_wedge_timeout, manager.wait_for_orphan_wedge())
        .await
        .unwrap();
    prompt.complete();
}

#[tokio::test(start_paused = true)]
async fn last_socket_with_live_getpass_defers_orphan_rotation_until_conversation_completes() {
    let scheduler = crate::scheduler::TurnScheduler::new(
        1,
        Arc::new(crate::SharedOperationWeights::new(crate::OperationWeights::default())),
    );
    let _sole_permit = scheduler.claim_test_permit().unwrap();
    // hard_limit = 5 -> express = 1, max_new = 4. 3 orphans = 75% of max_new, leaving 1 free slot!
    let options = PoolOptions::new(1, 5, crate::CongestionControl::Fixed).unwrap();
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        options,
        Duration::from_secs(5),
        Some(Arc::clone(&scheduler)),
    ));

    // Open an interactive GETPASS session (`Idle + answered + !session_closed`).
    let getpass = manager.create_session().unwrap();
    let gp_id = getpass.session_id();
    let (_tg, _rxg) = manager
        .enqueue_round_trip(gp_id, accounting_packet(gp_id, 1))
        .unwrap();
    let OutboundPoll::Ready(_, gg) = manager.poll_next_outbound() else {
        panic!("pull getpass START");
    };
    drop(gg);
    manager
        .send_message_to_session(accounting_packet(gp_id, 2))
        .unwrap();

    // Create 3 unanswered orphans (`3/4 == 75%` of `max_new`, `< 4`).
    for _ in 0..3 {
        let s = manager.create_session().unwrap();
        let sid = s.session_id();
        let (_t, _rx) = manager
            .enqueue_round_trip(sid, accounting_packet(sid, 1))
            .unwrap();
        let OutboundPoll::Ready(_, g) = manager.poll_next_outbound() else {
            panic!("pull orphan candidate");
        };
        drop(g);
        drop(s);
    }
    assert_eq!(manager.orphaned_in_flight(), 3);

    // With `max_connections == 1` (`!can_open_another`), `!has_other_pooled_socket`, and `live_sessions == 1`,
    // rotation MUST defer so new sessions can use the 4th wire slot while GETPASS is open!
    assert!(
        manager.orphan_rotation_deadline(false).is_none(),
        "last socket with free wire headroom must not rotate while GETPASS holds the only socket permit"
    );
    // If another pooled socket DOES exist, rotation proceeds normally!
    assert!(manager.orphan_rotation_deadline(true).is_some());
    let mut rotation = Box::pin(manager.wait_for_orphan_rotation(|| false));
    let mut wedge = Box::pin(manager.wait_for_orphan_wedge());
    assert!(futures::poll!(&mut rotation).is_pending());
    assert!(futures::poll!(&mut wedge).is_pending());
    tokio::time::advance(Duration::from_secs(20)).await;
    assert!(futures::poll!(&mut wedge).is_pending());
    assert!(futures::poll!(&mut rotation).is_pending());

    // Removing the last prompt wakes the already-sleeping rotation task.
    getpass.complete();
    tokio::time::timeout(Duration::ZERO, rotation)
        .await
        .unwrap();
    tokio::time::timeout(Duration::ZERO, wedge).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn orphan_deadline_index_tracks_out_of_order_replies_and_capacity_exhaustion() {
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::new(1, 4, crate::CongestionControl::Fixed).unwrap(),
        Duration::from_secs(5),
        None,
    ));
    let prompt = manager.create_session().unwrap();
    let mut orphans = Vec::new();
    for _ in 0..3 {
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let (_, _reply) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("orphan candidate must be written");
        };
        drop(write);
        drop(session);
        orphans.push((Instant::now(), id));
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    assert_eq!(manager.lock_state().table.orphan_order.first(), Some(&orphans[0]));
    let mut wedged = Box::pin(manager.wait_for_orphan_wedge());
    assert!(futures::poll!(&mut wedged).is_pending());
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(futures::poll!(&mut wedged).is_ready(), "orphans exhaust the new-session window");
    for index in [1, 0, 2] {
        assert!(manager
            .send_message_to_session(accounting_packet(orphans[index].1, 2))
            .is_err());
        assert!(!manager
            .lock_state()
            .table
            .orphan_order
            .contains(&orphans[index]));
        assert!(manager.orphan_wedge_deadline().is_none(), "headroom protects the prompt");
    }
    assert!(manager.lock_state().table.orphan_order.is_empty());
    drop(prompt);
}

#[tokio::test]
async fn probe_rtt_gates_wire_pulls_at_two_while_preserving_soft_pack_and_expiring_on_timeout() {
    let options = PoolOptions::default(); // max_new = 48, soft_pack = 36
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        options,
        Duration::from_secs(10),
        None,
    ));
    // Force `ProbeRtt` (`effective_window == 2`, `scheduling_window == 48`) starting at `Instant::now()`.
    {
        let mut st = manager.lock_state();
        let now = Instant::now();
        let seed_at = now.checked_sub(Duration::from_secs(11)).unwrap_or(now);
        st.congestion
            .on_reply(seed_at, Duration::from_millis(10), 1, 1);
        st.congestion.on_reply(now, Duration::from_millis(10), 8, 8);
        assert_eq!(st.congestion.effective_window(), 2);
        assert_eq!(st.congestion.scheduling_window(), 48);
    }
    let (_, sched_win, soft_pack) = manager.load_window_and_soft_pack();
    assert_eq!(sched_win, 2);
    assert_eq!(soft_pack, 36);

    // Enqueue 3 initial STARTs: only 2 may pull onto the wire while ProbeRtt is active!
    let mut sessions = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..3 {
        let s = manager.create_session().unwrap();
        let sid = s.session_id();
        let (_t, rx) = manager
            .enqueue_round_trip(sid, accounting_packet(sid, 1))
            .unwrap();
        sessions.push(s);
        receivers.push(rx);
    }
    let OutboundPoll::Ready(_, g1) = manager.poll_next_outbound() else {
        panic!("1st START must pull during ProbeRtt");
    };
    drop(g1);
    let OutboundPoll::Ready(_, g2) = manager.poll_next_outbound() else {
        panic!("2nd START must pull during ProbeRtt");
    };
    drop(g2);
    assert!(
        matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
        "3rd START must stay buffered in initial_queue while ProbeRtt holds wire window at 2"
    );
    assert!(manager.probe_rtt_deadline().is_some());

    // Wait past `max_duration` (50ms for 10ms RTT) without any replies -> ProbeRtt expires and 3rd START pulls!
    tokio::time::sleep(Duration::from_millis(60)).await;
    let OutboundPoll::Ready(_, g3) = manager.poll_next_outbound() else {
        panic!("3rd START must pull once ProbeRtt max_duration elapses even without replies");
    };
    drop(g3);
}
