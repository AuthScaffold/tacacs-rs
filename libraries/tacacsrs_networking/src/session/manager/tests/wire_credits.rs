use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::TacacsAccountingStatus;

use super::*;

fn success_reply(id: u32) -> Packet {
    let body = AccountingReply {
        status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
        server_msg: String::new(),
        data: String::new(),
    }
    .to_bytes()
    .unwrap();
    let mut header = accounting_packet(id, 2).header().clone();
    header.length = u32::try_from(body.len()).unwrap();
    Packet::new(header, body).unwrap()
}

#[tokio::test(start_paused = true)]
async fn feedback_late_reply_times_out_even_when_waiter_has_not_repolled() {
    for server in [false, true] {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let expiry = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let deadline = if server {
            crate::ExchangeDeadline::for_server(expiry)
        } else {
            expiry.into()
        };
        let counters = crate::ServerCounters::default();
        let mut conversation = crate::ClientConversation::new(
            crate::session::ClientSession::shared(session).with_counters(counters.clone()),
        );
        let mut exchange =
            Box::pin(conversation.round_trip_until(accounting_packet(id, 1), deadline));
        assert!(futures::poll!(&mut exchange).is_pending());
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("expected a writer claim");
        };
        drop(write);
        tokio::time::advance(Duration::from_secs(2)).await;
        let delivery = manager
            .prepare_dispatch(success_reply(id))
            .unwrap()
            .deliver();
        let error = exchange.await.unwrap_err();
        assert!(!error.is::<PacketNotSent>());
        assert_eq!(error.downcast_ref::<crate::DeadlineElapsed>(), Some(&deadline.elapsed()));
        assert_eq!(counters.snapshot().diagnostics.receive_timeouts, u64::from(server));
        assert!(matches!(delivery, Err(PacketDispatchError::SessionClosed(s)) if s == id));
        assert_eq!(manager.wire_in_flight(), 0);
        assert_eq!(manager.orphaned_in_flight(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn feedback_late_delivery_preserves_a_timely_reader_match() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let session = manager.create_session().unwrap();
    let id = session.session_id();
    let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let mut exchange =
        Box::pin(session.round_trip_until(accounting_packet(id, 1), Some(deadline.into())));
    assert!(futures::poll!(&mut exchange).is_pending());
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("expected a writer claim");
    };
    drop(write);
    let dispatch = manager.prepare_dispatch(success_reply(id)).unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    dispatch.deliver().unwrap();
    assert_eq!(exchange.await.unwrap().header().session_id, id);
}

#[tokio::test(start_paused = true)]
async fn drained_unsent_ticket_remains_withdrawable_before_close_notification() {
    for writer_first in [false, true] {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let deadline = crate::ExchangeDeadline::for_server(
            crate::RequestDeadline::after(Duration::from_secs(1)).unwrap(),
        );
        let mut exchange =
            Box::pin(session.round_trip_until(accounting_packet(id, 1), Some(deadline)));
        assert!(futures::poll!(&mut exchange).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        if writer_first {
            assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
        }
        // The driver has detached the routes but has not yet sent the close errors.
        manager.begin_driver_close();
        let drained = manager.lock_state().table.drain();
        let error = exchange.await.unwrap_err();
        assert!(error.is::<PacketNotSent>());
        assert_eq!(
            error
                .chain()
                .find_map(|e| e.downcast_ref::<crate::DeadlineElapsed>()),
            Some(&deadline.elapsed())
        );
        assert_eq!(manager.orphaned_in_flight(), 0);
        drop(drained);
    }
}

#[tokio::test]
async fn draining_does_not_turn_a_claimed_or_stale_ticket_into_unsent_work() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let sent = manager.create_session().unwrap();
    let queued = manager.create_session().unwrap();
    let (claimed, _reply) = manager
        .enqueue_round_trip(sent.session_id(), accounting_packet(sent.session_id(), 1))
        .unwrap();
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("expected a writer claim");
    };
    drop(write);
    let (pending, _pending_reply) = manager
        .enqueue_round_trip(queued.session_id(), accounting_packet(queued.session_id(), 1))
        .unwrap();
    manager.close_all_sessions_with_error(None);
    assert!(!manager.cancel_or_orphan_round_trip(sent.session_id(), claimed));
    assert!(!manager.cancel_or_orphan_round_trip(queued.session_id(), claimed));
    assert!(manager.cancel_or_orphan_round_trip(queued.session_id(), pending));
    assert!(!manager.cancel_or_orphan_round_trip(queued.session_id(), pending));
}

#[tokio::test]
async fn stale_cancellation_cannot_withdraw_a_new_request_on_the_same_session() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let session = manager.create_session().unwrap();
    let id = session.session_id();
    let (old, _) = manager
        .enqueue_round_trip(id, accounting_packet(id, 1))
        .unwrap();
    assert!(manager.cancel_or_orphan_round_trip(id, old));

    let (_, reply) = manager
        .enqueue_round_trip(id, accounting_packet(id, 1))
        .unwrap();
    assert!(!manager.cancel_or_orphan_round_trip(id, old));
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("the replacement request should still be queued");
    };
    drop(write);
    assert!(!manager.cancel_or_orphan_round_trip(id, old));
    manager
        .send_message_to_session(accounting_packet(id, 2))
        .unwrap();
    assert_eq!(reply.await.unwrap().unwrap().header().session_id, id);
    assert_eq!(manager.orphaned_in_flight(), 0);
}

#[tokio::test]
async fn orphaned_wire_request_is_not_idle_on_peer_eof() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let session = manager.create_session().unwrap();
    let id = session.session_id();
    let (_ticket, _reply) = manager
        .enqueue_round_trip(id, accounting_packet(id, 1))
        .unwrap();
    let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
        panic!("request must be pulled before cancellation");
    };
    drop(write);
    assert_eq!(manager.close_session_counts(), (1, 1));
    drop(session);
    assert_eq!(manager.orphaned_in_flight(), 1);
    assert!(!manager.retire_if_idle(), "peer EOF with a pending orphan is a mid-flight close");
    assert_eq!(manager.close_session_counts(), (0, 1));
}

#[tokio::test]
async fn timed_out_in_flight_session_retains_orphan_slot_and_session_id_until_late_reply() {
    let options = PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap();
    // hard_limit = 2, express = 1, new_session_limit = 1.
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        options,
        Duration::from_secs(10),
        None,
    ));

    let session1 = manager.create_session().unwrap();
    let id1 = session1.session_id();
    let (_t1, _rx1) = manager
        .enqueue_round_trip(id1, accounting_packet(id1, 1))
        .unwrap();
    let OutboundPoll::Ready(pulled1, guard1) = manager.poll_next_outbound() else {
        panic!("first START must pull onto wire");
    };
    assert_eq!(pulled1.packet.header().session_id, id1);
    drop(guard1);
    assert_eq!(manager.wire_in_flight(), 1);

    // Simulate caller timeout & session drop AFTER wire write!
    drop(session1);
    assert_eq!(manager.wire_in_flight(), 1, "orphaned packet is still on the wire");
    assert_eq!(manager.orphaned_in_flight(), 1);
    assert!(
        manager.session_id_allocator.reserve_generated().get() != id1,
        "session ID stays reserved while orphaned"
    );

    // Second START must NOT be pulled onto the wire while new_session_limit (1) is full!
    let session2 = manager.create_session().unwrap();
    let id2 = session2.session_id();
    let (_t2, _rx2) = manager
        .enqueue_round_trip(id2, accounting_packet(id2, 1))
        .unwrap();
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

    // Meanwhile, a pinned CONTINUE (seq_no = 3) CAN use the reserved express slot (2nd slot)!
    let cont_session = manager.create_session().unwrap();
    let cont_id = cont_session.session_id();
    let (_tc, _rxc) = manager
        .enqueue_round_trip(cont_id, accounting_packet(cont_id, 3))
        .unwrap();
    let OutboundPoll::Ready(pulled_cont, guard_cont) = manager.poll_next_outbound() else {
        panic!("pinned CONTINUE must bypass START queue using express slot");
    };
    assert_eq!(pulled_cont.packet.header().session_id, cont_id);
    drop(guard_cont);
    assert_eq!(manager.wire_in_flight(), 2);

    // Now late reply for orphaned session1 arrives -> frees orphan slot & unblocks session2!
    assert!(matches!(
        manager.send_message_to_session(accounting_packet(id1, 2)),
        Err(PacketDispatchError::SessionClosed(id)) if id == id1
    ));
    assert_eq!(manager.orphaned_in_flight(), 0);
    assert_eq!(manager.wire_in_flight(), 1);
    assert!(!manager.lock_state().table.routes.contains_key(&id1));

    // Complete CONTINUE reply so wire_in_flight drops to 0 < new_session_limit (1).
    manager
        .send_message_to_session(accounting_packet(cont_id, 4))
        .unwrap();
    assert_eq!(manager.wire_in_flight(), 0);

    let OutboundPoll::Ready(pulled2, guard2) = manager.poll_next_outbound() else {
        panic!("second START must pull once wire_in_flight drops below new_session_limit");
    };
    assert_eq!(pulled2.packet.header().session_id, id2);
    drop(guard2);
}

#[tokio::test]
async fn writer_preserves_order_of_eligible_initial_and_continuation_packets() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    manager.lock_state().table.next_ticket = u64::MAX;
    let first = manager.create_session().unwrap();
    let second = manager.create_session().unwrap();
    let (_, _initial) = manager
        .enqueue_round_trip(first.session_id(), accounting_packet(first.session_id(), 1))
        .unwrap();
    let (_, _continuation) = manager
        .enqueue_round_trip(second.session_id(), accounting_packet(second.session_id(), 3))
        .unwrap();
    for id in [first.session_id(), second.session_id()] {
        let OutboundPoll::Ready(packet, _guard) = manager.poll_next_outbound() else {
            panic!("both packets have credit");
        };
        assert_eq!(packet.packet.header().session_id, id);
    }
}

#[tokio::test]
async fn express_abort_bypasses_hard_limit_blocked_continue_without_reordering() {
    let options = PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap();
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        options,
        Duration::from_secs(10),
        None,
    ));

    // Fill all `hard_limit = 2` wire slots (`s1` START + `s2` CONTINUE).
    let s1 = manager.create_session().unwrap();
    let id1 = s1.session_id();
    let (_t1, _rx1) = manager
        .enqueue_round_trip(id1, accounting_packet(id1, 1))
        .unwrap();
    let OutboundPoll::Ready(_, g1) = manager.poll_next_outbound() else {
        panic!("pull s1");
    };
    drop(g1);

    let s2 = manager.create_session().unwrap();
    let id2 = s2.session_id();
    let (_t2, _rx2) = manager
        .enqueue_round_trip(id2, accounting_packet(id2, 3))
        .unwrap();
    let OutboundPoll::Ready(_, g2) = manager.poll_next_outbound() else {
        panic!("pull s2");
    };
    drop(g2);
    assert_eq!(manager.wire_in_flight(), 2);

    // Queue two CONTINUEs (`s3`, `s4`) that are blocked by `hard_limit == 2`, then an ABORT (`s5`).
    let s3 = manager.create_session().unwrap();
    let id3 = s3.session_id();
    let (_t3, _rx3) = manager
        .enqueue_round_trip(id3, accounting_packet(id3, 3))
        .unwrap();
    let s4 = manager.create_session().unwrap();
    let id4 = s4.session_id();
    let (_t4, _rx4) = manager
        .enqueue_round_trip(id4, accounting_packet(id4, 3))
        .unwrap();
    let s5 = manager.create_session().unwrap();
    let id5 = s5.session_id();
    let _abort_rx = manager
        .enqueue_abort(id5, accounting_packet(id5, 3))
        .unwrap();

    // ABORT (`s5`) requires zero reply credit and MUST pull immediately without reordering `s3 -> s4`!
    let OutboundPoll::Ready(pulled_abort, g_abort) = manager.poll_next_outbound() else {
        panic!("ABORT must bypass blocked CONTINUEs at hard_limit");
    };
    assert_eq!(pulled_abort.packet.header().session_id, id5);
    drop(g_abort);
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

    // Free two wire slots (`s1`, `s2`) and verify `s3` still pulls strictly ahead of `s4`!
    manager
        .send_message_to_session(accounting_packet(id1, 2))
        .unwrap();
    manager
        .send_message_to_session(accounting_packet(id2, 4))
        .unwrap();
    let OutboundPoll::Ready(p3, g3) = manager.poll_next_outbound() else {
        panic!("s3 must pull first");
    };
    assert_eq!(p3.packet.header().session_id, id3);
    drop(g3);
    let OutboundPoll::Ready(p4, g4) = manager.poll_next_outbound() else {
        panic!("s4 must pull second");
    };
    assert_eq!(p4.packet.header().session_id, id4);
    drop(g4);
}

#[tokio::test]
async fn orphans_retain_adaptive_window_credit_until_reply() {
    // Adaptive mode with hard_limit = 16 -> express = 2, max_new = 14, min_window = 4.
    let options = PoolOptions::new(1, 16, crate::CongestionControl::ActiveProbing).unwrap();
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        options,
        Duration::from_secs(10),
        None,
    ));
    // Clamp `cwnd` well below `max_new (14)` so `effective_live_window < max_new - 1`.
    {
        let mut st = manager.lock_state();
        let now = Instant::now();
        st.congestion
            .on_reply(now, Duration::from_millis(10), 14, 1);
        for d in 2..=30 {
            st.congestion.on_reply(
                now + Duration::from_millis(d * 50),
                Duration::from_millis(250),
                14,
                4,
            );
        }
        assert!(st.congestion.effective_window() + 1 < st.congestion.max_new_session_window());
    }
    let cwnd = manager.lock_state().congestion.effective_window();

    let mut live_handles = Vec::new();
    for _ in 0..cwnd {
        let s = manager.create_session().unwrap();
        let sid = s.session_id();
        let (_t, _rx) = manager
            .enqueue_round_trip(sid, accounting_packet(sid, 1))
            .unwrap();
        let OutboundPoll::Ready(_, g) = manager.poll_next_outbound() else {
            panic!("pull up to cwnd");
        };
        drop(g);
        live_handles.push(s);
    }

    // The next START waits until a reply releases an outstanding request credit.
    let waiting = manager.create_session().unwrap();
    let waiting_id = waiting.session_id();
    let (_tw, _rxw) = manager
        .enqueue_round_trip(waiting_id, accounting_packet(waiting_id, 1))
        .unwrap();
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));

    let orphan = live_handles.pop().unwrap();
    let orphan_id = orphan.session_id();
    drop(orphan);
    assert!(
        matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
        "cancellation recycled an unanswered adaptive-window credit"
    );
    assert!(matches!(
        manager.send_message_to_session(accounting_packet(orphan_id, 2)),
        Err(PacketDispatchError::SessionClosed(id)) if id == orphan_id
    ));
    let OutboundPoll::Ready(pulled, g) = manager.poll_next_outbound() else {
        panic!("the late reply must release the adaptive-window credit");
    };
    assert_eq!(pulled.packet.header().session_id, waiting_id);
    drop(g);
}

#[tokio::test(start_paused = true)]
async fn existing_reservation_survives_window_reduction_without_bypassing_the_writer() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let budget = crate::admission::OperationQueueBudget::new(0);
    let deadline = crate::RequestDeadline::after(Duration::from_secs(2)).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let mut held = Vec::new();
    for _ in 0..2 {
        let session = manager.try_create_session_within_window().unwrap().unwrap();
        let id = session.session_id();
        let (_, reply) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("expected initial dispatch")
        };
        drop(write);
        held.push((session, reply));
    }
    permit
        .scope_wire_activation(async {
            let scheduler = crate::scheduler::TurnScheduler::new(1, Arc::default());
            let turn = scheduler
                .enqueue(crate::routed::OperationKind::Accounting)
                .unwrap();
            let reserved = scheduler
                .pool_claim(Some(&turn))
                .reserve_for_test(|| manager.try_create_session_within_window())
                .unwrap()
                .unwrap();
            manager.start_probe_for_test();
            let id = reserved.session_id();
            let (_, _reply) = manager
                .enqueue_round_trip(id, accounting_packet(id, 1))
                .unwrap();
            assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
            assert!(manager
                .try_create_session_within_window()
                .unwrap()
                .is_none());
            let counts = budget.snapshot();
            assert_eq!((counts.active, counts.queued, counts.wire_wait_refusals), (1, 0, 0));
            assert_eq!(manager.load_window_and_soft_pack().0, 3);
            manager
                .send_message_to_session(accounting_packet(held[0].0.session_id(), 2))
                .unwrap();
            let OutboundPoll::Ready(packet, _write) = manager.poll_next_outbound() else {
                panic!("reply should restore dispatch")
            };
            assert_eq!(packet.packet.header().session_id, id);
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn probe_and_admission_count_orphan_occupancy() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    for _ in 0..4 {
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let (_ticket, _reply) = manager
            .enqueue_round_trip(id, accounting_packet(id, 1))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("initial window must accept the fixture");
        };
        drop(write);
        drop(session);
    }
    manager.start_probe_for_test();
    assert!(manager.orphan_rotation_deadline(true).is_none());
    assert!(
        manager
            .try_create_session_within_window()
            .unwrap()
            .is_none(),
        "orphaned requests were omitted from probe admission"
    );
    let waiting = manager.create_session().unwrap();
    let (_ticket, _reply) = manager
        .enqueue_round_trip(waiting.session_id(), accounting_packet(waiting.session_id(), 1))
        .unwrap();
    assert!(
        matches!(manager.poll_next_outbound(), OutboundPoll::Pending),
        "probe transmitted above its total occupancy target"
    );
}

#[tokio::test]
async fn healthy_reader_does_not_scan_siblings_for_rotation() {
    let manager = SessionManager::with_state(SingleConnectionState::Supported);
    let sibling_checks = std::sync::atomic::AtomicUsize::new(0);
    let mut waiting = std::pin::pin!(manager.wait_for_orphan_rotation(|| {
        sibling_checks.fetch_add(1, Ordering::Relaxed);
        false
    }));
    assert!(futures::poll!(&mut waiting).is_pending());
    assert_eq!(
        sibling_checks.load(Ordering::Relaxed),
        0,
        "healthy reply processing queried the entire sibling pool"
    );
}

#[tokio::test]
async fn cancellation_work_is_linear_in_queued_requests() {
    let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
    let mut sessions = Vec::new();
    let mut receivers = Vec::new();
    const QUEUED: usize = 128;
    for _ in 0..QUEUED {
        let session = manager.create_session().unwrap();
        let (_, receiver) = manager
            .enqueue_round_trip(session.session_id(), accounting_packet(session.session_id(), 3))
            .unwrap();
        sessions.push(session);
        receivers.push(receiver);
    }
    for session in sessions {
        drop(session);
    }
    let state = manager.lock_state();
    assert!(
        state.table.queued_removal_visits <= 3 * QUEUED,
        "cancellation scanned {} queue entries",
        state.table.queued_removal_visits
    );
    assert_eq!(state.table.queues.express.len(), 0);
}

#[tokio::test]
async fn blocked_continuation_work_is_linear() {
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::new(1, 2, crate::CongestionControl::Fixed).unwrap(),
        Duration::from_secs(10),
        None,
    ));
    let mut sessions = Vec::new();
    let mut receivers = Vec::new();
    for _ in 0..2 {
        let session = manager.create_session().unwrap();
        let (_, receiver) = manager
            .enqueue_round_trip(session.session_id(), accounting_packet(session.session_id(), 3))
            .unwrap();
        let OutboundPoll::Ready(_, write) = manager.poll_next_outbound() else {
            panic!("fill hard window");
        };
        drop(write);
        sessions.push(session);
        receivers.push(receiver);
    }
    manager.lock_state().table.express_scan_visits = 0;
    const WAITERS: usize = 128;
    for _ in 0..WAITERS {
        let session = manager.create_session().unwrap();
        let (_, receiver) = manager
            .enqueue_round_trip(session.session_id(), accounting_packet(session.session_id(), 3))
            .unwrap();
        sessions.push(session);
        receivers.push(receiver);
        assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Pending));
    }
    let abort = manager.create_session().unwrap();
    let _written = manager
        .enqueue_abort(abort.session_id(), accounting_packet(abort.session_id(), 3))
        .unwrap();
    let OutboundPoll::Ready(packet, write) = manager.poll_next_outbound() else {
        panic!("ABORT must bypass blocked continuations");
    };
    assert_eq!(packet.packet.header().session_id, abort.session_id());
    drop(write);
    let visits = manager.lock_state().table.express_scan_visits;
    assert!(visits <= WAITERS + 2, "blocked continuation burst rescanned {visits} entries");
}
