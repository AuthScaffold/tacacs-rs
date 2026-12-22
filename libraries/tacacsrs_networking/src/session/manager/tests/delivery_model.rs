use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Claim,
    Finish,
    Expire,
    Cancel,
    Reply,
    Deliver,
    Disconnect,
}

use Event::*;
const EVENTS: [Event; 7] = [Claim, Finish, Expire, Cancel, Reply, Deliver, Disconnect];

fn replay<const LOSE_CLAIM: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let manager = Arc::new(SessionManager::with_state(SingleConnectionState::Supported));
        let session = manager.create_session().unwrap();
        let id = session.session_id();
        let ttl = Duration::from_secs(1);
        let deadline = crate::RequestDeadline::after(ttl).unwrap();
        let (ticket, mut rx) = manager
            .enqueue_round_trip_until(id, accounting_packet(id, 1), Some(deadline.into()))
            .unwrap();
        let mut writer = None;
        let mut matched = None;
        let mut expired = false;
        let mut claimed = false;
        let mut cancelled = false;
        let mut answered = false;
        let mut closed = false;
        for &event in events {
            match event {
                Claim if !closed && writer.is_none() => {
                    let eligible = !expired && !claimed && !cancelled;
                    if let OutboundPoll::Ready(_, guard) = manager.poll_next_outbound() {
                        writer = Some(guard);
                    }
                    if writer.is_some() != eligible {
                        return false;
                    }
                    claimed |= eligible;
                }
                Finish => drop(writer.take()),
                Expire => {
                    tokio::time::advance(ttl).await;
                    expired = true;
                }
                Cancel => {
                    let unsent = manager.cancel_or_orphan_round_trip(id, ticket);
                    // A writer still holding the guard is already past the replay boundary.
                    let reported = unsent || (LOSE_CLAIM && writer.is_some() && !answered);
                    if reported != (!claimed && !cancelled) {
                        return false;
                    }
                    cancelled = true;
                }
                Reply if claimed && !closed && !answered => {
                    let dispatch = manager.prepare_dispatch(accounting_packet(id, 2)).unwrap();
                    matched = Some((dispatch, cancelled, expired));
                    answered = true;
                }
                Deliver if matched.is_some() => {
                    let (dispatch, orphan, late) = matched.take().unwrap();
                    let _ = dispatch.deliver();
                    if !orphan {
                        let result = rx.try_recv().unwrap();
                        if result.is_ok() == late
                            || result.is_err_and(|e| !e.is::<crate::DeadlineElapsed>())
                        {
                            return false;
                        }
                    }
                }
                Disconnect if !closed => {
                    manager.close_all_sessions_with_error(None);
                    if !cancelled && !answered {
                        match rx.try_recv() {
                            Ok(Err(e)) if !claimed && e.is::<PacketNotSent>() => {}
                            Err(oneshot::error::TryRecvError::Closed) if claimed => {}
                            _ => return false,
                        }
                    }
                    closed = true;
                }
                Reply if answered && manager.prepare_dispatch(accounting_packet(id, 2)).is_ok() => {
                    return false
                }
                _ => {}
            }
            let pending = claimed && !closed && !answered;
            if manager.wire_in_flight() != usize::from(pending)
                || manager.orphaned_in_flight() != usize::from(pending && cancelled)
            {
                return false;
            }
        }
        true
    })
}

#[test]
fn writer_claim_is_irreversible() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn repeated_delivery_events(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..24)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
