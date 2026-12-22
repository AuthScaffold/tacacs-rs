use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Abort,
    Withdraw,
    Write,
    Finish,
    Reply,
    Disconnect,
}

use Event::*;
const EVENTS: [Event; 6] = [Abort, Withdraw, Write, Finish, Reply, Disconnect];

#[derive(Clone, Copy, PartialEq)]
enum Prompt {
    Parked,
    Queued,
    Writing,
    Gone,
}

fn replay<const SKIP_BLOCKED: bool>(events: &[Event]) -> bool {
    let manager = Arc::new(SessionManager::new_pooled(
        SingleConnectionState::Supported,
        None,
        None,
        PoolOptions::new(1, 1, crate::CongestionControl::Fixed).unwrap(),
        Duration::from_secs(10),
        None,
    ));
    let mut prompt = Some(manager.create_session().unwrap());
    let id = prompt.as_ref().unwrap().session_id();
    let (_, _start) = manager
        .enqueue_round_trip(id, authentication_packet(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
        .unwrap();
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Ready(..)));
    manager
        .send_message_to_session(authentication_packet(id, 2, vec![5, 0, 0, 0, 0, 0]))
        .unwrap();
    assert!(manager.has_parked_prompt());

    let busy = manager.create_session().unwrap();
    let other = busy.session_id();
    let (_, _reply) = manager
        .enqueue_round_trip(other, accounting_packet(other, 1))
        .unwrap();
    assert!(matches!(manager.poll_next_outbound(), OutboundPoll::Ready(..)));
    let mut pending = true;
    let mut phase = Prompt::Parked;
    let mut writer = None;
    let mut closed = false;
    for &event in events {
        match event {
            Abort if phase == Prompt::Parked => {
                let packet = authentication_packet(id, 3, vec![0, 0, 0, 0, 1]);
                // The caller stops waiting as soon as the writer accepts cleanup.
                drop(manager.enqueue_abort(id, packet).unwrap());
                drop(prompt.take());
                phase = Prompt::Queued;
            }
            Withdraw => {
                drop(prompt.take());
                if phase == Prompt::Parked {
                    phase = Prompt::Gone;
                }
            }
            Write if writer.is_none() => {
                if !(SKIP_BLOCKED && pending) {
                    if let OutboundPoll::Ready(packet, guard) = manager.poll_next_outbound() {
                        if packet.packet.header().session_id != id || packet.abort_written.is_none()
                        {
                            return false;
                        }
                        writer = Some(guard);
                    }
                }
                if writer.is_some() != (phase == Prompt::Queued) {
                    return false;
                }
                if writer.is_some() {
                    phase = Prompt::Writing;
                }
            }
            Finish => {
                drop(writer.take());
                if phase == Prompt::Writing {
                    phase = Prompt::Gone;
                }
            }
            Reply if pending => {
                manager
                    .send_message_to_session(accounting_packet(other, 2))
                    .unwrap();
                pending = false;
            }
            Disconnect => {
                manager.close_all_sessions_with_error(None);
                pending = false;
                phase = Prompt::Gone;
                closed = true;
            }
            _ => {}
        }
        let active = usize::from(!closed) + usize::from(phase != Prompt::Gone);
        if manager.has_parked_prompt() != (phase == Prompt::Parked)
            || manager.close_session_counts() != (active, usize::from(pending))
        {
            return false;
        }
    }
    true
}

#[test]
fn accepted_abort_survives_withdrawal_but_not_disconnect() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn prompt_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..24)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
