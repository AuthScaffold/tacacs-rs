use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Begin,
    Cancel,
    Reset,
    Accept,
    Deny,
    OldReply,
}

use Event::*;
const EVENTS: [Event; 6] = [Begin, Cancel, Reset, Accept, Deny, OldReply];

fn replay<const MISATTRIBUTE: bool>(events: &[Event]) -> bool {
    use SingleConnectionState::*;
    let state = NegotiationState::new(Initial);
    let mut current = state.begin(TransportOrigin::fixed(None)).unwrap();
    let mut old = 0;
    let mut expected = Negotiating;
    for &event in events {
        match event {
            Begin => {
                let id = state.begin(TransportOrigin::fixed(None));
                if id.is_some() != matches!(expected, Initial | Supported) {
                    return false;
                }
                if let Some(id) = id {
                    old = current;
                    current = id;
                    expected = Negotiating;
                }
            }
            Cancel => {
                state.abandon(current);
                if expected == Negotiating {
                    expected = Initial;
                }
            }
            Reset => {
                state.update(Initial);
                expected = Initial;
            }
            Accept | Deny | OldReply => {
                let mut published = false;
                let id = if event == OldReply && !MISATTRIBUTE {
                    old
                } else {
                    current
                };
                state.settle(id, event != Deny, || published = true);
                if published != (event != OldReply && expected == Negotiating) {
                    return false;
                }
                if published {
                    expected = if event == Deny {
                        NotSupported
                    } else {
                        Supported
                    };
                }
            }
        }
        if state.snapshot() != expected
            || state.active_negotiation().is_some() != (expected == Negotiating)
        {
            return false;
        }
    }
    true
}

#[test]
fn only_first_current_reply_publishes() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn negotiation_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..48)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
