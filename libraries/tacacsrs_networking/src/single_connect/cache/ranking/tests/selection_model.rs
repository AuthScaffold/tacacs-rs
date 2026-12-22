use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Commit,
    Cancel,
    Complete(usize),
    Resize,
    SwapLatency,
}

use Event::*;
const EVENTS: [Event; 6] = [
    Commit,
    Cancel,
    Complete(0),
    Complete(1),
    Resize,
    SwapLatency,
];

fn replay<const COMMIT_CANCELLED: bool>(events: &[Event]) -> bool {
    let selector = Selector::new(ConnectionSelection::LeastOutstanding);
    let latency = Selector::new(ConnectionSelection::LatencyPreferred);
    let mut pool = [measured(0, 0, 10), measured(1, 0, 40), measured(2, 0, 20)];
    let mut slots = 3;
    let mut cursor = 0;
    for &event in events {
        match event {
            Complete(i) => pool[i].metrics.load = pool[i].metrics.load.saturating_sub(1),
            Resize => {
                slots = 5 - slots;
                pool[2].metrics.load = 0;
            }
            SwapLatency => {
                let [first, second, _] = &mut pool;
                std::mem::swap(&mut first.metrics.srtt_ns, &mut second.metrics.srtt_ns);
            }
            _ => {}
        }
        let mut ranked = pool;
        latency.begin(slots).rank(&mut ranked[..slots], slots);
        let fastest = pool[..slots]
            .iter()
            .min_by_key(|c| c.metrics.srtt_ns)
            .unwrap();
        if fastest.metrics.load < fastest.metrics.soft_pack && ranked[0].index != fastest.index {
            return false;
        }
        let preferred = (cursor..cursor + slots)
            .map(|n| n % slots)
            .min_by_key(|&i| pool[i].metrics.load)
            .unwrap();
        let turn = selector.begin(slots);
        turn.rank(&mut ranked[..slots], slots);
        if ranked[0].index != preferred {
            return false;
        }
        if event == Commit {
            turn.commit(preferred);
            pool[preferred].metrics.load += 1;
            cursor = preferred + 1;
        } else if COMMIT_CANCELLED && event == Cancel {
            turn.commit(preferred);
        }
    }
    true
}

#[test]
fn cancelled_turns_preserve_rotation_across_resize() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn selection_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..100)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
