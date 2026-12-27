use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Error(usize),
    Completed,
    Advance(u64),
    ChangeEpoch,
}

use Event::*;
const EVENTS: [Event; 6] = [
    Error(0),
    Error(1),
    Error(2),
    Completed,
    Advance(2),
    ChangeEpoch,
];

fn replay<const MIX_EPOCHS: bool>(events: &[Event], supported: [bool; 3]) -> bool {
    model_check::paused().block_on(async {
        let mut health = EndpointHealth::default();
        let interval = Duration::from_secs(1);
        let mut generation = 1;
        let mut epoch = 1;
        let mut now = 0;
        let mut expires = [None; 3];
        let mut refresh = false;
        let mut next = 0;
        assert!(health.begin_connect(generation, interval));
        for &event in events {
            if refresh {
                if health.begin_connect(generation + 1, interval) != (now >= next) {
                    return false;
                }
                if now >= next {
                    generation += 1;
                    next = now + 1;
                    expires.fill(None);
                    refresh = false;
                }
            }
            match event {
                Advance(seconds) => {
                    now += seconds;
                    tokio::time::advance(Duration::from_secs(seconds)).await;
                }
                ChangeEpoch if !refresh => {
                    if !MIX_EPOCHS {
                        epoch += 1;
                    }
                    expires.fill(None);
                }
                Completed if !refresh => {
                    health.completed(generation, Some(epoch), OperationKind::Accounting, None);
                    expires.fill(None);
                }
                Error(i) if supported[i] => {
                    let observed = health.operation_failure(
                        generation,
                        Some(epoch),
                        OperationKind::ALL[i],
                        OperationFailureKind::ServerError,
                        supported,
                        interval,
                    );
                    if refresh {
                        if observed.is_some() {
                            return false;
                        }
                        continue;
                    }
                    expires[i] = Some(now + 1);
                    let eligible = supported.iter().filter(|&&s| s).count();
                    let recent = expires
                        .iter()
                        .flatten()
                        .filter(|&&until| until >= now)
                        .count();
                    refresh = eligible >= 2 && recent == eligible;
                    if observed.is_some() != refresh {
                        return false;
                    }
                }
                _ => {}
            }
            if health.can_connect() != (!refresh || now >= next) {
                return false;
            }
        }
        true
    })
}

#[test]
fn failures_do_not_accumulate_across_transport_epochs() {
    model_check::check(
        &[Error(0), Error(2), Completed, ChangeEpoch],
        |s| replay::<false>(s, [true, false, true]),
        |s| replay::<true>(s, [true, false, true]),
    );
    model_check::check(
        &EVENTS,
        |s| replay::<false>(s, [true; 3]),
        |s| replay::<true>(s, [true; 3]),
    );
}

proptest::proptest! {
    #[test]
    fn evidence_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Error(0), Error(1), Error(2), Completed, ChangeEpoch, Advance(1), Advance(2)
    ]), 1..60), supported in proptest::array::uniform3(proptest::bool::ANY)) {
        proptest::prop_assert!(replay::<false>(&events, supported));
    }
}
