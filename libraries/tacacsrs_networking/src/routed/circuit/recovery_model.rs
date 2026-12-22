use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Fail,
    Tick,
    Claim(usize),
    Challenge(usize),
    Success(usize),
    Error(usize),
    Cancel(usize),
}

use Event::*;

fn replay<const UNFENCED: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let interval = Duration::from_secs(1);
        let circuit = Arc::new(OperationCircuit::default());
        circuit.open();
        tokio::time::advance(interval).await;
        let mut permits: [Option<RecoveryPermit>; 2] = [None, None];
        let mut open = true;
        let mut elapsed = true;
        // A challenge releases admission but remains authoritative until another claim.
        let mut owner = None;
        let mut busy = false;
        for &event in events {
            match event {
                Tick => {
                    tokio::time::advance(interval).await;
                    elapsed = true;
                }
                Fail => {
                    circuit.open();
                    open = true;
                    elapsed = false;
                    owner = None;
                    busy = false;
                }
                Claim(i) if permits[i].is_none() => {
                    permits[i] = circuit.try_begin_recovery(interval);
                    if permits[i].is_some() != (open && elapsed && !busy) {
                        return false;
                    }
                    if permits[i].is_some() {
                        owner = Some(i);
                        busy = true;
                    }
                }
                Challenge(i) => {
                    if let Some(permit) = &mut permits[i] {
                        permit.release_admission();
                    }
                    if owner == Some(i) {
                        busy = false;
                    }
                }
                Success(i) | Error(i) | Cancel(i) => {
                    let Some(permit) = permits[i].take() else {
                        continue;
                    };
                    let current = owner == Some(i);
                    if event == Success(i) {
                        if permit.succeed().is_some() != current {
                            return false;
                        }
                        if current {
                            open = false;
                        }
                    } else if event == Error(i) {
                        let revision = if UNFENCED {
                            circuit.revision()
                        } else {
                            permit.revision()
                        };
                        if circuit.open_if_unchanged(revision).changed() != current {
                            return false;
                        }
                        if current {
                            elapsed = false;
                        }
                    }
                    if current {
                        owner = None;
                        busy = false;
                    }
                }
                Claim(_) => {}
            }
            if circuit.is_open() != open
                || circuit.trial_active() != busy
                || circuit.recovery_revision(interval).is_some() != (open && elapsed && !busy)
            {
                return false;
            }
        }
        true
    })
}

#[test]
fn released_and_superseded_trials() {
    model_check::check(
        &[Claim(0), Challenge(0), Claim(1), Success(1), Error(0), Tick],
        replay::<false>,
        replay::<true>,
    );
}

proptest::proptest! {
    #[test]
    fn recovery_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Fail, Tick, Claim(0), Claim(1), Challenge(0), Challenge(1), Success(0), Success(1),
        Error(0), Error(1), Cancel(0), Cancel(1)
    ]), 1..80)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
