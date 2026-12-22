use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Request(usize),
    Tick,
    Resize,
    Cancel,
}

use Event::*;
const EVENTS: [Event; 6] = [Request(0), Request(1), Request(2), Tick, Resize, Cancel];

fn replay<const CHARGE_CANCELLED: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let mut rates = [1_u32, 2, 1, 2];
        let nonzero = |n| NonZeroU32::new(n).unwrap();
        let scheduler = DispatchScheduler::new([1, 2, 1].map(nonzero), nonzero(2));
        // One unit of debt represents a quarter packet.
        let mut debt = [0_u32; 4];
        for &event in events {
            let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
            match event {
                Tick => {
                    tokio::time::advance(Duration::from_millis(250)).await;
                    for (used, rate) in debt.iter_mut().zip(rates) {
                        *used = used.saturating_sub(rate);
                    }
                }
                Resize => {
                    rates.swap(0, 1);
                    rates[3] = 5 - rates[3];
                    scheduler
                        .update([rates[0], rates[1], rates[2]].map(nonzero), nonzero(rates[3]));
                    for (used, rate) in debt.iter_mut().zip(rates) {
                        *used = (*used).min(rate * 4);
                    }
                }
                Cancel => {
                    let mut blocked = std::pin::pin!(scheduler.dispatch(
                        OperationKind::Accounting,
                        deadline,
                        true,
                        std::future::pending::<Result<(), ()>>()
                    ));
                    if futures::poll!(&mut blocked).is_ready() {
                        return false;
                    }
                    if CHARGE_CANCELLED {
                        scheduler.lock_state().aggregate.charge();
                    }
                }
                Request(i) => {
                    let eligible = [i, 3].into_iter().all(|k| debt[k] + 4 <= 4 * rates[k]);
                    if scheduler.try_acquire(OperationKind::ALL[i], deadline) != Ok(eligible) {
                        return false;
                    }
                    if eligible {
                        debt[i] += 4;
                        debt[3] += 4;
                    }
                }
            }
        }
        true
    })
}

#[test]
fn cancellation_preserves_both_buckets() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn pacing_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..60)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
