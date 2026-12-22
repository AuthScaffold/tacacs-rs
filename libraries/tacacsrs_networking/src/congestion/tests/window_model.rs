use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Busy,
    Slow,
    Idle,
    Probe,
    Timer,
    Orphan,
}

use Event::*;
const EVENTS: [Event; 6] = [Busy, Slow, Idle, Probe, Timer, Orphan];

// All replies have the same delay and send-time occupancy. Reordering
// their completion counts cannot change the useful peak of the cohort.
fn after_cohort(completions: impl Iterator<Item = u64> + Clone) -> usize {
    let options = PoolOptions::new(1, 56, CongestionControl::ActiveProbing).unwrap();
    let mut controller = CongestionController::new(options);
    let mut now = Instant::now();
    controller.on_reply(now, Duration::from_millis(20), 1, 1);
    let window = controller.effective_window();
    for completed in completions.cycle().take(window) {
        now += Duration::from_millis(1);
        controller.on_reply(now, Duration::from_millis(60), window, completed);
    }
    controller.scheduling_window()
}

fn order_independent<const LOSE_PEAK: bool>(counts: &[u64]) -> bool {
    let forward = after_cohort(counts.iter().copied());
    let reverse = if LOSE_PEAK {
        after_cohort(std::iter::repeat(*counts.last().unwrap()))
    } else {
        after_cohort(counts.iter().rev().copied())
    };
    forward == reverse
}

#[test]
fn slow_cohort_retains_peak_across_reply_orders() {
    model_check::check(&[3, 12, 24, 48], order_independent::<false>, order_independent::<true>);
}

fn replay<const LOST_TIMER: bool>(events: &[Event], limit: u16) -> bool {
    for policy in [
        CongestionControl::ActiveProbing,
        CongestionControl::Passive,
        CongestionControl::Fixed,
    ] {
        let options = PoolOptions::new(1, limit, policy).unwrap();
        let ceiling = options.new_session_in_flight_limit();
        let mut controller = CongestionController::new(options);
        // Late replies may affect ranking, but deleting them from the trace
        // must not change a subsequent window or probe decision.
        let mut without_orphans = CongestionController::new(options);
        let mut now = Instant::now();
        let normal = Duration::from_millis(20);
        for c in [&mut controller, &mut without_orphans] {
            c.on_reply(now, normal, 1, 1);
        }
        for &event in events {
            match event {
                Orphan => controller.record_late_orphan_rtt(Duration::from_secs(2)),
                Timer => {
                    now += Duration::from_millis(250);
                    if !LOST_TIMER {
                        let _ = controller.effective_window_at(now);
                    }
                    let _ = without_orphans.effective_window_at(now);
                    if controller.probe_rtt_deadline().is_some() {
                        return false;
                    }
                }
                Idle | Probe => {
                    now += Duration::from_secs(10);
                    let occupancy = if event == Idle {
                        1
                    } else {
                        controller.effective_window()
                    };
                    for c in [&mut controller, &mut without_orphans] {
                        c.on_reply(now, normal, occupancy, 1);
                    }
                }
                Busy | Slow => {
                    let rtt = if event == Busy {
                        normal
                    } else {
                        normal * 5
                    };
                    for _ in 0..192 {
                        now += Duration::from_millis(1);
                        let occupancy = controller.effective_window();
                        for c in [&mut controller, &mut without_orphans] {
                            c.on_reply(now, rtt, occupancy, occupancy as u64);
                        }
                    }
                }
            }
            let wire = controller.effective_window();
            let ordinary = controller.scheduling_window();
            let probe = controller.probe_rtt_deadline();
            if !(1..=ceiling).contains(&ordinary)
                || !(1..=ordinary).contains(&wire)
                || (policy == CongestionControl::Fixed && ordinary != ceiling)
                || (policy != CongestionControl::ActiveProbing && probe.is_some())
                || (probe.is_none() && wire != ordinary)
                || probe != without_orphans.probe_rtt_deadline()
                || ordinary != without_orphans.scheduling_window()
                || wire != without_orphans.effective_window()
            {
                return false;
            }
        }
    }
    true
}

#[test]
fn probe_timer_restores_capacity_without_replies() {
    model_check::check(&EVENTS, |s| replay::<false>(s, 56), |s| replay::<true>(s, 56));
}

proptest::proptest! {
    #[test]
    fn cohort_sequences(counts in proptest::array::uniform4(1u64..=48)) {
        proptest::prop_assert!(order_independent::<false>(&counts));
    }

    #[test]
    fn window_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..32),
        limit in 1..=255u16) {
        proptest::prop_assert!(replay::<false>(&events, limit));
    }
}
