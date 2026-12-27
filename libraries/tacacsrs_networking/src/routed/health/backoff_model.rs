use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Fail,
    Duplicate,
    OlderFailure,
    Reconnect,
    Complete,
    Advance(u64),
}

use Event::*;

fn replay<const WRONG_GENERATION: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let cap = Duration::from_secs(3);
        let mut health = EndpointHealth::default();
        let mut generation = 1;
        assert!(health.begin_connect(generation, cap));
        let mut established = Instant::now();
        let mut productive = false;
        let mut failed = None;
        let mut ready = established;
        let mut streak = 0;
        for &event in events {
            let now = Instant::now();
            match event {
                Complete if failed.is_none() => {
                    health.completed(
                        generation,
                        Some(generation),
                        OperationKind::Accounting,
                        Some(established),
                    );
                    productive = true;
                    if now - established >= Duration::from_secs(1) {
                        streak = 0;
                    }
                }
                Fail | Duplicate if failed.is_some() => {
                    if Some(health.transport_failure(generation, cap)) != failed {
                        return false;
                    }
                }
                Fail => {
                    let delay = if productive
                        && (streak == 0 || now - established >= Duration::from_secs(1))
                    {
                        streak = 1;
                        Duration::ZERO
                    } else {
                        let ms = [250, 500, 1000, 2000, 3000][streak.min(4)];
                        streak += 1;
                        Duration::from_millis(ms)
                    };
                    if health.transport_failure(generation, cap) != delay {
                        return false;
                    }
                    failed = Some(delay);
                    ready = now + delay;
                }
                OlderFailure => {
                    let stale = if WRONG_GENERATION {
                        generation
                    } else {
                        generation - 1
                    };
                    health.transport_failure(stale, cap);
                }
                Reconnect if failed.is_some() => {
                    if health.begin_connect(generation + 1, cap) != (now >= ready) {
                        return false;
                    }
                    if now >= ready {
                        established = now;
                        generation += 1;
                        failed = None;
                        productive = false;
                    }
                }
                Advance(ms) => tokio::time::advance(Duration::from_millis(ms)).await,
                _ => {}
            }
            let remaining = ready.saturating_duration_since(Instant::now());
            let snapshot = health.snapshot(Instant::now(), cap, None).reconnect;
            if health.can_connect() != remaining.is_zero()
                || snapshot.eligible_in != Some(remaining)
                || snapshot.consecutive_connect_failures != streak as u64
            {
                return false;
            }
        }
        tokio::time::advance(cap).await;
        health.can_connect()
    })
}

#[test]
fn stale_reports_cannot_extend_a_new_generation() {
    model_check::check(
        &[
            Fail,
            Duplicate,
            Advance(250),
            Reconnect,
            OlderFailure,
            Complete,
        ],
        replay::<false>,
        replay::<true>,
    );
}

proptest::proptest! {
    #[test]
    fn flap_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Fail, Duplicate, OlderFailure, Reconnect, Complete, Advance(1), Advance(249),
        Advance(250), Advance(999), Advance(1000), Advance(3000)
    ]), 1..100)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
