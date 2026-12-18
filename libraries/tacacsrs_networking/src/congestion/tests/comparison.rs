use super::*;

#[test]
fn late_replies_update_ranking_without_advancing_a_window_or_triggering_a_probe() {
    for mode in [
        CongestionControl::Adaptive,
        CongestionControl::LeastOutstanding,
        CongestionControl::Fixed,
    ] {
        let mut ctrl = CongestionController::new(PoolOptions::new(3, 56, mode).unwrap());
        let now = Instant::now();
        ctrl.on_reply(now, Duration::from_millis(10), 1, 1);
        let before = ctrl.scheduling_window();
        for _ in 0..128 {
            ctrl.record_late_orphan_rtt(Duration::from_millis(200));
        }
        assert!(ctrl.smoothed_rtt_ns().unwrap() > 100_000_000);
        assert_eq!(ctrl.effective_window(), before);
        assert!(ctrl.probe_rtt_deadline().is_none());
    }
}

#[test]
fn policies_preserve_credit_bounds_and_do_not_allocate_on_the_reply_path() {
    for mode in [
        CongestionControl::Adaptive,
        CongestionControl::Fixed,
        CongestionControl::LeastOutstanding,
    ] {
        for hard in [1, 2, 5, 6, 16, 56, 255] {
            let options = PoolOptions::new(3, hard, mode).unwrap();
            let mut ctrl = CongestionController::new(options);
            let ceiling = options.new_session_in_flight_limit();
            let mut now = Instant::now();
            let allocations = allocation_counter::measure(|| {
                for i in 0..2_000 {
                    now += Duration::from_millis(10);
                    let window = ctrl.effective_window_at(now);
                    ctrl.on_reply(now, Duration::from_millis(10 + (i / 100 % 3) * 50), window, 4);
                    assert!((1..=ctrl.scheduling_window()).contains(&ctrl.effective_window()));
                    assert!(ctrl.scheduling_window() <= ceiling);
                    if mode != CongestionControl::Adaptive {
                        assert!(ctrl.probe_rtt_deadline().is_none());
                    }
                    if mode == CongestionControl::Fixed {
                        assert_eq!(ctrl.effective_window(), ceiling);
                    }
                }
            });
            assert_eq!(allocations.count_total, 0, "{mode:?}, hard limit {hard}");
        }
    }
}

#[test]
fn independent_service_jitter_distinguishes_limited_workers_from_parallel_peers() {
    check_worker_jitter(CongestionControl::Adaptive);
}

#[test]
fn least_outstanding_tracks_processing_capacity_under_independent_jitter() {
    check_worker_jitter(CongestionControl::LeastOutstanding);
    for seed in [69_u32, 344, 1] {
        let typical = simulated_window(CongestionControl::LeastOutstanding, 16, seed, None);
        assert!((16..=22).contains(&typical), "workers=16, seed={seed}, median={typical}");
    }
}

#[test]
fn a_slow_single_connect_reply_does_not_set_the_sustained_window() {
    for initial_ms in [10, 30, 55, 95] {
        for workers in [1, 4, 8, 16, 48] {
            for seed in [69_u32, 344, 1] {
                let typical = simulated_window(
                    CongestionControl::LeastOutstanding,
                    workers,
                    seed,
                    Some(initial_ms),
                );
                assert!(
                    (workers..=workers + 6).contains(&typical),
                    "initial={initial_ms}ms, workers={workers}, seed={seed}, median={typical}"
                );
            }
        }
    }
}

fn check_worker_jitter(mode: CongestionControl) {
    for (workers, seed) in [1, 4, 8, 48]
        .into_iter()
        .flat_map(|n| [69_u32, 344, 1].map(|s| (n, s)))
    {
        let typical = simulated_window(mode, workers, seed, None);
        assert!((workers..=workers + 6).contains(&typical), "workers={workers}, median={typical}");
    }
}

fn simulated_window(
    mode: CongestionControl,
    workers: usize,
    mut seed: u32,
    initial_ms: Option<u64>,
) -> usize {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let mut ctrl = CongestionController::new(PoolOptions::new(3, 56, mode).unwrap());
    let mut now = Instant::now();
    if let Some(ms) = initial_ms {
        // Single-connect negotiation completes before multiplexed work starts.
        ctrl.on_reply(now, Duration::from_millis(ms), 1, 1);
    }
    let mut free = BinaryHeap::from(vec![Reverse(now); workers]);
    let mut pending = BinaryHeap::new();
    let mut delivered = 0_u64;
    let mut windows = Vec::new();
    let end = now + Duration::from_secs(120);
    while now < end {
        while pending.len() < ctrl.effective_window_at(now) {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let service = Duration::from_millis(5 + u64::from(seed % 41));
            let Reverse(available) = free.pop().unwrap();
            let finish = available.max(now) + service;
            free.push(Reverse(finish));
            pending.push(Reverse((finish, now, pending.len() + 1, delivered)));
        }
        let Reverse((finish, sent, occupancy, previous)) = pending.pop().unwrap();
        now = finish;
        delivered += 1;
        ctrl.on_reply(now, now - sent, occupancy, delivered - previous);
        if end.saturating_duration_since(now) < Duration::from_secs(60) {
            windows.push(ctrl.scheduling_window());
        }
    }
    windows.sort_unstable();
    windows[windows.len() / 2]
}
