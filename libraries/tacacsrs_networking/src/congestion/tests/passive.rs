use super::*;
use crate::congestion::passive::INITIAL_WINDOW;

#[test]
fn least_outstanding_keeps_sparse_demand_stable_and_fills_a_long_path() {
    let mut ctrl = CongestionController::new(
        PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
    );
    let mut now = Instant::now();
    let initial = ctrl.effective_window();
    for i in 0..256 {
        let delay = Duration::from_millis(130 + i * 17 % 41);
        now += delay;
        ctrl.on_reply(now, delay, 1, 1);
        assert_eq!(ctrl.effective_window(), initial);
        assert!(!ctrl.is_congestion_clamped());
    }
    for i in 0..2_000 {
        let delay = Duration::from_millis(130 + i * 17 % 41);
        let window = ctrl.effective_window();
        now += delay / u32::try_from(window).unwrap();
        ctrl.on_reply(now, delay, window, window as u64);
        assert!(ctrl.probe_rtt_deadline().is_none());
    }
    assert_eq!(ctrl.effective_window(), 48);
}

#[test]
fn a_fast_first_reply_does_not_cap_a_busy_short_path() {
    let mut ctrl = CongestionController::new(
        PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
    );
    let mut now = Instant::now();
    ctrl.on_reply(now, Duration::from_millis(1), 1, 1);
    for _ in 0..2_000 {
        let window = ctrl.effective_window();
        let delay = Duration::from_millis(3);
        now += delay / u32::try_from(window).unwrap();
        ctrl.on_reply(now, delay, window, window as u64);
    }
    assert_eq!(ctrl.effective_window(), 48);
}

#[test]
fn least_outstanding_reverses_unproductive_reductions_without_draining() {
    let mut ctrl = CongestionController::new(
        PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
    );
    let mut now = Instant::now();
    ctrl.on_reply(now, Duration::from_millis(1), 1, 1);
    for i in 0..2000 {
        let window = ctrl.effective_window();
        let rtt = Duration::from_millis(100 + (i * 17 % 41));
        now += rtt / u32::try_from(window).unwrap();
        ctrl.on_reply(now, rtt, window, window as u64);
        assert!(ctrl.effective_window() >= INITIAL_WINDOW / 2);
        assert!(ctrl.probe_rtt_deadline().is_none());
    }
    assert_eq!(ctrl.effective_window(), 48);
    assert!(ctrl.smoothed_rtt_ns().unwrap() >= 100_000_000);
}

#[test]
fn a_loaded_rollback_does_not_become_the_new_low_load_baseline() {
    let mut ctrl = CongestionController::new(
        PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
    );
    let mut now = Instant::now();
    ctrl.on_reply(now, Duration::from_millis(12), 1, 1);
    // The smaller window loses throughput, but the path still has a wide
    // spread of response times. Restoring credits must not normalize the queue.
    for (window, delays) in [(16, [30, 70]), (10, [25, 65]), (16, [30, 70])] {
        assert_eq!(ctrl.effective_window(), window);
        for i in 0..128 {
            let rtt = Duration::from_millis(delays[i % 2]);
            now += rtt / u32::try_from(window).unwrap();
            ctrl.on_reply(now, rtt, window, window as u64);
        }
    }
    assert!(ctrl.effective_window() < INITIAL_WINDOW);
}

#[test]
fn finite_arrival_rate_on_constrained_workers_does_not_ratchet_window_upward() {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    // Model one pooled socket receiving ~341 arrivals/s (1,024/s across 3 sockets)
    // with 5ms transport RTT and 8 server processing slots (5..=45ms service jitter).
    // Brief fast-service stretches drain occupancy to 50..70% of an oversized window;
    // the passive controller must hold or trim rather than ratcheting credits upward.
    let net = Duration::from_millis(5);
    for (rate, seed_init) in [(320_u64, 1_u64), (341, 1), (341, 9), (341, 13)] {
        let mut seed = seed_init;
        let mut ctrl = CongestionController::new(
            PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
        );
        let start = Instant::now();
        let mut now = start + Duration::from_millis(25) + net;
        ctrl.on_reply(now, Duration::from_millis(25) + net, 1, 1);

        let mut free = BinaryHeap::from(vec![Reverse(now); 8]);
        let mut replies: BinaryHeap<Reverse<(Instant, Instant, usize, u64)>> = BinaryHeap::new();
        let mut next_arrival = now;
        let arrival_step = Duration::from_nanos(1_000_000_000 / rate);
        let mut delivered = 1_u64;
        let mut settled_windows = Vec::new();
        let mut peak_settled_window = 0_usize;
        let end = start + Duration::from_secs(22);

        while now < end {
            let next_reply = replies.peek().map(|Reverse((at, ..))| *at);
            if next_reply.is_none_or(|reply_at| next_arrival <= reply_at) {
                now = next_arrival;
                next_arrival += arrival_step;
                if replies.len() < ctrl.effective_window() {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let service = Duration::from_millis(5 + ((seed >> 32) % 41));
                    let Reverse(available) = free.pop().unwrap();
                    let finish = available.max(now + net / 2) + service;
                    free.push(Reverse(finish));
                    replies.push(Reverse((finish + net / 2, now, replies.len() + 1, delivered)));
                }
            } else {
                let Reverse((reply_at, sent_at, occupancy, previous)) = replies.pop().unwrap();
                now = reply_at;
                delivered += 1;
                ctrl.on_reply(now, now - sent_at, occupancy, delivered - previous);
                if now.duration_since(start) >= Duration::from_secs(4) {
                    let window = ctrl.scheduling_window();
                    settled_windows.push(window);
                    peak_settled_window = peak_settled_window.max(window);
                }
            }
        }
        settled_windows.sort_unstable();
        let median = settled_windows[settled_windows.len() / 2];
        assert!(
            (9..=15).contains(&median) && peak_settled_window <= INITIAL_WINDOW,
            "rate={rate}, seed={seed_init}: median={median}, peak={peak_settled_window}"
        );
    }
}

#[test]
fn least_outstanding_sheds_backlog_and_recovers_when_processing_capacity_returns() {
    let mut ctrl = CongestionController::new(
        PoolOptions::new(3, 56, CongestionControl::LeastOutstanding).unwrap(),
    );
    let mut now = Instant::now();
    let service = Duration::from_millis(25);
    ctrl.on_reply(now, service, 1, 1);
    for _ in 0..4000 {
        let window = ctrl.effective_window();
        now += service / 8;
        ctrl.on_reply(now, service * u32::try_from(window).unwrap() / 8, window, window as u64);
        assert!(ctrl.probe_rtt_deadline().is_none());
    }
    assert!((8..=14).contains(&ctrl.effective_window()), "{}", ctrl.effective_window());
    for _ in 0..2000 {
        let window = ctrl.effective_window();
        now += service / u32::try_from(window).unwrap();
        ctrl.on_reply(now, service, window, window as u64);
    }
    assert_eq!(ctrl.effective_window(), 48);
}
