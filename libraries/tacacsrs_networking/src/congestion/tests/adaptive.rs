use super::*;
use crate::congestion::adaptive::PROBE_RTT_INTERVAL;

#[test]
fn adaptive_window_grows_to_ceiling_under_lan_jitter_and_propagation_step_change() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();
    assert_eq!(ctrl.effective_window(), 48);

    // 1. Warmup on 1ms LAN with 0.5ms..3ms jitter -> grows smoothly to 48 without false clamp.
    for round in 0..40 {
        let cwnd = ctrl.effective_window();
        for i in 1..=cwnd {
            now += Duration::from_micros(50);
            let jitter_us = 1000 + ((round + i) % 5) as u64 * 400;
            ctrl.on_reply(now, Duration::from_micros(jitter_us), cwnd, cwnd as u64);
        }
    }
    assert_eq!(ctrl.effective_window(), 48);

    // 2. Sudden Toxiproxy step-change in propagation RTT: 1ms -> 440ms (+/- 30ms jitter)
    // while server processes all in-flight requests in parallel without queueing growth!
    now += Duration::from_millis(440);
    for round in 0..12 {
        let cwnd = ctrl.effective_window();
        for i in 1..=cwnd {
            now += Duration::from_millis(1);
            let rtt_ms = 425 + ((round + i) % 6) as u64 * 6;
            ctrl.on_reply(now, Duration::from_millis(rtt_ms), cwnd, cwnd as u64);
        }
        now += Duration::from_millis(400);
    }
    assert!(
        ctrl.effective_window() >= 40,
        "pure propagation RTT step-change must recover high window (got {})",
        ctrl.effective_window()
    );
}

#[test]
fn comparable_relative_slowdowns_produce_the_same_window_on_different_paths() {
    let mut windows = Vec::new();
    for normal_ms in [25, 100, 250] {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let mut now = Instant::now();
        let normal = Duration::from_millis(normal_ms);
        ctrl.on_reply(now, normal, 1, 1);
        for _ in 0..48 {
            now += normal * 2 / 48;
            ctrl.on_reply(now, normal * 2, 48, 48);
        }
        windows.push(ctrl.effective_window());
    }
    assert!(windows[0] < 48);
    assert!(windows.iter().all(|window| *window == windows[0]));
}

#[test]
fn one_slow_probe_reply_cannot_mask_worker_queueing() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();
    let normal = Duration::from_millis(25);
    ctrl.on_reply(now, normal, 1, 1);
    now += PROBE_RTT_INTERVAL;
    ctrl.on_reply(now, normal, 48, 48);
    assert_eq!(ctrl.effective_window(), 2);
    now += Duration::from_millis(200);
    ctrl.on_reply(now, Duration::from_millis(200), 2, 1);
    assert_eq!(ctrl.effective_window(), 48);

    for _ in 0..48 {
        now += Duration::from_millis(4);
        ctrl.on_reply(now, Duration::from_millis(200), 48, 48);
    }
    assert!(ctrl.effective_window() < 48, "the probe hid sustained eightfold delay");
}

#[test]
fn one_fast_loaded_reply_does_not_shorten_the_low_load_probe() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let now = Instant::now();
    let normal = Duration::from_millis(50);
    ctrl.on_reply(now, normal, 1, 1);
    ctrl.on_reply(now + normal, Duration::from_millis(1), 12, 1);
    let start = now + PROBE_RTT_INTERVAL;
    ctrl.on_reply(start, normal, 12, 12);
    assert_eq!(ctrl.probe_rtt_deadline(), Some(start + normal * 3));
}

#[test]
fn jitter_does_not_reduce_parallel_capacity() {
    for demand in [1, 4, 16, 48] {
        let mut ctrl = CongestionController::new(
            PoolOptions::new(3, 56, CongestionControl::ActiveProbing).unwrap(),
        );
        let mut now = Instant::now();
        for ms in [27, 7, 47, 17, 37] {
            now += Duration::from_millis(ms);
            ctrl.on_reply(now, Duration::from_millis(ms), 1, 1);
        }
        for round in 0..192 {
            let count = demand.min(ctrl.effective_window());
            for i in 0..count {
                let rtt = Duration::from_millis(7 + ((round * 17 + i * 13) % 41) as u64);
                now += rtt / u32::try_from(count).unwrap();
                ctrl.on_reply(now, rtt, count, count as u64);
            }
            assert_eq!(ctrl.scheduling_window(), 48, "demand={demand}, round={round}");
        }
    }
}

#[test]
fn a_partially_loaded_pipeline_does_not_collapse_after_negotiation() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();
    ctrl.on_reply(now, Duration::from_millis(27), 1, 1);
    for _ in 0..480 {
        now += Duration::from_micros(2300);
        ctrl.on_reply(now, Duration::from_millis(37), 16, 16);
    }
    assert_eq!(ctrl.effective_window(), 48);
}

#[test]
fn adaptive_window_clamps_to_stop_reading_worker_limit() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();
    let worker_limit = 8_usize;
    let service_ms = 50_u64;

    // Simulate a server that processes only `worker_limit = 8` requests concurrently,
    // each taking 50ms, leaving excess in-flight packets queued behind active batches.
    for _round in 0..20 {
        let sent = ctrl.effective_window();
        let mut delivered = 0_u64;
        for batch_start in (0..sent).step_by(worker_limit) {
            let batch_count = (sent - batch_start).min(worker_limit);
            now += Duration::from_millis(service_ms);
            let batch_index = (batch_start / worker_limit) as u64 + 1;
            let rtt = Duration::from_millis(batch_index * service_ms);
            for _ in 0..batch_count {
                delivered += 1;
                ctrl.on_reply(now, rtt, sent, delivered);
            }
        }
    }
    assert!(
        (worker_limit..=worker_limit + 6).contains(&ctrl.effective_window()),
        "stop-reading server at N={worker_limit} must clamp cwnd near N (got {})",
        ctrl.effective_window()
    );
}

#[test]
fn continuous_replenished_worker_pool_does_not_undo_clamp_or_rebase_low_load_rtt() {
    use std::collections::VecDeque;

    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();
    let worker_limit = 8_usize;
    let service = Duration::from_millis(50);

    // Seed true propagation + service floor (`50ms`) with an initial uncongested burst of 8.
    now += service;
    for d in 1..=worker_limit as u64 {
        ctrl.on_reply(now, service, worker_limit, d);
    }

    // Now simulate a continuously replenished backlog: whenever a batch of 8 finishes,
    // the caller immediately tops `in_flight` back up to `ctrl.effective_window()`, so
    // post-clamp cohorts have uniform high RTT (`~cwnd / 8 * 50ms`) with tiny spread!
    let mut queue: VecDeque<(Instant, usize, u64)> = VecDeque::new();
    let mut delivered = worker_limit as u64;

    for _step in 0..40 {
        let target = ctrl.effective_window();
        while queue.len() < target {
            let in_flight_after = queue.len() + 1;
            queue.push_back((now, in_flight_after, delivered));
        }
        let batch = queue.len().min(worker_limit);
        now += service;
        for _ in 0..batch {
            let (sent_at, in_flight_at_send, delivered_at_send) = queue.pop_front().unwrap();
            delivered += 1;
            let completed_in_rtt = delivered - delivered_at_send;
            ctrl.on_reply(now, now - sent_at, in_flight_at_send, completed_in_rtt);
        }
        // Immediately replenish up to current `effective_window()` before next worker tick.
        let replenished = ctrl.effective_window();
        while queue.len() < replenished {
            let in_flight_after = queue.len() + 1;
            queue.push_back((now, in_flight_after, delivered));
        }
    }

    assert!(
        ctrl.effective_window() <= worker_limit + 6,
        "continuously replenished worker-pool queue must converge near worker_limit={worker_limit}, not restore pre-clamp cwnd (got {})",
        ctrl.effective_window()
    );
}

#[test]
fn sustained_120s_worker_saturation_across_1_4_and_8_workers_stays_clamped() {
    use std::collections::VecDeque;

    for (worker_limit, max_allowed_final_cwnd) in [(1_usize, 6_usize), (4, 10), (8, 14)] {
        let mut ctrl = CongestionController::new(PoolOptions::default());
        let start = Instant::now();
        let mut now = start;
        let service = Duration::from_millis(50);

        // Seed true uncongested 50ms baseline at low occupancy.
        now += service;
        ctrl.on_reply(now, service, 1, 1);

        let mut queue: VecDeque<(Instant, usize, u64)> = VecDeque::new();
        let mut delivered = 1_u64;
        let mut final_10s_max_cwnd = 0_usize;

        // 2,400 ticks * 50ms = 120 seconds of non-stop saturation!
        for _step in 0..2_400 {
            let target = ctrl.effective_window();
            while queue.len() < target {
                let in_flight_after = queue.len() + 1;
                queue.push_back((now, in_flight_after, delivered));
            }
            let batch = queue.len().min(worker_limit);
            now += service;
            for _ in 0..batch {
                let (sent_at, in_flight_at_send, delivered_at_send) = queue.pop_front().unwrap();
                delivered += 1;
                ctrl.on_reply(now, now - sent_at, in_flight_at_send, delivered - delivered_at_send);
            }
            let replenished = ctrl.effective_window();
            while queue.len() < replenished {
                let in_flight_after = queue.len() + 1;
                queue.push_back((now, in_flight_after, delivered));
            }
            if now.duration_since(start) >= Duration::from_secs(110) {
                final_10s_max_cwnd = final_10s_max_cwnd.max(ctrl.effective_window());
            }
        }

        assert!(
            final_10s_max_cwnd <= max_allowed_final_cwnd,
            "worker_limit={worker_limit}: final 10s (110s..120s) max cwnd drifted to {final_10s_max_cwnd} (expected <= {max_allowed_final_cwnd})"
        );
    }
}

#[test]
fn moderate_upward_downward_shifts_and_slow_serial_busy_pipe() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();

    // Natural low-load samples track a moderate change without a step reset.
    now += Duration::from_millis(10);
    ctrl.on_reply(now, Duration::from_millis(10), 1, 1);

    for _round in 0..60 {
        let cwnd = ctrl.effective_window_at(now);
        now += Duration::from_millis(350);
        for i in 1..=cwnd {
            ctrl.on_reply(now, Duration::from_millis(16), i, cwnd as u64);
        }
    }
    assert!(
        ctrl.effective_window() >= 40,
        "moderate 1.6x upward shift (10ms -> 16ms) must recover high cwnd (got {})",
        ctrl.effective_window()
    );

    // A sustained change at low load should move the baseline gradually.
    for _ in 0..48 {
        now += Duration::from_millis(2);
        ctrl.on_reply(now, Duration::from_millis(2), 1, 1);
    }
    let normal = ctrl.window.status().baseline_ns;
    assert!((2_000_000..2_100_000).contains(&normal));

    // 3. Slow busy pipe (2.5s between replies while `in_flight_at_send == 8 > 1`) must NOT reset baseline to 2.5s!
    now += Duration::from_millis(2500);
    ctrl.on_reply(now, Duration::from_millis(2500), 8, 1);
    assert_eq!(
        ctrl.window.status().baseline_ns,
        normal,
        "busy pipe taking > IDLE_RESET_GAP per reply must not treat queueing stall as idle reset"
    );
}

#[test]
fn idle_during_probe_rtt_restores_saved_window_and_demand_limited_probe_is_brief() {
    let mut ctrl = CongestionController::new(PoolOptions::default());
    let mut now = Instant::now();

    // 1. Seed at 20ms, then send moderate demand-limited load (in_flight = 8) past 10s to enter ProbeRtt.
    now += Duration::from_millis(20);
    ctrl.on_reply(now, Duration::from_millis(20), 1, 1);
    now += Duration::from_secs(11);
    ctrl.on_reply(now, Duration::from_millis(20), 8, 8);
    assert_eq!(ctrl.effective_window(), 2, "must enter ProbeRtt after 10s without low-occ sample");
    assert_eq!(
        ctrl.scheduling_window(),
        48,
        "scheduling_window must preserve saved_cwnd during brief ProbeRtt so soft_pack never scales out spuriously"
    );

    // 2. Go idle (>= 2s) mid-ProbeRtt -> first request after idle (`in_flight == 1`) MUST restore saved_cwnd (48)!
    now += Duration::from_millis(2500);
    ctrl.on_reply(now, Duration::from_millis(20), 1, 1);
    assert_eq!(
        ctrl.effective_window(),
        48,
        "going idle mid-ProbeRtt must restore saved_cwnd instead of leaving cwnd stuck at 2"
    );

    // 3. Re-enter ProbeRtt under demand-limited load where only high-in_flight replies arrive:
    // ProbeRtt MUST exit after `max_duration` (<= 250ms), NOT wait for 48 replies!
    now += Duration::from_secs(11);
    ctrl.on_reply(now, Duration::from_millis(20), 8, 8);
    assert_eq!(ctrl.effective_window(), 2);
    now += Duration::from_millis(260);
    ctrl.on_reply(now, Duration::from_millis(25), 8, 8);
    assert_eq!(
        ctrl.effective_window(),
        48,
        "ProbeRtt must exit by max_duration (<= 250ms) even when fewer than saved_cwnd replies arrive"
    );
}
