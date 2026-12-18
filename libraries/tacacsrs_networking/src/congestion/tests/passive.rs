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
    for (window, delays) in [(16, [30, 70]), (11, [25, 65]), (16, [30, 70])] {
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
