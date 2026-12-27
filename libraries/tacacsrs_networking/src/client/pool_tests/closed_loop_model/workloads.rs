use super::replay::{Outcome, run};
use super::*;

mod measurements;

#[derive(Clone, Copy, Debug)]
enum Mix {
    Fleet,
    Commands,
    Logins,
}

impl Mix {
    fn shares(self) -> [i32; 3] {
        match self {
            Self::Fleet => [256, 3265, 6479],
            Self::Commands => [200, 9500, 300],
            Self::Logins => [3000, 3000, 4000],
        }
    }
}

// Scheduled arrivals do not wait for replies. Count a login once here and
// both its START and CONTINUE in the peer and credit ledgers.
fn load(trace: &mut Vec<Action>, mix: Mix, rate: u64, seconds: u64) {
    let mut due = 0;
    let mut arrivals = operations(mix);
    for n in 0..rate * seconds {
        let tick = n * 1000 / rate;
        if tick > due {
            trace.push(Advance(tick - due));
        }
        due = tick;
        trace.push(arrivals.next().unwrap());
    }
    trace.push(Advance(seconds * 1000 - due));
}

fn operations(mix: Mix) -> impl Iterator<Item = Action> {
    let mut debt = [0; 3];
    std::iter::repeat_with(move || {
        for (balance, share) in debt.iter_mut().zip(mix.shares()) {
            *balance += share;
        }
        let index = (0..3).max_by_key(|&i| debt[i]).unwrap();
        debt[index] -= 10000;
        Arrive(OperationKind::ALL[index])
    })
}

#[test]
fn cancelled_discovery_can_retire_its_orphan_but_not_live_work() {
    let report = run(
        Scenario::small(Policy::Preferred),
        &[
            Delay(100),
            Arrive(Accounting),
            Advance(20),
            Cancel(0),
            Advance(150),
            Delay(10),
            Arrive(Authentication),
        ],
    );
    assert_eq!(report.samples[0].outcome, Outcome::Cancelled);
    assert_eq!(report.wire.orphan_closures, 1);
    assert_eq!(report.samples[1].outcome, Outcome::Success);
}

#[test]
fn an_orphan_reply_alone_wakes_the_next_eligible_request() {
    // No active caller will drop a completed session and provide a second wake.
    let mut s = Scenario::small(Policy::Preferred);
    s.hard = 1;
    let report = run(
        s,
        &[
            Arrive(Accounting),
            Advance(30),
            Delay(100),
            Arrive(Accounting),
            Advance(10),
            Cancel(1),
            Advance(5),
            Arrive(Authorization),
            Advance(10),
        ],
    );
    assert_eq!(report.samples[1].outcome, Outcome::Cancelled);
    assert_eq!(report.peak_queue[Authorization.index()], 1);
    assert_eq!(report.samples[2].outcome, Outcome::Success);
    assert_eq!(report.wire.replies, 3);
    assert_eq!(report.peer.connections, 1);
}

#[test]
fn active_probe_enters_and_restores_capacity_under_continuous_demand() {
    let mut s = Scenario::small(Policy::Default);
    s.buffer = 4096;
    s.workers = 16;
    let mut trace = vec![Delay(600), Arrive(Accounting), Advance(650)];
    // Stagger requests so replies do not empty the entire window in one tick.
    for _ in 0..240 {
        trace.extend([Arrive(Accounting), Advance(50)]);
    }
    let report = run(s, &trace);
    assert!(report.wire.probe_started && report.wire.probe_restored);
    assert!(report
        .samples
        .iter()
        .all(|sample| sample.outcome == Outcome::Success));
}

#[test]
fn cancellation_and_replacement_fence_the_old_generation() {
    for policy in POLICIES {
        let mut scenario = Scenario::small(policy);
        scenario.hard = 2;
        let report = run(
            scenario,
            &[
                Arrive(Accounting),
                Advance(30),
                Delay(250),
                Arrive(Accounting),
                Advance(10),
                Arrive(Authorization),
                Advance(5),
                Cancel(2),
                Cancel(1),
                Advance(5),
                Reset,
                Delay(5),
                // On a cancelled exchange the next bind observes and retires
                // the failed cached owner. It does not retry the same endpoint.
                Advance(10),
                Arrive(Accounting),
                Advance(350),
                Arrive(Authentication),
            ],
        );
        assert_eq!(report.samples[1].outcome, Outcome::Cancelled);
        assert_eq!(report.samples[2].outcome, Outcome::Cancelled);
        assert!(report.samples[2].grant.is_none());
        assert_eq!(report.samples[3].outcome, Outcome::Interrupted);
        assert!(report.samples[3].grant.is_none());
        assert_eq!(report.samples[4].outcome, Outcome::Success);
        assert_eq!(report.wire.lost, 1);
        assert_eq!(report.peer.completed.len(), 3);
        assert_ne!(report.peer.reads[1].socket, report.peer.reads[2].socket);
    }
}

#[test]
fn propagation_changes_reply_time_without_consuming_another_worker() {
    let report = run(
        Scenario::small(Policy::Control),
        &[
            Arrive(Accounting),
            Advance(30),
            Workers(1),
            Propagation(60),
            Arrive(Authorization),
            Arrive(Accounting),
            Advance(45),
            Propagation(0),
        ],
    );
    let reads = &report.peer.reads;
    assert_eq!(reads.len(), 3);
    assert!(reads[2].at >= report.peer.completed[1].1);
    assert!(reads[2].at < report.samples[1].finish.min(report.samples[2].finish));
    assert!(report.wire.max_rtt_ms >= 75);
}

#[test]
fn worker_release_reorders_replies_without_losing_a_claim() {
    let trace = [
        Arrive(Accounting),
        Advance(30),
        Delay(100),
        Arrive(Authorization),
        Advance(10),
        Delay(10),
        Arrive(Accounting),
        Advance(20),
        Workers(1),
        Arrive(Authentication),
    ];
    let report = run(Scenario::small(Policy::Default), &trace);
    assert_eq!(report.peer.reads.len(), 5);
    assert_eq!(report.peer.reads[2].id, report.peer.completed[1].0);
    assert_eq!(report.peer.reads[1].id, report.peer.completed[2].0);
    assert!(report.peer.reads[3].at >= report.peer.completed[2].1);
    assert!(report.samples.iter().all(|s| s.outcome == Outcome::Success));
}

#[test]
fn feedback_changes_future_admission_while_prior_replies_are_owned() {
    let mut trace = vec![Arrive(Accounting), Advance(30), Delay(40), Workers(2)];
    trace.extend([Arrive(Accounting); 210]);
    trace.extend([Advance(3000), Workers(8), Delay(5), Arrive(Authentication)]);
    for policy in POLICIES {
        let mut scenario = Scenario::small(policy);
        scenario.buffer = 4096;
        let report = run(scenario, &trace);
        assert_eq!(report.wire.claims, 213);
        assert!(report.samples.iter().all(|s| s.outcome == Outcome::Success));
        let fixed = matches!(policy, Policy::Control);
        assert_eq!(report.wire.cuts == 0, fixed, "{policy:?}: {:?}", report.wire);
        if !fixed {
            assert!(report.wire.overhang > 0, "{policy:?}: {:?}", report.wire);
            assert!(report.wire.post_cut_claims > 0);
        }
    }
}

#[test]
fn continuation_uses_the_original_socket_after_service_resumes() {
    for policy in POLICIES {
        let mut trace = vec![Arrive(Authentication), Advance(20), Pause];
        trace.extend([Arrive(Accounting); 32]);
        trace.extend([Advance(70), Resume, Advance(10), Arrive(Authorization)]);
        let report = run(Scenario::small(policy), &trace);
        assert!(report.samples.iter().all(|s| s.outcome == Outcome::Success));
        assert!(report.peak_queue[2] > 0);
        let first = &report.peer.reads[0];
        let next = report.peer.reads.iter().find(|r| r.seq == 3).unwrap();
        assert_eq!((first.socket, first.id), (next.socket, next.id));
        assert!(next.at >= report.start + ms(90));
        assert!(report.samples[0].finish < report.samples[32].finish);
    }
}

fn history_config() -> proptest::test_runner::Config {
    let mut config = proptest::test_runner::Config::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 16;
    }
    config
}

proptest::proptest! {
    #![proptest_config(history_config())]
    #[test]
    fn disruption_histories(
        phases in proptest::collection::vec((0u8..8, 1u8..=8, 1u8..=32), 2..12),
        buffer in proptest::sample::select(vec![1usize, 128, 4096]),
        mix in proptest::sample::select(vec![Mix::Fleet, Mix::Commands, Mix::Logins]),
    ) {
        let mut trace = vec![Arrive(Accounting), Advance(30)];
        let mut arrivals = 1;
        let mut traffic = operations(mix);
        for (action, size, delay) in phases {
            let count = u64::from(size);
            trace.push(match action {
                0 => Pause,
                1 => Resume,
                2 => Workers(usize::from(size)),
                3 => Delay(u64::from(delay)*3),
                4 => Propagation(u64::from(delay)),
                5 => Cancel(arrivals-1),
                6 => Reset,
                _ => AllSlow(u64::from(delay)*2),
            });
            trace.extend(traffic.by_ref().take(usize::from(size)*3));
            arrivals += usize::from(size)*3;
            trace.push(Advance(count + u64::from(delay)));
        }
        trace.extend([Resume, Workers(8), AllSlow(5), Propagation(0), Advance(1000)]);
        load(&mut trace, mix, 64, 1);
        for policy in POLICIES {
            let mut s = Scenario::small(policy);
            s.destinations = 2;
            s.buffer = buffer;
            let report = run(s, &trace);
            proptest::prop_assert_eq!(report.samples.len(), arrivals + 64);
            proptest::prop_assert!(report.samples.iter().all(|s| s.outcome != Outcome::Full));
            let required = report.samples.iter().filter(|s| s.outcome == Outcome::Success)
                .map(|s| if s.op == Authentication { 2 } else { 1 }).sum::<usize>();
            proptest::prop_assert!(required <= report.wire.replies);
            for sample in &report.samples[arrivals..] {
                proptest::prop_assert_eq!(sample.outcome, Outcome::Success, "{:?} {:?}", policy, sample);
            }
        }
    }
}

#[test]
fn stopped_reader_preserves_a_partial_frame_and_wakes_the_waiter() {
    for policy in POLICIES {
        let mut s = Scenario::small(policy);
        s.buffer = 1;
        s.workers = 1;
        let mut trace = vec![Arrive(Accounting), Advance(25), Pause];
        trace.extend([Arrive(Accounting); 18]);
        trace.extend([
            Advance(100),
            Resume,
            Advance(20),
            Workers(3),
            Arrive(Authentication),
        ]);
        let result = run(s, &trace);
        assert!(result.samples.iter().all(|r| r.outcome == Outcome::Success));
        assert_eq!(result.peer.reads.len(), 21);
        assert!(result.peer.reads[1].at >= result.start + ms(125));
        assert_eq!(result.peer.peak_busy, 3);
        assert!(result.peak_queue[Accounting.index()] > 0);
        assert!(result.wire.max_rtt_ms >= 100);
    }
}
