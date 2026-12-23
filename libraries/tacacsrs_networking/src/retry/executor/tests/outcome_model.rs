use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Accepted,
    Rejected,
    Unsent,
    Unknown,
    Full,
    Aborted,
}

use Event::*;
const EVENTS: [Event; 6] = [Accepted, Rejected, Unsent, Unknown, Full, Aborted];

fn replay<const REPLAY_UNKNOWN: bool>(events: &[Event], budget: usize, defer: bool) -> bool {
    let script = events
        .iter()
        .map(|event| match event {
            Accepted => Attempt::Accepted("ok"),
            Rejected => Attempt::Rejected("rejected"),
            Unsent | Unknown => Attempt::Failed {
                error: "failed",
                disposition: if *event == Unknown && !REPLAY_UNKNOWN {
                    AttemptDisposition::OutcomeUnknown
                } else {
                    AttemptDisposition::NotSent
                },
            },
            Full => Attempt::NoCapacity("busy"),
            Aborted => Attempt::Aborted("stop"),
        })
        .collect();
    let mut runner = ScriptedRunner::new(script);
    let mut plan = FailoverPlan::new(budget);
    if defer {
        plan = plan.defer_server_errors();
    }
    let outcome = futures::executor::block_on(run_with_failover(plan, &mut runner));
    let limit = budget.min(events.len());
    let count = events[..limit]
        .iter()
        .position(|e| !matches!(e, Unsent) && (defer || *e != Rejected))
        .map_or(limit, |i| i + 1);
    if runner.attempts != count {
        return false;
    }
    if count == 0 {
        return matches!(outcome, FailoverOutcome::NoAttempt);
    }
    let prior = &events[..count - 1];
    let prepared: Vec<_> = prior
        .iter()
        .enumerate()
        .filter_map(|(i, e)| (*e == Rejected).then_some((i + 1, "rejected")))
        .collect();
    if runner.prepared != prepared {
        return false;
    }
    match events[count - 1] {
        Accepted => matches!(outcome, FailoverOutcome::Accepted("ok")),
        Full | Unsent if prior.contains(&Rejected) => {
            matches!(outcome, FailoverOutcome::Rejected("rejected"))
        }
        Rejected => matches!(outcome, FailoverOutcome::Rejected("rejected")),
        Unknown | Unsent => matches!(outcome, FailoverOutcome::Failed("failed")),
        Full => matches!(outcome, FailoverOutcome::Aborted("busy")),
        Aborted => matches!(outcome, FailoverOutcome::Aborted("stop")),
    }
}

#[test]
fn unknown_delivery_always_ends_failover() {
    model_check::check(&EVENTS, |s| replay::<false>(s, 3, false), |s| replay::<true>(s, 3, false));
}

proptest::proptest! {
    #[test]
    fn failover_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12),
        budget in 0..12usize, defer in proptest::bool::ANY) {
        proptest::prop_assert!(replay::<false>(&events, budget, defer));
    }
}
