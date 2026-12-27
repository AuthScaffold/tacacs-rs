//! Bounded ownership and progress under finite disruptions.

use stateright::{Checker, Model, Property};

use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    Waiting,
    Claimed,
    Working,
    Done,
    Cancelled,
    Disconnected,
}
use Phase::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    // Two ordinary turns and a continuation on a previously parked socket.
    phase: [Phase; 3],
    credits: u8,
    window: u8,
    paused: bool,
    notified: bool,
    cancelled: bool,
    replacement: bool,
    fresh: bool,
    alternate: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Claim(usize),
    Read(usize),
    Reply(usize),
    CancelFirst,
    Shrink,
    ResumeReads,
    Replace,
    FreshRequest,
    RouteBackup,
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    ForgetCredit,
    LoseWake,
    BlockContinuation,
    WaitForPrimary,
    KeepFailedGeneration,
}

impl State {
    const fn owned(self, i: usize) -> bool {
        self.credits & (1 << i) != 0
    }

    fn eligible(self) -> Option<usize> {
        let outstanding = self.credits.count_ones();
        // A hard limit of three leaves one continuation credit.
        (0..3).find(|&i| {
            self.phase[i] == Waiting
                && outstanding
                    < if i == 2 {
                        3
                    } else {
                        u32::from(self.window)
                    }
        })
    }
}

impl Model for Fault {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        vec![State {
            phase: [Waiting; 3],
            credits: 0,
            window: 2,
            paused: true,
            notified: true,
            cancelled: false,
            replacement: false,
            fresh: false,
            alternate: false,
        }]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Step>) {
        use Step::*;
        if s.replacement {
            if !s.fresh && *self != Fault::KeepFailedGeneration {
                actions.push(FreshRequest);
            }
            return;
        }
        let blocked = s.paused && s.credits.count_ones() >= u32::from(s.window) && !s.alternate;
        // Hold the disruption until the eligible backup handles a fresh request.
        // Recovery of the primary cannot satisfy this obligation.
        if s.paused && !blocked {
            actions.push(ResumeReads);
        }
        if s.window == 2 {
            actions.push(Shrink);
        }
        if !s.cancelled && s.phase[0] != Done {
            actions.push(CancelFirst);
        }
        if s.notified {
            if let Some(i) = s.eligible() {
                if i != 2 || *self != Fault::BlockContinuation {
                    actions.push(Claim(i));
                }
            }
        }
        // One worker consumes the socket FIFO. There are no infinite arrivals,
        // clock stutters or repeated disruptions in this finite graph.
        if !s.paused && !s.phase.contains(&Working) {
            if let Some(i) = s.phase.iter().position(|p| *p == Claimed) {
                actions.push(Read(i));
            }
        }
        if let Some(i) = s.phase.iter().position(|p| *p == Working) {
            actions.push(Reply(i));
        }
        if blocked && *self != Fault::WaitForPrimary {
            actions.push(RouteBackup);
        }
        if !blocked && s.credits != 0 && s.cancelled {
            actions.push(Replace);
        }
    }

    fn next_state(&self, s: &State, action: Step) -> Option<State> {
        use Step::*;
        let mut n = *s;
        match action {
            Claim(i) => {
                n.phase[i] = Claimed;
                n.credits |= 1 << i;
                n.notified = n.eligible().is_some();
            }
            Shrink => {
                n.window = 1;
                if *self == Fault::ForgetCredit {
                    n.credits &= 1;
                }
            }
            Read(i) => n.phase[i] = Working,
            Reply(i) => {
                n.phase[i] = Done;
                n.credits &= !(1 << i);
                n.notified |= *self != Fault::LoseWake;
            }
            CancelFirst => {
                n.cancelled = true;
                if n.phase[0] == Waiting {
                    n.phase[0] = Cancelled;
                }
                // After a claim the caller is gone, but its reply remains owned.
            }
            ResumeReads => n.paused = false,
            RouteBackup => n.alternate = true,
            Replace => {
                n.replacement = true;
                n.credits = 0;
                for phase in &mut n.phase {
                    if !matches!(*phase, Done | Cancelled) {
                        *phase = Disconnected;
                    }
                }
            }
            FreshRequest => n.fresh = true,
        }
        Some(n)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("credit ownership", |_, s| {
                (0..3).all(|i| s.owned(i) == matches!(s.phase[i], Claimed | Working))
            }),
            Property::<Self>::eventually("continuation progresses", |_, s| {
                s.phase[2] == Done || s.phase[2] == Disconnected
            }),
            Property::<Self>::eventually("eligible work drains", |_, s| {
                s.phase
                    .iter()
                    .all(|p| matches!(p, Done | Cancelled | Disconnected))
            }),
            Property::<Self>::eventually("alternate before recovery", |_, s| {
                s.alternate || !s.paused || s.replacement
            }),
            Property::<Self>::eventually("replacement serves fresh demand", |_, s| {
                s.fresh || (!s.replacement && s.credits == 0 && !s.phase.contains(&Waiting))
            }),
            Property::<Self>::sometimes("shrink with orphan and continuation", |_, s| {
                s.window == 1 && s.cancelled && s.credits == 7
            }),
            Property::<Self>::sometimes("alternate while stalled", |_, s| s.alternate && s.paused),
            Property::<Self>::sometimes("cancelled owner replaced", |_, s| {
                s.fresh && s.phase[0] == Disconnected
            }),
            Property::<Self>::sometimes("replaced and recovered", |_, s| s.fresh),
            Property::<Self>::sometimes("live continuation completes", |_, s| s.phase[2] == Done),
        ]
    }
}

#[test]
fn finite_disruptions_preserve_ownership_and_progress() {
    let checker = Fault::None.checker().spawn_bfs().join();
    eprintln!("reachable states: {}", checker.unique_state_count());
    checker.assert_properties();
    for (mutation, property) in [
        (Fault::ForgetCredit, "credit ownership"),
        (Fault::LoseWake, "eligible work drains"),
        (Fault::BlockContinuation, "continuation progresses"),
        (Fault::WaitForPrimary, "alternate before recovery"),
        (Fault::KeepFailedGeneration, "replacement serves fresh demand"),
    ] {
        mutation
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery(property);
    }
}

#[test]
fn replay_reachable_disruptions_against_native_routing() {
    use replay::Outcome;
    let checker = Fault::None.checker().spawn_bfs().join();
    for witness in ["alternate while stalled", "cancelled owner replaced"] {
        let steps = checker.discovery(witness).unwrap().into_actions();
        // Translate external decisions only. Warm the real socket before
        // suppressing reads; its one ordinary credit exposes the same boundary.
        let mut trace = vec![Arrive(Accounting), Advance(30), Pause];
        let mut scenario = Scenario::small(Policy::Preferred);
        scenario.hard = 1;
        let mut cancelled = false;
        for step in &steps {
            match step {
                Step::Claim(0) => trace.extend([Arrive(Accounting), Advance(5)]),
                Step::CancelFirst => {
                    trace.extend([Cancel(1), Advance(2)]);
                    cancelled = true;
                }
                Step::RouteBackup => {
                    scenario.destinations = 2;
                    trace.extend([Arrive(Authorization), Advance(50)]);
                }
                Step::ResumeReads => trace.push(Resume),
                Step::Replace => trace.extend([Reset, Resume, Advance(250)]),
                Step::FreshRequest => trace.push(Arrive(Accounting)),
                _ => {}
            }
        }
        trace.push(Resume);
        let report = replay::run(scenario, &trace);
        let last = report.samples.last().unwrap();
        assert_eq!(last.outcome, Outcome::Success, "{steps:?}");
        if cancelled {
            assert_eq!(report.samples[1].outcome, Outcome::Cancelled);
            assert!(report.peer.connections >= 2);
        } else {
            assert_eq!(last.endpoint, Some(1));
            assert!(last.finish < report.start + ms(85), "backup needed primary recovery");
        }
    }
}
