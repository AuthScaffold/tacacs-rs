//! Two routed heads share one destination entry ahead of a direct setup.
//! A retiring generation holds the sole permit. Each new routed head can
//! overlap the previous one, but arrivals and nested waits are bounded.

use stateright::{Checker, Model, Property};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Socket {
    Retiring,
    Free,
    Establishing,
    Published,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    socket: Socket,
    routed: [bool; 2],
    nested: bool,
    charged: bool,
    direct_first: bool,
    direct_served: bool,
    notified: bool,
    arrivals: u8,
    overtakes: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Release,
    Join(usize),
    Cancel(usize),
    FinishStage,
    Grant(usize),
    Activate,
    CancelSetup,
    Direct,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Policy {
    Rotate,
    Sticky,
    ReleaseOuter,
    LoseWake,
}

impl Model for Policy {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        vec![State {
            socket: Socket::Retiring,
            routed: [true, true],
            nested: true,
            charged: true,
            direct_first: false,
            direct_served: false,
            notified: false,
            arrivals: 0,
            overtakes: 0,
        }]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Step>) {
        if s.direct_served {
            return;
        }
        if s.nested {
            actions.push(Step::FinishStage);
        }
        for (index, waiting) in s.routed.iter().enumerate() {
            if *waiting {
                actions.push(Step::Cancel(index));
                if s.socket == Socket::Free && !s.direct_first && (!s.nested || index != 0) {
                    actions.push(Step::Grant(index));
                }
            } else if s.arrivals < 3 {
                actions.push(Step::Join(index));
            }
        }
        match s.socket {
            Socket::Retiring | Socket::Published => actions.push(Step::Release),
            Socket::Establishing => actions.extend([Step::Activate, Step::CancelSetup]),
            Socket::Free if s.direct_first && s.notified => actions.push(Step::Direct),
            Socket::Free => {}
        }
    }

    fn next_state(&self, s: &State, step: Step) -> Option<State> {
        let mut next = *s;
        match step {
            Step::Release | Step::CancelSetup => {
                next.socket = Socket::Free;
                next.notified = *self != Self::LoseWake;
            }
            Step::Activate => next.socket = Socket::Published,
            Step::Direct => next.direct_served = true,
            Step::FinishStage => {
                next.nested = false;
                if *self == Self::ReleaseOuter {
                    next.charged = false;
                }
            }
            Step::Join(i) => {
                next.routed[i] = true;
                next.arrivals += 1;
                next.charged |= i == 0;
            }
            Step::Cancel(i) | Step::Grant(i) => {
                next.routed[i] = false;
                if i == 0 {
                    next.nested = false;
                    next.charged = false;
                }
                if matches!(step, Step::Grant(_)) {
                    next.socket = Socket::Establishing;
                    next.notified = false;
                    next.overtakes += 1;
                    next.direct_first = *self != Self::Sticky;
                }
                if !next.routed.contains(&true) {
                    next.direct_first = true;
                    next.notified = true;
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("outer reservation survives", |_, s: &State| s.charged == s.routed[0]),
            Property::always("at most one routed grant ahead", |_, s: &State| s.overtakes <= 1),
            Property::eventually("direct claimant progresses", |_, s: &State| s.direct_served),
            Property::sometimes("overlapping routed arrivals", |_, s: &State| {
                s.arrivals > 0 && s.routed == [true, true] && s.direct_served
            }),
        ]
    }
}

#[test]
fn bounded_contention_exposes_sticky_priority_and_lost_wakes() {
    Policy::Rotate
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
    for (mutation, property) in [
        (Policy::Sticky, "at most one routed grant ahead"),
        (Policy::ReleaseOuter, "outer reservation survives"),
        (Policy::LoseWake, "direct claimant progresses"),
    ] {
        mutation
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery(property);
    }
}
