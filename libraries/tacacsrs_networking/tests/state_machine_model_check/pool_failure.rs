//! Bounded failure publication model with separate driver, maintenance, and dial steps.
//!
//! This abstraction covers two members in one epoch. Epoch replacement is covered
//! by the parent model. It is paired with the production cache regressions named
//! `review_round6_*`; it does not establish equivalence with the implementation.

use stateright::{Checker, Model, Property};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
struct Member {
    present: bool,
    published: bool,
    failed: bool,
    recorded: bool,
    disabled: bool,
    drained: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct State {
    members: [Member; 2],
    mirrors: [bool; 2],
    dial_pending: bool,
    dial_started: bool,
    publication_attempted: bool,
    refuse_publication: bool,
    maintenance_ran: bool,
    deferred_failure: bool,
    recorded_failure: bool,
    broadcasts: u8,
}

impl State {
    fn viable(&self, index: usize) -> bool {
        self.members[index].present && !self.members[index].disabled
    }

    fn rebuild(&mut self) {
        self.mirrors = std::array::from_fn(|i| self.members[i].published && self.viable(i));
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Action {
    BeginDial,
    StartDriver,
    Publish,
    FinishDial,
    ObserveFailure(usize),
    RecordFailure(usize),
    Disable(usize),
    Drain(usize),
    Rebuild,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FailurePublication {
    Correct,
    LateWithdrawal,
    MissingFinalization,
    BroadcastOnDrain,
    RepeatFailureBroadcast,
}

impl Model for FailurePublication {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        [false, true]
            .into_iter()
            .flat_map(|two_published| {
                [false, true].map(|refuse_publication| {
                    let primary = Member {
                        present: true,
                        published: true,
                        ..Member::default()
                    };
                    State {
                        members: [
                            primary,
                            if two_published {
                                primary
                            } else {
                                Member::default()
                            },
                        ],
                        mirrors: [true, two_published],
                        dial_pending: false,
                        dial_started: two_published,
                        publication_attempted: two_published,
                        refuse_publication,
                        maintenance_ran: false,
                        deferred_failure: false,
                        recorded_failure: false,
                        broadcasts: 0,
                    }
                })
            })
            .collect()
    }

    fn actions(&self, s: &State, actions: &mut Vec<Action>) {
        if !s.dial_started && s.viable(0) {
            actions.push(Action::BeginDial);
        }
        if s.dial_pending {
            if !s.members[1].present {
                actions.push(Action::StartDriver);
            } else if !s.publication_attempted {
                actions.push(Action::Publish);
            } else {
                actions.push(Action::FinishDial);
            }
        }
        for (i, member) in s.members.iter().enumerate() {
            if member.present && !member.failed && !member.disabled {
                actions.push(Action::ObserveFailure(i));
            }
            if member.failed && !member.recorded {
                actions.push(Action::RecordFailure(i));
            }
            if member.recorded && !member.disabled {
                actions.push(Action::Disable(i));
            }
            if member.recorded && member.disabled && !member.drained {
                actions.push(Action::Drain(i));
            }
        }
        if !s.maintenance_ran {
            actions.push(Action::Rebuild);
        }
    }

    fn next_state(&self, s: &State, action: Action) -> Option<State> {
        let mut next = s.clone();
        match action {
            Action::BeginDial => {
                next.dial_started = true;
                next.dial_pending = true;
            }
            Action::StartDriver => next.members[1].present = true,
            Action::Publish => {
                next.publication_attempted = true;
                if next.refuse_publication || !next.viable(1) {
                    next.members[1].disabled = true;
                } else {
                    next.members[1].published = true;
                }
                next.rebuild();
            }
            Action::FinishDial => {
                next.dial_pending = false;
                if *self != Self::MissingFinalization
                    && next.deferred_failure
                    && !(0..2).any(|i| next.mirrors[i] && next.viable(i))
                {
                    next.recorded_failure = true;
                }
            }
            Action::ObserveFailure(i) => {
                next.members[i].failed = true;
                if *self != Self::LateWithdrawal {
                    next.members[i].disabled = true;
                }
            }
            Action::RecordFailure(i) => {
                next.members[i].recorded = true;
                next.mirrors = std::array::from_fn(|j| j != i && s.mirrors[j] && next.viable(j));
                if next.dial_pending {
                    next.deferred_failure = true;
                } else if !next.mirrors.into_iter().any(|live| live) {
                    if !next.recorded_failure || *self == Self::RepeatFailureBroadcast {
                        next.broadcasts += 1;
                    }
                    next.recorded_failure = true;
                }
            }
            Action::Disable(i) => next.members[i].disabled = true,
            Action::Drain(i) => {
                next.members[i].drained = true;
                if *self == Self::BroadcastOnDrain {
                    next.broadcasts += 1;
                }
            }
            Action::Rebuild => {
                next.rebuild();
                next.maintenance_ran = true;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("no broadcast with a viable sibling", |_, s: &State| {
                s.broadcasts == 0 || !(0..2).any(|i| s.viable(i))
            }),
            Property::always("at most one broadcast per failure episode", |_, s: &State| {
                s.broadcasts <= 1
            }),
            Property::sometimes("isolated drain with a survivor", |_, s: &State| {
                s.members[0].drained && s.viable(1) && s.members[1].published
            }),
            Property::sometimes("both drivers drained after a pool broadcast", |_, s: &State| {
                s.broadcasts == 1 && s.members.iter().all(|member| member.drained)
            }),
            Property::always("closed pool retains failure evidence", |_, s: &State| {
                let all_closed = !(0..2).any(|i| s.viable(i));
                let records_finished = s.members.iter().all(|m| !m.failed || m.recorded);
                let failed = s.members.iter().any(|m| m.failed);
                !(all_closed && records_finished && failed && !s.dial_pending) || s.recorded_failure
            }),
        ]
    }
}

#[test]
fn split_driver_publication_and_guard_exit_preserve_failure_evidence() {
    use FailurePublication::*;
    let checker = Correct.checker().spawn_bfs().join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 100);
    for (fault, property) in [
        (LateWithdrawal, "closed pool retains failure evidence"),
        (MissingFinalization, "closed pool retains failure evidence"),
        (BroadcastOnDrain, "no broadcast with a viable sibling"),
        (RepeatFailureBroadcast, "at most one broadcast per failure episode"),
    ] {
        fault
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery(property);
    }
}
