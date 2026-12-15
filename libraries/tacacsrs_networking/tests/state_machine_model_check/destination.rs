//! Two incompatible pools, one permit, and no voluntary idle expiry.
//! A permanently pinned conversation may block progress. Once it ends, the
//! model requires a handoff without peer EOF. Driver exit and join are separate.
//! Finite traces assume enabled cleanup runs and no new external failures.

use stateright::{Checker, Model, Property};

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum Owner {
    First,
    Draining,
    Free,
    Reserved,
    Negotiating,
    Published,
    Exited,
    Joined,
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct State {
    owner: Owner,
    pinned: bool,
    waiting: bool,
    registered: bool,
    closed: bool,
    overtaken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Request,
    FinishPrompt,
    Drain,
    Release,
    Reserve,
    ScaleOut,
    Start,
    Publish,
    Close,
    Fault,
    Join,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mutation {
    None,
    NoHandoff,
    LateRegistration,
    Bypass,
}

impl Model for Mutation {
    type State = State;
    type Action = Step;

    fn init_states(&self) -> Vec<State> {
        vec![State {
            owner: Owner::First,
            pinned: true,
            waiting: false,
            registered: false,
            closed: false,
            overtaken: false,
        }]
    }

    fn actions(&self, s: &State, actions: &mut Vec<Step>) {
        if s.pinned {
            actions.push(Step::FinishPrompt);
        }
        match s.owner {
            Owner::First if !s.waiting => actions.push(Step::Request),
            Owner::First if *self != Self::NoHandoff => actions.push(Step::Drain),
            Owner::Draining if !s.pinned => actions.push(Step::Release),
            Owner::Free => {
                actions.push(Step::Reserve);
                if *self == Self::Bypass {
                    actions.push(Step::ScaleOut);
                }
            }
            Owner::Reserved => actions.push(Step::Start),
            Owner::Negotiating | Owner::Published => {
                if !s.closed {
                    actions.push(Step::Close);
                    if s.owner == Owner::Negotiating {
                        actions.push(Step::Publish);
                    }
                }
                actions.push(Step::Fault);
            }
            Owner::Exited if s.registered => actions.push(Step::Join),
            _ => {}
        }
    }

    fn next_state(&self, s: &State, action: Step) -> Option<State> {
        let mut next = s.clone();
        match action {
            Step::Request => next.waiting = true,
            Step::FinishPrompt => next.pinned = false,
            Step::Drain => next.owner = Owner::Draining,
            Step::Release => next.owner = Owner::Free,
            Step::ScaleOut => {
                next.overtaken = true;
                next.owner = Owner::First;
            }
            Step::Reserve => {
                next.waiting = false;
                next.owner = Owner::Reserved;
            }
            Step::Start => {
                next.registered = *self != Self::LateRegistration;
                next.owner = Owner::Negotiating;
            }
            Step::Publish => {
                next.owner = Owner::Published;
                next.registered = true;
            }
            Step::Close => next.closed = true,
            Step::Fault => next.owner = Owner::Exited,
            Step::Join => {
                next.owner = Owner::Joined;
                next.registered = false;
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("pinned socket retained", |_, s: &State| {
                !s.pinned || matches!(s.owner, Owner::First | Owner::Draining)
            }),
            Property::always("demand precedes growth", |_, s: &State| !s.overtaken),
            Property::always("driver owned through join", |_, s: &State| {
                !matches!(s.owner, Owner::Negotiating | Owner::Published | Owner::Exited)
                    || s.registered
            }),
            Property::eventually("handoff and join", |_, s: &State| s.owner == Owner::Joined),
            Property::sometimes("shutdown before publication", |_, s: &State| {
                s.closed && s.owner == Owner::Negotiating
            }),
        ]
    }
}

#[test]
fn destination_demand_survives_persistent_holder_and_early_driver_exit() {
    Mutation::None
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
    for (mutation, property) in [
        (Mutation::NoHandoff, "handoff and join"),
        (Mutation::LateRegistration, "driver owned through join"),
        (Mutation::Bypass, "demand precedes growth"),
    ] {
        mutation
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery(property);
    }
}
