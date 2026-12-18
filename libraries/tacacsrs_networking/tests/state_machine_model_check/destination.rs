//! Two incompatible pools and no voluntary idle expiry.
//! A permanently pinned conversation may block progress. Once it ends, the
//! model requires a handoff without peer EOF. Driver exit and join are separate.
//! Finite traces assume enabled cleanup runs and no new external failures.
//! The second model lets a busy exchange become an indefinitely parked
//! prompt. It distinguishes a sibling going idle from delivery of its wake.
//! One replacement demand can arrive after cancellation or restoration.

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
    retry_pending: bool,
    retry_ready: bool,
    waiting: bool,
    registered: bool,
    closed: bool,
    overtaken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Request,
    FinishPrompt,
    WakeOwner,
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
    LostPromptWake,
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
            retry_pending: false,
            retry_ready: false,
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
        if s.retry_pending {
            actions.push(Step::WakeOwner);
        }
        match s.owner {
            Owner::First if !s.waiting => actions.push(Step::Request),
            Owner::First if !s.pinned && s.retry_ready && *self != Self::NoHandoff => {
                actions.push(Step::Drain)
            }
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
            Step::Request => {
                next.waiting = true;
                next.retry_ready = !s.pinned;
            }
            Step::FinishPrompt => {
                next.pinned = false;
                next.retry_pending = s.waiting && *self != Self::LostPromptWake;
            }
            Step::WakeOwner => {
                next.retry_pending = false;
                next.retry_ready = true;
            }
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
                !s.pinned || s.owner == Owner::First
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
        (Mutation::LostPromptWake, "handoff and join"),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Demand {
    Waiting,
    Cancelled,
    RestoredBusy,
    Granted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Contention {
    demand: Demand,
    paused_prompt: bool,
    parked: bool,
    pause_sibling: bool,
    renewed: bool,
    wake_pending: bool,
    notified: bool,
    sibling_idle: bool,
    sibling_retiring: bool,
    permit_free: bool,
    incumbent_admitted: bool,
    head_held: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Handoff {
    PausePrompt,
    PauseSibling,
    ParkPrompt,
    Renew,
    Notify,
    FinishSibling,
    ReclaimSibling,
    ReleasePermit,
    Cancel,
    RestoreBusyPool,
    Grant,
    UseIncumbent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoffModel {
    Correct,
    LostChallengeWake,
    PauseParked,
    LostWake,
    IrreversiblePause,
    IgnoreSibling,
    HoldRestoredTurn,
}

impl Model for HandoffModel {
    type State = Contention;
    type Action = Handoff;

    fn init_states(&self) -> Vec<Contention> {
        vec![Contention {
            demand: Demand::Waiting,
            paused_prompt: false,
            parked: false,
            pause_sibling: false,
            renewed: false,
            wake_pending: false,
            notified: false,
            sibling_idle: false,
            sibling_retiring: false,
            permit_free: false,
            incumbent_admitted: false,
            head_held: true,
        }]
    }

    fn actions(&self, s: &Contention, actions: &mut Vec<Handoff>) {
        if !s.parked {
            actions.push(Handoff::ParkPrompt);
        }
        if !s.renewed && matches!(s.demand, Demand::Cancelled | Demand::RestoredBusy) {
            actions.push(Handoff::Renew);
        }
        if s.wake_pending {
            actions.push(Handoff::Notify);
        }
        if !s.sibling_idle && (!s.parked || s.pause_sibling || s.demand != Demand::Waiting) {
            actions.push(Handoff::FinishSibling);
        }
        if s.sibling_retiring && !s.permit_free && s.demand != Demand::Granted {
            actions.push(Handoff::ReleasePermit);
        }
        if s.demand == Demand::Waiting {
            actions.extend([Handoff::Cancel, Handoff::RestoreBusyPool]);
            if s.parked && !s.sibling_idle && s.notified && !s.pause_sibling {
                actions.push(Handoff::PauseSibling);
            }
            if !s.paused_prompt && !s.sibling_idle && (!s.parked || *self == Self::PauseParked) {
                actions.push(Handoff::PausePrompt);
            }
            if s.sibling_idle
                && s.notified
                && !s.sibling_retiring
                && (!s.paused_prompt || *self != Self::IgnoreSibling)
            {
                actions.push(Handoff::ReclaimSibling);
            }
            if s.permit_free {
                actions.push(Handoff::Grant);
            }
        }
        if !s.paused_prompt && !s.incumbent_admitted {
            actions.push(Handoff::UseIncumbent);
        }
    }

    fn next_state(&self, s: &Contention, action: Handoff) -> Option<Contention> {
        let mut next = *s;
        match action {
            Handoff::Renew => {
                next.demand = Demand::Waiting;
                next.head_held = true;
                next.renewed = true;
                next.notified = s.sibling_idle || s.parked;
            }
            Handoff::ParkPrompt => {
                next.parked = true;
                if s.paused_prompt {
                    next.wake_pending = *self != Self::LostChallengeWake;
                } else {
                    next.notified = true;
                }
                next.paused_prompt = false;
            }
            Handoff::PauseSibling => next.pause_sibling = true,
            Handoff::Notify => {
                next.wake_pending = false;
                next.notified = *self != Self::LostWake;
            }
            Handoff::PausePrompt => next.paused_prompt = true,
            Handoff::FinishSibling => {
                next.sibling_idle = true;
                next.wake_pending = true;
            }
            Handoff::ReclaimSibling => {
                next.sibling_retiring = true;
                next.paused_prompt = false;
            }
            Handoff::ReleasePermit => next.permit_free = true,
            Handoff::Cancel | Handoff::RestoreBusyPool | Handoff::Grant => {
                next.demand = match action {
                    Handoff::Cancel => Demand::Cancelled,
                    Handoff::RestoreBusyPool => Demand::RestoredBusy,
                    _ => Demand::Granted,
                };
                next.head_held =
                    next.demand == Demand::RestoredBusy && *self == Self::HoldRestoredTurn;
                next.paused_prompt &= *self == Self::IrreversiblePause;
                next.pause_sibling = false;
                next.permit_free &= next.demand != Demand::Granted;
            }
            Handoff::UseIncumbent => next.incumbent_admitted = true,
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(
                "busy sibling can be paused after a challenge",
                |_, s: &Contention| {
                    !s.parked
                        || !s.head_held
                        || s.sibling_idle
                        || s.pause_sibling
                        || s.wake_pending
                        || s.notified
                },
            ),
            Property::always("destination head follows demand", |_, s: &Contention| {
                s.head_held == (s.demand == Demand::Waiting)
            }),
            Property::always("parked window stays available", |_, s: &Contention| {
                !s.parked || !s.paused_prompt
            }),
            Property::always("pause has a current owner", |_, s: &Contention| {
                !s.paused_prompt || s.head_held
            }),
            Property::sometimes("renewed demand and live incumbent", |_, s: &Contention| {
                s.renewed && s.parked && s.head_held && s.incumbent_admitted
            }),
            Property::always("an idle sibling is reclaimable", |model, s: &Contention| {
                let mut enabled = Vec::new();
                model.actions(s, &mut enabled);
                s.demand != Demand::Waiting
                    || !s.sibling_idle
                    || s.sibling_retiring
                    || s.wake_pending
                    || enabled.contains(&Handoff::ReclaimSibling)
            }),
            Property::eventually("incumbent can resume", |_, s: &Contention| s.incumbent_admitted),
            Property::sometimes("grant without prompt completion", |_, s: &Contention| {
                s.demand == Demand::Granted
            }),
        ]
    }
}

#[test]
fn reversible_demand_rechecks_idle_siblings_and_releases_restored_turns() {
    HandoffModel::Correct
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
    for (mutation, property) in [
        (HandoffModel::IrreversiblePause, "pause has a current owner"),
        (HandoffModel::LostChallengeWake, "busy sibling can be paused after a challenge"),
        (HandoffModel::PauseParked, "parked window stays available"),
        (HandoffModel::LostWake, "an idle sibling is reclaimable"),
        (HandoffModel::IgnoreSibling, "an idle sibling is reclaimable"),
        (HandoffModel::HoldRestoredTurn, "destination head follows demand"),
    ] {
        mutation
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery(property);
    }
}
