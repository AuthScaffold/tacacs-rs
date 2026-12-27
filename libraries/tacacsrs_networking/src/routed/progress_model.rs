//! Recovery under continued demand. After at most three unsuccessful trials,
//! the next trial succeeds. Time advances to the next scheduled opportunity.

use std::sync::Arc;
use std::time::Duration;

use stateright::{Checker, Model, Property};

use crate::model_check;
use super::circuit::OperationCircuit;
use super::health::EndpointHealth;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Outcome {
    Cancel,
    Challenge,
    ColdFailure,
    Success,
}

#[derive(Clone, Copy, PartialEq)]
enum Policy {
    Normal,
    LoseWake,
    LeakPermit,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct State {
    history: Vec<Outcome>,
    ready: bool,
    recovered: bool,
}

impl Policy {
    fn replay(self, history: Vec<Outcome>) -> State {
        model_check::paused().block_on(async {
            let interval = Duration::from_secs(1);
            let circuit = Arc::new(OperationCircuit::default());
            let mut health = EndpointHealth::default();
            circuit.open();
            let mut generation = 0;
            let mut held = Vec::new();
            let mut notified = true;
            for &outcome in &history {
                tokio::time::advance(interval).await;
                let mut permit = circuit.try_begin_recovery(interval).unwrap();
                let mut changed = std::pin::pin!(circuit.trial_changed());
                assert!(futures::poll!(&mut changed).is_pending());
                match outcome {
                    Outcome::Cancel if self == Self::LeakPermit => held.push(permit),
                    Outcome::Cancel => drop(permit),
                    Outcome::Challenge => {
                        permit.release_admission();
                        held.push(permit);
                    }
                    Outcome::ColdFailure => {
                        generation += 1;
                        assert!(health.begin_connect(generation, interval));
                        health.transport_failure(generation, interval);
                        circuit.open_if_unchanged(permit.revision());
                    }
                    Outcome::Success => {
                        generation += 1;
                        assert!(health.begin_connect(generation, interval));
                        permit.succeed();
                    }
                }
                notified = futures::poll!(&mut changed).is_ready()
                    && !(self == Self::LoseWake && outcome == Outcome::Challenge);
            }
            tokio::time::advance(interval).await;
            State {
                history,
                ready: notified
                    && health.can_connect()
                    && circuit.recovery_revision(interval).is_some(),
                recovered: !circuit.is_open(),
            }
        })
    }
}

impl Model for Policy {
    type State = State;
    type Action = Outcome;

    fn init_states(&self) -> Vec<State> {
        vec![self.replay(Vec::new())]
    }

    fn actions(&self, state: &State, actions: &mut Vec<Outcome>) {
        if state.ready {
            actions.push(Outcome::Success);
            if state.history.len() < 3 {
                actions.extend([Outcome::Cancel, Outcome::Challenge, Outcome::ColdFailure]);
            }
        }
    }

    fn next_state(&self, state: &State, outcome: Outcome) -> Option<State> {
        let mut history = state.history.clone();
        history.push(outcome);
        Some(self.replay(history))
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::eventually("recovery completes", |_, s: &State| s.recovered),
            Property::always("only success closes the circuit", |_, s: &State| {
                s.recovered == (s.history.last() == Some(&Outcome::Success))
            }),
            Property::sometimes("repeated cold failures", |_, s: &State| {
                s.history == [Outcome::ColdFailure; 3] && s.ready
            }),
        ]
    }
}

#[test]
fn finite_failures_cannot_strand_recovery() {
    Policy::Normal
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
    for policy in [Policy::LoseWake, Policy::LeakPermit] {
        policy
            .checker()
            .spawn_bfs()
            .join()
            .assert_any_discovery("recovery completes");
    }
}
