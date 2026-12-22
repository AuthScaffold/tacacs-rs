//! Replay every ordering of a small set of events against fresh production state.
//! Keep the whole trace: two prefixes with the same model state can leave different
//! implementation state. Longer traces with repeated events use Proptest.

use stateright::{Checker, Model, Property};

pub(crate) mod wire;

struct Schedules<A> {
    events: Vec<A>,
    agrees: fn(&[A]) -> bool,
}

impl<A: Copy + Eq + std::hash::Hash + std::fmt::Debug + Send + Sync + 'static> Model
    for Schedules<A>
{
    type State = Vec<A>;
    type Action = A;

    fn init_states(&self) -> Vec<Vec<A>> {
        vec![Vec::new()]
    }

    fn actions(&self, trace: &Vec<A>, actions: &mut Vec<A>) {
        actions.extend(self.events.iter().copied().filter(|e| !trace.contains(e)));
    }

    fn next_state(&self, trace: &Vec<A>, action: A) -> Option<Vec<A>> {
        let mut next = trace.clone();
        next.push(action);
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("agrees with reference", |m, trace| {
                trace.len() < m.events.len() || (m.agrees)(trace)
            }),
            Property::<Self>::sometimes("complete schedule", |m, trace| {
                trace.len() == m.events.len()
            }),
        ]
    }
}

pub(crate) fn check<A: Copy + Eq + std::hash::Hash + std::fmt::Debug + Send + Sync + 'static>(
    events: &[A],
    agrees: fn(&[A]) -> bool,
    mutant: fn(&[A]) -> bool,
) {
    let schedules = |agrees| Schedules {
        events: events.to_vec(),
        agrees,
    };
    schedules(agrees)
        .checker()
        .spawn_bfs()
        .join()
        .assert_properties();
    schedules(mutant)
        .checker()
        .spawn_bfs()
        .join()
        .assert_any_discovery("agrees with reference");
}

pub(crate) fn paused() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}
