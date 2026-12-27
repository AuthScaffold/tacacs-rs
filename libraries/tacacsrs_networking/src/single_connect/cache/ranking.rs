//! Pool selection uses one load snapshot per connection. The cache owns the
//! reservation and rechecks capacity before handing the session to the caller.

use crate::pool::ConnectionSelection;
use crate::session::PoolSelectionMetrics;

mod latency;
mod least_outstanding;

use latency::Latency;
use least_outstanding::{LeastOutstanding, Rotation};

#[derive(Clone, Copy, Default)]
pub(super) struct Candidate {
    pub(super) index: usize,
    pub(super) metrics: PoolSelectionMetrics,
}

/// Persistent selection state belongs to a pool, never to an individual socket.
#[derive(Default)]
pub(super) enum Selector {
    #[default]
    Latency,
    LeastOutstanding(Rotation),
}

impl Selector {
    pub(super) fn new(policy: ConnectionSelection) -> Self {
        match policy {
            ConnectionSelection::LatencyPreferred => Self::Latency,
            ConnectionSelection::LeastOutstanding => Self::LeastOutstanding(Rotation::default()),
        }
    }

    pub(super) fn begin(&self, slots: usize) -> Turn<'_> {
        match self {
            Self::Latency => Turn::Latency,
            Self::LeastOutstanding(rotation) => Turn::LeastOutstanding(rotation.begin(slots)),
        }
    }
}

pub(super) enum Turn<'a> {
    Latency,
    LeastOutstanding(LeastOutstanding<'a>),
}

impl Turn<'_> {
    /// Orders the snapshot and reports whether the pool could use another connection.
    pub(super) fn rank(&self, candidates: &mut [Candidate], viable: usize) -> bool {
        match self {
            Self::Latency => Latency::new(candidates).rank(candidates, viable),
            Self::LeastOutstanding(policy) => policy.rank(candidates, viable),
        }
    }

    pub(super) fn commit(self, slot: usize) {
        if let Self::LeastOutstanding(policy) = self {
            policy.commit(slot);
        }
    }
}

/// The concrete key type keeps sorting statically dispatched and allocation-free.
trait Ranking {
    type Key: Ord;

    fn key(&self, candidate: &Candidate) -> Self::Key;

    fn considers_headroom(&self, metrics: PoolSelectionMetrics) -> bool;

    fn should_expand(&self, candidates: &[Candidate], viable: usize) -> bool {
        let Some(first) = candidates.first() else {
            return false;
        };
        if viable == 1 {
            let only = first.metrics;
            if only.orphan_saturated || (only.clamped && only.load >= 2) {
                return true;
            }
        }
        !candidates.iter().any(|candidate| {
            let m = candidate.metrics;
            // A short RTT probe lowers the wire window but preserves the packing
            // threshold. It cannot, by itself, justify opening another socket.
            self.considers_headroom(m)
                && !m.orphan_saturated
                && (m.load < m.soft_pack || m.window < m.soft_pack)
        })
    }

    fn rank(&self, candidates: &mut [Candidate], viable: usize) -> bool {
        let expand = self.should_expand(candidates, viable);
        candidates.sort_unstable_by_key(|candidate| self.key(candidate));
        expand
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod selection_model;

    fn measured(index: usize, load: usize, ms: u64) -> Candidate {
        Candidate {
            index,
            metrics: PoolSelectionMetrics {
                load,
                window: 48,
                soft_pack: 36,
                srtt_ns: Some(ms * 1_000_000),
                ..PoolSelectionMetrics::default()
            },
        }
    }

    #[test]
    fn slow_sibling_with_headroom_prevents_expansion_only_for_load_based_selection() {
        let mut candidates = [measured(0, 36, 10), measured(1, 3, 20)];
        let latency = Latency::new(&candidates);
        let rotation = Rotation::default();
        let load = rotation.begin(2);
        assert!(latency.rank(&mut candidates, 2));
        assert_eq!(candidates[0].index, 1);
        assert!(!load.should_expand(&candidates, 2));

        candidates[1].metrics.load -= 1;
        latency.rank(&mut candidates, 2);
        assert_eq!(candidates[0].index, 0);
        load.rank(&mut candidates, 2);
        assert_eq!(candidates[0].index, 1);
    }

    #[test]
    fn probe_headroom_and_orphan_pressure_have_distinct_expansion_rules() {
        let mut candidate = measured(0, 2, 10);
        candidate.metrics.window = 2;
        let ranking = Latency::new(&[candidate]);
        assert!(!ranking.should_expand(&[candidate], 1));
        candidate.metrics.orphan_saturated = true;
        assert!(ranking.should_expand(&[candidate], 1));
    }

    #[test]
    fn dropping_a_turn_preserves_ties_and_a_smaller_pool_wraps_the_cursor() {
        let selector = Selector::new(ConnectionSelection::LeastOutstanding);
        let mut candidates = [measured(0, 0, 10), measured(1, 0, 50), measured(2, 0, 20)];
        selector.begin(3).commit(1);
        selector.begin(3).rank(&mut candidates, 3);
        assert_eq!(candidates[0].index, 2);
        let turn = selector.begin(3);
        turn.rank(&mut candidates, 3);
        assert_eq!(candidates[0].index, 2);
        turn.commit(2);

        let mut smaller = [measured(0, 0, 1), measured(1, 0, 100)];
        selector.begin(2).rank(&mut smaller, 2);
        assert_eq!(smaller[0].index, 1);
    }
}
