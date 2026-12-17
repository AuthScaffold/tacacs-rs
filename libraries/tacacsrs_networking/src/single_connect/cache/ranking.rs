//! Pool selection uses one load snapshot per connection. The cache owns the
//! reservation and rechecks capacity before handing the session to the caller.

use crate::session::PoolSelectionMetrics;

const FAST_BAND_JITTER_NS: u64 = 2_000_000;

#[derive(Clone, Copy, Default)]
pub(super) struct Candidate {
    pub(super) index: usize,
    pub(super) metrics: PoolSelectionMetrics,
}

/// A ranking policy for one stable view of the pool slots.
pub(super) enum Ranking {
    LeastOutstanding {
        first: usize,
        slots: usize,
    },
    Latency {
        fast_limit_ns: Option<u64>,
        fallback_ns: u64,
    },
}

impl Ranking {
    pub(super) fn new(candidates: &[Candidate], cursor: Option<usize>, slots: usize) -> Self {
        if let Some(first) = cursor {
            return Self::LeastOutstanding {
                first: first % slots,
                slots,
            };
        }
        let fastest = candidates.iter().filter_map(|c| c.metrics.srtt_ns).min();
        Self::Latency {
            fast_limit_ns: fastest
                .map(|ns| (ns.saturating_mul(5) / 4).saturating_add(FAST_BAND_JITTER_NS)),
            fallback_ns: fastest.unwrap_or(1_000_000).max(1),
        }
    }

    fn in_fast_band(&self, rtt_ns: Option<u64>) -> bool {
        match (self, rtt_ns) {
            (
                Self::Latency {
                    fast_limit_ns: Some(limit),
                    ..
                },
                Some(rtt),
            ) => rtt <= *limit,
            // All sockets qualify under least-outstanding, as do unmeasured sockets.
            _ => true,
        }
    }

    pub(super) fn should_expand(&self, candidates: &[Candidate], viable: usize) -> bool {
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
            self.in_fast_band(m.srtt_ns)
                && !m.orphan_saturated
                && (m.load < m.soft_pack || m.window < m.soft_pack)
        })
    }

    pub(super) fn sort(&self, candidates: &mut [Candidate]) {
        match *self {
            Self::LeastOutstanding { first, slots } => {
                candidates
                    .sort_unstable_by_key(|c| (c.metrics.load, (c.index + slots - first) % slots));
            }
            Self::Latency { fallback_ns, .. } => {
                candidates.sort_unstable_by_key(|c| {
                    let m = c.metrics;
                    let rtt = u128::from(m.srtt_ns.unwrap_or(fallback_ns));
                    if m.srtt_ns.is_none() && m.load == 0 {
                        (0, 0, c.index)
                    } else if self.in_fast_band(m.srtt_ns) && m.load < m.soft_pack {
                        (1, rtt, c.index)
                    } else {
                        (2, rtt.saturating_mul(m.load as u128 + 1), c.index)
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let latency = Ranking::new(&candidates, None, 2);
        let load = Ranking::new(&candidates, Some(0), 2);
        assert!(latency.should_expand(&candidates, 2));
        assert!(!load.should_expand(&candidates, 2));
        latency.sort(&mut candidates);
        assert_eq!(candidates[0].index, 1);

        candidates[1].metrics.load -= 1;
        latency.sort(&mut candidates);
        assert_eq!(candidates[0].index, 0);
        load.sort(&mut candidates);
        assert_eq!(candidates[0].index, 1);
    }

    #[test]
    fn probe_headroom_and_orphan_pressure_have_distinct_expansion_rules() {
        let mut candidate = measured(0, 2, 10);
        candidate.metrics.window = 2;
        let ranking = Ranking::new(&[candidate], None, 1);
        assert!(!ranking.should_expand(&[candidate], 1));
        candidate.metrics.orphan_saturated = true;
        assert!(ranking.should_expand(&[candidate], 1));
    }
}
