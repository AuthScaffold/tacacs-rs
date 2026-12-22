//! Prefer discovery, then fast sockets with packing headroom, then the
//! smallest estimated delay across all available slots.

use crate::session::PoolSelectionMetrics;

use super::{Candidate, Ranking};

const FAST_BAND_JITTER_NS: u64 = 2_000_000;

pub(super) struct Latency {
    fast_limit_ns: Option<u64>,
    fallback_ns: u64,
}

impl Latency {
    pub(super) fn new(candidates: &[Candidate]) -> Self {
        let fastest = candidates.iter().filter_map(|c| c.metrics.srtt_ns).min();
        Self {
            fast_limit_ns: fastest
                .map(|ns| (ns.saturating_mul(5) / 4).saturating_add(FAST_BAND_JITTER_NS)),
            fallback_ns: fastest.unwrap_or(1_000_000).max(1),
        }
    }
}

impl Ranking for Latency {
    type Key = (u8, u128, usize);

    fn considers_headroom(&self, metrics: PoolSelectionMetrics) -> bool {
        match (metrics.srtt_ns, self.fast_limit_ns) {
            (Some(rtt), Some(limit)) => rtt <= limit,
            _ => true,
        }
    }

    fn key(&self, candidate: &Candidate) -> Self::Key {
        let m = candidate.metrics;
        let rtt = u128::from(m.srtt_ns.unwrap_or(self.fallback_ns));
        if m.srtt_ns.is_none() && m.load == 0 {
            (0, 0, candidate.index)
        } else if self.considers_headroom(m) && m.load < m.soft_pack {
            (1, rtt, candidate.index)
        } else {
            (2, rtt.saturating_mul(m.load as u128 + 1), candidate.index)
        }
    }
}
