//! Shared reply measurements. Each sizing strategy chooses the sample count
//! and how to estimate useful concurrency from the observed exchanges.

pub(super) const LOW_OCCUPANCY: usize = 2;

#[derive(Clone, Copy)]
pub(super) struct ReplySample {
    pub(super) rtt_ns: u64,
    pub(super) in_flight: usize,
    pub(super) completed: u64,
}

impl ReplySample {
    pub(super) fn low_load(self) -> bool {
        self.in_flight <= LOW_OCCUPANCY
    }
}

#[derive(Debug)]
pub(super) struct ReplyCohort {
    min_ns: u64,
    max_ns: u64,
    sum_ns: u128,
    samples: usize,
    utilized: usize,
    saturated: usize,
}

impl Default for ReplyCohort {
    fn default() -> Self {
        Self {
            min_ns: u64::MAX,
            max_ns: 0,
            sum_ns: 0,
            samples: 0,
            utilized: 0,
            saturated: 0,
        }
    }
}

pub(super) struct Measurement {
    pub(super) min_ns: u64,
    pub(super) max_ns: u64,
    pub(super) mean_ns: u64,
    pub(super) sum_ns: u128,
    pub(super) utilized: bool,
    pub(super) saturated: bool,
}

impl ReplyCohort {
    pub(super) fn record(
        &mut self,
        sample: ReplySample,
        window: usize,
        target: usize,
    ) -> Option<Measurement> {
        self.min_ns = self.min_ns.min(sample.rtt_ns);
        self.max_ns = self.max_ns.max(sample.rtt_ns);
        self.sum_ns += u128::from(sample.rtt_ns);
        self.samples += 1;
        self.utilized += usize::from(sample.in_flight.saturating_mul(2) >= window);
        self.saturated +=
            usize::from(sample.in_flight.saturating_mul(4) >= window.saturating_mul(3));
        if self.samples < target {
            return None;
        }
        let cohort = std::mem::take(self);
        Some(Measurement {
            min_ns: cohort.min_ns,
            max_ns: cohort.max_ns,
            sum_ns: cohort.sum_ns,
            mean_ns: u64::try_from(cohort.sum_ns / cohort.samples as u128).unwrap_or(u64::MAX / 8),
            utilized: cohort.utilized * 2 >= cohort.samples,
            saturated: cohort.saturated * 2 >= cohort.samples,
        })
    }
}
