//! Timing estimates and bounded window arithmetic shared by the two feedback policies.

use super::WindowStatus;
use super::cohort::{Measurement, ReplySample};

pub(super) const MIN_WINDOW: usize = 4;
/// Ignore small latency changes on short paths, including local scheduling jitter.
pub(super) const QUEUE_NOISE_FLOOR_NS: u64 = 5_000_000;

#[derive(Debug)]
pub(super) struct Feedback {
    current: usize,
    ceiling: usize,
    baseline_ns: u64,
    deviation_ns: u64,
    long_rtt_ns: u64,
}

#[derive(Debug)]
pub(super) struct Reduction {
    previous: usize,
    long_rtt_ns: u64,
    peak_ns: u64,
}

impl Reduction {
    pub(super) fn substantial(&self, current: usize) -> bool {
        current * 5 <= self.previous * 4
    }

    /// A uniform increase that persists after a cut can indicate a path change.
    pub(super) fn path_changed(&self, observed: &Measurement) -> bool {
        observed.min_ns > self.long_rtt_ns.saturating_mul(2)
            && observed.max_ns.saturating_mul(20) <= observed.min_ns.saturating_mul(27)
            && observed.min_ns.saturating_mul(20) >= self.peak_ns.saturating_mul(17)
    }
}

impl Feedback {
    pub(super) fn new(ceiling: usize, initial: usize) -> Self {
        Self {
            current: initial.min(ceiling),
            ceiling,
            baseline_ns: 0,
            deviation_ns: 0,
            long_rtt_ns: 0,
        }
    }

    pub(super) const fn current(&self) -> usize {
        self.current
    }

    pub(super) fn baseline_ns(&self) -> u64 {
        self.baseline_ns
    }

    pub(super) const fn status(&self) -> WindowStatus {
        WindowStatus {
            ceiling: self.ceiling,
            ordinary: self.current,
            wire: self.current,
            baseline_ns: self.baseline_ns,
            clamped: false,
        }
    }

    /// Returns true when the caller must discard its previous measurement interval.
    pub(super) fn observe(&mut self, sample: ReplySample, idle: bool) -> bool {
        if self.long_rtt_ns == 0 || idle {
            self.rebase(sample.rtt_ns);
            return true;
        }
        if sample.low_load() {
            let bounded = sample.rtt_ns.min(self.baseline_ns.saturating_mul(4));
            let deviation = self.baseline_ns.abs_diff(bounded);
            self.deviation_ns = (self.deviation_ns * 3 + deviation) / 4;
            self.baseline_ns = (self.baseline_ns * 7 + bounded) / 8;
        }
        false
    }

    pub(super) fn rebase(&mut self, rtt_ns: u64) {
        self.baseline_ns = rtt_ns;
        self.deviation_ns = 0;
        self.long_rtt_ns = rtt_ns;
    }

    pub(super) fn restore(&mut self, reduction: Reduction, measured_ns: u64) {
        self.current = reduction.previous;
        self.rebase(measured_ns);
    }

    pub(super) fn occupancy(&self, completed: u64, elapsed_ns: u128) -> usize {
        let estimate = (u128::from(completed) * u128::from(self.baseline_ns)).div_ceil(elapsed_ns);
        usize::try_from(estimate).unwrap_or(self.ceiling)
    }

    /// Returns a checkpoint only for cuts of at least 20%. The policy decides
    /// whether to compare the next cohort against that checkpoint.
    pub(super) fn adjust(
        &mut self,
        observed: &Measurement,
        growth: usize,
        useful: usize,
    ) -> Option<Reduction> {
        let long_rtt_ns = self.record_long_rtt(observed);
        if !observed.utilized {
            return None;
        }
        let delay = observed.mean_ns.saturating_sub(self.baseline_ns);
        let noise = QUEUE_NOISE_FLOOR_NS
            .max(self.deviation_ns)
            .max(self.baseline_ns * 7 / 20);
        if delay <= noise {
            self.current = (self.current + growth).min(self.ceiling);
            return None;
        }
        if observed.min_ns < self.baseline_ns && delay < self.baseline_ns {
            return None;
        }
        self.reduce(useful.saturating_add(2), long_rtt_ns, observed.max_ns)
            .filter(|cut| cut.substantial(self.current))
    }

    pub(super) fn adjust_passive(
        &mut self,
        observed: &Measurement,
        useful: usize,
    ) -> Option<Reduction> {
        let long_rtt_ns = self.record_long_rtt(observed);
        if observed.mean_ns < self.baseline_ns {
            self.baseline_ns = (self.baseline_ns * 3 + observed.mean_ns) / 4;
        }
        if !observed.utilized {
            return None;
        }
        let delay = observed.mean_ns.saturating_sub(self.baseline_ns);
        let noise = QUEUE_NOISE_FLOOR_NS
            .max(self.deviation_ns / 4)
            .max(self.baseline_ns / 5);
        if delay <= noise {
            // The reciprocal of the 20% delay allowance is 5/6. When the
            // entire RTT fits within the noise floor, rely on saturation.
            let room_to_grow = observed.mean_ns <= QUEUE_NOISE_FLOOR_NS
                || useful.saturating_mul(6) >= self.current.saturating_mul(5);
            if observed.saturated && room_to_grow {
                self.current = (self.current + self.current.div_ceil(8)).min(self.ceiling);
            }
            return None;
        }
        self.reduce(useful.saturating_add(1), long_rtt_ns, observed.max_ns)
    }

    fn record_long_rtt(&mut self, observed: &Measurement) -> u64 {
        let previous = self.long_rtt_ns;
        self.long_rtt_ns = (previous * 7 + observed.mean_ns) / 8;
        previous
    }

    fn reduce(&mut self, target: usize, long_rtt_ns: u64, peak_ns: u64) -> Option<Reduction> {
        let previous = self.current;
        let target = target.max(MIN_WINDOW);
        let floor = (previous / 2).max(MIN_WINDOW);
        self.current = usize::midpoint(previous, target).clamp(floor, self.ceiling);
        (self.current < previous).then_some(Reduction {
            previous,
            long_rtt_ns,
            peak_ns,
        })
    }
}
