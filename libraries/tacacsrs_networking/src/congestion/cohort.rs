//! Measurements accumulated between window decisions on a single connection.

use super::{CongestionControl, QUEUE_NOISE_FLOOR_NS};

pub(super) struct ReplySample {
    pub(super) rtt_ns: u64,
    pub(super) in_flight: usize,
    pub(super) completed: u64,
}

#[derive(Debug)]
pub(super) struct ReplyCohort {
    min_ns: u64,
    max_ns: u64,
    sum_ns: u128,
    samples: usize,
    utilized: usize,
    completions: u64,
    max_occupancy: Option<usize>,
}

impl Default for ReplyCohort {
    fn default() -> Self {
        Self {
            min_ns: u64::MAX,
            max_ns: 0,
            sum_ns: 0,
            samples: 0,
            utilized: 0,
            completions: 0,
            max_occupancy: None,
        }
    }
}

pub(super) struct Measurement {
    pub(super) min_ns: u64,
    pub(super) max_ns: u64,
    pub(super) mean_ns: u64,
    pub(super) utilized: bool,
    pub(super) delivery_rate: u64,
    pub(super) useful_occupancy: usize,
}

impl ReplyCohort {
    pub(super) fn record(
        &mut self,
        mode: CongestionControl,
        window: usize,
        max_window: usize,
        baseline_ns: u64,
        sample: ReplySample,
    ) -> Option<Measurement> {
        let ReplySample {
            rtt_ns,
            in_flight,
            completed,
        } = sample;
        self.min_ns = self.min_ns.min(rtt_ns);
        self.max_ns = self.max_ns.max(rtt_ns);
        self.sum_ns += u128::from(rtt_ns);
        self.samples += 1;
        self.utilized += usize::from(in_flight.saturating_mul(2) >= window);

        let target = match mode {
            CongestionControl::LeastOutstanding => {
                // Include several replenishments so initial fill does not
                // dominate the before-and-after delivery comparison.
                self.completions = self.completions.saturating_add(completed);
                (window * 3).max(64)
            }
            CongestionControl::Adaptive => {
                if completed > 0
                    && rtt_ns.saturating_sub(baseline_ns)
                        > QUEUE_NOISE_FLOOR_NS.max(baseline_ns / 4)
                {
                    let estimate =
                        occupancy(completed, baseline_ns, u128::from(rtt_ns), max_window);
                    self.max_occupancy = self.max_occupancy.max(Some(estimate));
                }
                window.clamp(4, 64)
            }
            CongestionControl::Fixed => unreachable!("fixed windows do not collect cohorts"),
        };
        if self.samples < target {
            return None;
        }

        let cohort = std::mem::take(self);
        let (delivery_rate, useful_occupancy) = if mode == CongestionControl::LeastOutstanding {
            // Exchange intervals overlap. Use the same sums for both estimates
            // so rounding the rate to whole replies/s cannot affect occupancy.
            let rate = u128::from(cohort.completions) * 1_000_000_000 / cohort.sum_ns;
            (
                u64::try_from(rate).unwrap_or(u64::MAX),
                occupancy(cohort.completions, baseline_ns, cohort.sum_ns, max_window),
            )
        } else {
            (0, cohort.max_occupancy.unwrap_or(window * 3 / 4))
        };
        Some(Measurement {
            min_ns: cohort.min_ns,
            max_ns: cohort.max_ns,
            mean_ns: u64::try_from(cohort.sum_ns / cohort.samples as u128).unwrap_or(u64::MAX / 8),
            utilized: cohort.utilized * 2 >= cohort.samples,
            delivery_rate,
            useful_occupancy,
        })
    }
}

fn occupancy(completed: u64, baseline_ns: u64, elapsed_ns: u128, max_window: usize) -> usize {
    let estimate = (u128::from(completed) * u128::from(baseline_ns)).div_ceil(elapsed_ns);
    usize::try_from(estimate).unwrap_or(max_window)
}
