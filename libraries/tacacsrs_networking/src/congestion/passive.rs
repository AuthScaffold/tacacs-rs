//! Passive sizing compares delivered work before and after reductions.
//! It never requests a timer or drains a socket to obtain a timing sample.

use super::WindowStatus;
use super::cohort::{Measurement, ReplyCohort, ReplySample};
use super::feedback::{Feedback, Reduction};

/// Limit the initial backlog while learning the capacity of a new connection.
pub(super) const INITIAL_WINDOW: usize = 16;

#[derive(Debug)]
struct DeliveryTrial {
    reduction: Reduction,
    mean_ns: u64,
    rate: u64,
}

impl DeliveryTrial {
    fn should_restore(&self, observed: &Measurement, rate: u64) -> bool {
        // Roll back if the rate fell by more than 10% and the fractional
        // loss exceeded the fractional improvement in response time.
        self.reduction.path_changed(observed)
            || (observed.utilized
                && u128::from(rate) * 10 < u128::from(self.rate) * 9
                && u128::from(rate) * u128::from(self.mean_ns)
                    < u128::from(self.rate) * u128::from(observed.mean_ns))
    }
}

#[derive(Debug)]
pub(super) struct PassiveWindow {
    feedback: Feedback,
    cohort: ReplyCohort,
    completions: u64,
    trial: Option<DeliveryTrial>,
}

impl PassiveWindow {
    pub(super) fn new(ceiling: usize) -> Self {
        Self {
            feedback: Feedback::new(ceiling, INITIAL_WINDOW),
            cohort: ReplyCohort::default(),
            completions: 0,
            trial: None,
        }
    }

    pub(super) const fn status(&self) -> WindowStatus {
        self.feedback.status()
    }

    pub(super) fn on_reply(&mut self, sample: ReplySample, idle: bool) {
        if self.feedback.observe(sample, idle) {
            self.cohort = ReplyCohort::default();
            self.completions = 0;
            self.trial = None;
            return;
        }
        let window = self.feedback.current();
        if self.trial.is_some() && sample.in_flight > window {
            return;
        }
        self.completions = self.completions.saturating_add(sample.completed);
        // Measure several replenishments so filling an empty socket does not
        // dominate the comparison. The exchange intervals can overlap.
        let Some(observed) = self.cohort.record(sample, window, (window * 3).max(64)) else {
            return;
        };
        let completions = std::mem::take(&mut self.completions);
        let rate = u64::try_from(u128::from(completions) * 1_000_000_000 / observed.sum_ns)
            .unwrap_or(u64::MAX);
        if let Some(trial) = self.trial.take() {
            if trial.should_restore(&observed, rate) {
                self.feedback.restore(trial.reduction, observed.mean_ns);
                return;
            }
        }
        // Keep the unrounded delivery estimate when deriving occupancy.
        let useful = self.feedback.occupancy(completions, observed.sum_ns);
        let growth = window.div_ceil(4);
        self.trial = self
            .feedback
            .adjust(&observed, growth, useful)
            .map(|reduction| DeliveryTrial {
                reduction,
                mean_ns: observed.mean_ns,
                rate,
            });
    }
}
