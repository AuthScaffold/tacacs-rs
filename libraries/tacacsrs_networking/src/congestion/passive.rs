//! Passive sizing compares delivered work before and after reductions.
//! It never requests a timer or drains a socket to obtain a timing sample.

use super::WindowStatus;
use super::cohort::{Measurement, ReplyCohort, ReplySample};
use super::feedback::{Feedback, Reduction};

/// Limit the initial backlog while learning the capacity of a new connection.
pub(super) const INITIAL_WINDOW: usize = 16;

/// Compare several replenishments so a single group of fast replies cannot
/// make the next group look like a sustained delivery loss.
const MIN_COHORT: usize = 128;
const REPLENISHMENTS: usize = 4;

/// The first reply can include single-connect discovery. Sample the
/// following ramp before a busy socket stops producing low-load replies.
#[derive(Debug, Default)]
struct Ramp {
    sum_ns: u128,
    samples: usize,
    reordered: bool,
}

impl Ramp {
    fn record(&mut self, sample: ReplySample) {
        self.sum_ns += u128::from(sample.rtt_ns);
        self.samples += 1;
        // On an ordered stream the ramp can already include a serial queue.
        self.reordered |= sample.completed != sample.in_flight as u64;
    }

    fn baseline(&self) -> Option<u64> {
        if !self.reordered || self.samples < 4 {
            return None;
        }
        u64::try_from(self.sum_ns / self.samples as u128).ok()
    }
}

#[derive(Debug)]
struct DeliveryTrial {
    reduction: Reduction,
    mean_ns: u64,
    rate: u64,
}

impl DeliveryTrial {
    fn restore_reference(&self, observed: &Measurement, rate: u64, baseline: u64) -> Option<u64> {
        if self.reduction.path_changed(observed) {
            return Some(observed.mean_ns);
        }
        // Require a material loss (15%) larger than the fractional delay saving.
        if !observed.utilized
            || u128::from(rate) * 20 >= u128::from(self.rate) * 17
            || u128::from(rate) * u128::from(self.mean_ns)
                >= u128::from(self.rate) * u128::from(observed.mean_ns)
        {
            return None;
        }
        // Restore capacity without teaching the controller that a full queue
        // is normal. Allow a fresh estimate for a grossly stale reference.
        Some(if observed.mean_ns > baseline * 4 {
            observed.mean_ns
        } else {
            observed.mean_ns.min(baseline + baseline / 4)
        })
    }
}

#[derive(Debug)]
pub(super) struct PassiveWindow {
    feedback: Feedback,
    cohort: ReplyCohort,
    completions: u64,
    trial: Option<DeliveryTrial>,
    ramp: Option<Ramp>,
}

impl PassiveWindow {
    pub(super) fn new(ceiling: usize) -> Self {
        Self {
            feedback: Feedback::new(ceiling, INITIAL_WINDOW),
            cohort: ReplyCohort::default(),
            completions: 0,
            trial: None,
            ramp: None,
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
            self.ramp = Some(Ramp::default());
            return;
        }
        let window = self.feedback.current();
        if let Some(ramp) = &mut self.ramp {
            if sample.in_flight <= window.min(INITIAL_WINDOW) / 2 {
                ramp.record(sample);
            }
        }
        if self.trial.is_some() && sample.in_flight > window {
            return;
        }
        self.completions = self.completions.saturating_add(sample.completed);
        let target = (window * REPLENISHMENTS).max(MIN_COHORT);
        let Some(observed) = self.cohort.record(sample, window, target) else {
            return;
        };
        let completions = std::mem::take(&mut self.completions);
        if let Some(ramp) = self.ramp.take().filter(|_| observed.utilized) {
            if let Some(baseline) = ramp.baseline() {
                self.feedback.rebase(baseline.min(observed.mean_ns));
            }
        }
        let rate = u64::try_from(u128::from(completions) * 1_000_000_000 / observed.sum_ns)
            .unwrap_or(u64::MAX);
        // Consecutive small cuts can cost as much throughput as one large cut.
        if let Some(trial) = self
            .trial
            .take_if(|trial| trial.reduction.substantial(window))
        {
            if let Some(reference) =
                trial.restore_reference(&observed, rate, self.feedback.baseline_ns())
            {
                self.feedback.restore(trial.reduction, reference);
                return;
            }
        }
        // Keep the unrounded delivery estimate when deriving occupancy.
        let useful = self.feedback.occupancy(completions, observed.sum_ns);
        if let Some(reduction) = self.feedback.adjust_passive(&observed, useful) {
            self.trial.get_or_insert(DeliveryTrial {
                reduction,
                mean_ns: observed.mean_ns,
                rate,
            });
        } else {
            self.trial = None;
        }
    }
}
