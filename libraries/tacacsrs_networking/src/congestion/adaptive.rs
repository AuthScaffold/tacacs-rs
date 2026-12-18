//! Latency-based sizing with bounded low-load sampling during sustained demand.

use std::time::Duration;

use tokio::time::Instant;

use super::WindowStatus;
use super::cohort::{LOW_OCCUPANCY, ReplyCohort, ReplySample};
use super::feedback::{Feedback, QUEUE_NOISE_FLOOR_NS, Reduction};

pub(super) const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Probe {
    started_at: Instant,
    duration: Duration,
    remaining: usize,
}

#[derive(Debug)]
pub(super) struct AdaptiveWindow {
    feedback: Feedback,
    cohort: ReplyCohort,
    peak_occupancy: Option<usize>,
    previous: Option<Reduction>,
    last_low_load: Option<Instant>,
    probe: Option<Probe>,
}

impl AdaptiveWindow {
    pub(super) fn new(ceiling: usize) -> Self {
        Self {
            feedback: Feedback::new(ceiling, ceiling),
            cohort: ReplyCohort::default(),
            peak_occupancy: None,
            previous: None,
            last_low_load: None,
            probe: None,
        }
    }

    pub(super) const fn status(&self) -> WindowStatus {
        let mut status = self.feedback.status();
        status.clamped = status.ordinary * 4 <= status.ceiling * 3;
        if self.probe.is_some() {
            status.wire = LOW_OCCUPANCY;
        }
        status
    }

    pub(super) fn probe_deadline(&self) -> Option<Instant> {
        let probe = self.probe.as_ref()?;
        probe.started_at.checked_add(probe.duration)
    }

    pub(super) fn expire_probe(&mut self, now: Instant) {
        if self
            .probe
            .as_ref()
            .is_some_and(|p| now.saturating_duration_since(p.started_at) >= p.duration)
        {
            self.end_probe(now);
        }
    }

    fn end_probe(&mut self, now: Instant) {
        self.probe = None;
        self.last_low_load = Some(now);
    }

    fn reset_interval(&mut self) {
        self.previous = None;
        self.cohort = ReplyCohort::default();
        self.peak_occupancy = None;
    }

    fn start_probe(&mut self, now: Instant) {
        self.reset_interval();
        let duration = Duration::from_nanos(self.feedback.baseline_ns().saturating_mul(3))
            .clamp(Duration::from_millis(50), Duration::from_millis(250));
        self.probe = Some(Probe {
            started_at: now,
            duration,
            remaining: LOW_OCCUPANCY,
        });
    }

    pub(super) fn on_reply(&mut self, now: Instant, sample: ReplySample, idle: bool) {
        if self.feedback.observe(sample, idle) {
            self.reset_interval();
            self.end_probe(now);
            return;
        }
        if sample.low_load() {
            self.last_low_load = Some(now);
        }
        if let Some(probe) = &mut self.probe {
            if sample.low_load() {
                probe.remaining -= 1;
            }
            if probe.remaining == 0 {
                self.end_probe(now);
            } else {
                self.expire_probe(now);
            }
            return;
        }
        if self
            .last_low_load
            .is_some_and(|last| now.saturating_duration_since(last) >= PROBE_RTT_INTERVAL)
        {
            self.start_probe(now);
            return;
        }

        let window = self.feedback.current();
        if self.previous.is_some() && sample.in_flight > window {
            return;
        }
        let baseline = self.feedback.baseline_ns();
        if sample.completed > 0
            && sample.rtt_ns.saturating_sub(baseline) > QUEUE_NOISE_FLOOR_NS.max(baseline / 4)
        {
            let useful = self
                .feedback
                .occupancy(sample.completed, u128::from(sample.rtt_ns));
            self.peak_occupancy = self.peak_occupancy.max(Some(useful));
        }
        let Some(observed) = self.cohort.record(sample, window, window.clamp(4, 64)) else {
            return;
        };
        let useful = self.peak_occupancy.take().unwrap_or(window * 3 / 4);
        let checking_cut = self.previous.is_some();
        if let Some(previous) = self.previous.take() {
            if previous.path_changed(&observed) {
                self.feedback.restore(previous, observed.mean_ns);
                self.last_low_load = Some(now);
                return;
            }
        }
        let growth = if window < 24 {
            2
        } else {
            1
        };
        let reduction = self.feedback.adjust(&observed, growth, useful);
        // Only compare the first cut in a pair of consecutive reductions.
        if !checking_cut {
            self.previous = reduction;
        }
    }
}
