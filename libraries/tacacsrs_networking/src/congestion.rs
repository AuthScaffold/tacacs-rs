//! Per-socket wire credits and latency observations.
//!
//! The session manager reports replies and enforces the returned limits. Only
//! the adaptive strategy can temporarily lower the wire limit for a probe.
//! Ranking and orphan retirement always see the ordinary scheduling window.

use std::time::Duration;

use tokio::time::Instant;

use crate::pool::{PoolOptions, CongestionControl};

mod adaptive;
mod cohort;
mod feedback;
mod passive;

use adaptive::AdaptiveWindow;
use cohort::ReplySample;
use feedback::MIN_WINDOW;
use passive::PassiveWindow;

/// A lone exchange after this interval starts a fresh timing history.
const IDLE_RESET_GAP: Duration = Duration::from_secs(2);

/// Read-only view of one socket. Only an active probe separates the wire
/// limit from the ordinary window used for packing and orphan retirement.
struct WindowStatus {
    ceiling: usize,
    ordinary: usize,
    wire: usize,
    baseline_ns: u64,
    clamped: bool,
}

impl WindowStatus {
    const fn fixed(ceiling: usize) -> Self {
        Self {
            ceiling,
            ordinary: ceiling,
            wire: ceiling,
            baseline_ns: 0,
            clamped: false,
        }
    }
}

#[derive(Debug)]
enum WindowController {
    Fixed { ceiling: usize },
    Adaptive(AdaptiveWindow),
    Passive(PassiveWindow),
}

impl WindowController {
    fn new(policy: CongestionControl, ceiling: usize) -> Self {
        // At or below the adjustment floor all three policies have the same wire behavior.
        if ceiling <= MIN_WINDOW {
            return Self::Fixed { ceiling };
        }
        match policy {
            CongestionControl::Fixed => Self::Fixed { ceiling },
            CongestionControl::ActiveProbing => Self::Adaptive(AdaptiveWindow::new(ceiling)),
            CongestionControl::Passive => Self::Passive(PassiveWindow::new(ceiling)),
        }
    }

    const fn status(&self) -> WindowStatus {
        match self {
            Self::Fixed { ceiling } => WindowStatus::fixed(*ceiling),
            Self::Adaptive(window) => window.status(),
            Self::Passive(window) => window.status(),
        }
    }

    fn on_reply(&mut self, now: Instant, sample: ReplySample, idle: bool) {
        match self {
            Self::Fixed { .. } => {}
            Self::Adaptive(window) => window.on_reply(now, sample, idle),
            Self::Passive(window) => window.on_reply(sample, idle),
        }
    }

    fn expire_probe(&mut self, now: Instant) {
        if let Self::Adaptive(window) = self {
            window.expire_probe(now);
        }
    }

    fn probe_deadline(&self) -> Option<Instant> {
        match self {
            Self::Adaptive(window) => window.probe_deadline(),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct CongestionController {
    window: WindowController,
    srtt_ns: u64,
    last_sample_at: Option<Instant>,
}

impl CongestionController {
    pub(crate) fn new(options: PoolOptions) -> Self {
        let max_window = options.new_session_in_flight_limit();
        Self {
            window: WindowController::new(options.congestion_control(), max_window),
            srtt_ns: 0,
            last_sample_at: None,
        }
    }

    /// Wire limit for new requests, including any temporary probe restriction.
    pub(crate) const fn effective_window(&self) -> usize {
        self.window.status().wire
    }

    /// The writer can restore capacity even when the peer sends no replies.
    #[must_use]
    pub(crate) fn effective_window_at(&mut self, now: Instant) -> usize {
        self.window.expire_probe(now);
        self.effective_window()
    }

    pub(crate) fn probe_rtt_deadline(&self) -> Option<Instant> {
        self.window.probe_deadline()
    }

    pub(crate) const fn scheduling_window(&self) -> usize {
        self.window.status().ordinary
    }

    pub(crate) const fn max_new_session_window(&self) -> usize {
        self.window.status().ceiling
    }

    pub(crate) const fn is_congestion_clamped(&self) -> bool {
        self.window.status().clamped
    }

    pub(crate) fn smoothed_rtt_ns(&self) -> Option<u64> {
        (self.srtt_ns != 0).then_some(self.srtt_ns)
    }

    /// Late replies affect socket ranking but do not enter a control cohort.
    pub(crate) fn record_late_orphan_rtt(&mut self, rtt: Duration) {
        self.update_ranking(Self::bounded_ns(rtt), false, false);
    }

    fn bounded_ns(rtt: Duration) -> u64 {
        // Leave enough room for the weighted sum in an eight-sample EWMA.
        u64::try_from(rtt.as_nanos())
            .unwrap_or(u64::MAX)
            .clamp(1, u64::MAX / 8)
    }

    fn update_ranking(&mut self, sample: u64, low_load: bool, reset: bool) {
        if self.srtt_ns == 0 || reset {
            self.srtt_ns = sample;
            return;
        }
        // Bound the effect of isolated slow replies such as delayed login failures.
        let baseline = self.window.status().baseline_ns;
        let sample = if low_load && baseline > 0 {
            let floor_cap = baseline.saturating_mul(8).saturating_add(50_000_000);
            sample.min(floor_cap.max(self.srtt_ns.saturating_mul(4)))
        } else {
            sample
        };
        self.srtt_ns = (self.srtt_ns * 7 + sample) / 8;
    }

    /// Occupancy is sampled at send time. Completions include all replies on
    /// this socket during the exchange, including the current reply.
    pub(crate) fn on_reply(
        &mut self,
        now: Instant,
        rtt: Duration,
        in_flight_at_send: usize,
        completed_in_rtt: u64,
    ) {
        let sample = ReplySample {
            rtt_ns: Self::bounded_ns(rtt),
            in_flight: in_flight_at_send,
            completed: completed_in_rtt,
        };
        let idle = sample.in_flight <= 1
            && self
                .last_sample_at
                .is_some_and(|last| now.saturating_duration_since(last) >= IDLE_RESET_GAP);
        self.last_sample_at = Some(now);
        self.update_ranking(sample.rtt_ns, sample.low_load(), idle);
        self.window.on_reply(now, sample, idle);
    }
}

#[cfg(test)]
mod tests;
