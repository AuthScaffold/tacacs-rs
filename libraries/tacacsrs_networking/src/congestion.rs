//! Per-server connection pool sizing and adaptive per-connection congestion control.
//!
//! [`PoolOptions`] defines client-side limits for a single-connect pool:
//! `max_connections` bounds pooled connections and `max_in_flight_per_connection`
//! bounds unanswered requests per connection, including orphaned requests.
//! A bounded share of request credits is reserved for pinned `CONTINUE` packets.
//! `ABORT` packets expect no reply and consume no reply credit.
//!
//! Open conversations waiting for downstream input after a challenge consume
//! no unanswered-request credit. Server output queues are a separate resource:
//! tac_plus-ng's `MAXIMUM_QUEUED_PACKETS` bounds queued output and delayed replies.
//! The client window is configurable admission policy, not a discovered server capacity.
//!
//! [`CongestionController`] adapts the per-connection new-session window inside
//! `min_window..=new_session_limit`. It compares groups of replies under load
//! with the typical delay and variation observed at low occupancy. A lone
//! slow reply can affect socket ranking without reducing available capacity.

use std::num::{NonZeroU8, NonZeroU16};
use std::time::Duration;

use tokio::time::Instant;

mod cohort;
use cohort::{Measurement, ReplyCohort, ReplySample};

/// Default maximum concurrent connections per upstream server.
pub const DEFAULT_MAX_CONNECTIONS_PER_SERVER: u16 = 4;

/// Maximum configurable concurrent connections per upstream server.
pub const MAX_CONNECTIONS_PER_SERVER_LIMIT: u16 = 256;

/// Conservative client default: `56` unanswered requests (`48` new + `8` continuation credits).
///
/// This policy bounds outstanding work without imposing a limit on parked login
/// conversations. It is not derived from a universal TACACS+ server in-flight limit.
pub const DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION: u8 = 56;

/// Maximum express continuation slots reserved on a single connection.
const MAX_EXPRESS_RESERVED_SLOTS: usize = 8;

/// Minimum RTT increase above baseline (`5ms`) before treating delay growth as server queueing.
///
/// Sub-millisecond and single-millisecond variations on loopback or LAN sockets
/// reflect OS scheduler jitter rather than upstream worker saturation.
const QUEUE_NOISE_FLOOR_NS: u64 = 5_000_000;

/// Maximum duration of continuous high-occupancy (`> 2` in-flight) load before briefly draining
/// to `2` in-flight (`ProbeRtt`) to refresh the low-load RTT estimate.
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);

/// Maximum occupancy for updating the low-load RTT mean and deviation.
const LOW_OCCUPANCY_THRESHOLD: usize = 2;

/// Start an unmeasured socket conservatively. This bounds work committed
/// before the first delivery estimate without limiting its eventual window.
const INITIAL_LEAST_OUTSTANDING_WINDOW: usize = 16;

/// Idle gap after which EWMA latency state resets when the pipe was genuinely empty (`in_flight <= 1`).
const IDLE_RESET_GAP: Duration = Duration::from_secs(2);

/// Per-connection in-flight window control strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionControl {
    /// Dynamically clamp the new-session window when queueing delay grows with in-flight load.
    #[default]
    Adaptive,
    /// Always allow up to the full configured new-session wire limit.
    Fixed,
    /// Size credits from observed traffic and rotate ties among the least loaded connections.
    LeastOutstanding,
}

impl CongestionControl {
    /// Operational identifier matching the YANG `congestion-control-mode` enumeration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::Fixed => "fixed",
            Self::LeastOutstanding => "least-outstanding",
        }
    }
}

/// Validated connection-pool and per-connection wire-window bounds for one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    max_connections: NonZeroU16,
    max_in_flight_per_connection: NonZeroU8,
    congestion_control: CongestionControl,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_connections: NonZeroU16::new(DEFAULT_MAX_CONNECTIONS_PER_SERVER)
                .expect("default max connections is non-zero"),
            max_in_flight_per_connection: NonZeroU8::new(DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION)
                .expect("default max in-flight per connection is non-zero"),
            congestion_control: CongestionControl::Adaptive,
        }
    }
}

impl PoolOptions {
    /// Creates validated pool options.
    ///
    /// # Errors
    /// Returns an error when `max_connections` is outside `1..=256` or
    /// `max_in_flight_per_connection` is `0` or exceeds `255`.
    pub fn new(
        max_connections: u16,
        max_in_flight_per_connection: u16,
        congestion_control: CongestionControl,
    ) -> anyhow::Result<Self> {
        let max_connections_nz = NonZeroU16::new(max_connections)
            .filter(|n| n.get() <= MAX_CONNECTIONS_PER_SERVER_LIMIT)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-connections must be in 1..={MAX_CONNECTIONS_PER_SERVER_LIMIT} (got {max_connections})"
                )
            })?;
        let in_flight_u8 = u8::try_from(max_in_flight_per_connection)
            .ok()
            .and_then(NonZeroU8::new)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "max-in-flight-per-connection must be in 1..=255 (got {max_in_flight_per_connection})"
                )
            })?;
        Ok(Self {
            max_connections: max_connections_nz,
            max_in_flight_per_connection: in_flight_u8,
            congestion_control,
        })
    }

    /// Configured upper limit on concurrent connections to this server.
    #[must_use]
    pub const fn max_connections(self) -> NonZeroU16 {
        self.max_connections
    }

    /// Configured hard upper limit on unanswered wire packets per connection.
    #[must_use]
    pub const fn max_in_flight_per_connection(self) -> NonZeroU8 {
        self.max_in_flight_per_connection
    }

    /// Configured per-connection congestion control mode.
    #[must_use]
    pub const fn congestion_control(self) -> CongestionControl {
        self.congestion_control
    }

    /// Hard ceiling on total unanswered wire requests (`new + express + orphaned`) on one connection.
    #[must_use]
    pub const fn hard_in_flight_limit(self) -> usize {
        self.max_in_flight_per_connection.get() as usize
    }

    /// Express slots reserved exclusively for pinned authentication continuations (`seq_no >= 3`).
    #[must_use]
    pub fn express_reserved_slots(self) -> usize {
        let hard = self.hard_in_flight_limit();
        if hard <= 1 {
            0
        } else {
            (hard / 7)
                .clamp(1, MAX_EXPRESS_RESERVED_SLOTS)
                .min(hard - 1)
        }
    }

    /// Maximum concurrent unanswered new-session (`seq_no == 1`) requests on one connection.
    #[must_use]
    pub fn new_session_in_flight_limit(self) -> usize {
        let hard = self.hard_in_flight_limit();
        hard.saturating_sub(self.express_reserved_slots()).max(1)
    }

    /// Soft per-connection bin-packing target below which traffic stays on warm connection `0`.
    #[must_use]
    pub fn soft_pack_limit(current_window: usize) -> usize {
        (current_window.saturating_mul(3) / 4).max(1)
    }
}

#[derive(Debug, Clone, Copy)]
struct PreClampProbe {
    prev_cwnd: usize,
    prev_long_ns: u64,
    clamp_max_ns: u64,
    clamp_mean_ns: u64,
    delivery_rate: u64,
}

impl PreClampProbe {
    fn should_restore(self, window: usize, observed: &Measurement) -> bool {
        // A uniform delay increase that persists after a cut indicates a
        // possible path change rather than a standing queue.
        let path_changed = window.saturating_mul(5) <= self.prev_cwnd.saturating_mul(4)
            && observed.min_ns > self.prev_long_ns.saturating_mul(2)
            && observed.max_ns.saturating_mul(20) <= observed.min_ns.saturating_mul(27)
            && observed.min_ns.saturating_mul(20) >= self.clamp_max_ns.saturating_mul(17);
        path_changed
            || (observed.utilized
                && self.lost_productive_capacity(observed.mean_ns, observed.delivery_rate))
    }

    fn lost_productive_capacity(self, mean_ns: u64, delivery_rate: u64) -> bool {
        // Require a rate loss over 10% that also exceeds the fractional
        // improvement in response time. Cross-multiply to avoid rounding ratios.
        u128::from(delivery_rate) * 10 < u128::from(self.delivery_rate) * 9
            && u128::from(delivery_rate) * u128::from(self.clamp_mean_ns)
                < u128::from(self.delivery_rate) * u128::from(mean_ns)
    }
}

#[derive(Debug, Clone, Copy)]
struct ProbeRttState {
    saved_cwnd: usize,
    started_at: Instant,
    max_duration: Duration,
    samples_left: usize,
}

/// Per-connection adaptive congestion window controller.
#[derive(Debug)]
pub(crate) struct CongestionController {
    mode: CongestionControl,
    min_window: usize,
    max_window: usize,
    cwnd: usize,
    low_load_mean_ns: u64,
    low_load_deviation_ns: u64,
    srtt_ns: u64,
    long_rtt_ns: u64,
    pre_clamp: Option<PreClampProbe>,
    probe_rtt: Option<ProbeRttState>,
    cohort: ReplyCohort,
    last_low_occ_at: Option<Instant>,
    last_sample_at: Option<Instant>,
}

impl CongestionController {
    /// Initializes a controller for one connection from `options`.
    #[must_use]
    pub(crate) fn new(options: PoolOptions) -> Self {
        let max_window = options.new_session_in_flight_limit();
        let min_window = 4_usize.min(max_window);
        Self {
            mode: options.congestion_control(),
            min_window,
            max_window,
            cwnd: if options.congestion_control() == CongestionControl::LeastOutstanding {
                max_window.min(INITIAL_LEAST_OUTSTANDING_WINDOW)
            } else {
                max_window
            },
            low_load_mean_ns: 0,
            low_load_deviation_ns: 0,
            srtt_ns: 0,
            long_rtt_ns: 0,
            pre_clamp: None,
            probe_rtt: None,
            cohort: ReplyCohort::default(),
            last_low_occ_at: None,
            last_sample_at: None,
        }
    }

    /// Current effective limit for new-session (`seq_no == 1`) wire requests.
    #[must_use]
    pub(crate) const fn effective_window(&self) -> usize {
        self.cwnd
    }

    /// Expires `ProbeRtt` if its `max_duration` elapsed without replies and returns the active wire window.
    #[must_use]
    pub(crate) fn effective_window_at(&mut self, now: Instant) -> usize {
        if let Some(probe) = self.probe_rtt {
            if now.saturating_duration_since(probe.started_at) >= probe.max_duration {
                self.finish_probe(now, probe);
            }
        }
        self.cwnd
    }

    fn finish_probe(&mut self, now: Instant, probe: ProbeRttState) {
        self.last_low_occ_at = Some(now);
        self.cwnd = probe.saved_cwnd.clamp(self.min_window, self.max_window);
        self.probe_rtt = None;
        self.cohort = ReplyCohort::default();
    }

    /// Deadline at which an active `ProbeRtt` expires even if no replies arrive.
    #[must_use]
    pub(crate) fn probe_rtt_deadline(&self) -> Option<Instant> {
        let probe = self.probe_rtt?;
        probe.started_at.checked_add(probe.max_duration)
    }

    /// Window used for session bin-packing and `soft_pack_limit` decisions.
    ///
    /// Preserves `saved_cwnd` during brief `ProbeRtt` drains so transient 2-packet
    /// RTT probes never trigger spurious sibling connection scale-out.
    #[must_use]
    pub(crate) const fn scheduling_window(&self) -> usize {
        match self.probe_rtt {
            Some(probe) => probe.saved_cwnd,
            None => self.cwnd,
        }
    }

    /// Per-reply EWMA round-trip time (`ns`) reflecting the load of the VIP backend node
    /// this connection hashed onto, or `None` before the first reply arrives.
    #[must_use]
    pub(crate) const fn smoothed_rtt_ns(&self) -> Option<u64> {
        if self.srtt_ns > 0 {
            Some(self.srtt_ns)
        } else {
            None
        }
    }

    /// Reports whether adaptive congestion control has clamped this socket's window to `<= 75%`
    /// of `max_window`, indicating queueing on the backend node behind the VIP.
    #[must_use]
    pub(crate) const fn is_congestion_clamped(&self) -> bool {
        matches!(self.mode, CongestionControl::Adaptive)
            && self.scheduling_window().saturating_mul(4) <= self.max_window.saturating_mul(3)
    }

    /// Configured ceiling for new-session requests before reserving space for orphans.
    #[must_use]
    pub(crate) const fn max_new_session_window(&self) -> usize {
        self.max_window
    }

    /// Incorporates a validated late reply from a timed-out orphaned route into `srtt_ns`
    /// so backends timing out requests cannot hide elevated latency behind cancelled sessions.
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
        let sample = if low_load && self.low_load_mean_ns > 0 {
            let floor_cap = self
                .low_load_mean_ns
                .saturating_mul(8)
                .saturating_add(50_000_000);
            sample.min(floor_cap.max(self.srtt_ns.saturating_mul(4)))
        } else {
            sample
        };
        self.srtt_ns = (self.srtt_ns * 7 + sample) / 8;
    }

    fn rebase(&mut self, now: Instant, rtt_ns: u64) {
        self.low_load_mean_ns = rtt_ns;
        self.low_load_deviation_ns = 0;
        self.long_rtt_ns = rtt_ns;
        self.pre_clamp = None;
        self.last_low_occ_at = Some(now);
        self.cohort = ReplyCohort::default();
    }

    /// Updates the window once per completed cohort of replies.
    ///
    /// - `in_flight_at_send`: total `wire_in_flight` right after this request was sent (`>= 1`).
    /// - `completed_in_rtt`: total replies delivered on this connection during `[sent_at, now]`.
    pub(crate) fn on_reply(
        &mut self,
        now: Instant,
        rtt: Duration,
        in_flight_at_send: usize,
        completed_in_rtt: u64,
    ) {
        let rtt_ns = Self::bounded_ns(rtt);
        let low_load = in_flight_at_send <= LOW_OCCUPANCY_THRESHOLD;

        let was_idle = in_flight_at_send <= 1
            && self
                .last_sample_at
                .is_some_and(|prev| now.saturating_duration_since(prev) >= IDLE_RESET_GAP);
        self.last_sample_at = Some(now);

        self.update_ranking(rtt_ns, low_load, was_idle);

        if self.mode == CongestionControl::Fixed || self.max_window <= self.min_window {
            self.cwnd = self.max_window;
            return;
        }

        if self.long_rtt_ns == 0 || was_idle {
            self.cwnd = self
                .scheduling_window()
                .clamp(self.min_window, self.max_window);
            self.probe_rtt = None;
            self.rebase(now, rtt_ns);
            return;
        }

        // Probe samples have the same bounded influence as natural low-load replies.
        if low_load {
            let sample = rtt_ns.min(self.low_load_mean_ns.saturating_mul(4));
            let deviation = self.low_load_mean_ns.abs_diff(sample);
            self.low_load_deviation_ns = (self.low_load_deviation_ns * 3 + deviation) / 4;
            self.low_load_mean_ns = (self.low_load_mean_ns * 7 + sample) / 8;
            self.last_low_occ_at = Some(now);
        }

        if self.observe_probe(now, low_load) {
            return;
        }
        // Do not use late replies from the larger window to judge a cut.
        if self.pre_clamp.is_some() && in_flight_at_send > self.cwnd {
            return;
        }
        if let Some(observed) = self.cohort.record(
            self.mode,
            self.cwnd,
            self.max_window,
            self.low_load_mean_ns,
            ReplySample {
                rtt_ns,
                in_flight: in_flight_at_send,
                completed: completed_in_rtt,
            },
        ) {
            self.adjust_window(now, &observed);
        }
    }

    /// Returns true when this reply belongs to a probe rather than a regular cohort.
    fn observe_probe(&mut self, now: Instant, low_load: bool) -> bool {
        if let Some(mut probe) = self.probe_rtt {
            if low_load {
                probe.samples_left = probe.samples_left.saturating_sub(1);
            }
            let timed_out = now.saturating_duration_since(probe.started_at) >= probe.max_duration;
            if probe.samples_left > 0 && !timed_out {
                self.probe_rtt = Some(probe);
                return true;
            }
            self.finish_probe(now, probe);
            return true;
        }

        // Enter brief `ProbeRtt` (`cwnd = 2`) if continuous high-occupancy load prevented
        // any low-occupancy sample for `PROBE_RTT_INTERVAL` (10s).
        if self.mode == CongestionControl::Adaptive
            && self.max_window > LOW_OCCUPANCY_THRESHOLD
            && self
                .last_low_occ_at
                .is_some_and(|at| now.saturating_duration_since(at) >= PROBE_RTT_INTERVAL)
        {
            let saved_cwnd = self.cwnd;
            let probe_cwnd = LOW_OCCUPANCY_THRESHOLD.min(self.max_window);
            let max_duration = Duration::from_nanos(self.low_load_mean_ns.saturating_mul(3))
                .clamp(Duration::from_millis(50), Duration::from_millis(250));
            self.cwnd = probe_cwnd;
            self.pre_clamp = None;
            self.probe_rtt = Some(ProbeRttState {
                saved_cwnd,
                started_at: now,
                max_duration,
                samples_left: probe_cwnd,
            });
            self.cohort = ReplyCohort::default();
            return true;
        }
        false
    }

    fn adjust_window(&mut self, now: Instant, observed: &Measurement) {
        let passive = self.mode == CongestionControl::LeastOutstanding;
        let baseline_ns = self.low_load_mean_ns;

        let previous = self.pre_clamp.take();
        if let Some(probe) = previous {
            if probe.should_restore(self.cwnd, observed) {
                self.cwnd = self.cwnd.max(probe.prev_cwnd).min(self.max_window);
                self.rebase(now, observed.mean_ns);
                return;
            }
        }

        let prev_long_ns = self.long_rtt_ns;
        let prev_cwnd = self.cwnd;
        self.long_rtt_ns = (self.long_rtt_ns.saturating_mul(7) + observed.mean_ns) / 8;
        if !observed.utilized {
            return;
        }
        let queue_delay_ns = observed.mean_ns.saturating_sub(baseline_ns);
        // Compare excess RTT against 35% of this socket's normal RTT, or
        // its ordinary variation if larger. Samples are bounded to u64::MAX / 8.
        let noise_ns = QUEUE_NOISE_FLOOR_NS
            .max(self.low_load_deviation_ns)
            .max(baseline_ns * 7 / 20);

        if queue_delay_ns <= noise_ns {
            let step = if passive {
                self.cwnd.div_ceil(4)
            } else if self.cwnd < 24 {
                2
            } else {
                1
            };
            self.cwnd = self.cwnd.saturating_add(step).min(self.max_window);
            return;
        }
        if observed.min_ns < baseline_ns && queue_delay_ns < baseline_ns {
            return;
        }

        let target = observed
            .useful_occupancy
            .saturating_add(2)
            .max(self.min_window);
        let floor = (prev_cwnd / 2).max(self.min_window);
        self.cwnd = usize::midpoint(prev_cwnd, target).clamp(floor, self.max_window);
        if (passive || previous.is_none()) && self.cwnd * 5 <= prev_cwnd * 4 {
            self.pre_clamp = Some(PreClampProbe {
                prev_cwnd,
                prev_long_ns,
                clamp_max_ns: observed.max_ns,
                clamp_mean_ns: observed.mean_ns,
                delivery_rate: observed.delivery_rate,
            });
        }
    }
}

#[cfg(test)]
mod tests;
